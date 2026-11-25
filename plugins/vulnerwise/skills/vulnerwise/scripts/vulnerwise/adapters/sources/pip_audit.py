"""pip-audit (PyPA), usado apenas quando já está instalado. Fonte complementar."""

from __future__ import annotations

import json
import shutil
import subprocess
import tempfile
from collections.abc import Callable, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from packaging.utils import canonicalize_name
from packaging.version import InvalidVersion
from packaging.version import Version as PkgVersion

from vulnerwise.domain.report import SourceState, SourceStatus
from vulnerwise.domain.vulnerability import AffectedRange, SourceRef, Vulnerability
from vulnerwise.ports.vulnerability_source import Query, SourceResult

NAME = "pip-audit"
Runner = Callable[..., "subprocess.CompletedProcess[str]"]


def _now() -> datetime:
    return datetime.now(UTC)


def _min_fix_above(version: str, fixes: Sequence[str]) -> str | None:
    try:
        current = PkgVersion(version)
        above = sorted(PkgVersion(f) for f in fixes if PkgVersion(f) > current)
    except InvalidVersion:
        return None
    return str(above[0]) if above else None


def parse_pip_audit(payload: dict[str, Any], retrieved_at: datetime) -> list[Vulnerability]:
    out: list[Vulnerability] = []
    for dep in payload.get("dependencies", []):
        name, version = canonicalize_name(dep.get("name", "")), str(dep.get("version", ""))
        for v in dep.get("vulns", []):
            fix = _min_fix_above(version, v.get("fix_versions", []))
            # pip-audit afirma que `version` é afetada e informa as versões corrigidas;
            # o intervalo [version, fix) é a leitura mínima dessa afirmação.
            ranges = (AffectedRange(introduced=version, fixed=fix),) if fix else ()
            out.append(
                Vulnerability(
                    id=str(v["id"]),
                    package=name,
                    aliases=frozenset(str(a) for a in v.get("aliases", [])),
                    summary=str(v.get("description", "")).strip().split("\n")[0][:200],
                    ranges=ranges,
                    versions=frozenset({version}),
                    sources=(SourceRef(NAME, "", retrieved_at),),
                )
            )
    return out


class PipAuditSource:
    name = NAME

    def __init__(
        self,
        offline: bool = False,
        which: Callable[[str], str | None] = shutil.which,
        runner: Runner = subprocess.run,
        timeout: float = 300.0,
        clock: Callable[[], datetime] = _now,
    ) -> None:
        self._offline = offline
        self._which = which
        self._runner = runner
        self._timeout = timeout
        self._clock = clock

    def _status(self, state: SourceState, detail: str) -> SourceStatus:
        when = None if state is SourceState.SKIPPED else self._clock()
        return SourceStatus(NAME, state, detail, required=False, retrieved_at=when)

    def query(self, queries: Sequence[Query]) -> SourceResult:
        pinned = [q for q in queries if q.version]
        exe = self._which("pip-audit")
        if exe is None:
            return SourceResult(self._status(SourceState.SKIPPED, "não instalado"))
        if self._offline:
            return SourceResult(self._status(SourceState.SKIPPED, "modo offline"))
        if not pinned:
            return SourceResult(self._status(SourceState.SKIPPED, "nenhuma versão fixada"))

        vulns: list[Vulnerability] = []
        errors: list[str] = []
        skipped = 0
        batches = _unique_name_batches(pinned)
        for batch in batches:
            payload, error = self._run(exe, batch)
            if payload is None:
                errors.append(error)
                continue
            vulns += parse_pip_audit(payload, self._clock())
            skipped += sum(1 for d in payload.get("dependencies", []) if d.get("skip_reason"))

        if len(errors) == len(batches):
            return SourceResult(self._status(SourceState.UNAVAILABLE, errors[0]))
        detail = f"{len(pinned)} pacotes auditados"
        if skipped:
            detail += f"; {skipped} ignorados pelo pip-audit"
        if errors:
            detail += f"; {len(errors)} de {len(batches)} execuções falharam: {errors[0]}"
        state = SourceState.PARTIAL if errors else SourceState.OK
        return SourceResult(self._status(state, detail), vulns)

    def _run(self, exe: str, batch: Sequence[Query]) -> tuple[dict[str, Any] | None, str]:
        with tempfile.TemporaryDirectory() as tmp:
            req = Path(tmp) / "requirements.txt"
            req.write_text("".join(f"{q.name}=={q.version}\n" for q in batch))
            cmd = [exe, "-r", str(req), "--no-deps", "--disable-pip", "--format", "json",
                   "--progress-spinner", "off"]  # fmt: skip
            try:
                proc = self._runner(
                    cmd, capture_output=True, text=True, timeout=self._timeout, check=False
                )
            except (OSError, subprocess.TimeoutExpired) as exc:
                return None, str(exc)
        # Código de saída 1 também significa "vulnerabilidades encontradas": vale o JSON.
        try:
            return json.loads(proc.stdout), ""
        except json.JSONDecodeError:
            tail = (proc.stderr or "").strip().splitlines()[-1:] or ["sem saída"]
            return None, tail[0][:200]


def _unique_name_batches(queries: Sequence[Query]) -> list[list[Query]]:
    """pip-audit recusa o mesmo pacote duas vezes num arquivo (ex.: jinja2 2.10 na raiz e
    3.0.1 num subprojeto): cada lote leva no máximo uma versão de cada nome."""
    batches: list[list[Query]] = []
    names: list[set[str]] = []
    for q in queries:
        for batch, seen in zip(batches, names, strict=True):
            if q.name not in seen:
                batch.append(q)
                seen.add(q.name)
                break
        else:
            batches.append([q])
            names.append({q.name})
    return batches
