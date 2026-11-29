"""pip-audit (PyPA): an optional second opinion, used only when already installed.

pip-audit is run as a subprocess on a temporary requirements file with the pinned
versions (``--no-deps --disable-pip``), so nothing is installed and no resolver
runs. It is skipped when it is not on the PATH, in offline mode, or when no version
is pinned. A failure is listed in the sources and never makes the report degraded.
"""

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

from vulnerwise.domain.ecosystem import Ecosystem
from vulnerwise.domain.report import SourceState, SourceStatus
from vulnerwise.domain.vulnerability import AffectedRange, SourceRef, Vulnerability
from vulnerwise.ports.vulnerability_source import Query, SourceResult

NAME = "pip-audit"
Runner = Callable[..., "subprocess.CompletedProcess[str]"]


def _now() -> datetime:
    """Current time in UTC (replaced by a fixed clock in tests)."""
    return datetime.now(UTC)


def _min_fix_above(version: str, fixes: Sequence[str]) -> str | None:
    """Lowest fixed version above the current one; None if none or not PEP 440."""
    try:
        current = PkgVersion(version)
        above = sorted(PkgVersion(f) for f in fixes if PkgVersion(f) > current)
    except InvalidVersion:
        return None
    return str(above[0]) if above else None


def parse_pip_audit(payload: dict[str, Any], retrieved_at: datetime) -> list[Vulnerability]:
    """Convert pip-audit JSON output into vulnerabilities.

    pip-audit only says that the audited version is affected and lists the fixed
    versions. The range ``[version, lowest fix)`` is the narrowest reading of that,
    and the audited version is also listed explicitly.

    Args:
        payload: Output of ``pip-audit --format json``.
        retrieved_at: When pip-audit ran.

    Returns:
        One vulnerability per package and advisory.
    """
    out: list[Vulnerability] = []
    for dep in payload.get("dependencies", []):
        name, version = canonicalize_name(dep.get("name", "")), str(dep.get("version", ""))
        for v in dep.get("vulns", []):
            fix = _min_fix_above(version, v.get("fix_versions", []))
            # pip-audit states that `version` is affected and gives the fixed versions;
            # the range [version, fix) is the narrowest reading of that statement.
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
    """Advisories from a locally installed pip-audit.

    Args:
        offline: Skip the run (pip-audit needs the network).
        which: Finds the executable (replaced in tests).
        runner: Runs the subprocess (replaced in tests).
        timeout: Seconds before a run is abandoned.
        clock: Source of the run time.
    """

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
        """Status of this optional source; no date when it was skipped."""
        when = None if state is SourceState.SKIPPED else self._clock()
        return SourceStatus(NAME, state, detail, required=False, retrieved_at=when)

    def query(self, queries: Sequence[Query]) -> SourceResult:
        """Audit the pinned PyPI queries; unpinned and other ecosystems are ignored.

        Args:
            queries: Packages to look up.

        Returns:
            SKIPPED when there is no PyPI package (checked first, so a project in
            another ecosystem never reads "not installed"), when not installed,
            offline or nothing is pinned; UNAVAILABLE
            when every run failed; PARTIAL when some did; otherwise OK.
        """
        python = [q for q in queries if q.ecosystem is Ecosystem.PYPI]
        if not python:
            return SourceResult(self._status(SourceState.SKIPPED, "no Python packages"))
        pinned = [q for q in python if q.version]
        exe = self._which("pip-audit")
        if exe is None:
            return SourceResult(self._status(SourceState.SKIPPED, "not installed"))
        if self._offline:
            return SourceResult(self._status(SourceState.SKIPPED, "offline mode"))
        if not pinned:
            return SourceResult(self._status(SourceState.SKIPPED, "no pinned version"))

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
        detail = f"{len(pinned)} packages audited"
        if skipped:
            detail += f"; {skipped} skipped by pip-audit"
        if errors:
            detail += f"; {len(errors)} of {len(batches)} runs failed: {errors[0]}"
        state = SourceState.PARTIAL if errors else SourceState.OK
        return SourceResult(self._status(state, detail), vulns)

    def _run(self, exe: str, batch: Sequence[Query]) -> tuple[dict[str, Any] | None, str]:
        """Run pip-audit on one batch; return the parsed JSON or None and an error."""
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
        # Exit code 1 also means "vulnerabilities found": the JSON is still valid.
        try:
            return json.loads(proc.stdout), ""
        except json.JSONDecodeError:
            tail = (proc.stderr or "").strip().splitlines()[-1:] or ["no output"]
            return None, tail[0][:200]


def _unique_name_batches(queries: Sequence[Query]) -> list[list[Query]]:
    """Split queries so no batch has the same package twice.

    pip-audit rejects a requirements file that pins one package twice, which happens
    when subprojects pin different versions (e.g. jinja2 2.10 at the root and 3.0.1
    in a service). Each batch carries at most one version per name.
    """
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
