"""Bandit (PyCQA): padrões inseguros no código. Opcional; só roda se estiver instalado.

Cobre, entre outros: eval/exec (B307), pickle (B301/B403), yaml.load (B506),
subprocess com shell=True (B602/B604), senhas e tokens fixos no código (B105-B107).
"""

from __future__ import annotations

import json
import shutil
import subprocess
from collections.abc import Callable
from pathlib import Path
from typing import Any

from vulnerwise.adapters.manifests import SKIP_DIRS
from vulnerwise.domain.code_issue import CodeIssue, IssueLevel
from vulnerwise.domain.report import SourceState, SourceStatus

NAME = "Bandit"
Runner = Callable[..., "subprocess.CompletedProcess[str]"]


def parse_bandit(payload: dict[str, Any], root: Path) -> list[CodeIssue]:
    out: list[CodeIssue] = []
    for r in payload.get("results", []):
        filename = Path(str(r.get("filename", "")))
        try:
            rel = (root / filename).resolve().relative_to(root.resolve()).as_posix()
        except ValueError:
            rel = filename.as_posix()
        cwe = r.get("issue_cwe") or {}
        out.append(
            CodeIssue(
                file=rel,
                line=int(r.get("line_number", 0)),
                rule=str(r.get("test_id", "")),
                title=str(r.get("test_name", "")),
                severity=IssueLevel.parse(str(r.get("issue_severity", ""))),
                confidence=IssueLevel.parse(str(r.get("issue_confidence", ""))),
                text=str(r.get("issue_text", "")).strip(),
                cwe=int(cwe["id"]) if isinstance(cwe, dict) and cwe.get("id") else None,
                url=str(r.get("more_info", "")),
            )
        )
    return out


class BanditAnalyzer:
    name = NAME

    def __init__(
        self,
        root: Path,
        which: Callable[[str], str | None] = shutil.which,
        runner: Runner = subprocess.run,
        timeout: float = 600.0,
    ) -> None:
        self._root = root if root.is_dir() else root.parent
        self._which = which
        self._runner = runner
        self._timeout = timeout

    def _status(self, state: SourceState, detail: str) -> SourceStatus:
        return SourceStatus(NAME, state, detail, "https://bandit.readthedocs.io", required=False)

    def analyze(self) -> tuple[SourceStatus, list[CodeIssue]]:
        exe = self._which("bandit")
        if exe is None:
            return self._status(SourceState.SKIPPED, "não instalado (pip install bandit)"), []
        excluded = ",".join(f"*/{d}/*" for d in sorted(SKIP_DIRS))
        cmd = [exe, "-r", ".", "-f", "json", "-q", "-x", excluded]
        try:
            proc = self._runner(
                cmd, cwd=self._root, capture_output=True, text=True, timeout=self._timeout,
                check=False,
            )  # fmt: skip
        except (OSError, subprocess.TimeoutExpired) as exc:
            return self._status(SourceState.UNAVAILABLE, str(exc)), []
        # Código 1 significa "problemas encontrados": vale o JSON.
        try:
            payload = json.loads(proc.stdout)
        except json.JSONDecodeError:
            tail = (proc.stderr or "").strip().splitlines()[-1:] or ["sem saída"]
            return self._status(SourceState.UNAVAILABLE, tail[0][:200]), []
        issues = parse_bandit(payload, self._root)
        totals = payload.get("metrics", {}).get("_totals", {})
        detail = f"{len(issues)} ocorrências em {totals.get('loc', '?')} linhas"
        if payload.get("errors"):
            detail += f"; {len(payload['errors'])} arquivos com erro"
        return self._status(SourceState.OK, detail), issues
