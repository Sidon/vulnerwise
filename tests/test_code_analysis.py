from __future__ import annotations

import json
import subprocess
from pathlib import Path
from typing import Any

import pytest

from conftest import cvss
from fakes import NOW, FakeKev, FakeSource
from vulnerwise.adapters.infra.bandit import BanditAnalyzer, parse_bandit
from vulnerwise.adapters.infra.usage import ImportScanner, candidate_modules, venv_import_names
from vulnerwise.adapters.reports.json_report import JsonReportWriter
from vulnerwise.adapters.reports.markdown_pt import MarkdownPortugueseReportWriter
from vulnerwise.application import AuditProject
from vulnerwise.domain import AffectedRange, Package, Version, Vulnerability
from vulnerwise.domain.code_issue import IssueLevel
from vulnerwise.domain.report import SourceState
from vulnerwise.ports import ManifestKind, ManifestResult

BANDIT_JSON = Path(__file__).parent / "fixtures" / "sources" / "bandit.json"


# --- nomes importáveis --------------------------------------------------------


@pytest.mark.parametrize(
    ("dist", "expected"),
    [
        ("PyYAML", {"yaml"}),
        ("Pillow", {"PIL"}),
        ("python-dateutil", {"dateutil"}),
        ("foo-bar", {"foo_bar"}),
        ("python-foo", {"python_foo", "foo"}),
        ("foo-python", {"foo_python", "foo"}),
    ],
)
def test_candidate_modules(dist: str, expected: set[str]) -> None:
    assert candidate_modules(dist, {}) == expected


def _dist_info(site: Path, name: str, top: str | None = None, record: str | None = None) -> None:
    info = site / f"{name}-1.0.dist-info"
    info.mkdir(parents=True)
    if top is not None:
        (info / "top_level.txt").write_text(top)
    if record is not None:
        (info / "RECORD").write_text(record)


def test_venv_metadata_overrides_heuristics(tmp_path: Path) -> None:
    site = tmp_path / ".venv" / "lib" / "python3.12" / "site-packages"
    _dist_info(site, "Foo_Bar", top="fb\n")
    _dist_info(
        site, "baz", record="bazmod/__init__.py,,\nbaz_single.py,,\nbaz-1.0.dist-info/RECORD,,\n"
    )
    names = venv_import_names(tmp_path)
    assert names == {"foo-bar": {"fb"}, "baz": {"bazmod", "baz_single"}}
    assert candidate_modules("Foo-Bar", names) == {"fb"}


# --- varredura de imports -----------------------------------------------------


@pytest.fixture
def project(tmp_path: Path) -> Path:
    (tmp_path / "pkg").mkdir()
    (tmp_path / "app.py").write_text(
        "import yaml\nfrom PIL import Image\nimport importlib\n"
        "mod = importlib.import_module('jinja2')\nfrom . import local\n"
    )
    (tmp_path / "pkg" / "views.py").write_text("from yaml import safe_load\n")
    (tmp_path / "broken.py").write_text("def (:\n")
    (tmp_path / ".venv").mkdir()
    (tmp_path / ".venv" / "lib.py").write_text("import django\n")
    return tmp_path


def test_import_scanner(project: Path) -> None:
    status, ev = ImportScanner(project).scan({"pyyaml", "pillow", "jinja2", "django", "requests"})
    assert ev["pyyaml"] == ["app.py:1", "pkg/views.py:1"]
    assert ev["pillow"] == ["app.py:2"]
    assert ev["jinja2"] == ["app.py:4"]
    assert ev["django"] == []  # import dentro de .venv é ignorado
    assert ev["requests"] == []
    assert status.state is SourceState.OK
    assert "1 não analisados" in status.detail
    assert not status.degraded


def test_import_scanner_file_limit(project: Path) -> None:
    status, _ = ImportScanner(project, max_files=1).scan({"pyyaml"})
    assert status.state is SourceState.PARTIAL


# --- Bandit --------------------------------------------------------------------


def test_parse_bandit_real_output(tmp_path: Path) -> None:
    issues = parse_bandit(json.loads(BANDIT_JSON.read_text()), tmp_path)
    rules = {i.rule for i in issues}
    assert {"B301", "B307", "B506", "B602", "B105"} <= rules
    shell = next(i for i in issues if i.rule == "B602")
    assert shell.severity is IssueLevel.HIGH and shell.file == "app.py" and shell.line == 12
    assert shell.cwe == 78 and shell.url.startswith("https://bandit.readthedocs.io")


def _run(stdout: str, calls: list[list[str]]) -> Any:
    def runner(cmd: list[str], **kw: Any) -> subprocess.CompletedProcess[str]:
        calls.append(cmd)
        return subprocess.CompletedProcess(cmd, 1, stdout, "falhou")

    return runner


def test_bandit_analyzer_states(tmp_path: Path) -> None:
    calls: list[list[str]] = []
    status, issues = BanditAnalyzer(tmp_path, which=lambda _: None).analyze()
    assert status.state is SourceState.SKIPPED and issues == []

    status, issues = BanditAnalyzer(
        tmp_path, which=lambda _: "/bin/bandit", runner=_run(BANDIT_JSON.read_text(), calls)
    ).analyze()
    assert status.state is SourceState.OK and len(issues) == 7
    assert "*/.venv/*" in calls[0][calls[0].index("-x") + 1]

    status, _ = BanditAnalyzer(
        tmp_path, which=lambda _: "/bin/bandit", runner=_run("x", calls)
    ).analyze()
    assert status.state is SourceState.UNAVAILABLE and "falhou" in status.detail


# --- integração no relatório ----------------------------------------------------


class StaticAnalyzer:
    name = "Bandit"

    def __init__(self, root: Path) -> None:
        self.root = root

    def analyze(self) -> Any:
        from vulnerwise.domain.report import SourceStatus

        issues = parse_bandit(json.loads(BANDIT_JSON.read_text()), self.root)
        return SourceStatus("Bandit", SourceState.OK, required=False), issues


def test_report_shows_usage_and_code_issues(project: Path) -> None:
    v98 = cvss("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8)
    vulns = [
        Vulnerability("CVE-1", "pyyaml", ranges=(AffectedRange(None, "5.4"),), cvss=(v98,)),
        Vulnerability("CVE-2", "urllib3", ranges=(AffectedRange(None, "2.0"),), cvss=(v98,)),
    ]
    m = ManifestResult(
        "uv.lock",
        ManifestKind.LOCK,
        [
            Package("pyyaml", Version.locked("5.3"), "uv.lock", direct=True),
            Package("urllib3", Version.locked("1.26"), "uv.lock", direct=False),
        ],
    )
    audit = AuditProject(
        [FakeSource(vulns=vulns)],
        kev=FakeKev(),
        usage=ImportScanner(project),
        code=StaticAnalyzer(project),
        clock=lambda: NOW,
    )
    report = audit.run("demo", [m])
    md = MarkdownPortugueseReportWriter().render(report)
    assert (
        "| Uso provável no código | 1 de 2 pacotes afetados importados no código (pyyaml) |" in md
    )
    assert "provável (app.py:1, pkg/views.py:1)" in md
    assert "não importado diretamente" in md  # urllib3 transitiva
    assert "## Padrões inseguros no código (Bandit)" in md
    assert "B602 subprocess_popen_with_shell_equals_true" in md
    assert "Mais 3 ocorrências de severidade baixa" in md
    assert "| Padrões inseguros no código | 7 (severidade: alta: 1, média: 3, baixa: 3) |" in md
    assert md.index("B602") < md.index("B301")  # alta antes de média

    data = json.loads(JsonReportWriter().render(report))
    assert len(data["code_issues"]) == 7
    assert data["findings"][0]["usage"] == "probable"
    assert report.overall.name == "CRITICAL"  # Bandit não altera o risco das dependências
