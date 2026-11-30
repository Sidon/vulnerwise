"""Heuristic Go import scan (stage 22), on a small fixture module.

``fixtures/go_usage`` imports modules in every form the scan reads (a block with
an alias, a dot import, a blank import and a standard library path; a
single-line import in backquotes) and has what it must ignore: commented-out
imports, the project's own packages, nested modules (``cloud.google.com/go`` and
``cloud.google.com/go/storage``), and ``golang.org/x/net`` imported only under
``vendor/`` and ``testdata/``.
"""

from __future__ import annotations

from pathlib import Path

from fakes import NOW, FakeSource
from vulnerwise.adapters.ecosystems import ALL_RULES
from vulnerwise.adapters.infra.go_usage import GoImportScanner, import_paths
from vulnerwise.adapters.manifests.gomod import GoModReader
from vulnerwise.adapters.reports.markdown_en import MarkdownEnglishReportWriter
from vulnerwise.adapters.reports.markdown_pt import MarkdownPortugueseReportWriter
from vulnerwise.application import AuditProject
from vulnerwise.domain import AffectedRange, Ecosystem, Usage, Vulnerability
from vulnerwise.domain.report import SourceState

APP = Path(__file__).parent / "fixtures" / "go_usage"
GO = Ecosystem.GO


def test_scan_of_the_fixture() -> None:
    names = ["github.com/gin-gonic/gin", "golang.org/x/text", "gopkg.in/yaml.v2",
             "golang.org/x/net", "cloud.google.com/go", "cloud.google.com/go/storage"]  # fmt: skip
    status, evidence = GoImportScanner(APP).scan(names)
    assert evidence == {
        "github.com/gin-gonic/gin": ["main.go:8"],
        "golang.org/x/text": ["main.go:10"],
        "gopkg.in/yaml.v2": ["main.go:11"],
        "golang.org/x/net": [],  # commented out, or only under vendor/ and testdata/
        "cloud.google.com/go": ["cmd/tool/tool.go:3"],
        "cloud.google.com/go/storage": ["main.go:14"],  # the nested module, not its parent
    }
    assert (status.name, status.state) == ("Code usage (Go imports, heuristic)", SourceState.OK)
    assert status.detail == "3 Go files searched"


def test_nested_module_without_findings_still_owns_its_imports() -> None:
    # Only the parent has findings; storage is known from go.mod, so its import
    # is not credited to the parent.
    _, evidence = GoImportScanner(APP).scan(["cloud.google.com/go"])
    assert evidence == {"cloud.google.com/go": ["cmd/tool/tool.go:3"]}


def test_import_forms() -> None:
    src = "\n".join(
        [
            "package p",
            'import "a.io/one"',
            "import two `b.io/two`",
            "import (",
            '\t"c.io/three" // trailing comment',
            '\tx "d.io/four"',
            ")",
            'var s = "import \\"e.io/five\\""',  # escaped quotes: not matched
        ]
    )
    assert list(import_paths(src)) == [
        ("a.io/one", 2), ("b.io/two", 3), ("c.io/three", 5), ("d.io/four", 6),
    ]  # fmt: skip


def test_go_usage_in_the_report() -> None:
    manifest = GoModReader().read(APP / "go.mod", APP)
    vulns = [
        Vulnerability(f"GO-{n}", n, ranges=(AffectedRange(None, "99.0.0"),), ecosystem=GO)
        for n in ("github.com/gin-gonic/gin", "golang.org/x/net")
    ]
    rep = AuditProject(
        [FakeSource(vulns=vulns)], rules=ALL_RULES, usage=[GoImportScanner(APP)], clock=lambda: NOW
    ).run("app", [manifest])
    by_name = {f.package.name: f.usage for f in rep.findings}
    assert by_name == {
        "github.com/gin-gonic/gin": Usage.PROBABLE,
        "golang.org/x/net": Usage.NOT_FOUND,
    }
    en = MarkdownEnglishReportWriter().render(rep)
    assert "| probable, heuristic (main.go:8) |" in en
    assert "| not directly imported (heuristic) |" in en  # x/net is // indirect
    assert "| provável, heurística (main.go:8) |" in MarkdownPortugueseReportWriter().render(rep)
