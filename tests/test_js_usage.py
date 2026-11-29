"""Heuristic JavaScript and TypeScript import scan (stage 21), on a small fixture project.

``fixtures/js_usage`` imports packages in the forms the scan reads (ESM default,
named and bare imports, ``export ... from``, ``require`` with spaces, dynamic
``import()``, a multi-line ``import type``), plus what it must ignore: comments,
relative paths, ``node:`` and Node built-ins, a ``~`` alias, and ``express`` named
only in ``node_modules``, a minified bundle, a ``.d.ts`` file and a ``.txt`` file.
"""

from __future__ import annotations

import json
from pathlib import Path

from fakes import NOW, FakeSource
from vulnerwise.adapters.ecosystems import ALL_RULES
from vulnerwise.adapters.infra.js_usage import JsImportScanner, imports, package_of
from vulnerwise.adapters.infra.usage import ImportScanner
from vulnerwise.adapters.reports.json_report import JsonReportWriter
from vulnerwise.adapters.reports.markdown_en import MarkdownEnglishReportWriter
from vulnerwise.adapters.reports.markdown_pt import MarkdownPortugueseReportWriter
from vulnerwise.application import AuditProject
from vulnerwise.domain import AffectedRange, Ecosystem, Package, Usage, Version, Vulnerability
from vulnerwise.domain.report import AuditReport, SourceState
from vulnerwise.ports import ManifestKind, ManifestResult

APP = Path(__file__).parent / "fixtures" / "js_usage"
NPM = Ecosystem.NPM
NAMES = ["lodash", "@babel/polyfill", "@scope/shared", "axios", "minimist", "react", "@ui/kit",
         "express", "events", "path", "fs"]  # fmt: skip


def test_scan_of_the_fixture() -> None:
    status, evidence = JsImportScanner(APP).scan(NAMES)
    assert evidence == {
        "lodash": ["src/index.js:1", "src/index.js:2"],
        "@babel/polyfill": ["src/index.js:3"],
        "@scope/shared": ["src/index.js:10"],
        "axios": ["lib/legacy.cjs:1"],  # the commented-out import in index.js is not counted
        "minimist": ["src/view.tsx:5"],  # nor the commented-out require
        "react": ["src/view.tsx:1"],
        "@ui/kit": ["src/view.tsx:4"],
        "express": [],  # node_modules, .min.js, .d.ts and .txt are not read
        "events": [],  # Node built-ins name no npm package
        "path": [],
        "fs": [],
    }
    assert status.name == "Code usage (JS/TS imports, heuristic)"
    assert (status.state, status.required) == (SourceState.OK, False)
    assert status.detail == "3 JavaScript/TypeScript files searched"


def test_file_limit_makes_the_scan_partial() -> None:
    status, _ = JsImportScanner(APP, max_files=1).scan(["lodash"])
    assert status.state is SourceState.PARTIAL
    assert status.detail.endswith("limit of 1 files reached")


def test_import_forms() -> None:
    src = "\n".join(
        [
            'import a, { b as c } from "pkg-a"',
            "import * as ns from 'pkg-b/sub'",
            'export { x } from "pkg-c"',
            'export * as y from "pkg-d"',
            'const e = await import ( "pkg-e" )',
            "const f = require(`pkg-f`)",  # a template literal is not matched
            "const g = \"require('pkg-g')\"",  # inside a string: counted (a known limit)
        ]
    )
    assert list(imports(src)) == [
        ("pkg-a", 1), ("pkg-b", 2), ("pkg-c", 3), ("pkg-d", 4), ("pkg-e", 5), ("pkg-g", 7),
    ]  # fmt: skip


def test_specifiers_that_name_no_package() -> None:
    for spec in ("./a", "../a", "/abs", "node:fs", "https://x/y.js", "#internal", "~/a", "@/a",
                 "@", "@scope", "@scope/", "crypto", "zlib/x"):  # fmt: skip
        assert package_of(spec) is None, spec
    assert package_of("punycode/") is None  # documented: the built-in wins
    assert package_of("left-pad") == "left-pad"


def _npm(name: str, direct: bool = True) -> Package:
    return Package(name, Version.locked("1.0.0"), "package-lock.json", direct, ecosystem=NPM)


def _report() -> AuditReport:
    packages = [_npm("lodash"), _npm("express"), _npm("follow-redirects", direct=False)]
    crate = Package("time", Version.locked("0.1.0"), "Cargo.lock", ecosystem=Ecosystem.CRATES_IO)
    vulns = [
        Vulnerability(f"V-{p.name}", p.name, ranges=(AffectedRange(None, "2.0.0"),), ecosystem=NPM)
        for p in packages
    ] + [
        Vulnerability(
            "V-time", "time", ranges=(AffectedRange(None, "0.2.0"),), ecosystem=Ecosystem.CRATES_IO
        )
    ]
    manifests = [
        ManifestResult("package-lock.json", ManifestKind.LOCK, packages, ecosystem=NPM),
        ManifestResult("Cargo.lock", ManifestKind.LOCK, [crate], ecosystem=Ecosystem.CRATES_IO),
    ]
    audit = AuditProject(
        [FakeSource(vulns=vulns)],
        rules=ALL_RULES,
        usage=[ImportScanner(APP), JsImportScanner(APP)],
        clock=lambda: NOW,
    )
    return audit.run("web", manifests)


def test_usage_in_the_report() -> None:
    rep = _report()
    by_name = {f.package.name: f for f in rep.findings}
    assert by_name["lodash"].usage is Usage.PROBABLE
    assert by_name["express"].usage is Usage.NOT_FOUND
    assert by_name["time"].usage is Usage.UNKNOWN
    # The Python scan had no PyPI package to look for, so it did not run.
    names = [s.name for s in rep.sources]
    assert "Code usage (JS/TS imports, heuristic)" in names
    assert "Code usage (ast)" not in names
    en = MarkdownEnglishReportWriter().render(rep)
    assert "| probable, heuristic (src/index.js:1, src/index.js:2) |" in en
    assert "| import not found (heuristic) |" in en
    assert "| not directly imported (heuristic) |" in en
    assert "| not checked (no import scan for crates.io) |" in en
    pt = MarkdownPortugueseReportWriter().render(rep)
    assert "| provável, heurística (src/index.js:1, src/index.js:2) |" in pt
    assert "| não verificado (sem busca de imports para crates.io) |" in pt
    data = json.loads(JsonReportWriter().render(rep))
    lodash = next(f for f in data["findings"] if f["package"]["name"] == "lodash")
    assert (lodash["usage"], lodash["usage_evidence"]) == (
        "probable", ["src/index.js:1", "src/index.js:2"],
    )  # fmt: skip


def test_usage_never_changes_the_risk() -> None:
    def levels(usage: list[JsImportScanner]) -> dict[str, tuple[Usage, object]]:
        rep = AuditProject(
            [FakeSource(vulns=[Vulnerability("V", "lodash", ranges=(AffectedRange(None, "2.0.0"),),
                                             ecosystem=NPM)])],
            rules=ALL_RULES, usage=usage, clock=lambda: NOW,
        ).run("web", [ManifestResult("package-lock.json", ManifestKind.LOCK, [_npm("lodash")],
                                     ecosystem=NPM)])  # fmt: skip
        return {f.package.name: (f.usage, f.risk.level) for f in rep.findings}

    with_scan, without = levels([JsImportScanner(APP)]), levels([])
    assert with_scan["lodash"][0] is Usage.PROBABLE and without["lodash"][0] is Usage.UNKNOWN
    assert with_scan["lodash"][1] == without["lodash"][1]
