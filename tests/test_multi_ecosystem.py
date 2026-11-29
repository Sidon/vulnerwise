"""One project, several ecosystems (stage 13a): each tool stays in its ecosystem.

A ``package-lock.json`` next to Python manifests must not override them, pip-audit
and the import scan only look at PyPI packages, npm findings say "not checked"
for usage, and pip, poetry and uv commands never name an npm package.
"""

from __future__ import annotations

from fakes import NOW, FakeKev, FakeSource, FakeUsage
from vulnerwise.adapters.ecosystems import ALL_RULES
from vulnerwise.adapters.ecosystems.pypi import version_from_spec
from vulnerwise.adapters.reports import remediation
from vulnerwise.adapters.reports.markdown_en import MarkdownEnglishReportWriter
from vulnerwise.adapters.reports.markdown_pt import MarkdownPortugueseReportWriter
from vulnerwise.adapters.sources.pip_audit import PipAuditSource
from vulnerwise.application import AuditProject
from vulnerwise.application.resolve import resolve
from vulnerwise.domain import (
    AffectedRange,
    Ecosystem,
    Package,
    Status,
    Usage,
    Version,
    Vulnerability,
)
from vulnerwise.domain.report import AuditReport, SourceState
from vulnerwise.ports import ManifestKind, ManifestResult, Query

NPM = Ecosystem.NPM


def manifests() -> list[ManifestResult]:
    py = ManifestResult(
        "requirements.txt",
        ManifestKind.DECLARED,
        [Package("pyyaml", version_from_spec("==5.3"), "requirements.txt", line=1)],
    )
    lock = ManifestResult(
        "package-lock.json",
        ManifestKind.LOCK,
        [Package("lodash", Version.locked("4.17.15"), "package-lock.json", ecosystem=NPM)],
        ecosystem=NPM,
    )
    return [py, lock]


def test_lock_of_another_ecosystem_does_not_override() -> None:
    packages, warnings = resolve(manifests())
    assert [(p.ecosystem, p.name) for p in packages] == [
        (Ecosystem.PYPI, "pyyaml"),
        (NPM, "lodash"),
    ]
    assert warnings == []  # no "pyyaml ... missing from package-lock.json"


def test_pip_audit_ignores_other_ecosystems() -> None:
    res = PipAuditSource(which=lambda _: "/bin/pip-audit").query([Query("lodash", "4.17.15", NPM)])
    assert res.status.state is SourceState.SKIPPED
    assert res.status.detail == "no Python packages"
    # Checked before the executable, so a Go or npm project never reads "not installed".
    res = PipAuditSource(which=lambda _: None).query([Query("lodash", "4.17.15", NPM)])
    assert res.status.detail == "no Python packages"
    mixed = [Query("lodash", "4.17.15", NPM), Query("pyyaml", None)]
    res = PipAuditSource(which=lambda _: "/bin/pip-audit").query(mixed)
    assert res.status.detail == "no pinned version"


VULNS = [
    Vulnerability("CVE-2020-14343", "pyyaml", ranges=(AffectedRange(None, "5.4"),)),
    Vulnerability(
        "CVE-2020-8203", "lodash", ranges=(AffectedRange("3.7.0", "4.17.19"),), ecosystem=NPM
    ),
]


def report() -> AuditReport:
    usage = FakeUsage({"pyyaml": ["app.py:1"], "lodash": ["app.py:2"]})
    return AuditProject(
        [FakeSource(vulns=VULNS)], rules=ALL_RULES, kev=FakeKev(), usage=usage, clock=lambda: NOW
    ).run("mixed", manifests())


def test_usage_is_checked_only_for_pypi() -> None:
    by_name = {f.package.name: f for f in report().findings}
    assert by_name["pyyaml"].usage is Usage.PROBABLE
    assert by_name["lodash"].usage is Usage.UNKNOWN  # never "not found"
    assert by_name["lodash"].status is Status.AFFECTED
    assert by_name["lodash"].fixed_version == "4.17.19"
    en = MarkdownEnglishReportWriter().render(report())
    pt = MarkdownPortugueseReportWriter().render(report())
    assert "| not checked |" in en  # npm has a scan; it was not given one here
    assert "| não verificado |" in pt


def test_python_commands_never_name_npm_packages() -> None:
    rep = report()
    ups = {(u.ecosystem, u.package): u.target for u in remediation.upgrades(rep)}
    assert ups == {(Ecosystem.PYPI, "pyyaml"): "5.4", (NPM, "lodash"): "4.17.19"}
    cmds = remediation.commands(rep)
    python = [line for tool in ("pip", "poetry", "uv") for line in cmds[tool]]
    assert python and all("lodash" not in line for line in python)
    assert cmds["npm"] == ['npm install "lodash@^4.17.19"']


def _npm_report(*pkgs: Package) -> AuditReport:
    vulns = [
        Vulnerability(
            f"CVE-{p.name}", p.name, ranges=(AffectedRange(None, "2.0.0"),), ecosystem=NPM
        )
        for p in pkgs
    ]
    lock = ManifestResult("package-lock.json", ManifestKind.LOCK, list(pkgs), ecosystem=NPM)
    return AuditProject([FakeSource(vulns=vulns)], rules=ALL_RULES, clock=lambda: NOW).run(
        "web", [lock]
    )


def test_npm_commands_by_group() -> None:
    def pkg(name: str, direct: bool = True, group: str | None = None) -> Package:
        return Package(
            name, Version.locked("1.0.0"), "package-lock.json", direct, group=group, ecosystem=NPM
        )

    rep = _npm_report(
        pkg("a"), pkg("b", group="dev"), pkg("c", group="optional"), pkg("d", group="peer"),
        pkg("e", direct=False), pkg("f"),
    )  # fmt: skip
    assert remediation.commands(rep) == {
        "npm": [
            'npm install "a@^2.0.0" "f@^2.0.0"',
            'npm install --save-dev "b@^2.0.0"',
            'npm install --save-optional "c@^2.0.0"',
            '# d is a peer dependency: raise its range in package.json to "^2.0.0"',
            "npm update e  # transitive: if `npm ls e` still shows a version below 2.0.0, "
            'add "overrides": {"e": "^2.0.0"} to package.json',
        ]
    }
    assert remediation.detected_tools(rep) == ["npm"]


def test_npm_target_is_the_highest_fix_over_copies() -> None:
    old = Package("lodash", Version.locked("4.17.10"), "package-lock.json", False, ecosystem=NPM)
    new = Package("lodash", Version.locked("4.17.15"), "package-lock.json", True, ecosystem=NPM)
    vulns = [
        Vulnerability("A", "lodash", ranges=(AffectedRange(None, "4.17.11"),), ecosystem=NPM),
        Vulnerability("B", "lodash", ranges=(AffectedRange(None, "4.17.19"),), ecosystem=NPM),
    ]
    lock = ManifestResult("package-lock.json", ManifestKind.LOCK, [old, new], ecosystem=NPM)
    rep = AuditProject([FakeSource(vulns=vulns)], rules=ALL_RULES, clock=lambda: NOW).run(
        "web", [lock]
    )
    assert remediation.npm_commands(rep) == ['npm install "lodash@^4.17.19"']


def test_ecosystem_column_only_in_mixed_projects() -> None:
    mixed = MarkdownEnglishReportWriter().render(report())
    assert "| # | Risk | Package | Ecosystem | Version |" in mixed
    assert "| lodash | npm |" in mixed  # remediation table
    assert "| Pacote | Ecossistema |" in MarkdownPortugueseReportWriter().render(report())
    npm_only = MarkdownEnglishReportWriter().render(
        _npm_report(Package("a", Version.locked("1.0.0"), "package-lock.json", ecosystem=NPM))
    )
    assert "Ecosystem" not in npm_only


def test_json_lists_ecosystems() -> None:
    import json

    from vulnerwise.adapters.reports.json_report import JsonReportWriter

    data = json.loads(JsonReportWriter().render(report()))
    assert [(m["source"], m["ecosystem"]) for m in data["manifests"]] == [
        ("requirements.txt", "PyPI"),
        ("package-lock.json", "npm"),
    ]
    assert {(u["package"], u["ecosystem"]) for u in data["remediation"]["upgrades"]} == {
        ("pyyaml", "PyPI"),
        ("lodash", "npm"),
    }
    assert data["remediation"]["commands"]["npm"] == ['npm install "lodash@^4.17.19"']
