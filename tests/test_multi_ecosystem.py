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
    assert "not checked (Python only)" in en
    assert "não verificado (só Python)" in pt


def test_python_commands_never_name_npm_packages() -> None:
    rep = report()
    ups = {(u.ecosystem, u.package): u.target for u in remediation.upgrades(rep)}
    assert ups == {(Ecosystem.PYPI, "pyyaml"): "5.4", (NPM, "lodash"): "4.17.19"}
    cmds = remediation.commands(rep)
    assert cmds and all("lodash" not in line for lines in cmds.values() for line in lines)
