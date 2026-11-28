from __future__ import annotations

from typing import Any

from conftest import cvss
from fakes import NOW, FakeEpss, FakeKev, FakeSeverity, FakeSource, FakeUsage
from vulnerwise.adapters.ecosystems.pypi import PYPI, version_from_spec
from vulnerwise.application import AuditProject, resolve
from vulnerwise.domain import (
    AffectedRange,
    EpssScore,
    KevStatus,
    Package,
    PinKind,
    RiskLevel,
    Status,
    Usage,
    Version,
    Vulnerability,
)
from vulnerwise.domain.report import SourceState
from vulnerwise.ports import ManifestKind, ManifestResult

V98 = cvss("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8)
V59 = cvss("CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:N/A:H", 5.9, source="NVD")


def vuln(id: str, package: str, fixed: str, *aliases: str, **kw: Any) -> Vulnerability:
    return Vulnerability(
        id=id,
        package=package,
        aliases=frozenset(aliases),
        ranges=(AffectedRange(None, fixed),),
        **kw,
    )


def manifest(source: str, kind: ManifestKind, *pkgs: tuple[str, str]) -> ManifestResult:
    version = Version.locked if kind is not ManifestKind.DECLARED else version_from_spec
    return ManifestResult(
        source,
        kind,
        [Package(n, version(v), source, direct=kind is ManifestKind.DECLARED) for n, v in pkgs],
    )


REQS = manifest("requirements.txt", ManifestKind.DECLARED, ("django", "==3.2.5"))
DJANGO_VULN = vuln("PYSEC-2021-1", "django", "3.2.20", "CVE-2021-1", cvss=(V98,))


def audit(*sources: FakeSource, **kw: object) -> AuditProject:
    return AuditProject(list(sources), rules=[PYPI], clock=lambda: NOW, **kw)  # type: ignore[arg-type]


# --- manifest resolution -----------------------------------------------------


def test_lock_wins_over_declaration_and_inherits_direct_and_group() -> None:
    decl = ManifestResult(
        "pyproject.toml",
        ManifestKind.DECLARED,
        [Package("Django", version_from_spec(">=3.0"), "pyproject.toml", group="web")],
    )
    lock = manifest("poetry.lock", ManifestKind.LOCK, ("django", "3.2.5"), ("sqlparse", "0.4.1"))
    packages, warnings = resolve([decl, lock])
    pk = {p.name: p for p in packages}
    assert pk["django"].version.exact == "3.2.5"
    assert pk["django"].direct and pk["django"].group == "web"
    assert not pk["sqlparse"].direct
    assert warnings == []


def test_declared_missing_from_lock_is_kept_with_warning() -> None:
    decl = manifest("pyproject.toml", ManifestKind.DECLARED, ("flask", ">=2"))
    lock = manifest("uv.lock", ManifestKind.LOCK, ("django", "3.2.5"))
    packages, warnings = resolve([decl, lock])
    assert {p.name for p in packages} == {"django", "flask"}
    assert "flask declared in pyproject.toml is missing from uv.lock" in warnings[0]


def test_lock_in_subproject_does_not_override_root() -> None:
    root = manifest("requirements.txt", ManifestKind.DECLARED, ("django", "==2.2"))
    sub = manifest("svc/uv.lock", ManifestKind.LOCK, ("django", "4.2.1"))
    packages, _ = resolve([root, sub])
    assert sorted(str(p.version.exact) for p in packages) == ["2.2", "4.2.1"]


def test_pinned_declaration_beats_range_for_same_name() -> None:
    a = manifest("requirements.txt", ManifestKind.DECLARED, ("django", "==3.2.5"))
    b = manifest("pyproject.toml", ManifestKind.DECLARED, ("django", ">=3"))
    packages, _ = resolve([a, b])
    assert [p.version.spec for p in packages] == ["==3.2.5"]


def test_requirements_dir_belongs_to_parent_unit() -> None:
    decl = manifest("requirements/prod.txt", ManifestKind.DECLARED, ("django", ">=3"))
    lock = manifest("uv.lock", ManifestKind.LOCK, ("django", "3.2.5"))
    packages, _ = resolve([decl, lock])
    assert [p.version.exact for p in packages] == ["3.2.5"]


def test_environment_wins_over_lock() -> None:
    lock = manifest("uv.lock", ManifestKind.LOCK, ("django", "3.2.5"))
    env = manifest("pip freeze", ManifestKind.ENVIRONMENT, ("django", "3.2.19"))
    packages, warnings = resolve([lock, env])
    assert [p.version.exact for p in packages] == ["3.2.19"]
    assert "take precedence" in warnings[0]


# --- use case --------------------------------------------------------------


def test_affected_pinned_dependency_in_kev_is_critical() -> None:
    report = audit(FakeSource(vulns=[DJANGO_VULN]), kev=FakeKev(frozenset({"CVE-2021-1"}))).run(
        "demo", [REQS]
    )
    [f] = report.findings
    assert f.status is Status.AFFECTED
    assert f.fixed_version == "3.2.20"
    assert f.kev is KevStatus.LISTED
    assert report.overall is RiskLevel.CRITICAL
    assert not report.degraded
    assert report.generated_at == NOW


def test_clean_complete_audit_reports_none_confirmed_not_safe() -> None:
    report = audit(FakeSource(), kev=FakeKev()).run("demo", [REQS])
    assert report.findings == ()
    assert report.overall is RiskLevel.NONE


def test_source_failure_degrades_and_never_reports_clean() -> None:
    report = audit(FakeSource(error=OSError("network down"))).run("demo", [REQS])
    assert report.degraded
    assert report.sources[0].state is SourceState.UNAVAILABLE
    assert "network down" in report.sources[0].detail
    assert report.overall is RiskLevel.INDETERMINATE


def test_one_failing_source_does_not_hide_others() -> None:
    report = audit(
        FakeSource("pip-audit", error=RuntimeError("x")), FakeSource(vulns=[DJANGO_VULN])
    ).run("demo", [REQS])
    assert len(report.findings) == 1
    assert report.overall is RiskLevel.CRITICAL  # a confirmed finding wins


def test_queries_use_version_only_when_pinned() -> None:
    src = FakeSource()
    decl = manifest(
        "requirements.txt", ManifestKind.DECLARED, ("django", "==3.2.5"), ("flask", ">=2")
    )
    audit(src).run("demo", [decl])
    assert [(q.name, q.version) for q in src.calls[0]] == [("django", "3.2.5"), ("flask", None)]


def test_aliases_from_two_sources_become_one_finding() -> None:
    other = vuln("GHSA-aaaa", "django", "3.2.20", "CVE-2021-1")
    report = audit(FakeSource(vulns=[DJANGO_VULN]), FakeSource("pip-audit", vulns=[other])).run(
        "demo", [REQS]
    )
    [f] = report.findings
    assert f.vulnerability.id == "CVE-2021-1"
    assert f.vulnerability.aliases == {"PYSEC-2021-1", "GHSA-aaaa"}


def test_floating_dependencies_are_grouped_not_flooding_table() -> None:
    decl = manifest("requirements.txt", ManifestKind.DECLARED, ("django", ">=3.0"))
    vulns = [
        vuln("CVE-2021-1", "django", "3.2.20", cvss=(V98,)),
        vuln("CVE-2021-2", "django", "3.2.25"),
        vuln("CVE-2019-1", "django", "2.2.1"),  # below the range: not affected
    ]
    report = audit(FakeSource(vulns=vulns), kev=FakeKev()).run("demo", [decl])
    assert report.findings == ()
    [u] = report.unresolved
    assert len(u.findings) == 2
    assert u.suggested_floor == "3.2.25"
    assert u.max_cvss == 9.8
    assert report.not_affected == 1
    assert report.overall is RiskLevel.INDETERMINATE


def test_nvd_fills_missing_cvss_only() -> None:
    no_score = vuln("CVE-2021-9", "django", "3.2.20")
    nvd = FakeSeverity({"CVE-2021-9": [V59], "CVE-2021-1": [V59]})
    report = audit(FakeSource(vulns=[DJANGO_VULN, no_score]), severity=nvd).run("demo", [REQS])
    assert nvd.asked == [{"CVE-2021-9"}]
    risks = {f.vulnerability.id: f.risk for f in report.findings}
    assert risks["CVE-2021-9"].level is RiskLevel.MEDIUM
    assert risks["CVE-2021-1"].level is RiskLevel.CRITICAL


def test_kev_unavailable_leaves_exploitation_unknown() -> None:
    report = audit(FakeSource(vulns=[DJANGO_VULN]), kev=FakeKev(state=SourceState.UNAVAILABLE)).run(
        "demo", [REQS]
    )
    [f] = report.findings
    assert f.kev is KevStatus.UNKNOWN
    assert report.degraded


def test_kev_without_cve_id_is_not_listed() -> None:
    ghsa_only = vuln("GHSA-bbbb", "django", "3.2.20", cvss=(V98,))
    report = audit(FakeSource(vulns=[ghsa_only]), kev=FakeKev()).run("demo", [REQS])
    assert report.findings[0].kev is KevStatus.NOT_LISTED


def test_usage_marks_probable_and_not_found() -> None:
    decl = manifest(
        "requirements.txt", ManifestKind.DECLARED, ("django", "==3.2.5"), ("pyyaml", "==5.3")
    )
    vulns = [DJANGO_VULN, vuln("CVE-2020-1", "pyyaml", "5.4", cvss=(V59,))]
    usage = FakeUsage({"pyyaml": ["app.py:3"]})
    report = audit(FakeSource(vulns=vulns), usage=usage).run("demo", [decl])
    by = {f.package.name: f for f in report.findings}
    assert by["pyyaml"].usage is Usage.PROBABLE
    assert by["pyyaml"].usage_evidence == ("app.py:3",)
    assert by["django"].usage is Usage.NOT_FOUND


def test_findings_sorted_and_warnings_collected() -> None:
    decl = manifest(
        "requirements.txt", ManifestKind.DECLARED, ("django", "==3.2.5"), ("pyyaml", "==5.3")
    )
    decl.warnings.append("requirements.txt:9: invalid requirement")
    vulns = [vuln("CVE-2020-1", "pyyaml", "5.4", cvss=(V59,)), DJANGO_VULN]
    report = audit(FakeSource(vulns=vulns)).run("demo", [decl], warnings=["CLI warning"])
    assert [f.package.name for f in report.findings] == ["django", "pyyaml"]
    assert report.warnings == ("CLI warning", "requirements.txt:9: invalid requirement")
    assert report.manifests[0].packages == 2


def test_unknown_version_packages_are_unresolved() -> None:
    decl = manifest("requirements.txt", ManifestKind.DECLARED, ("django", ""))
    report = audit(FakeSource(vulns=[DJANGO_VULN])).run("demo", [decl])
    [u] = report.unresolved
    assert u.package.version.pin is PinKind.UNKNOWN
    assert u.reason == "version not identified"


# --- EPSS ----------------------------------------------------------------------


def _epss(cve: str, percentile: float, score: float = 0.1) -> EpssScore:
    return EpssScore(cve, score, percentile, "2026-11-24")


def _three_criticals() -> tuple[ManifestResult, list[Vulnerability]]:
    m = manifest("uv.lock", ManifestKind.LOCK, ("a", "1.0"), ("b", "1.0"), ("c", "1.0"))
    vulns = [
        vuln("CVE-2024-1", "a", "2.0", cvss=(V98,)),
        vuln("CVE-2024-2", "b", "2.0", cvss=(V98,)),
        vuln("CVE-2024-3", "c", "2.0", cvss=(V98,)),
    ]
    return m, vulns


def test_epss_orders_after_kev_and_before_cvss_without_changing_risk() -> None:
    m, vulns = _three_criticals()
    epss = FakeEpss(
        {"CVE-2024-1": _epss("CVE-2024-1", 0.10), "CVE-2024-2": _epss("CVE-2024-2", 0.99)}
    )
    report = audit(FakeSource(vulns=vulns), kev=FakeKev(frozenset({"CVE-2024-3"})), epss=epss).run(
        "p", [m]
    )
    # KEV first (no EPSS), then the higher EPSS percentile, then the lower one.
    assert [f.vulnerability.id for f in report.findings] == [
        "CVE-2024-3",
        "CVE-2024-2",
        "CVE-2024-1",
    ]
    assert {f.risk.level for f in report.findings} == {RiskLevel.CRITICAL}
    without = audit(FakeSource(vulns=vulns), kev=FakeKev(frozenset({"CVE-2024-3"}))).run("p", [m])
    assert [f.risk for f in without.findings] == [f.risk for f in report.findings]


def test_epss_takes_highest_cve_and_marks_missing_scores() -> None:
    m = manifest("uv.lock", ManifestKind.LOCK, ("a", "1.0"), ("b", "1.0"))
    vulns = [
        vuln("CVE-2024-1", "a", "2.0", "CVE-2024-9", cvss=(V98,)),
        vuln("CVE-2024-2", "b", "2.0", cvss=(V98,)),
        vuln("GHSA-xxxx", "b", "2.0", cvss=(V59,)),
    ]
    epss = FakeEpss(
        {"CVE-2024-1": _epss("CVE-2024-1", 0.2), "CVE-2024-9": _epss("CVE-2024-9", 0.8)}
    )
    report = audit(FakeSource(vulns=vulns), kev=FakeKev(), epss=epss).run("p", [m])
    by_id = {f.vulnerability.id: f for f in report.findings}
    assert by_id["CVE-2024-1"].epss == _epss("CVE-2024-9", 0.8)
    assert by_id["CVE-2024-2"].epss is None and by_id["CVE-2024-2"].epss_checked
    assert by_id["GHSA-xxxx"].epss is None and not by_id["GHSA-xxxx"].epss_checked  # no CVE


def test_epss_failure_is_not_degraded() -> None:
    m, vulns = _three_criticals()
    report = audit(
        FakeSource(vulns=vulns), kev=FakeKev(), epss=FakeEpss(state=SourceState.UNAVAILABLE)
    ).run("p", [m])
    assert not report.degraded
    assert all(f.epss is None and not f.epss_checked for f in report.findings)
    assert any(s.name == "FakeEPSS" and s.state is SourceState.UNAVAILABLE for s in report.sources)
