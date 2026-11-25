from conftest import VulnFactory, cvss, pkg
from vulnerwise.domain import (
    Finding,
    KevStatus,
    RiskLevel,
    Status,
    Usage,
    assess,
    overall_risk,
)

CRIT = cvss("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8)
MED = cvss("CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:N/A:H", 5.9, source="NVD")


def test_affected_uses_highest_cvss_and_flags_divergence() -> None:
    r = assess(Status.AFFECTED, (MED, CRIT), KevStatus.NOT_LISTED, Usage.UNKNOWN)
    assert r.level is RiskLevel.CRITICAL
    assert r.cvss == CRIT
    assert any("disagree" in x for x in r.reasons)


def test_kev_escalates_to_critical() -> None:
    r = assess(Status.AFFECTED, (MED,), KevStatus.LISTED, Usage.UNKNOWN)
    assert r.level is RiskLevel.CRITICAL
    assert any("KEV" in x for x in r.reasons)


def test_kev_unknown_is_stated_not_assumed() -> None:
    r = assess(Status.AFFECTED, (MED,), KevStatus.UNKNOWN, Usage.UNKNOWN)
    assert r.level is RiskLevel.MEDIUM
    assert any("indeterminate" in x for x in r.reasons)


def test_affected_without_cvss_is_indeterminate() -> None:
    r = assess(Status.AFFECTED, (), KevStatus.NOT_LISTED, Usage.UNKNOWN)
    assert r.level is RiskLevel.INDETERMINATE


def test_not_affected_has_no_risk() -> None:
    r = assess(Status.NOT_AFFECTED, (CRIT,), KevStatus.LISTED, Usage.PROBABLE)
    assert r.level is RiskLevel.NONE


def test_usage_is_reported_but_does_not_change_level() -> None:
    r = assess(Status.AFFECTED, (MED,), KevStatus.NOT_LISTED, Usage.PROBABLE)
    assert r.level is RiskLevel.MEDIUM
    assert any("probable usage" in x for x in r.reasons)


def test_overall_risk() -> None:
    crit = assess(Status.AFFECTED, (CRIT,), KevStatus.NOT_LISTED, Usage.UNKNOWN)
    ind = assess(Status.INDETERMINATE, (), KevStatus.UNKNOWN, Usage.UNKNOWN)
    assert overall_risk([], incomplete=False) is RiskLevel.NONE
    assert overall_risk([], incomplete=True) is RiskLevel.INDETERMINATE
    assert overall_risk([ind], incomplete=False) is RiskLevel.INDETERMINATE
    assert overall_risk([ind, crit], incomplete=True) is RiskLevel.CRITICAL


def test_findings_sort_by_priority(make_vuln: VulnFactory) -> None:
    low = Finding(
        pkg("==1", "a"), make_vuln(cvss=(MED,)), Status.AFFECTED, "", kev=KevStatus.NOT_LISTED
    )
    kev = Finding(
        pkg("==1", "b"), make_vuln(cvss=(MED,)), Status.AFFECTED, "", kev=KevStatus.LISTED
    )
    ind = Finding(pkg(">=1", "c"), make_vuln(cvss=(CRIT,)), Status.INDETERMINATE, "")
    top = Finding(
        pkg("==1", "d"), make_vuln(cvss=(CRIT,)), Status.AFFECTED, "", kev=KevStatus.NOT_LISTED
    )
    ordered = sorted([ind, low, top, kev], key=Finding.sort_key)
    assert [f.package.name for f in ordered] == ["b", "d", "a", "c"]
