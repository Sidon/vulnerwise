import pytest

from conftest import VulnFactory, pkg
from vulnerwise.adapters.ecosystems.pypi import PYPI
from vulnerwise.domain import AffectedRange, Finding, Package, Status, Vulnerability
from vulnerwise.domain import evaluate as _evaluate


def evaluate(p: Package, v: Vulnerability) -> Finding:
    return _evaluate(p, v, PYPI)


BRANCHES = ((None, "3.2.20"), ("4.0", "4.1.10"))


@pytest.mark.parametrize(
    ("spec", "status", "fixed"),
    [
        ("==3.2.5", Status.AFFECTED, "3.2.20"),
        ("==4.0.1", Status.AFFECTED, "4.1.10"),
        ("==3.2.20", Status.NOT_AFFECTED, None),
        ("==3.2.25", Status.NOT_AFFECTED, None),
        ("==4.1.10", Status.NOT_AFFECTED, None),
    ],
)
def test_pinned_against_branch_ranges(
    make_vuln: VulnFactory, spec: str, status: Status, fixed: str | None
) -> None:
    f = evaluate(pkg(spec), make_vuln(*BRANCHES))
    assert f.status is status
    assert f.fixed_version == fixed


def test_fix_follows_chain_when_fix_is_itself_affected(make_vuln: VulnFactory) -> None:
    f = evaluate(pkg("==1.0"), make_vuln((None, "1.5"), ("1.5", "1.6")))
    assert f.status is Status.AFFECTED
    assert f.fixed_version == "1.6"


def test_open_range_has_no_fix(make_vuln: VulnFactory) -> None:
    f = evaluate(pkg("==9.0"), make_vuln(("1.0", None)))
    assert f.status is Status.AFFECTED
    assert f.fixed_version is None


def test_last_affected_is_inclusive(make_vuln: VulnFactory) -> None:
    v = make_vuln(AffectedRange(introduced="1.0", last_affected="1.4"))
    assert evaluate(pkg("==1.4"), v).status is Status.AFFECTED
    assert evaluate(pkg("==1.4"), v).fixed_version is None
    assert evaluate(pkg("==1.4.1"), v).status is Status.NOT_AFFECTED


@pytest.mark.parametrize(
    ("spec", "ranges", "status"),
    [
        (">=1.0", ((None, "2.0"),), Status.INDETERMINATE),
        (">=2.0", ((None, "2.0"),), Status.NOT_AFFECTED),
        (">2.0", (("1.0", "2.1"),), Status.INDETERMINATE),
        ("~=2.2", (("3.0", "3.1"),), Status.NOT_AFFECTED),
        ("~=2.2", (("2.5", "2.6"),), Status.INDETERMINATE),
        ("==1.*", (("2.0", None),), Status.NOT_AFFECTED),
        ("==1.*", (("1.9", "2.0"),), Status.INDETERMINATE),
        (">=1.5,<2", (("2.0", None),), Status.NOT_AFFECTED),
        ("<=2.0", (("2.0", "2.0.1"),), Status.INDETERMINATE),
        ("<2.0", (("2.0", "2.0.1"),), Status.NOT_AFFECTED),
        (">=1,!=1.5", (("1.5", "1.5.1"),), Status.INDETERMINATE),
    ],
)
def test_floating_never_reports_affected(
    make_vuln: VulnFactory,
    spec: str,
    ranges: tuple[tuple[str | None, str | None], ...],
    status: Status,
) -> None:
    f = evaluate(pkg(spec), make_vuln(*ranges))
    assert f.status is status


def test_floating_suggests_fix_out_of_all_overlapping_ranges(make_vuln: VulnFactory) -> None:
    f = evaluate(pkg(">=3.0"), make_vuln(*BRANCHES))
    assert f.status is Status.INDETERMINATE
    assert f.fixed_version == "4.1.10"
    assert "allows affected versions" in f.reason


def test_versions_only_advisory(make_vuln: VulnFactory) -> None:
    v = make_vuln(versions=frozenset({"1.0", "1.1"}))
    assert evaluate(pkg("==1.1"), v).status is Status.AFFECTED
    assert evaluate(pkg("==1.1"), v).fixed_version is None
    assert evaluate(pkg(">=1.2"), v).status is Status.NOT_AFFECTED
    assert evaluate(pkg(">=1.0"), v).status is Status.INDETERMINATE


def test_unknown_version_is_indeterminate(make_vuln: VulnFactory) -> None:
    assert evaluate(pkg(""), make_vuln((None, "2.0"))).status is Status.INDETERMINATE


def test_advisory_without_ranges_is_indeterminate(make_vuln: VulnFactory) -> None:
    f = evaluate(pkg("==1.0"), make_vuln())
    assert f.status is Status.INDETERMINATE
    assert "publishes no affected range" in f.reason


def test_withdrawn_advisory_is_not_affected(make_vuln: VulnFactory) -> None:
    f = evaluate(pkg("==1.0"), make_vuln((None, "2.0"), withdrawn=True))
    assert f.status is Status.NOT_AFFECTED
