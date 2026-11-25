from conftest import cvss
from vulnerwise.domain import AffectedRange, Vulnerability, merge


def v(id: str, *aliases: str, package: str = "demo", **kw: object) -> Vulnerability:
    return Vulnerability(id=id, package=package, aliases=frozenset(aliases), **kw)  # type: ignore[arg-type]


def test_merges_sources_sharing_a_cve_and_prefers_cve_id() -> None:
    a = v("PYSEC-2021-1", "CVE-2021-1", ranges=(AffectedRange(None, "2.0"),))
    b = v(
        "GHSA-xxxx", "CVE-2021-1", cvss=(cvss("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8),)
    )
    [m] = merge([a, b])
    assert m.id == "CVE-2021-1"
    assert m.aliases == {"PYSEC-2021-1", "GHSA-xxxx"}
    assert m.ranges and m.cvss


def test_transitive_alias_chain_is_one_vulnerability() -> None:
    merged = merge([v("PYSEC-1", "GHSA-1"), v("GHSA-1", "CVE-1"), v("OSV-9", "CVE-1")])
    assert len(merged) == 1
    assert merged[0].all_ids == {"PYSEC-1", "GHSA-1", "CVE-1", "OSV-9"}


def test_same_id_on_different_packages_is_not_merged() -> None:
    assert len(merge([v("CVE-1", package="a"), v("CVE-1", package="b")])) == 2


def test_withdrawn_only_if_all_records_withdrawn() -> None:
    [m] = merge([v("GHSA-1", "CVE-1", withdrawn=True), v("PYSEC-1", "CVE-1")])
    assert not m.withdrawn
