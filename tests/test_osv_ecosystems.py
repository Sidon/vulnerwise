"""OSV.dev for npm, crates.io and Go (stage 12), on real recorded responses.

The records are `GHSA-p6mc-m468-83gw` (lodash, npm, which also lists a RubyGems
package), `RUSTSEC-2020-0071` (time, crates.io, with many SEMVER ranges) and
`GO-2021-0113` (golang.org/x/text, Go, versions written without the ``v``).
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from fakes import NOW, FakeSource
from test_sources import T0, Clock, FakeTransport, fetcher, load
from vulnerwise.adapters.ecosystems.cargo import CARGO
from vulnerwise.adapters.ecosystems.go import GO
from vulnerwise.adapters.ecosystems.npm import NPM
from vulnerwise.adapters.ecosystems.pypi import PYPI
from vulnerwise.adapters.sources.osv import OSV_API, OsvSource, parse_osv
from vulnerwise.application import AuditProject
from vulnerwise.domain import AffectedRange, Ecosystem, Package, Status, Version, Vulnerability
from vulnerwise.domain.aliases import merge
from vulnerwise.domain.evaluation import evaluate
from vulnerwise.domain.versioning import VersionScheme
from vulnerwise.ports import ManifestKind, ManifestResult, Query

CASES = [
    # record, package, ecosystem, rules, installed version, fixed version
    ("GHSA-p6mc-m468-83gw", "lodash", Ecosystem.NPM, NPM, "4.17.15", "4.17.19"),
    ("RUSTSEC-2020-0071", "time", Ecosystem.CRATES_IO, CARGO, "0.1.43", "0.2.0"),
    ("GO-2021-0113", "golang.org/x/text", Ecosystem.GO, GO, "v0.3.5", "v0.3.7"),
]


def record(vid: str) -> dict[str, Any]:
    data: dict[str, Any] = load(f"osv_vuln_{vid}.json")
    return data


@pytest.mark.parametrize(("vid", "name", "eco", "rules", "installed", "fixed"), CASES)
def test_recorded_record_evaluates(
    vid: str, name: str, eco: Ecosystem, rules: VersionScheme, installed: str, fixed: str
) -> None:
    v = parse_osv(record(vid), name, T0, ecosystem=eco)
    assert v.ecosystem is eco and v.package == name and v.ranges
    pkg = Package(name, Version.locked(installed), "lock", ecosystem=eco)
    f = evaluate(pkg, v, rules)
    assert f.status is Status.AFFECTED
    assert f.fixed_version == fixed
    clean = Package(name, Version.locked(fixed), "lock", ecosystem=eco)
    assert evaluate(clean, v, rules).status is Status.NOT_AFFECTED


def test_only_the_audited_ecosystem_is_read() -> None:
    # GHSA-p6mc lists lodash on npm and lodash-rails on RubyGems (ECOSYSTEM range).
    v = parse_osv(record("GHSA-p6mc-m468-83gw"), "lodash", T0, ecosystem=Ecosystem.NPM)
    assert v.ranges == (AffectedRange("3.7.0", "4.17.19"),)
    assert v.cve_ids == ["CVE-2020-8203"]
    wrong = parse_osv(record("GHSA-p6mc-m468-83gw"), "lodash-rails", T0, ecosystem=Ecosystem.NPM)
    assert wrong.ranges == ()  # the RubyGems entry is not an npm package
    pypi = parse_osv(record("GO-2021-0113"), "golang.org/x/text", T0)  # PyPI by default
    assert pypi.ranges == ()


def test_rustsec_ranges_with_prerelease_bounds() -> None:
    v = parse_osv(record("RUSTSEC-2020-0071"), "time", T0, ecosystem=Ecosystem.CRATES_IO)
    assert len(v.ranges) == 8 and v.ranges[0] == AffectedRange("0.0.0-0", "0.2.0")
    for installed, status in [("0.2.0", Status.NOT_AFFECTED), ("0.2.10", Status.AFFECTED)]:
        pkg = Package(
            "time", Version.locked(installed), "Cargo.lock", ecosystem=Ecosystem.CRATES_IO
        )
        assert evaluate(pkg, v, CARGO).status is status
    assert (
        evaluate(
            Package("time", Version.locked("0.2.10"), "Cargo.lock", ecosystem=Ecosystem.CRATES_IO),
            v,
            CARGO,
        ).fixed_version
        == "0.2.23"
    )


def test_osv_querybatch_for_three_ecosystems(tmp_path: Path) -> None:
    batch = load("osv_querybatch_ecosystems.json")
    gets = {f"{OSV_API}/vulns/{vid}": record(vid) for vid, *_ in CASES}
    transport = FakeTransport(gets=gets, batch=lambda body: batch)
    src = OsvSource(transport, fetcher(tmp_path, Clock()))
    queries = [Query(name, installed, eco) for _, name, eco, _, installed, _ in CASES]
    res = src.query(queries)
    _, _, body = transport.calls[0]
    assert [q["package"]["ecosystem"] for q in body["queries"]] == ["npm", "crates.io", "Go"]
    got = {(v.ecosystem, v.package, v.id) for v in res.vulnerabilities if v.ranges}
    assert got == {(eco, name, vid) for vid, name, eco, *_ in CASES}
    # Records not recorded here come back as stubs, which keeps the source honest:
    stubs = [v for v in res.vulnerabilities if not v.ranges]
    assert stubs and all(v.summary.startswith("details unavailable") for v in stubs)
    assert OsvSource._qkey(Query("lodash", "4.17.15", Ecosystem.NPM)) == (
        "osv:query:npm:lodash:4.17.15"
    )


def test_same_name_in_two_ecosystems_is_never_mixed() -> None:
    npm_vuln = Vulnerability(
        "GHSA-npm", "requests", ranges=(AffectedRange(None, "9.0.0"),), ecosystem=Ecosystem.NPM
    )
    pypi_vuln = Vulnerability(
        "PYSEC-1", "requests", aliases=frozenset({"GHSA-npm"}), ranges=(AffectedRange(None, "1.0"),)
    )
    assert len(merge([npm_vuln, pypi_vuln])) == 2  # a shared ID across ecosystems is not merged

    manifest = ManifestResult(
        "deps",
        ManifestKind.LOCK,
        [
            Package("requests", Version.locked("2.32.3"), "requirements.txt"),
            Package(
                "requests", Version.locked("1.0.0"), "package-lock.json", ecosystem=Ecosystem.NPM
            ),
        ],
    )
    report = AuditProject([FakeSource(vulns=[npm_vuln])], rules=[PYPI, NPM], clock=lambda: NOW).run(
        "demo", [manifest]
    )
    assert [(f.package.ecosystem, f.status) for f in report.findings] == [
        (Ecosystem.NPM, Status.AFFECTED)
    ]


def test_missing_rules_mean_indeterminate() -> None:
    vuln = Vulnerability(
        "GO-1", "m", ranges=(AffectedRange(None, "1.0.0"),), ecosystem=Ecosystem.GO
    )
    manifest = ManifestResult(
        "go.mod",
        ManifestKind.LOCK,
        [Package("m", Version.locked("v0.1.0"), "go.mod", ecosystem=Ecosystem.GO)],
    )
    report = AuditProject([FakeSource(vulns=[vuln])], rules=[PYPI], clock=lambda: NOW).run(
        "demo", [manifest]
    )
    [f] = report.findings
    assert f.status is Status.INDETERMINATE
    assert f.reason == "no version rules for the Go ecosystem"
