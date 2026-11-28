from __future__ import annotations

import json
import subprocess
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from vulnerwise.adapters.ecosystems.pypi import PYPI, version_from_spec
from vulnerwise.adapters.infra.cache import CachedFetcher, JsonFileCache, combine_states
from vulnerwise.adapters.infra.http import NetworkError, OfflineTransport, UrllibTransport
from vulnerwise.adapters.sources.epss import EPSS_URL, EpssPrediction, chunks, parse_epss
from vulnerwise.adapters.sources.kev import KEV_URL, KevCatalog
from vulnerwise.adapters.sources.nvd import NvdSeverity, parse_nvd
from vulnerwise.adapters.sources.osv import OSV_API, OsvSource, parse_osv
from vulnerwise.adapters.sources.pip_audit import PipAuditSource, parse_pip_audit
from vulnerwise.application import AuditProject
from vulnerwise.domain import AffectedRange, Ecosystem, Package, RiskLevel, Status
from vulnerwise.domain.report import SourceState
from vulnerwise.ports import ManifestKind, ManifestResult, Query

FIX = Path(__file__).parent / "fixtures" / "sources"
GHSA = "GHSA-6757-jp84-gxfx"
T0 = datetime(2026, 11, 24, 12, 0, tzinfo=UTC)


def load(name: str) -> Any:
    return json.loads((FIX / name).read_text())


class Clock:
    def __init__(self) -> None:
        self.now = T0

    def __call__(self) -> datetime:
        return self.now


@dataclass
class FakeTransport:
    """Answers by URL; an Exception value is raised. The querybatch POST uses `batch`."""

    gets: dict[str, Any] = field(default_factory=dict)
    batch: Callable[[dict[str, Any]], Any] | None = None
    calls: list[tuple[str, str, Any]] = field(default_factory=list)

    def get_json(self, url: str, headers: Mapping[str, str] | None = None) -> Any:
        self.calls.append(("GET", url, headers))
        value = self.gets.get(url, NetworkError(f"404 {url}"))
        if isinstance(value, Exception):
            raise value
        return value

    def post_json(self, url: str, body: Any) -> Any:
        self.calls.append(("POST", url, body))
        if self.batch is None:
            raise NetworkError("network down")
        return self.batch(body)


def fetcher(tmp_path: Path, clock: Clock, offline: bool = False) -> CachedFetcher:
    return CachedFetcher(JsonFileCache(tmp_path / "cache", clock), offline=offline)


def pyyaml_batch(body: dict[str, Any]) -> Any:
    return {"results": [{"vulns": [{"id": GHSA, "modified": "m1"}]} for _ in body["queries"]]}


def osv_transport() -> FakeTransport:
    return FakeTransport(
        gets={f"{OSV_API}/vulns/{GHSA}": load(f"osv_vuln_{GHSA}.json")}, batch=pyyaml_batch
    )


# --- cache -----------------------------------------------------------------


def test_cache_roundtrip_and_corruption(tmp_path: Path) -> None:
    cache = JsonFileCache(tmp_path, Clock())
    cache.set("k", {"a": [1]})
    entry = cache.get("k")
    assert entry is not None and entry.value == {"a": [1]} and entry.stored_at == T0
    for f in tmp_path.rglob("*.json"):
        f.write_text("{corrompido")
    assert cache.get("k") is None


@pytest.mark.parametrize(
    ("states", "expected"),
    [
        ([], SourceState.SKIPPED),
        ([SourceState.OK, SourceState.CACHED], SourceState.OK),
        ([SourceState.CACHED], SourceState.CACHED),
        ([SourceState.OK, SourceState.STALE], SourceState.STALE),
        ([SourceState.OK, SourceState.UNAVAILABLE], SourceState.PARTIAL),
        ([SourceState.UNAVAILABLE], SourceState.UNAVAILABLE),
    ],
)
def test_combine_states(states: list[SourceState], expected: SourceState) -> None:
    assert combine_states(states) is expected


def test_transport_guards() -> None:
    with pytest.raises(NetworkError, match="HTTPS"):
        UrllibTransport().get_json("http://example.org")
    with pytest.raises(NetworkError, match="offline"):
        OfflineTransport().post_json("https://example.org", {})


# --- OSV -------------------------------------------------------------------


def test_parse_osv_real_record() -> None:
    v = parse_osv(load(f"osv_vuln_{GHSA}.json"), "pyyaml", T0)
    assert v.id == GHSA
    assert {"CVE-2020-1747", "PYSEC-2020-96"} <= v.aliases
    assert v.ranges == (AffectedRange("5.1b7", "5.3.1"),)
    scores = {c.version: c.score for c in v.cvss}
    assert scores == {"3.1": 9.8, "4.0": None}
    assert v.sources[0].url == f"https://osv.dev/vulnerability/{GHSA}"
    # another package in the same record is not mixed in
    assert parse_osv(load(f"osv_vuln_{GHSA}.json"), "django", T0).ranges == ()


def test_parse_osv_events() -> None:
    record = {
        "id": "OSV-1",
        "affected": [
            {
                "package": {"name": "Demo_Pkg", "ecosystem": "PyPI"},
                "ranges": [
                    {"type": "GIT", "events": [{"introduced": "abc"}]},
                    {
                        "type": "ECOSYSTEM",
                        "events": [
                            {"introduced": "0"},
                            {"fixed": "1.0"},
                            {"introduced": "2.0"},
                            {"last_affected": "2.5"},
                            {"introduced": "3.0"},
                        ],
                    },
                ],
            }
        ],
        "withdrawn": "2024-01-01T00:00:00Z",
    }
    v = parse_osv(record, "demo-pkg", T0)
    assert v.ranges == (
        AffectedRange("0", "1.0"),
        AffectedRange("2.0", last_affected="2.5"),
        AffectedRange("3.0"),
    )
    assert v.withdrawn


def test_osv_query_then_cache(tmp_path: Path) -> None:
    clock, transport = Clock(), osv_transport()
    src = OsvSource(transport, fetcher(tmp_path, clock))
    res = src.query([Query("pyyaml", "5.3")])
    assert res.status.state is SourceState.OK
    assert res.status.retrieved_at == T0
    [v] = res.vulnerabilities
    assert v.package == "pyyaml" and v.ranges

    calls = len(transport.calls)
    clock.now = T0 + timedelta(hours=1)
    res2 = src.query([Query("pyyaml", "5.3")])
    assert res2.status.state is SourceState.CACHED
    assert len(transport.calls) == calls  # nothing went to the network


def test_osv_request_body(tmp_path: Path) -> None:
    transport = osv_transport()
    OsvSource(transport, fetcher(tmp_path, Clock())).query(
        [Query("django"), Query("pyyaml", "5.3")]
    )
    _, url, body = transport.calls[0]
    assert url == f"{OSV_API}/querybatch"
    assert body["queries"] == [
        {"package": {"name": "django", "ecosystem": "PyPI"}},
        {"package": {"name": "pyyaml", "ecosystem": "PyPI"}, "version": "5.3"},
    ]


def test_osv_pypi_cache_keys_unchanged_and_records_tagged(tmp_path: Path) -> None:
    # v0.1 caches stay valid: PyPI query keys carry no ecosystem prefix.
    assert OsvSource._qkey(Query("pyyaml", "5.3")) == "osv:query:pyyaml:5.3"
    assert OsvSource._qkey(Query("django")) == "osv:query:django:*"
    res = OsvSource(osv_transport(), fetcher(tmp_path, Clock())).query([Query("pyyaml", "5.3")])
    assert {v.ecosystem for v in res.vulnerabilities} == {Ecosystem.PYPI}


def test_osv_pagination(tmp_path: Path) -> None:
    def batch(body: dict[str, Any]) -> Any:
        q = body["queries"][0]
        if "page_token" in q:
            return {"results": [{"vulns": [{"id": "OSV-2", "modified": "x"}]}]}
        return {"results": [{"vulns": [{"id": GHSA, "modified": "m"}], "next_page_token": "t"}]}

    transport = osv_transport()
    transport.batch = batch
    transport.gets[f"{OSV_API}/vulns/OSV-2"] = {"id": "OSV-2", "affected": []}
    res = OsvSource(transport, fetcher(tmp_path, Clock())).query([Query("pyyaml")])
    assert {v.id for v in res.vulnerabilities} == {GHSA, "OSV-2"}


def test_osv_offline_without_cache_is_unavailable(tmp_path: Path) -> None:
    transport = FakeTransport()
    res = OsvSource(transport, fetcher(tmp_path, Clock())).query([Query("pyyaml", "5.3")])
    assert res.status.state is SourceState.UNAVAILABLE
    assert res.status.degraded
    assert res.vulnerabilities == []


def test_osv_network_failure_uses_expired_cache(tmp_path: Path) -> None:
    clock = Clock()
    OsvSource(osv_transport(), fetcher(tmp_path, clock)).query([Query("pyyaml", "5.3")])
    clock.now = T0 + timedelta(days=30)
    res = OsvSource(FakeTransport(), fetcher(tmp_path, clock)).query([Query("pyyaml", "5.3")])
    assert res.status.state is SourceState.STALE
    assert res.status.retrieved_at == T0  # the real query date, not the current time
    assert res.vulnerabilities[0].sources[0].from_cache


def test_osv_offline_flag_never_touches_network(tmp_path: Path) -> None:
    clock = Clock()
    OsvSource(osv_transport(), fetcher(tmp_path, clock)).query([Query("pyyaml", "5.3")])
    transport = osv_transport()
    clock.now = T0 + timedelta(days=30)
    res = OsvSource(transport, fetcher(tmp_path, clock, offline=True)).query(
        [Query("pyyaml", "5.3")]
    )
    assert transport.calls == []
    assert res.status.state is SourceState.STALE


def test_osv_detail_failure_is_partial_and_keeps_affected_version(tmp_path: Path) -> None:
    transport = FakeTransport(batch=pyyaml_batch)  # the detail GET fails
    res = OsvSource(transport, fetcher(tmp_path, Clock())).query([Query("pyyaml", "5.3")])
    assert res.status.state is SourceState.PARTIAL
    [v] = res.vulnerabilities
    assert v.versions == {"5.3"}
    assert "unavailable" in v.summary


# --- KEV -------------------------------------------------------------------


def test_kev_lookup(tmp_path: Path) -> None:
    transport = FakeTransport(gets={KEV_URL: load("kev.json")})
    status, listed = KevCatalog(transport, fetcher(tmp_path, Clock())).lookup(
        {"CVE-2021-44228", "CVE-2000-0001"}
    )
    assert listed == {"CVE-2021-44228"}
    assert status.state is SourceState.OK
    assert "catalog 2026.11.24" in status.detail


def test_kev_unavailable(tmp_path: Path) -> None:
    status, listed = KevCatalog(FakeTransport(), fetcher(tmp_path, Clock())).lookup({"CVE-1"})
    assert status.state is SourceState.UNAVAILABLE and listed == frozenset()


# --- NVD -------------------------------------------------------------------


def test_parse_nvd_prefers_primary_and_skips_v2() -> None:
    assert parse_nvd(load("nvd_CVE-2020-14343.json")) == [
        ["3.1", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8, "NVD"]
    ]


def test_nvd_rate_limit_and_api_key(tmp_path: Path) -> None:
    payload = load("nvd_CVE-2020-14343.json")
    url = "https://services.nvd.nist.gov/rest/json/cves/2.0?cveId="
    transport = FakeTransport(gets={f"{url}CVE-{i}": payload for i in range(3)})
    sleeps: list[float] = []
    nvd = NvdSeverity(transport, fetcher(tmp_path, Clock()), max_requests=2, sleep=sleeps.append)
    status, scores = nvd.scores({"CVE-0", "CVE-1", "CVE-2"})
    assert sorted(scores) == ["CVE-0", "CVE-1"]
    assert scores["CVE-0"][0].score == 9.8
    assert sleeps == [6.5]
    assert status.state is SourceState.PARTIAL
    assert "NVD_API_KEY" in status.detail
    assert not status.degraded  # NVD is optional

    keyed = NvdSeverity(
        transport, fetcher(tmp_path / "k", Clock()), api_key="segredo", sleep=sleeps.append
    )
    keyed.scores({"CVE-0"})
    assert transport.calls[-1][2] == {"apiKey": "segredo"}


# --- EPSS ------------------------------------------------------------------

EPSS_CVES = ["CVE-2020-14343", "CVE-2020-1747", "CVE-2021-44228", "CVE-2099-99999"]


def epss_url(cves: list[str]) -> str:
    return f"{EPSS_URL}?cve={','.join(cves)}&limit={len(cves)}"


def epss_transport() -> FakeTransport:
    return FakeTransport(gets={epss_url(EPSS_CVES): load("epss.json")})


def test_parse_epss_real_response() -> None:
    parsed = parse_epss(load("epss.json"))
    assert parsed["CVE-2021-44228"] == [0.99999, 1.0, "2026-11-25"]
    assert "CVE-2099-99999" not in parsed  # the API omits CVEs without a score


def test_epss_chunks_respect_parameter_size_and_count() -> None:
    many = [f"CVE-2024-{i:05d}" for i in range(250)]
    batches = list(chunks(many))
    assert [c for b in batches for c in b] == many
    assert all(len(",".join(b)) <= 2000 and len(b) <= 100 for b in batches)
    long = [f"CVE-2024-{i:0150d}" for i in range(30)]
    assert all(len(",".join(b)) <= 2000 for b in chunks(long))
    assert len(list(chunks(long))) > 1


def test_epss_one_request_then_cache(tmp_path: Path) -> None:
    clock = Clock()
    transport = epss_transport()
    epss = EpssPrediction(transport, fetcher(tmp_path, clock))
    status, scores, checked = epss.predict(set(EPSS_CVES))
    assert len(transport.calls) == 1
    assert scores["CVE-2020-1747"].percentile == 0.92554
    assert scores["CVE-2020-1747"].date == "2026-11-25"
    assert "CVE-2099-99999" not in scores and "CVE-2099-99999" in checked
    assert status.state is SourceState.OK and status.retrieved_at == T0
    assert "4 CVEs checked, 3 with a score" in status.detail

    clock.now = T0 + timedelta(hours=1)
    status, scores, checked = epss.predict(set(EPSS_CVES))
    assert len(transport.calls) == 1  # all from the cache, including the CVE without a score
    assert status.state is SourceState.CACHED and len(scores) == 3 and len(checked) == 4


def test_epss_offline_uses_stale_cache_with_original_date(tmp_path: Path) -> None:
    clock = Clock()
    EpssPrediction(epss_transport(), fetcher(tmp_path, clock)).predict(set(EPSS_CVES))
    clock.now = T0 + timedelta(days=3)
    offline = EpssPrediction(OfflineTransport(), fetcher(tmp_path, clock, offline=True))
    status, scores, _ = offline.predict(set(EPSS_CVES))
    assert status.state is SourceState.STALE and status.retrieved_at == T0
    assert len(scores) == 3
    assert not status.degraded  # EPSS is optional


def test_epss_failure_without_cache_is_unavailable_not_degraded(tmp_path: Path) -> None:
    status, scores, checked = EpssPrediction(FakeTransport(), fetcher(tmp_path, Clock())).predict(
        {"CVE-2020-1747"}
    )
    assert status.state is SourceState.UNAVAILABLE
    assert scores == {} and checked == frozenset()
    assert not status.degraded and not status.required


# --- pip-audit ---------------------------------------------------------------


def test_parse_pip_audit_real_output() -> None:
    vulns = parse_pip_audit(load("pip_audit.json"), T0)
    v = next(x for x in vulns if x.id == "PYSEC-2020-96")
    assert v.package == "pyyaml"
    assert v.versions == {"5.3"}
    assert v.ranges == (AffectedRange("5.3", "5.3.1"),)
    assert "CVE-2020-1747" in v.aliases


def _runner(stdout: str, code: int = 1) -> Callable[..., subprocess.CompletedProcess[str]]:
    def run(cmd: list[str], **kw: Any) -> subprocess.CompletedProcess[str]:
        assert "--no-deps" in cmd and "--format" in cmd
        return subprocess.CompletedProcess(cmd, code, stdout, "erro simulado")

    return run


def test_pip_audit_states() -> None:
    q = [Query("pyyaml", "5.3")]
    out = (FIX / "pip_audit.json").read_text()

    missing = PipAuditSource(which=lambda _: None).query(q)
    assert missing.status.state is SourceState.SKIPPED and not missing.status.degraded

    found = PipAuditSource(which=lambda _: "/bin/pip-audit", runner=_runner(out)).query(q)
    assert found.status.state is SourceState.OK and found.vulnerabilities

    broken = PipAuditSource(which=lambda _: "/bin/pip-audit", runner=_runner("lixo")).query(q)
    assert broken.status.state is SourceState.UNAVAILABLE
    assert "erro simulado" in broken.status.detail

    floating = PipAuditSource(which=lambda _: "/bin/pip-audit").query([Query("pyyaml")])
    assert floating.status.state is SourceState.SKIPPED


# --- end to end, no network ---------------------------------------------------


def test_end_to_end_with_recorded_responses(tmp_path: Path) -> None:
    clock = Clock()
    f = fetcher(tmp_path, clock)
    kev_transport = FakeTransport(gets={KEV_URL: load("kev.json")})
    audit = AuditProject(
        rules=[PYPI],
        sources=[OsvSource(osv_transport(), f)],
        kev=KevCatalog(kev_transport, f),
        clock=clock,
    )
    m = ManifestResult(
        "requirements.txt",
        ManifestKind.DECLARED,
        [Package("PyYAML", version_from_spec("==5.3"), "requirements.txt", line=1)],
    )
    report = audit.run("demo", [m])
    [finding] = report.findings
    assert finding.status is Status.AFFECTED
    assert finding.fixed_version == "5.3.1"
    assert finding.vulnerability.id == "CVE-2020-1747"
    assert report.overall is RiskLevel.CRITICAL
    assert not report.degraded


def test_pip_audit_splits_duplicate_names_into_batches() -> None:
    files: list[str] = []
    out = (FIX / "pip_audit.json").read_text()

    def run(cmd: list[str], **kw: Any) -> subprocess.CompletedProcess[str]:
        files.append(Path(cmd[cmd.index("-r") + 1]).read_text())
        return subprocess.CompletedProcess(cmd, 1, out, "")

    q = [Query("jinja2", "2.10"), Query("jinja2", "3.0.1"), Query("pyyaml", "5.3")]
    res = PipAuditSource(which=lambda _: "/bin/pip-audit", runner=run).query(q)
    assert files == ["jinja2==2.10\npyyaml==5.3\n", "jinja2==3.0.1\n"]
    assert res.status.state is SourceState.OK


def test_pip_audit_partial_when_one_batch_fails() -> None:
    out = (FIX / "pip_audit.json").read_text()
    replies = iter([out, "lixo"])

    def run(cmd: list[str], **kw: Any) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(cmd, 1, next(replies), "batch failed")

    q = [Query("jinja2", "2.10"), Query("jinja2", "3.0.1")]
    res = PipAuditSource(which=lambda _: "/bin/pip-audit", runner=run).query(q)
    assert res.status.state is SourceState.PARTIAL
    assert "1 of 2 runs failed" in res.status.detail
    assert res.vulnerabilities


def test_end_to_end_with_epss(tmp_path: Path) -> None:
    f = fetcher(tmp_path, Clock())
    audit = AuditProject(
        rules=[PYPI],
        sources=[OsvSource(osv_transport(), f)],
        kev=KevCatalog(FakeTransport(gets={KEV_URL: load("kev.json")}), f),
        epss=EpssPrediction(
            FakeTransport(gets={epss_url(["CVE-2020-1747"]): load("epss.json")}), f
        ),
    )
    m = ManifestResult(
        "requirements.txt",
        ManifestKind.DECLARED,
        [Package("PyYAML", version_from_spec("==5.3"), "requirements.txt", line=1)],
    )
    report = audit.run("demo", [m])
    [finding] = report.findings
    assert finding.epss is not None and finding.epss.cve == "CVE-2020-1747"
    assert finding.risk.level is RiskLevel.CRITICAL
    assert any(s.name == "FIRST EPSS" for s in report.sources)
