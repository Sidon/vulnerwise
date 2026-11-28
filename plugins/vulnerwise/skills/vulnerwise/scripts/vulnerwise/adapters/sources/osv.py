"""OSV.dev: the primary, required advisory source.

OSV.dev aggregates the PyPA Advisory Database (PYSEC), the GitHub Advisory
Database (GHSA), RustSec (RUSTSEC), the Go vulnerability database (GO) and others,
for PyPI, npm, crates.io and Go. API: https://google.github.io/osv.dev/api/

The lookup has two steps:

1. ``POST /v1/querybatch`` (up to 1000 queries) returns only the IDs and the
   ``modified`` date of the advisories for each package/version, paginated with
   ``next_page_token``.
2. ``GET /v1/vulns/{id}`` returns each full record, fetched in parallel.

Cache: query results for 6 h; full records for 7 days, keyed by ``modified`` so an
updated advisory is fetched again. A failed step falls back to the stale cache
(STALE) or, without one, reports UNAVAILABLE. Both make the report degraded.
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Sequence
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta
from typing import Any

from vulnerwise.adapters.infra.cache import CachedFetcher, Fetched, combine_states, oldest
from vulnerwise.adapters.infra.http import NetworkError, Transport
from vulnerwise.domain.cvss import base_score_v3, vector_version
from vulnerwise.domain.ecosystem import Ecosystem, normalize_name
from vulnerwise.domain.report import SourceState, SourceStatus
from vulnerwise.domain.vulnerability import AffectedRange, CvssScore, SourceRef, Vulnerability
from vulnerwise.ports.vulnerability_source import Query, SourceResult

OSV_API = "https://api.osv.dev/v1"
OSV_WEB = "https://osv.dev/vulnerability"
NAME = "OSV.dev"
_BATCH_LIMIT = 1000
_MAX_PAGES = 20


_RANGE_TYPES: dict[Ecosystem, frozenset[str]] = {
    Ecosystem.PYPI: frozenset({"ECOSYSTEM"}),
    Ecosystem.NPM: frozenset({"SEMVER", "ECOSYSTEM"}),
    Ecosystem.CRATES_IO: frozenset({"SEMVER", "ECOSYSTEM"}),
    Ecosystem.GO: frozenset({"SEMVER", "ECOSYSTEM"}),
}
"""OSV range types read per ecosystem; GIT ranges (commit hashes) never are.

PyPI advisories publish ECOSYSTEM ranges in PEP 440. npm, crates.io and Go
publish SEMVER ranges, and their ECOSYSTEM ranges use the same SemVer versions.
"""


def _ranges(affected: dict[str, Any], ecosystem: Ecosystem) -> list[AffectedRange]:
    """Turn OSV range events into ranges, for the range types of `ecosystem`.

    Events come in order: an ``introduced`` opens a range, and a ``fixed`` or
    ``last_affected`` closes it. An ``introduced`` left open at the end (or followed
    by another one) is a range without a published fix. Range types outside
    `_RANGE_TYPES` are ignored.
    """
    out: list[AffectedRange] = []
    types = _RANGE_TYPES.get(ecosystem, frozenset())
    for rng in affected.get("ranges", []):
        if rng.get("type") not in types:
            continue
        intro: str | None = None
        for ev in rng.get("events", []):
            if "introduced" in ev:
                if intro is not None:
                    out.append(AffectedRange(introduced=intro))
                intro = str(ev["introduced"])
            elif "fixed" in ev:
                out.append(AffectedRange(introduced=intro, fixed=str(ev["fixed"])))
                intro = None
            elif "last_affected" in ev:
                out.append(AffectedRange(introduced=intro, last_affected=str(ev["last_affected"])))
                intro = None
        if intro is not None:
            out.append(AffectedRange(introduced=intro))
    return out


def _cvss(entries: Sequence[dict[str, Any]], label: str) -> list[CvssScore]:
    """Read CVSS vectors from an OSV ``severity`` list and compute 3.x base scores."""
    out: list[CvssScore] = []
    for s in entries:
        vector = str(s.get("score", ""))
        version = vector_version(vector)
        if not s.get("type", "").startswith("CVSS") or version is None:
            continue
        out.append(CvssScore(version, vector, base_score_v3(vector), label))
    return out


def parse_osv(
    record: dict[str, Any],
    package: str,
    retrieved_at: datetime,
    from_cache: bool = False,
    ecosystem: Ecosystem = Ecosystem.PYPI,
) -> Vulnerability:
    """Convert an OSV record into a `Vulnerability` for one package.

    A record can cover several packages and ecosystems; only the ``affected`` entries
    for `package` in `ecosystem` are read, while record-level CVSS applies to all of
    them.

    Args:
        record: The JSON record from ``/v1/vulns/{id}``.
        package: Normalised name of the package being audited.
        retrieved_at: Original fetch time (kept when the record comes from cache).
        from_cache: True when this run served the record from the cache.
        ecosystem: Ecosystem of `package`, as OSV names it.

    Returns:
        The vulnerability, with provenance pointing to the record on osv.dev.
    """
    vid = str(record["id"])
    label = f"{NAME} ({vid.split('-')[0]})"
    ranges: list[AffectedRange] = []
    versions: set[str] = set()
    cvss = _cvss(record.get("severity", []), label)
    for aff in record.get("affected", []):
        pkg = aff.get("package", {})
        if pkg.get("ecosystem") != ecosystem.value or _name(pkg, ecosystem) != package:
            continue
        ranges.extend(_ranges(aff, ecosystem))
        versions.update(str(v) for v in aff.get("versions", []))
        cvss.extend(_cvss(aff.get("severity", []), label))
    return Vulnerability(
        id=vid,
        package=package,
        aliases=frozenset(str(a) for a in record.get("aliases", [])),
        summary=str(record.get("summary") or record.get("details", "")[:200]).strip(),
        ranges=tuple(dict.fromkeys(ranges)),
        versions=frozenset(versions),
        cvss=tuple(dict.fromkeys(cvss)),
        references=tuple(str(r["url"]) for r in record.get("references", []) if "url" in r),
        sources=(SourceRef(NAME, f"{OSV_WEB}/{vid}", retrieved_at, from_cache),),
        withdrawn="withdrawn" in record,
        ecosystem=ecosystem,
    )


def _name(pkg: dict[str, Any], ecosystem: Ecosystem) -> str:
    """Package name of an ``affected`` entry, normalised as `Package` normalises it."""
    return normalize_name(ecosystem, str(pkg.get("name", "")))


def _osv_query(q: Query, page_token: str | None = None) -> dict[str, Any]:
    """Build one querybatch entry; without a version OSV returns every advisory."""
    body: dict[str, Any] = {"package": {"name": q.name, "ecosystem": q.ecosystem.value}}
    if q.version:
        body["version"] = q.version
    if page_token:
        body["page_token"] = page_token
    return body


class OsvSource:
    """Advisories from OSV.dev, cache first.

    Args:
        transport: HTTP transport (an offline one with ``--offline``).
        fetcher: Cache and fallback policy.
        query_ttl: How long a package/version query stays valid.
        vuln_ttl: How long a full record stays valid; a new ``modified`` date
            invalidates it sooner.
        workers: Parallel requests for full records.
    """

    name = NAME

    def __init__(
        self,
        transport: Transport,
        fetcher: CachedFetcher,
        query_ttl: timedelta = timedelta(hours=6),
        vuln_ttl: timedelta = timedelta(days=7),
        workers: int = 8,
    ) -> None:
        self._transport = transport
        self._fetcher = fetcher
        self._query_ttl = query_ttl
        self._vuln_ttl = vuln_ttl  # the key includes `modified`: any change invalidates it
        self._workers = workers

    # -- step 1: IDs per query ---------------------------------------------------

    def _ids(self, queries: Sequence[Query]) -> dict[Query, Fetched]:
        """Step 1: advisory IDs per query, from the cache or querybatch.

        Each value is ``[[id, modified], ...]``. A failed batch falls back per query.
        """
        out: dict[Query, Fetched] = {}
        pending: list[Query] = []
        stale: dict[Query, Any] = {}
        for q in queries:
            entry, fresh = self._fetcher.lookup(self._qkey(q), self._query_ttl)
            if entry is not None and fresh:
                out[q] = Fetched(entry.value, SourceState.CACHED, entry.stored_at)
            else:
                stale[q] = entry
                pending.append(q)

        if self._fetcher.offline:
            for q in pending:
                out[q] = self._fetcher.fallback(stale[q], "offline mode")
            return out

        for start in range(0, len(pending), _BATCH_LIMIT):
            chunk = pending[start : start + _BATCH_LIMIT]
            try:
                resp = self._transport.post_json(
                    f"{OSV_API}/querybatch", {"queries": [_osv_query(q) for q in chunk]}
                )
                results = resp.get("results", [])
                if len(results) != len(chunk):
                    raise NetworkError("querybatch response has an unexpected length")
                for q, res in zip(chunk, results, strict=True):
                    vulns = list(res.get("vulns", []))
                    vulns += self._more_pages(q, res.get("next_page_token"))
                    ids = [[v["id"], v.get("modified", "")] for v in vulns]
                    out[q] = Fetched(ids, SourceState.OK, self._fetcher.store(self._qkey(q), ids))
            except (NetworkError, KeyError, AttributeError, TypeError) as exc:
                for q in chunk:
                    out[q] = self._fetcher.fallback(stale[q], str(exc))
        return out

    def _more_pages(self, q: Query, token: str | None) -> list[dict[str, Any]]:
        """Follow ``next_page_token`` for one query, up to `_MAX_PAGES` pages."""
        vulns: list[dict[str, Any]] = []
        for _ in range(_MAX_PAGES):
            if not token:
                break
            resp = self._transport.post_json(
                f"{OSV_API}/querybatch", {"queries": [_osv_query(q, token)]}
            )
            res = resp["results"][0]
            vulns += res.get("vulns", [])
            token = res.get("next_page_token")
        return vulns

    @staticmethod
    def _qkey(q: Query) -> str:
        """Cache key of a query; ``*`` stands for "every version".

        PyPI keys keep their v0.1 form, so existing caches stay valid; other
        ecosystems are prefixed, since a name can exist in several.
        """
        prefix = "" if q.ecosystem is Ecosystem.PYPI else f"{q.ecosystem.value}:"
        return f"osv:query:{prefix}{q.name}:{q.version or '*'}"

    # -- step 2: full records --------------------------------------------------

    def _detail(self, vid: str, modified: str) -> Fetched:
        """Step 2: one full record, cached under its ``modified`` date."""
        return self._fetcher.fetch(
            f"osv:vuln:{vid}:{modified}",
            self._vuln_ttl,
            lambda: self._transport.get_json(f"{OSV_API}/vulns/{vid}"),
        )

    def query(self, queries: Sequence[Query]) -> SourceResult:
        """Look up advisories for every query.

        Args:
            queries: Packages to look up; version None asks for every advisory.

        Returns:
            The status (combined over every request, with the oldest fetch date) and
            one `Vulnerability` per advisory and query. When a full record cannot be
            fetched, the advisory is still returned with the queried version listed
            as affected, since OSV already matched it.
        """
        id_results = self._ids(queries)
        wanted: dict[str, str] = {}
        owners: dict[str, list[Query]] = defaultdict(list)
        for q, fetched in id_results.items():
            for vid, modified in fetched.value or []:
                wanted[vid] = modified
                owners[vid].append(q)

        with ThreadPoolExecutor(max_workers=self._workers) as pool:
            details = dict(
                zip(wanted, pool.map(lambda kv: self._detail(*kv), wanted.items()), strict=True)
            )

        vulns: list[Vulnerability] = []
        for vid, fetched in details.items():
            for q in owners[vid]:
                vulns.append(self._to_domain(vid, q, fetched))

        fetches = [*id_results.values(), *details.values()]
        state = combine_states(f.state for f in fetches)
        errors = sorted({f.error for f in fetches if f.error})
        detail = (
            f"{len(queries)} {'query' if len(queries) == 1 else 'queries'}, "
            f"{len(wanted)} advisories; "
            f"{sum(f.state is SourceState.CACHED for f in fetches)} responses from cache"
        )
        if errors:
            detail += "; failures: " + "; ".join(errors[:3])
        status = SourceStatus(
            NAME, state, detail, OSV_API, oldest(f.stored_at for f in fetches if f.ok)
        )
        return SourceResult(status, vulns)

    @staticmethod
    def _to_domain(vid: str, q: Query, fetched: Fetched) -> Vulnerability:
        """Build the vulnerability for one query from its record, or a stub without it."""
        if fetched.ok and isinstance(fetched.value, dict) and fetched.stored_at is not None:
            return parse_osv(
                fetched.value,
                q.name,
                fetched.stored_at,
                fetched.state is not SourceState.OK,
                q.ecosystem,
            )
        # No details: the per-version query already says that this version is affected.
        return Vulnerability(
            id=vid,
            package=q.name,
            summary="details unavailable (OSV query failed)",
            versions=frozenset({q.version}) if q.version else frozenset(),
            ecosystem=q.ecosystem,
        )
