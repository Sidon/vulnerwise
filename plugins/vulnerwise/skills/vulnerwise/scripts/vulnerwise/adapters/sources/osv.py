"""OSV.dev: fonte principal. Agrega PyPA Advisory Database (PYSEC) e GitHub (GHSA).

API: https://google.github.io/osv.dev/api/
- POST /v1/querybatch devolve apenas IDs (e `modified`) por consulta;
- GET /v1/vulns/{id} devolve o registro completo.
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Sequence
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta
from typing import Any

from packaging.utils import canonicalize_name

from vulnerwise.adapters.infra.cache import CachedFetcher, Fetched, combine_states, oldest
from vulnerwise.adapters.infra.http import NetworkError, Transport
from vulnerwise.domain.cvss import base_score_v3, vector_version
from vulnerwise.domain.report import SourceState, SourceStatus
from vulnerwise.domain.vulnerability import AffectedRange, CvssScore, SourceRef, Vulnerability
from vulnerwise.ports.vulnerability_source import Query, SourceResult

OSV_API = "https://api.osv.dev/v1"
OSV_WEB = "https://osv.dev/vulnerability"
NAME = "OSV.dev"
_BATCH_LIMIT = 1000
_MAX_PAGES = 20


def _ranges(affected: dict[str, Any]) -> list[AffectedRange]:
    out: list[AffectedRange] = []
    for rng in affected.get("ranges", []):
        if rng.get("type") != "ECOSYSTEM":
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
    out: list[CvssScore] = []
    for s in entries:
        vector = str(s.get("score", ""))
        version = vector_version(vector)
        if not s.get("type", "").startswith("CVSS") or version is None:
            continue
        out.append(CvssScore(version, vector, base_score_v3(vector), label))
    return out


def parse_osv(
    record: dict[str, Any], package: str, retrieved_at: datetime, from_cache: bool = False
) -> Vulnerability:
    """Converte um registro OSV no domínio, considerando só o pacote PyPI indicado."""
    vid = str(record["id"])
    label = f"{NAME} ({vid.split('-')[0]})"
    ranges: list[AffectedRange] = []
    versions: set[str] = set()
    cvss = _cvss(record.get("severity", []), label)
    for aff in record.get("affected", []):
        pkg = aff.get("package", {})
        if pkg.get("ecosystem") != "PyPI" or canonicalize_name(pkg.get("name", "")) != package:
            continue
        ranges.extend(_ranges(aff))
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
    )


def _osv_query(q: Query, page_token: str | None = None) -> dict[str, Any]:
    body: dict[str, Any] = {"package": {"name": q.name, "ecosystem": "PyPI"}}
    if q.version:
        body["version"] = q.version
    if page_token:
        body["page_token"] = page_token
    return body


class OsvSource:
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
        self._vuln_ttl = vuln_ttl  # o ID inclui `modified`: qualquer alteração invalida
        self._workers = workers

    # -- etapa 1: IDs por consulta -----------------------------------------------

    def _ids(self, queries: Sequence[Query]) -> dict[Query, Fetched]:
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
                out[q] = self._fetcher.fallback(stale[q], "modo offline")
            return out

        for start in range(0, len(pending), _BATCH_LIMIT):
            chunk = pending[start : start + _BATCH_LIMIT]
            try:
                resp = self._transport.post_json(
                    f"{OSV_API}/querybatch", {"queries": [_osv_query(q) for q in chunk]}
                )
                results = resp.get("results", [])
                if len(results) != len(chunk):
                    raise NetworkError("resposta do querybatch com tamanho inesperado")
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
        return f"osv:query:{q.name}:{q.version or '*'}"

    # -- etapa 2: registros completos ------------------------------------------

    def _detail(self, vid: str, modified: str) -> Fetched:
        return self._fetcher.fetch(
            f"osv:vuln:{vid}:{modified}",
            self._vuln_ttl,
            lambda: self._transport.get_json(f"{OSV_API}/vulns/{vid}"),
        )

    def query(self, queries: Sequence[Query]) -> SourceResult:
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
            f"{len(queries)} {'consulta' if len(queries) == 1 else 'consultas'}, "
            f"{len(wanted)} advisories; "
            f"{sum(f.state is SourceState.CACHED for f in fetches)} respostas do cache"
        )
        if errors:
            detail += "; falhas: " + "; ".join(errors[:3])
        status = SourceStatus(
            NAME, state, detail, OSV_API, oldest(f.stored_at for f in fetches if f.ok)
        )
        return SourceResult(status, vulns)

    @staticmethod
    def _to_domain(vid: str, q: Query, fetched: Fetched) -> Vulnerability:
        if fetched.ok and isinstance(fetched.value, dict) and fetched.stored_at is not None:
            return parse_osv(
                fetched.value, q.name, fetched.stored_at, fetched.state is not SourceState.OK
            )
        # Sem detalhes: a consulta por versão já indica que aquela versão é afetada.
        return Vulnerability(
            id=vid,
            package=q.name,
            summary="detalhes indisponíveis (falha ao consultar o OSV)",
            versions=frozenset({q.version}) if q.version else frozenset(),
        )
