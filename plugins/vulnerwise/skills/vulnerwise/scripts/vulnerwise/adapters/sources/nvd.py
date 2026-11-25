"""NVD (CVE API 2.0): notas CVSS por CVE, usado quando o OSV não traz nota calculável.

Limite público: 5 requisições/30 s sem chave, 50/30 s com `NVD_API_KEY`.
"""

from __future__ import annotations

import time
from collections.abc import Callable, Collection
from datetime import timedelta
from functools import partial
from typing import Any

from vulnerwise.adapters.infra.cache import CachedFetcher, Fetched, combine_states, oldest
from vulnerwise.adapters.infra.http import Transport
from vulnerwise.domain.report import SourceState, SourceStatus
from vulnerwise.domain.vulnerability import CvssScore

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
NAME = "NVD"
_METRICS = ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30")


def parse_nvd(payload: dict[str, Any]) -> list[list[Any]]:
    """Extrai [versão, vetor, nota, origem] de cada versão CVSS (prefere a Primary)."""
    out: list[list[Any]] = []
    for item in payload.get("vulnerabilities", []):
        metrics = item.get("cve", {}).get("metrics", {})
        for key in _METRICS:
            entries = metrics.get(key) or []
            if not entries:
                continue
            chosen = next((e for e in entries if e.get("type") == "Primary"), entries[0])
            data = chosen.get("cvssData", {})
            origin = chosen.get("source", "")
            label = NAME if origin == "nvd@nist.gov" else f"{NAME} ({origin})"
            out.append(
                [data.get("version"), data.get("vectorString"), data.get("baseScore"), label]
            )
    return out


class NvdSeverity:
    name = NAME

    def __init__(
        self,
        transport: Transport,
        fetcher: CachedFetcher,
        api_key: str | None = None,
        ttl: timedelta = timedelta(hours=24),
        max_requests: int | None = None,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        self._transport = transport
        self._fetcher = fetcher
        self._api_key = api_key
        self._ttl = ttl
        self._interval = 0.7 if api_key else 6.5
        self._max = max_requests if max_requests is not None else (100 if api_key else 10)
        self._sleep = sleep
        self._network_calls = 0

    def _load(self, cve: str) -> list[list[Any]]:
        if self._network_calls:
            self._sleep(self._interval)
        self._network_calls += 1
        headers = {"apiKey": self._api_key} if self._api_key else None
        return parse_nvd(self._transport.get_json(f"{NVD_URL}?cveId={cve}", headers))

    def scores(self, cve_ids: Collection[str]) -> tuple[SourceStatus, dict[str, list[CvssScore]]]:
        results: dict[str, list[CvssScore]] = {}
        fetches: list[Fetched] = []
        skipped: list[str] = []
        for cve in sorted(cve_ids):
            entry, fresh = self._fetcher.lookup(f"nvd:cve:{cve}", self._ttl)
            if not (entry and fresh) and self._network_calls >= self._max:
                skipped.append(cve)
                continue
            fetched = self._fetcher.fetch(f"nvd:cve:{cve}", self._ttl, partial(self._load, cve))
            fetches.append(fetched)
            if fetched.ok:
                results[cve] = [
                    CvssScore(str(v), str(vec), float(score) if score is not None else None, src)
                    for v, vec, score, src in fetched.value
                    if v and vec
                ]
        state = combine_states(f.state for f in fetches)
        detail = f"{len(fetches)} {'CVE consultada' if len(fetches) == 1 else 'CVEs consultadas'}"
        if skipped:
            if state in (SourceState.OK, SourceState.CACHED, SourceState.SKIPPED):
                state = SourceState.PARTIAL
            detail += f"; {len(skipped)} não consultadas pelo limite de taxa" + (
                "" if self._api_key else " (defina NVD_API_KEY)"
            )
        errors = sorted({f.error for f in fetches if f.error})
        if errors:
            detail += "; falhas: " + "; ".join(errors[:2])
        status = SourceStatus(
            NAME, state, detail, NVD_URL, oldest(f.stored_at for f in fetches), required=False
        )
        return status, results
