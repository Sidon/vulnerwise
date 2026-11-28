"""NVD (CVE API 2.0): CVSS scores per CVE, used when OSV.dev has no computable score.

Optional. Queried only for findings on pinned versions whose records carry no
numeric score, typically those with only a CVSS 4.0 vector.

Public rate limit: 5 requests per 30 s without a key, 50 with ``NVD_API_KEY``. The
adapter waits 6.5 s (0.7 s with a key) between network requests and stops after 10
CVEs (100 with a key); the rest are reported as not queried, and the source becomes
PARTIAL. Each CVE is cached for 24 h.

The NVD terms of use (https://nvd.nist.gov/developers/terms-of-use) ask services
that use the API to display `ATTRIBUTION` prominently; the Markdown reports print
it whenever NVD is among the consulted sources.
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
ATTRIBUTION = "This product uses the NVD API but is not endorsed or certified by the NVD."
_METRICS = ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30")


def parse_nvd(payload: dict[str, Any]) -> list[list[Any]]:
    """Extract one CVSS entry per version from an NVD response.

    For each of CVSS 4.0, 3.1 and 3.0, the "Primary" entry (NVD's own) is preferred
    over secondary ones (from the CNA). CVSS 2.0 is ignored.

    Args:
        payload: Response of ``/rest/json/cves/2.0?cveId=...``.

    Returns:
        ``[version, vector, score, source label]`` lists, JSON-friendly for the cache.
    """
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
    """CVSS scores from NVD, cache first and within the public rate limit.

    Args:
        transport: HTTP transport.
        fetcher: Cache and fallback policy.
        api_key: Optional ``NVD_API_KEY``; raises the limits.
        ttl: How long a CVE's scores stay valid.
        max_requests: Network requests allowed per run; defaults to 10, or 100
            with a key.
        sleep: Waits between requests (replaced in tests).
    """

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
        """Fetch one CVE, waiting first if a request was already made."""
        if self._network_calls:
            self._sleep(self._interval)
        self._network_calls += 1
        headers = {"apiKey": self._api_key} if self._api_key else None
        return parse_nvd(self._transport.get_json(f"{NVD_URL}?cveId={cve}", headers))

    def scores(self, cve_ids: Collection[str]) -> tuple[SourceStatus, dict[str, list[CvssScore]]]:
        """Fetch CVSS scores for the given CVEs.

        Cached CVEs never count against the request limit.

        Args:
            cve_ids: CVEs whose findings have no numeric score yet.

        Returns:
            The status (PARTIAL when the limit was reached) and the scores per CVE.
        """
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
        detail = f"{len(fetches)} {'CVE queried' if len(fetches) == 1 else 'CVEs queried'}"
        if skipped:
            if state in (SourceState.OK, SourceState.CACHED, SourceState.SKIPPED):
                state = SourceState.PARTIAL
            detail += f"; {len(skipped)} not queried due to the rate limit" + (
                "" if self._api_key else " (set NVD_API_KEY)"
            )
        errors = sorted({f.error for f in fetches if f.error})
        if errors:
            detail += "; failures: " + "; ".join(errors[:2])
        status = SourceStatus(
            NAME, state, detail, NVD_URL, oldest(f.stored_at for f in fetches), required=False
        )
        return status, results
