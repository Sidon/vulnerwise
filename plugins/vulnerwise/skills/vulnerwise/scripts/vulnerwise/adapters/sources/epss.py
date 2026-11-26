"""FIRST EPSS: predicted probability that a CVE is exploited in the next 30 days.

API: https://api.first.org/epss/ (free, no key). Several CVEs per request, comma-separated,
with at most 2000 characters in the `cve` parameter. Public limit: 1000 requests/minute.
CVEs without a score are omitted from the response.

EPSS is optional: a failure is reported in the sources but does not degrade the report.
"""

from __future__ import annotations

from collections.abc import Collection, Iterator, Sequence
from datetime import datetime, timedelta
from typing import Any

from vulnerwise.adapters.infra.cache import CachedFetcher, Fetched, combine_states, oldest
from vulnerwise.adapters.infra.http import NetworkError, Transport
from vulnerwise.domain.report import SourceState, SourceStatus
from vulnerwise.domain.vulnerability import EpssScore

EPSS_URL = "https://api.first.org/data/v1/epss"
NAME = "FIRST EPSS"
MAX_CVE_CHARS = 2000
MAX_PER_REQUEST = 100


def parse_epss(payload: dict[str, Any]) -> dict[str, list[Any]]:
    """Read the scores from an EPSS API response.

    Args:
        payload: Response of ``/data/v1/epss?cve=...``.

    Returns:
        ``{cve: [score, percentile, model date]}``. The API sends the numbers as
        strings; malformed items are skipped.
    """
    out: dict[str, list[Any]] = {}
    for item in payload.get("data", []):
        try:
            out[str(item["cve"])] = [
                float(item["epss"]),
                float(item["percentile"]),
                str(item.get("date", "")),
            ]
        except (KeyError, TypeError, ValueError):
            continue
    return out


def chunks(cve_ids: Sequence[str]) -> Iterator[list[str]]:
    """Split CVEs into batches that fit one request.

    The ``cve`` parameter accepts at most 2000 characters, and the API returns 100
    items per page by default; batches respect both.

    Args:
        cve_ids: CVEs to query, in order.

    Yields:
        Lists of CVEs, preserving the order.
    """
    batch: list[str] = []
    size = 0
    for cve in cve_ids:
        extra = len(cve) + (1 if batch else 0)
        if batch and (size + extra > MAX_CVE_CHARS or len(batch) >= MAX_PER_REQUEST):
            yield batch
            batch, size, extra = [], 0, len(cve)
        batch.append(cve)
        size += extra
    if batch:
        yield batch


class EpssPrediction:
    """EPSS scores from FIRST, cache first.

    Args:
        transport: HTTP transport.
        fetcher: Cache and fallback policy.
        ttl: How long a CVE's score stays valid; FIRST publishes new scores daily.
    """

    name = NAME

    def __init__(
        self, transport: Transport, fetcher: CachedFetcher, ttl: timedelta = timedelta(hours=24)
    ) -> None:
        self._transport = transport
        self._fetcher = fetcher
        self._ttl = ttl

    @staticmethod
    def _key(cve: str) -> str:
        """Cache key of one CVE."""
        return f"epss:cve:{cve}"

    def _request(self, batch: list[str]) -> dict[str, list[Any]]:
        """Query one batch; raise `NetworkError` on an unexpected response."""
        url = f"{EPSS_URL}?cve={','.join(batch)}&limit={len(batch)}"
        payload = self._transport.get_json(url)
        if not isinstance(payload, dict) or payload.get("status-code", 200) != 200:
            raise NetworkError(f"unexpected EPSS response from {url}")
        return parse_epss(payload)

    def _fetch_batch(self, batch: list[str]) -> dict[str, Fetched]:
        """One request for the batch; each CVE is cached on its own (None = no score)."""
        entries = {cve: self._fetcher.lookup(self._key(cve), self._ttl)[0] for cve in batch}
        error = "offline mode"
        if not self._fetcher.offline:
            try:
                found = self._request(batch)
            except NetworkError as exc:
                error = str(exc)
            else:
                return {
                    cve: Fetched(
                        found.get(cve),
                        SourceState.OK,
                        self._fetcher.store(self._key(cve), found.get(cve)),
                    )
                    for cve in batch
                }
        return {cve: self._fetcher.fallback(entries[cve], error) for cve in batch}

    def predict(
        self, cve_ids: Collection[str]
    ) -> tuple[SourceStatus, dict[str, EpssScore], frozenset[str]]:
        """Fetch EPSS scores for the given CVEs.

        Args:
            cve_ids: CVEs of the relevant findings.

        Returns:
            The status (never degraded: EPSS is optional), the scores found, and
            the CVEs checked. A checked CVE without a score has none at FIRST.
        """
        fetched: dict[str, Fetched] = {}
        pending: list[str] = []
        for cve in sorted(cve_ids):
            entry, fresh = self._fetcher.lookup(self._key(cve), self._ttl)
            if entry is not None and fresh:
                fetched[cve] = Fetched(entry.value, SourceState.CACHED, entry.stored_at)
            else:
                pending.append(cve)
        for batch in chunks(pending):
            fetched.update(self._fetch_batch(batch))

        scores: dict[str, EpssScore] = {}
        checked = frozenset(cve for cve, f in fetched.items() if f.ok)
        for cve in checked:
            value = fetched[cve].value
            if value:
                scores[cve] = EpssScore(cve, float(value[0]), float(value[1]), str(value[2]))
        return self._status(fetched, scores), scores, checked

    @staticmethod
    def _status(fetched: dict[str, Fetched], scores: dict[str, EpssScore]) -> SourceStatus:
        """Combine per-CVE fetches into one status with counts and model dates."""
        state = combine_states(f.state for f in fetched.values())
        checked = sum(f.ok for f in fetched.values())
        noun = "CVE" if checked == 1 else "CVEs"
        detail = f"{checked} {noun} checked, {len(scores)} with a score"
        dates = sorted({s.date for s in scores.values() if s.date})
        if dates:
            detail += f"; model date {', '.join(dates[-2:])}"
        errors = sorted({f.error for f in fetched.values() if f.error})
        if errors:
            detail += "; failures: " + "; ".join(errors[:2])
        retrieved: datetime | None = oldest(f.stored_at for f in fetched.values())
        return SourceStatus(NAME, state, detail, EPSS_URL, retrieved, required=False)
