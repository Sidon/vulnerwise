"""CISA Known Exploited Vulnerabilities: indica exploração ativa conhecida.

Ausência no catálogo NÃO significa que a vulnerabilidade não é explorada.
"""

from __future__ import annotations

from collections.abc import Collection
from datetime import timedelta
from typing import Any

from vulnerwise.adapters.infra.cache import CachedFetcher
from vulnerwise.adapters.infra.http import Transport
from vulnerwise.domain.report import SourceStatus

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
NAME = "CISA KEV"


class KevCatalog:
    name = NAME

    def __init__(
        self, transport: Transport, fetcher: CachedFetcher, ttl: timedelta = timedelta(hours=24)
    ) -> None:
        self._transport = transport
        self._fetcher = fetcher
        self._ttl = ttl

    def _load(self) -> dict[str, Any]:
        feed = self._transport.get_json(KEV_URL)
        return {
            "catalogVersion": feed.get("catalogVersion", ""),
            "dateReleased": feed.get("dateReleased", ""),
            "cves": sorted({str(v["cveID"]) for v in feed.get("vulnerabilities", [])}),
        }

    def lookup(self, cve_ids: Collection[str]) -> tuple[SourceStatus, frozenset[str]]:
        fetched = self._fetcher.fetch("kev:catalog", self._ttl, self._load)
        if not fetched.ok:
            return SourceStatus(NAME, fetched.state, fetched.error, KEV_URL), frozenset()
        data = fetched.value
        listed = frozenset(data["cves"]) & frozenset(cve_ids)
        detail = f"catálogo {data['catalogVersion']} ({len(data['cves'])} CVEs)"
        if fetched.error:
            detail += f"; {fetched.error}"
        status = SourceStatus(NAME, fetched.state, detail, KEV_URL, fetched.stored_at)
        return status, listed
