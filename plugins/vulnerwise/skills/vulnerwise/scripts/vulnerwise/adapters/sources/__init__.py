"""Vulnerability sources and enrichment: OSV.dev, CISA KEV, NVD, FIRST EPSS, pip-audit.

Each adapter implements a port from `vulnerwise.ports.vulnerability_source`, goes
through `vulnerwise.adapters.infra.cache.CachedFetcher` (cache first, stale cache
when the network fails) and reports a `SourceStatus` instead of raising.
"""
