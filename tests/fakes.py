"""Fake adapters, with no network, for testing the application."""

from __future__ import annotations

from collections.abc import Collection, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime

from vulnerwise.domain.ecosystem import Ecosystem
from vulnerwise.domain.report import SourceState, SourceStatus
from vulnerwise.domain.vulnerability import CvssScore, EpssScore, Vulnerability
from vulnerwise.ports.vulnerability_source import Query, SourceResult

NOW = datetime(2026, 11, 24, 12, 0, tzinfo=UTC)


@dataclass
class FakeSource:
    name: str = "FakeOSV"
    vulns: list[Vulnerability] = field(default_factory=list)
    state: SourceState = SourceState.OK
    error: Exception | None = None
    calls: list[list[Query]] = field(default_factory=list)

    def query(self, queries: Sequence[Query]) -> SourceResult:
        self.calls.append(list(queries))
        if self.error:
            raise self.error
        names = {q.name for q in queries}
        return SourceResult(
            SourceStatus(self.name, self.state, retrieved_at=NOW),
            [v for v in self.vulns if v.package in names],
        )


@dataclass
class FakeKev:
    listed: frozenset[str] = frozenset()
    state: SourceState = SourceState.OK
    name: str = "FakeKEV"

    def lookup(self, cve_ids: Collection[str]) -> tuple[SourceStatus, frozenset[str]]:
        return SourceStatus(self.name, self.state), self.listed & set(cve_ids)


@dataclass
class FakeSeverity:
    table: dict[str, list[CvssScore]] = field(default_factory=dict)
    name: str = "FakeNVD"
    asked: list[set[str]] = field(default_factory=list)

    def scores(self, cve_ids: Collection[str]) -> tuple[SourceStatus, dict[str, list[CvssScore]]]:
        self.asked.append(set(cve_ids))
        status = SourceStatus(self.name, SourceState.OK, required=False)
        return status, {c: self.table[c] for c in cve_ids if c in self.table}


@dataclass
class FakeUsage:
    evidence: dict[str, list[str]] = field(default_factory=dict)
    name: str = "FakeUsage"
    ecosystem: Ecosystem = Ecosystem.PYPI

    def scan(self, package_names: Collection[str]) -> tuple[SourceStatus, dict[str, list[str]]]:
        status = SourceStatus(self.name, SourceState.OK, required=False)
        return status, {n: self.evidence.get(n, []) for n in package_names}


@dataclass
class FakeEpss:
    """Scores by CVE; `checked` defaults to every CVE asked (no score = none published)."""

    table: dict[str, EpssScore] = field(default_factory=dict)
    state: SourceState = SourceState.OK
    name: str = "FakeEPSS"
    asked: list[set[str]] = field(default_factory=list)

    def predict(
        self, cve_ids: Collection[str]
    ) -> tuple[SourceStatus, dict[str, EpssScore], frozenset[str]]:
        self.asked.append(set(cve_ids))
        status = SourceStatus(self.name, self.state, required=False)
        if self.state is SourceState.UNAVAILABLE:
            return status, {}, frozenset()
        return status, {c: self.table[c] for c in cve_ids if c in self.table}, frozenset(cve_ids)
