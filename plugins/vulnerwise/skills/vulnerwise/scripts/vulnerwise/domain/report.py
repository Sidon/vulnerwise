"""The audit result: findings, grouped indeterminate dependencies and source states.

`AuditReport` is what every report writer renders. It also decides whether the
result is degraded: a required source (OSV.dev, CISA KEV) that failed or answered
only partly limits the conclusion, while an optional source (NVD, EPSS, pip-audit)
that failed is only listed.
"""

from __future__ import annotations

import enum
from dataclasses import dataclass
from datetime import datetime

from vulnerwise.domain.code_issue import CodeIssue
from vulnerwise.domain.finding import Finding
from vulnerwise.domain.package import Package, PinKind
from vulnerwise.domain.risk import RiskLevel, overall_risk
from vulnerwise.domain.status import KevStatus
from vulnerwise.domain.versioning import VersionKey, VersionScheme


class SourceState(enum.Enum):
    """How a source answered during this run.

    Attributes:
        OK: Queried over the network now.
        CACHED: Served from a cache entry that is still valid.
        STALE: The network failed and an expired cache entry was used.
        PARTIAL: Some queries failed or were skipped (e.g. a rate limit).
        UNAVAILABLE: The network failed and nothing was cached.
        SKIPPED: Nothing to query.
    """

    OK = "queried"
    CACHED = "cached"
    STALE = "stale cache (offline)"
    PARTIAL = "partial"
    UNAVAILABLE = "unavailable"
    SKIPPED = "skipped"


_DEGRADED = {SourceState.STALE, SourceState.PARTIAL, SourceState.UNAVAILABLE}


@dataclass(frozen=True)
class SourceStatus:
    """The state of one source in this run, shown in "Consulted sources".

    Attributes:
        name: Display name, e.g. ``"OSV.dev"``.
        state: How the source answered.
        detail: Plain-English detail (counts, failures, catalog version).
        url: Endpoint or documentation URL.
        retrieved_at: When the data was originally fetched. For cached data this is
            the original query date, not the time of this run.
        required: True for sources the conclusion depends on (OSV.dev, CISA KEV).
    """

    name: str
    state: SourceState
    detail: str = ""
    url: str = ""
    retrieved_at: datetime | None = None
    required: bool = True

    @property
    def degraded(self) -> bool:
        """True when a required source was stale, partial or unavailable."""
        return self.required and self.state in _DEGRADED


@dataclass(frozen=True)
class ManifestInfo:
    """A manifest that was read: path, kind (declared, lock, environment) and package count.

    Attributes:
        source: Path relative to the project root.
        kind: ``"declared"``, ``"lock"``, ``"environment"`` or ``"sbom"``.
        packages: Number of packages read.
        ecosystem: OSV name of the manifest's ecosystem; None for an SBOM, which
            can span several.
    """

    source: str
    kind: str
    packages: int
    ecosystem: str | None = "PyPI"


@dataclass(frozen=True)
class UnresolvedPackage:
    """A dependency with no determined version that has published advisories.

    A floating range can match dozens of advisories. Listing each as its own row
    would bury the pinned findings, so they are grouped per dependency with a
    suggested lower bound.

    Attributes:
        package: The dependency (floating or unknown version).
        findings: Its indeterminate findings, sorted by priority.
        suggested_floor: Lower bound that clears every finding (see
            `suggest_floor`), or None when there is none.
    """

    package: Package
    findings: tuple[Finding, ...]
    suggested_floor: str | None = None

    @property
    def reason(self) -> str:
        """Why the result is indeterminate, in plain English."""
        if self.package.version.pin is PinKind.FLOATING:
            return f"range '{self.package.version.spec}' allows affected versions"
        return "version not identified"

    @property
    def max_cvss(self) -> float | None:
        """Highest CVSS score among the findings, or None if none is scored."""
        scores = [
            f.risk.cvss.score
            for f in self.findings
            if f.risk.cvss is not None and f.risk.cvss.score is not None
        ]
        return max(scores) if scores else None

    @property
    def kev_count(self) -> int:
        """Number of findings with a CVE in CISA KEV."""
        return sum(f.kev is KevStatus.LISTED for f in self.findings)


def suggest_floor(findings: tuple[Finding, ...], scheme: VersionScheme) -> str | None:
    """Lower bound that clears every finding: the highest fixed version.

    Args:
        findings: The indeterminate findings of one dependency.
        scheme: The version grammar of its ecosystem.

    Returns:
        The version, as `scheme` normalises it, or None when any finding has no
        published fix or a fixed version cannot be parsed (no bound is better than
        a wrong one).
    """
    fixes: list[VersionKey] = []
    for f in findings:
        if f.fixed_version is None:
            return None
        fix = scheme.parse(f.fixed_version)
        if fix is None:
            return None
        fixes.append(fix)
    return str(max(fixes)) if fixes else None


@dataclass(frozen=True)
class AuditReport:
    """Everything one audit run found, ready for a report writer.

    Attributes:
        project: Project name (the audited directory).
        generated_at: When the report was produced (UTC).
        manifests: Manifests read.
        packages: Resolved dependencies.
        findings: Findings for pinned versions (affected or indeterminate), sorted.
        unresolved: Floating or unknown dependencies with advisories, grouped.
        sources: State of every source consulted, in query order.
        warnings: Manifest-reading warnings, deduplicated.
        not_affected: Count of evaluations outside the affected ranges.
        code_issues: Unsafe code patterns (only with Bandit), sorted.
        not_analysed: Dependencies that could not be audited (e.g. an SBOM
            component of an unsupported ecosystem), named; an analysis with any
            is not complete.
    """

    project: str
    generated_at: datetime
    manifests: tuple[ManifestInfo, ...]
    packages: tuple[Package, ...]
    findings: tuple[Finding, ...]
    unresolved: tuple[UnresolvedPackage, ...]
    sources: tuple[SourceStatus, ...]
    warnings: tuple[str, ...]
    not_affected: int
    code_issues: tuple[CodeIssue, ...] = ()
    not_analysed: tuple[str, ...] = ()

    @property
    def degraded(self) -> bool:
        """True when any required source failed; the conclusion is then limited."""
        return any(s.degraded for s in self.sources)

    @property
    def overall(self) -> RiskLevel:
        """Overall project risk; INDETERMINATE when degraded or anything is unresolved."""
        scores = [f.risk for f in self.findings]
        scores += [f.risk for u in self.unresolved for f in u.findings]
        return overall_risk(scores, incomplete=self.degraded or bool(self.unresolved))
