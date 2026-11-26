"""Finding: one vulnerability evaluated against one project dependency.

A finding joins the evaluation result (status, reason, fixed version) with the
enrichment added later by the application layer: CISA KEV, FIRST EPSS and probable
usage. Its risk level is derived, never stored, so it always follows the rules in
`vulnerwise.domain.risk`.
"""

from __future__ import annotations

from dataclasses import dataclass

from vulnerwise.domain.package import Package
from vulnerwise.domain.risk import RiskScore, assess
from vulnerwise.domain.status import KevStatus, Status, Usage
from vulnerwise.domain.vulnerability import EpssScore, Vulnerability


@dataclass(frozen=True)
class Finding:
    """A vulnerability evaluated against a dependency, with its enrichment.

    Attributes:
        package: The dependency, with the manifest evidence.
        vulnerability: The merged advisory (all IDs, ranges, CVSS scores, sources).
        status: Affected, not affected or indeterminate.
        reason: Plain-English explanation of the status, shown as is in the report.
        fixed_version: Lowest version outside the affected ranges, or None when no
            fix is published or it cannot be derived.
        kev: Whether a CVE of the finding is in CISA KEV (or KEV was not queried).
        usage: Whether the package is imported by the project code.
        usage_evidence: ``file:line`` locations of the imports found.
        epss: Highest EPSS among the finding's CVEs, by percentile.
        epss_checked: True when EPSS was queried for every CVE of the finding. With
            `epss` None it means FIRST publishes no score; with it False, EPSS was
            not queried or the finding has no CVE.
    """

    package: Package
    vulnerability: Vulnerability
    status: Status
    reason: str
    fixed_version: str | None = None
    kev: KevStatus = KevStatus.UNKNOWN
    usage: Usage = Usage.UNKNOWN
    usage_evidence: tuple[str, ...] = ()
    # Highest EPSS among the finding's CVEs. None with epss_checked=True: no score published.
    epss: EpssScore | None = None
    epss_checked: bool = False

    @property
    def risk(self) -> RiskScore:
        """Risk level and reasons, from status, CVSS, KEV and usage (never EPSS)."""
        return assess(self.status, self.vulnerability.cvss, self.kev, self.usage)

    def sort_key(self) -> tuple[int, int, float, float, int, str, str]:
        """Priority: risk level, KEV, EPSS percentile, CVSS score, probable usage, name, ID.

        Within a level, known active exploitation (KEV) comes first, then the predicted
        exploitation (EPSS), then a higher CVSS. EPSS never changes the risk level.
        """
        risk = self.risk
        score = risk.cvss.score if risk.cvss and risk.cvss.score is not None else -1.0
        return (
            risk.level.rank,
            0 if self.kev is KevStatus.LISTED else 1,
            -self.epss.percentile if self.epss else 1.0,
            -score,
            0 if self.usage is Usage.PROBABLE else 1,
            self.package.name,
            self.vulnerability.id,
        )
