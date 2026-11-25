"""Finding: a vulnerability evaluated against one project dependency."""

from __future__ import annotations

from dataclasses import dataclass

from vulnerwise.domain.package import Package
from vulnerwise.domain.risk import RiskScore, assess
from vulnerwise.domain.status import KevStatus, Status, Usage
from vulnerwise.domain.vulnerability import EpssScore, Vulnerability


@dataclass(frozen=True)
class Finding:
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
