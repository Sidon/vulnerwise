"""Achado: uma vulnerabilidade avaliada contra uma dependência do projeto."""

from __future__ import annotations

from dataclasses import dataclass

from vulnerwise.domain.package import Package
from vulnerwise.domain.risk import RiskScore, assess
from vulnerwise.domain.status import KevStatus, Status, Usage
from vulnerwise.domain.vulnerability import Vulnerability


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

    @property
    def risk(self) -> RiskScore:
        return assess(self.status, self.vulnerability.cvss, self.kev, self.usage)

    def sort_key(self) -> tuple[int, int, float, int, str, str]:
        """Prioridade: nível de risco, KEV, nota CVSS, uso provável, nome, ID.

        No mesmo nível, exploração ativa conhecida (KEV) vem antes de CVSS maior.
        """
        risk = self.risk
        score = risk.cvss.score if risk.cvss and risk.cvss.score is not None else -1.0
        return (
            risk.level.rank,
            0 if self.kev is KevStatus.LISTED else 1,
            -score,
            0 if self.usage is Usage.PROBABLE else 1,
            self.package.name,
            self.vulnerability.id,
        )
