"""Agregado do resultado de uma auditoria e estado de cada fonte consultada."""

from __future__ import annotations

import enum
from dataclasses import dataclass
from datetime import datetime

from packaging.version import InvalidVersion
from packaging.version import Version as PkgVersion

from vulnerwise.domain.code_issue import CodeIssue
from vulnerwise.domain.finding import Finding
from vulnerwise.domain.package import Package, PinKind
from vulnerwise.domain.risk import RiskLevel, overall_risk
from vulnerwise.domain.status import KevStatus


class SourceState(enum.Enum):
    OK = "consultada"
    CACHED = "cache válido"
    STALE = "cache expirado (sem rede)"
    PARTIAL = "parcial"
    UNAVAILABLE = "indisponível"
    SKIPPED = "não executada"


_DEGRADED = {SourceState.STALE, SourceState.PARTIAL, SourceState.UNAVAILABLE}


@dataclass(frozen=True)
class SourceStatus:
    name: str
    state: SourceState
    detail: str = ""
    url: str = ""
    retrieved_at: datetime | None = None
    required: bool = True

    @property
    def degraded(self) -> bool:
        return self.required and self.state in _DEGRADED


@dataclass(frozen=True)
class ManifestInfo:
    source: str
    kind: str
    packages: int


@dataclass(frozen=True)
class UnresolvedPackage:
    """Dependência sem versão determinada que tem advisories publicados.

    Os achados são todos indeterminados; ficam agrupados para não inundar o relatório.
    """

    package: Package
    findings: tuple[Finding, ...]

    @property
    def reason(self) -> str:
        if self.package.version.pin is PinKind.FLOATING:
            return f"faixa '{self.package.version.spec}' admite versões afetadas"
        return "versão não identificada"

    @property
    def max_cvss(self) -> float | None:
        scores = [
            f.risk.cvss.score
            for f in self.findings
            if f.risk.cvss is not None and f.risk.cvss.score is not None
        ]
        return max(scores) if scores else None

    @property
    def kev_count(self) -> int:
        return sum(f.kev is KevStatus.LISTED for f in self.findings)

    @property
    def suggested_floor(self) -> str | None:
        """Maior versão corrigida entre os achados; None se algum não tiver correção."""
        fixes: list[PkgVersion] = []
        for f in self.findings:
            if f.fixed_version is None:
                return None
            try:
                fixes.append(PkgVersion(f.fixed_version))
            except InvalidVersion:
                return None
        return str(max(fixes)) if fixes else None


@dataclass(frozen=True)
class AuditReport:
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

    @property
    def degraded(self) -> bool:
        return any(s.degraded for s in self.sources)

    @property
    def overall(self) -> RiskLevel:
        scores = [f.risk for f in self.findings]
        scores += [f.risk for u in self.unresolved for f in u.findings]
        return overall_risk(scores, incomplete=self.degraded or bool(self.unresolved))
