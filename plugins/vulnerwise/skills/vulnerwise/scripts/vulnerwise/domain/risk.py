"""Regras de risco. A nota CVSS publicada fica separada da classificação desta análise."""

from __future__ import annotations

import enum
from collections.abc import Iterable, Sequence
from dataclasses import dataclass

from vulnerwise.domain.cvss import Severity, severity_from_score
from vulnerwise.domain.status import KevStatus, Status, Usage
from vulnerwise.domain.vulnerability import CvssScore


class RiskLevel(enum.Enum):
    """Classificação consolidada. A ordem de declaração é a ordem de prioridade."""

    CRITICAL = "Crítico"
    HIGH = "Alto"
    MEDIUM = "Médio"
    LOW = "Baixo"
    INDETERMINATE = "Indeterminado"
    NONE = "Nenhum confirmado"

    @property
    def rank(self) -> int:
        return list(RiskLevel).index(self)


_FROM_SEVERITY = {
    Severity.CRITICAL: RiskLevel.CRITICAL,
    Severity.HIGH: RiskLevel.HIGH,
    Severity.MEDIUM: RiskLevel.MEDIUM,
    Severity.LOW: RiskLevel.LOW,
    Severity.NONE: RiskLevel.LOW,
}


@dataclass(frozen=True)
class RiskScore:
    level: RiskLevel
    cvss: CvssScore | None
    reasons: tuple[str, ...]


def best_cvss(scores: Sequence[CvssScore]) -> CvssScore | None:
    """CVSS de maior nota entre os publicados (postura conservadora)."""
    scored = [s for s in scores if s.score is not None]
    if not scored:
        return None
    return max(scored, key=lambda s: (s.score or 0.0, s.version))


def severity_divergence(scores: Sequence[CvssScore]) -> bool:
    """True quando as fontes atribuem severidades qualitativas diferentes."""
    severities = {severity_from_score(s.score) for s in scores if s.score is not None}
    return len(severities) > 1


def assess(status: Status, cvss: Sequence[CvssScore], kev: KevStatus, usage: Usage) -> RiskScore:
    if status is Status.NOT_AFFECTED:
        return RiskScore(RiskLevel.NONE, None, ("versão fora do intervalo afetado",))
    if status is Status.INDETERMINATE:
        return RiskScore(
            RiskLevel.INDETERMINATE, best_cvss(cvss), ("não foi possível confirmar a versão",)
        )

    reasons: list[str] = []
    best = best_cvss(cvss)
    if best is not None and best.score is not None:
        level = _FROM_SEVERITY[severity_from_score(best.score)]
        reasons.append(f"CVSS {best.version} {best.score:.1f} ({best.source})")
    else:
        level = RiskLevel.INDETERMINATE
        reasons.append("sem nota CVSS nas fontes consultadas")

    if severity_divergence(cvss):
        reasons.append("fontes divergem na severidade; adotada a maior")

    if kev is KevStatus.LISTED:
        level = RiskLevel.CRITICAL
        reasons.append("presente na CISA KEV: exploração ativa conhecida")
    elif kev is KevStatus.UNKNOWN:
        reasons.append("KEV não consultada: exploração ativa indeterminada")

    if usage is Usage.PROBABLE:
        reasons.append("uso provável no código (import encontrado)")

    return RiskScore(level, best, tuple(reasons))


def overall_risk(scores: Iterable[RiskScore], incomplete: bool) -> RiskLevel:
    """Risco geral do projeto.

    `incomplete` indica fonte indisponível ou dependência sem versão determinada:
    nesse caso a ausência de achados confirmados vira Indeterminado, nunca "seguro".
    """
    levels = [s.level for s in scores]
    confirmed = [lv for lv in levels if lv not in (RiskLevel.INDETERMINATE, RiskLevel.NONE)]
    if confirmed:
        return min(confirmed, key=lambda lv: lv.rank)
    if incomplete or RiskLevel.INDETERMINATE in levels:
        return RiskLevel.INDETERMINATE
    return RiskLevel.NONE
