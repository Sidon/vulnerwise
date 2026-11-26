"""Risk rules: how a finding's risk level is derived from published evidence.

The published CVSS score and this analysis's risk level are kept separate. The
level starts from the CVSS severity band and is raised to Critical by a CISA KEV
listing. Nothing else moves it: probable usage and EPSS are context and ordering
only, and an indeterminate status stays Indeterminate whatever its CVSS.
"""

from __future__ import annotations

import enum
from collections.abc import Iterable, Sequence
from dataclasses import dataclass

from vulnerwise.domain.cvss import Severity, severity_from_score
from vulnerwise.domain.status import KevStatus, Status, Usage
from vulnerwise.domain.vulnerability import CvssScore


class RiskLevel(enum.Enum):
    """Risk level of a finding or of the whole project.

    Declaration order is priority order, exposed by `rank` for sorting.
    `NONE` ("None confirmed") is only reached by a complete analysis; an incomplete
    one ends at `INDETERMINATE`.
    """

    CRITICAL = "Critical"
    HIGH = "High"
    MEDIUM = "Medium"
    LOW = "Low"
    INDETERMINATE = "Indeterminate"
    NONE = "None confirmed"

    @property
    def rank(self) -> int:
        """Sort position: 0 for CRITICAL, increasing towards NONE."""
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
    """A risk level with the evidence behind it.

    Attributes:
        level: The derived risk level.
        cvss: The CVSS score that set the level (the highest published), if any.
        reasons: Plain-English reasons, shown in the report's details.
    """

    level: RiskLevel
    cvss: CvssScore | None
    reasons: tuple[str, ...]


def best_cvss(scores: Sequence[CvssScore]) -> CvssScore | None:
    """Pick the highest published CVSS score, a conservative stance.

    Args:
        scores: Scores from every source; entries without a numeric score are skipped.

    Returns:
        The highest score (ties broken by the newer CVSS version), or None when no
        source gives a numeric score.
    """
    scored = [s for s in scores if s.score is not None]
    if not scored:
        return None
    return max(scored, key=lambda s: (s.score or 0.0, s.version))


def severity_divergence(scores: Sequence[CvssScore]) -> bool:
    """Tell whether the sources put the vulnerability in different severity bands.

    The report marks such findings with a dagger, since the highest score was used.

    Args:
        scores: Scores from every source.

    Returns:
        True when at least two numeric scores fall into different CVSS bands.
    """
    severities = {severity_from_score(s.score) for s in scores if s.score is not None}
    return len(severities) > 1


def assess(status: Status, cvss: Sequence[CvssScore], kev: KevStatus, usage: Usage) -> RiskScore:
    """Derive the risk level of one finding.

    Rules, in order:

    1. Not affected: level NONE.
    2. Indeterminate: level INDETERMINATE, with the best CVSS kept for context.
    3. Affected: the band of the highest CVSS score; INDETERMINATE if no score.
    4. A KEV listing raises an affected finding to CRITICAL.
    5. Usage only adds a reason; it never changes the level.

    Args:
        status: The evaluation status.
        cvss: Every CVSS score published for the vulnerability.
        kev: KEV presence of its CVEs.
        usage: Whether the package is imported by the project.

    Returns:
        The level, the CVSS score that set it, and the reasons.
    """
    if status is Status.NOT_AFFECTED:
        return RiskScore(RiskLevel.NONE, None, ("version outside the affected range",))
    if status is Status.INDETERMINATE:
        return RiskScore(
            RiskLevel.INDETERMINATE, best_cvss(cvss), ("the version could not be confirmed",)
        )

    reasons: list[str] = []
    best = best_cvss(cvss)
    if best is not None and best.score is not None:
        level = _FROM_SEVERITY[severity_from_score(best.score)]
        reasons.append(f"CVSS {best.version} {best.score:.1f} ({best.source})")
    else:
        level = RiskLevel.INDETERMINATE
        reasons.append("no CVSS score in the sources consulted")

    if severity_divergence(cvss):
        reasons.append("sources disagree on severity; the highest was used")

    if kev is KevStatus.LISTED:
        level = RiskLevel.CRITICAL
        reasons.append("listed in CISA KEV: known active exploitation")
    elif kev is KevStatus.UNKNOWN:
        reasons.append("KEV not queried: active exploitation indeterminate")

    if usage is Usage.PROBABLE:
        reasons.append("probable usage in code (import found)")

    return RiskScore(level, best, tuple(reasons))


def overall_risk(scores: Iterable[RiskScore], incomplete: bool) -> RiskLevel:
    """Derive the overall project risk from its findings.

    The most severe confirmed level wins. With no confirmed finding, the result is
    `NONE` only when the analysis is complete; otherwise `INDETERMINATE`, never a
    claim of safety.

    Args:
        scores: Risk of every finding, including indeterminate ones.
        incomplete: True when a required source failed or a dependency has no
            determined version.

    Returns:
        The project's overall risk level.
    """
    levels = [s.level for s in scores]
    confirmed = [lv for lv in levels if lv not in (RiskLevel.INDETERMINATE, RiskLevel.NONE)]
    if confirmed:
        return min(confirmed, key=lambda lv: lv.rank)
    if incomplete or RiskLevel.INDETERMINATE in levels:
        return RiskLevel.INDETERMINATE
    return RiskLevel.NONE
