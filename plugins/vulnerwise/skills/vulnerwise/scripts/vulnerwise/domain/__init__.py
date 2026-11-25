"""Domínio: entidades e regras puras, sem I/O."""

from vulnerwise.domain.aliases import merge
from vulnerwise.domain.cvss import Severity, base_score_v3, severity_from_score
from vulnerwise.domain.evaluation import evaluate
from vulnerwise.domain.finding import Finding
from vulnerwise.domain.package import Package, PinKind, Version
from vulnerwise.domain.risk import RiskLevel, RiskScore, assess, overall_risk
from vulnerwise.domain.status import KevStatus, Status, Usage
from vulnerwise.domain.vulnerability import AffectedRange, CvssScore, SourceRef, Vulnerability

__all__ = [
    "AffectedRange",
    "CvssScore",
    "Finding",
    "KevStatus",
    "Package",
    "PinKind",
    "RiskLevel",
    "RiskScore",
    "Severity",
    "SourceRef",
    "Status",
    "Usage",
    "Version",
    "Vulnerability",
    "assess",
    "base_score_v3",
    "evaluate",
    "merge",
    "overall_risk",
    "severity_from_score",
]
