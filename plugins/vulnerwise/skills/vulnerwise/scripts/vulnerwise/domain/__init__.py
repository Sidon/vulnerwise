"""Domain layer: entities and pure rules of the audit, with no I/O.

Nothing here touches the network, the file system or the clock. Every rule that
decides what the report may claim lives in this package and is covered by tests:
version classification (`package`), affected/not affected/indeterminate
(`evaluation`), alias merging (`aliases`), CVSS (`cvss`) and risk (`risk`).
"""

from vulnerwise.domain.aliases import merge
from vulnerwise.domain.cvss import Severity, base_score_v3, severity_from_score
from vulnerwise.domain.ecosystem import Ecosystem
from vulnerwise.domain.evaluation import evaluate
from vulnerwise.domain.finding import Finding
from vulnerwise.domain.package import Package, PinKind, Version
from vulnerwise.domain.risk import RiskLevel, RiskScore, assess, overall_risk
from vulnerwise.domain.status import KevStatus, Status, Usage
from vulnerwise.domain.vulnerability import (
    AffectedRange,
    CvssScore,
    EpssScore,
    SourceRef,
    Vulnerability,
)

__all__ = [
    "AffectedRange",
    "CvssScore",
    "Ecosystem",
    "EpssScore",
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
