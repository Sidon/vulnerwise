"""Ports: the contracts between the application and the outside world.

Each port is a `typing.Protocol`. Adapters implement them structurally, without
inheriting, and `vulnerwise.cli` wires them together. Tests replace them with fakes.
"""

from vulnerwise.ports.ecosystem_rules import EcosystemRules
from vulnerwise.ports.manifest_reader import ManifestKind, ManifestReader, ManifestResult
from vulnerwise.ports.report_writer import ReportWriter
from vulnerwise.ports.vulnerability_source import (
    CodeAnalyzer,
    ExploitCatalog,
    ExploitPrediction,
    Query,
    SeverityProvider,
    SourceResult,
    UsageScanner,
    VulnerabilitySource,
)

__all__ = [
    "CodeAnalyzer",
    "EcosystemRules",
    "ExploitCatalog",
    "ExploitPrediction",
    "ManifestKind",
    "ManifestReader",
    "ManifestResult",
    "Query",
    "ReportWriter",
    "SeverityProvider",
    "SourceResult",
    "UsageScanner",
    "VulnerabilitySource",
]
