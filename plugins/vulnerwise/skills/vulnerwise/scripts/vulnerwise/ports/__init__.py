"""Ports: contracts between the application and the outside world."""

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
