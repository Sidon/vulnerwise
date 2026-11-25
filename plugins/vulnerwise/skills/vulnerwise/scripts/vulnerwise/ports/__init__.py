"""Portas: contratos entre a aplicação e o mundo externo."""

from vulnerwise.ports.manifest_reader import ManifestKind, ManifestReader, ManifestResult
from vulnerwise.ports.report_writer import ReportWriter
from vulnerwise.ports.vulnerability_source import (
    CodeAnalyzer,
    ExploitCatalog,
    Query,
    SeverityProvider,
    SourceResult,
    UsageScanner,
    VulnerabilitySource,
)

__all__ = [
    "CodeAnalyzer",
    "ExploitCatalog",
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
