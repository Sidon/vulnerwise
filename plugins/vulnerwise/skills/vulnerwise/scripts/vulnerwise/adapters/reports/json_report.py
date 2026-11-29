"""JSON report: the complete, machine-readable result.

It carries everything the Markdown summarises or truncates: every finding with its
details, the grouped findings of unresolved dependencies, every source state and
the remediation plan. Machine values are lowercase identifiers taken from enum
names; fields named ``label`` hold English display text and may change wording.
The layout is versioned by `SCHEMA_VERSION`.
"""

from __future__ import annotations

import json
from datetime import datetime
from typing import Any

from vulnerwise import __version__
from vulnerwise.adapters.reports import remediation
from vulnerwise.adapters.reports.markdown_en import LIMITATIONS
from vulnerwise.domain.finding import Finding
from vulnerwise.domain.package import Package
from vulnerwise.domain.report import AuditReport, SourceStatus
from vulnerwise.domain.vulnerability import CvssScore

SCHEMA_VERSION = "1"


def _dt(value: datetime | None) -> str | None:
    """ISO 8601 timestamp, or None."""
    return value.isoformat() if value else None


def _package(p: Package) -> dict[str, Any]:
    """Serialise a dependency."""
    return {
        "name": p.name,
        "ecosystem": p.ecosystem.value,
        "spec": p.version.spec,
        "pin": p.version.pin.name.lower(),
        "version": p.version.exact,
        "direct": p.direct,
        "group": p.group,
        "evidence": p.evidence,
    }


def _cvss(c: CvssScore) -> dict[str, Any]:
    """Serialise a CVSS score."""
    return {"version": c.version, "vector": c.vector, "score": c.score, "source": c.source}


def _finding(f: Finding) -> dict[str, Any]:
    """Serialise a finding with its risk, KEV, EPSS, usage and provenance."""
    v, risk = f.vulnerability, f.risk
    return {
        "package": _package(f.package),
        "id": v.id,
        "aliases": sorted(v.aliases),
        "cves": v.cve_ids,
        "summary": v.summary,
        "status": f.status.name.lower(),
        "reason": f.reason,
        "fixed_version": f.fixed_version,
        "cvss": [_cvss(c) for c in v.cvss],
        "risk": {
            "level": risk.level.name.lower(),
            "label": risk.level.value,
            "reasons": list(risk.reasons),
            "cvss": _cvss(risk.cvss) if risk.cvss else None,
        },
        "kev": f.kev.name.lower(),
        "epss": (
            {
                "cve": f.epss.cve,
                "score": f.epss.score,
                "percentile": f.epss.percentile,
                "date": f.epss.date,
            }
            if f.epss
            else None
        ),
        "epss_checked": f.epss_checked,
        "usage": f.usage.name.lower(),
        "usage_evidence": list(f.usage_evidence),
        "references": list(v.references),
        "sources": [
            {
                "name": s.name,
                "url": s.url,
                "retrieved_at": _dt(s.retrieved_at),
                "from_cache": s.from_cache,
            }
            for s in v.sources
        ],
    }


def _source(s: SourceStatus) -> dict[str, Any]:
    """Serialise a source state, including whether it degrades the report."""
    return {
        "name": s.name,
        "state": s.state.name.lower(),
        "label": s.state.value,
        "detail": s.detail,
        "url": s.url,
        "retrieved_at": _dt(s.retrieved_at),
        "required": s.required,
        "degraded": s.degraded,
    }


def to_dict(report: AuditReport) -> dict[str, Any]:
    """Convert a report into JSON-serialisable data.

    Args:
        report: The audit result.

    Returns:
        The document described in ``reference/report.md``.
    """
    return {
        "schema_version": SCHEMA_VERSION,
        "tool": {"name": "vulnerwise", "version": __version__},
        "project": report.project,
        "generated_at": _dt(report.generated_at),
        "overall_risk": report.overall.name.lower(),
        "overall_risk_label": report.overall.value,
        "degraded": report.degraded,
        "counts": {
            "packages": len(report.packages),
            "findings": len(report.findings),
            "affected": sum(f.status.name == "AFFECTED" for f in report.findings),
            "unresolved_packages": len(report.unresolved),
            "not_affected": report.not_affected,
        },
        "manifests": [
            {"source": m.source, "kind": m.kind, "ecosystem": m.ecosystem, "packages": m.packages}
            for m in report.manifests
        ],
        "packages": [_package(p) for p in report.packages],
        "findings": [_finding(f) for f in report.findings],
        "unresolved": [
            {
                "package": _package(u.package),
                "reason": u.reason,
                "max_cvss": u.max_cvss,
                "kev_count": u.kev_count,
                "suggested_floor": u.suggested_floor,
                "findings": [_finding(f) for f in u.findings],
            }
            for u in report.unresolved
        ],
        "remediation": {
            "upgrades": [
                {
                    "package": u.package,
                    "ecosystem": u.ecosystem.value,
                    "current": u.current,
                    "target": u.target,
                    "direct": u.direct,
                    "fixes": list(u.ids),
                    "without_fix": list(u.without_fix),
                }
                for u in remediation.upgrades(report)
            ],
            "commands": remediation.commands(report),
        },
        "sources": [_source(s) for s in report.sources],
        "code_issues": [
            {
                "file": i.file,
                "line": i.line,
                "rule": i.rule,
                "title": i.title,
                "severity": i.severity.name.lower(),
                "confidence": i.confidence.name.lower(),
                "text": i.text,
                "cwe": i.cwe,
                "url": i.url,
            }
            for i in report.code_issues
        ],
        "warnings": list(report.warnings),
        "not_analysed": list(report.not_analysed),
        "limitations": list(LIMITATIONS),
    }


class JsonReportWriter:
    """Renders the complete report as indented JSON (``--format json``)."""

    format = "json"

    def render(self, report: AuditReport) -> str:
        """Render `to_dict` as UTF-8 JSON, indented, ending with a newline."""
        return json.dumps(to_dict(report), ensure_ascii=False, indent=2) + "\n"
