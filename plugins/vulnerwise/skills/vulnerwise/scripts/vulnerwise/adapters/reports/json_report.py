"""Full JSON report (includes grouped findings and those the Markdown does not detail)."""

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
    return value.isoformat() if value else None


def _package(p: Package) -> dict[str, Any]:
    return {
        "name": p.name,
        "spec": p.version.spec,
        "pin": p.version.pin.name.lower(),
        "version": p.version.exact,
        "direct": p.direct,
        "group": p.group,
        "evidence": p.evidence,
    }


def _cvss(c: CvssScore) -> dict[str, Any]:
    return {"version": c.version, "vector": c.vector, "score": c.score, "source": c.source}


def _finding(f: Finding) -> dict[str, Any]:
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
            {"source": m.source, "kind": m.kind, "packages": m.packages} for m in report.manifests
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
        "limitations": list(LIMITATIONS),
    }


class JsonReportWriter:
    format = "json"

    def render(self, report: AuditReport) -> str:
        return json.dumps(to_dict(report), ensure_ascii=False, indent=2) + "\n"
