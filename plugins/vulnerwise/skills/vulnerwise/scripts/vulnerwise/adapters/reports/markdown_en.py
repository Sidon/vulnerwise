"""English Markdown report, the default.

Written for a person or an agent reading it in full. Every claim carries its
evidence: the manifest line, the source and its query date. Missing evidence is
said plainly ("not listed", "no score", "indeterminate") and never turned into a
claim of safety. Long lists are truncated here; the JSON report has everything.
"""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from datetime import datetime

from vulnerwise import __version__
from vulnerwise.adapters.reports import remediation
from vulnerwise.adapters.reports._columns import (
    HEURISTIC_USAGE,
    USAGE_SCANNED,
    ecosystem_column,
    split_not_analysed,
)
from vulnerwise.adapters.sources import nvd
from vulnerwise.domain.code_issue import IssueLevel
from vulnerwise.domain.ecosystem import Ecosystem
from vulnerwise.domain.finding import Finding
from vulnerwise.domain.package import PinKind
from vulnerwise.domain.report import AuditReport, SourceState
from vulnerwise.domain.risk import RiskLevel, severity_divergence
from vulnerwise.domain.status import KevStatus, Status, Usage

MAX_WARNINGS = 20
MAX_DETAILS = 30
MAX_CODE_ISSUES = 50

LIMITATIONS = (
    "No result is not proof that vulnerabilities are absent: the conclusion is limited "
    "to the sources consulted, at the stated dates, and to the versions identified.",
    "A CVE absent from CISA KEV is not proven unexploited; it is only absent from the catalog.",
    "EPSS is a prediction, not evidence: a low score is a low predicted probability of "
    "exploitation, not proof that the flaw is not exploited. It never changes the risk level.",
    '"Probable usage" means the package is imported, not that the vulnerable function is '
    "called or that the flaw is exploitable.",
    "Floating and unknown versions are indeterminate. Pin versions or use a lock file.",
    "Suggested fixed versions are not checked against all advisories. "
    "Re-run the audit after upgrading.",
)


def _n(count: int, singular: str, plural: str) -> str:
    """Count with the singular or plural noun, e.g. ``1 package``."""
    return f"{count} {singular if count == 1 else plural}"


def _cell(text: object) -> str:
    """Make text safe for a table cell: escape pipes, flatten newlines."""
    return str(text).replace("|", "\\|").replace("\n", " ").strip()


def _date(value: datetime | None) -> str:
    """Format a query date in UTC; an em dash when unknown."""
    return value.strftime("%Y-%m-%d %H:%M UTC") if value else "—"


def _table(header: Sequence[str], rows: Iterable[Sequence[object]]) -> list[str]:
    """Render a Markdown table as lines."""
    lines = ["| " + " | ".join(header) + " |", "|" + "---|" * len(header)]
    lines += ["| " + " | ".join(_cell(value) for value in row) + " |" for row in rows]
    return lines


def _short_list(items: Sequence[str], limit: int = 5) -> str:
    """Join the first `limit` items and say how many more there are."""
    shown = ", ".join(items[:limit])
    return shown + (f" and {len(items) - limit} more" if len(items) > limit else "")


def _not_analysed(items: Sequence[str]) -> str:
    """Summary cell for lock files not read and dependencies not audited, named."""
    files, deps = split_not_analysed(items)
    parts = []
    if files:
        noun = "lock file" if len(files) == 1 else "lock files"
        parts.append(f"{len(files)} {noun} not read, so not checked: {_short_list(files, 10)}")
    if deps:
        noun = "dependency" if len(deps) == 1 else "dependencies"
        parts.append(
            f"{len(deps)} {noun} outside the supported ecosystems (PyPI, npm, crates.io, Go), "
            f"so not checked for vulnerabilities: {_short_list(deps, 10)}"
        )
    return ". ".join(parts)


def _cvss(finding: Finding) -> str:
    """CVSS cell: score, version and source; a dagger when sources disagree."""
    best = finding.risk.cvss
    if best is None or best.score is None:
        return "no score"
    mark = " †" if severity_divergence(finding.vulnerability.cvss) else ""
    return f"{best.score:.1f} (v{best.version}, {best.source}){mark}"


def _kev(finding: Finding) -> str:
    """KEV cell: "Yes", "not listed" (never "not exploited") or "?" when not queried."""
    if finding.kev is KevStatus.LISTED:
        return "**Yes**"
    if finding.kev is KevStatus.NOT_LISTED:
        return "not listed"
    return "?"


def _epss(finding: Finding) -> str:
    """EPSS cell: ``score (pNN)``, "no score", "no CVE" or "?" when not queried."""
    if finding.epss is not None:
        return f"{finding.epss.score:.3f} (p{int(finding.epss.percentile * 100)})"
    if not finding.vulnerability.cve_ids:
        return "no CVE"  # EPSS scores CVEs only
    return "no score" if finding.epss_checked else "?"


def _usage(finding: Finding) -> str:
    """Usage cell, with the first import locations; a heuristic scan says so."""
    ecosystem = finding.package.ecosystem
    heuristic = ecosystem in HEURISTIC_USAGE
    if finding.usage is Usage.PROBABLE:
        evidence = ", ".join(finding.usage_evidence[:2])
        return f"probable{', heuristic' if heuristic else ''} ({evidence})"
    if finding.usage is Usage.NOT_FOUND:
        text = "import not found" if finding.package.direct else "not directly imported"
        return f"{text} (heuristic)" if heuristic else text
    if ecosystem is Ecosystem.PYPI:
        return "—"
    if ecosystem in USAGE_SCANNED:
        return "not checked"
    return f"not checked (no import scan for {ecosystem.value})"


def _ids(finding: Finding) -> str:
    """Displayed ID followed by its aliases."""
    aliases = sorted(finding.vulnerability.aliases)
    return finding.vulnerability.id + (f" ({', '.join(aliases)})" if aliases else "")


class MarkdownEnglishReportWriter:
    """Renders the report as English Markdown (``--lang en``, the default)."""

    format = "md"

    def render(self, report: AuditReport) -> str:
        """Render the full report.

        Sections, in order: degraded notice (when a required source failed), risk
        summary, pinned findings with details, unresolved dependencies,
        remediation, Bandit findings, consulted sources, limitations.

        Args:
            report: The audit result.

        Returns:
            The Markdown text, ending with a newline.
        """
        out = [f"# Dependency audit: {report.project}", ""]
        out.append(f"Generated by vulnerwise {__version__} at {_date(report.generated_at)}.")
        if report.degraded:
            failed = ", ".join(
                f"{source.name} ({source.state.value})"
                for source in report.sources
                if source.degraded
            )
            out += [
                "",
                f"> **Degraded mode**: {failed}. The conclusion is limited and "
                "must not be interpreted as absence of vulnerabilities.",
            ]
        out.append("")
        out += [*self._summary(report), *self._findings(report)]
        out += [*self._unresolved(report), *self._remediation(report)]
        out += [*self._code(report), *self._sources(report), *self._limitations(report)]
        return "\n".join(out).rstrip() + "\n"

    def _summary(self, report: AuditReport) -> list[str]:
        """Risk summary table."""
        packages = report.packages
        direct = sum(package.direct for package in packages)
        by_pin = {
            kind: sum(package.version.pin is kind for package in packages) for kind in PinKind
        }
        affected = [finding for finding in report.findings if finding.status is Status.AFFECTED]
        indeterminate = [
            finding for finding in report.findings if finding.status is Status.INDETERMINATE
        ]
        risk_text = (
            "No confirmed vulnerability"
            if report.overall is RiskLevel.NONE
            else report.overall.value
        )
        if report.overall is RiskLevel.NONE and not packages and report.not_analysed:
            risk_text = "Nothing analysed"  # only dependencies it could not check
        rows = [
            ("Overall risk", f"**{risk_text}**"),
            (
                "Dependencies analyzed",
                f"{len(packages)} ({_n(direct, 'direct', 'direct')}; "
                f"{_n(len(packages) - direct, 'transitive', 'transitive')}; "
                f"{_n(by_pin[PinKind.PINNED], 'pinned', 'pinned')}, "
                f"{_n(by_pin[PinKind.FLOATING], 'floating', 'floating')}, "
                f"{_n(by_pin[PinKind.UNKNOWN], 'unknown', 'unknown')})",
            ),
            (
                "Confirmed vulnerabilities",
                (
                    f"{len(affected)} in "
                    + _n(len({finding.package.name for finding in affected}), "package", "packages")
                    if affected
                    else "none confirmed"
                ),
            ),
            (
                "Indeterminate",
                f"{len(indeterminate)} in pinned versions; "
                + _n(len(report.unresolved), "dependency", "dependencies")
                + " with no determined version",
            ),
        ]
        relevant = [finding for finding in report.findings if finding.status is Status.AFFECTED]
        if any(finding.kev is KevStatus.LISTED for finding in relevant):
            count = sum(finding.kev is KevStatus.LISTED for finding in relevant)
            rows.append(("Known active exploitation", f"**Yes**: {count} in CISA KEV"))
        elif any(finding.kev is KevStatus.UNKNOWN for finding in relevant):
            rows.append(("Known active exploitation", "Indeterminate (KEV not queried)"))
        elif relevant:
            rows.append(("Known active exploitation", "Not found in CISA KEV"))
        else:
            rows.append(("Known active exploitation", "—"))
        rows.append(("Outside affected range", str(report.not_affected)))
        probable = {finding.package.name for finding in affected if finding.usage is Usage.PROBABLE}
        if probable:
            rows.append(("Probable code usage", ", ".join(sorted(probable))))
        if report.code_issues:
            counts = ", ".join(
                f"{level.value.lower()}: {count}"
                for level in IssueLevel
                if (count := sum(issue.severity is level for issue in report.code_issues))
            )
            rows.append(
                (
                    "Unsafe code patterns",
                    f"{len(report.code_issues)} (severity: {counts})",
                )
            )
        if report.not_analysed:
            rows.append(("Not analysed", _not_analysed(report.not_analysed)))
        rows.append(
            (
                "Manifests",
                "; ".join(
                    f"{manifest.source} ({manifest.kind}, {manifest.packages})"
                    for manifest in report.manifests
                ),
            )
        )
        return ["## Risk summary", "", *_table(("Field", "Result"), rows), ""]

    def _findings(self, report: AuditReport) -> list[str]:
        """Findings table for pinned versions, then details for the first `MAX_DETAILS`."""
        out = ["## Vulnerabilities in pinned versions", ""]
        if not report.findings:
            return [*out, "No findings in pinned versions.", ""]
        header = (
            "#",
            "Risk",
            "Package",
            "Version",
            "IDs",
            "CVSS",
            "KEV",
            "EPSS",
            "Fixed in",
            "Status",
            "Usage",
            "Evidence",
        )
        rows = [
            (
                number,
                finding.risk.level.value,
                finding.package.name + ("" if finding.package.direct else " (transitive)"),
                finding.package.version.exact,
                _ids(finding),
                _cvss(finding),
                _kev(finding),
                _epss(finding),
                finding.fixed_version or "no published fix",
                finding.status.value,
                _usage(finding),
                finding.package.evidence,
            )
            for number, finding in enumerate(report.findings, start=1)
        ]
        ecos = [finding.package.ecosystem for finding in report.findings]
        out += _table(*ecosystem_column(header, rows, ecos, report, 3, "Ecosystem"))
        if any(severity_divergence(finding.vulnerability.cvss) for finding in report.findings):
            out += ["", "† Sources disagree on severity; the highest score was used."]
        if any(finding.epss is not None for finding in report.findings):
            out += [
                "",
                "EPSS: FIRST's predicted probability of exploitation in the next 30 days "
                "(pNN = percentile). A low value is not evidence that the flaw is not exploited.",
            ]
        out += ["", "### Details", ""]
        for number, finding in enumerate(report.findings[:MAX_DETAILS], start=1):
            vulnerability = finding.vulnerability
            refs = [source.url for source in vulnerability.sources if source.url] + list(
                vulnerability.references[:2]
            )
            consulted = ", ".join(
                dict.fromkeys(
                    f"{source.name} at {_date(source.retrieved_at)}"
                    + (" (cache)" if source.from_cache else "")
                    for source in vulnerability.sources
                )
            )
            out.append(
                f"{number}. **{vulnerability.id}** in {finding.package.name} "
                f"{finding.package.version.exact}: "
                f"{_cell(vulnerability.summary) or 'no summary from source'}"
            )
            out.append(
                f"   - Evaluation: {finding.reason}. Risk: {'; '.join(finding.risk.reasons)}."
            )
            if finding.epss is not None:
                epss = finding.epss
                out.append(
                    f"   - EPSS: {epss.score:.3f}, percentile {int(epss.percentile * 100)} "
                    f"({epss.cve}, model date {epss.date}); a prediction, not evidence."
                )
            if consulted:
                out.append(f"   - Consulted: {consulted}.")
            if refs:
                out.append("   - Sources: " + " · ".join(dict.fromkeys(refs)))
        if len(report.findings) > MAX_DETAILS:
            out.append(
                f"\n… {len(report.findings) - MAX_DETAILS} findings omitted; use --format json."
            )
        return [*out, ""]

    def _unresolved(self, report: AuditReport) -> list[str]:
        """Dependencies with no determined version, one row each."""
        if not report.unresolved:
            return []
        out = [
            "## Dependencies with no determined version",
            "",
            "Result **indeterminate**: the declared range or missing version may include "
            "affected versions. Pin the version, generate a lock file, or provide `pip freeze`.",
            "",
        ]
        header = (
            "Package",
            "Declaration",
            "Status",
            "Advisories",
            "Max CVSS",
            "In KEV",
            "Suggested floor",
            "Evidence",
        )
        rows = [
            (
                item.package.name,
                item.package.version.spec or "no version",
                item.reason,
                len(item.findings),
                f"{item.max_cvss:.1f}" if item.max_cvss is not None else "no score",
                item.kev_count,
                f">={item.suggested_floor}" if item.suggested_floor else "—",
                item.package.evidence,
            )
            for item in report.unresolved
        ]
        ecos = [u.package.ecosystem for u in report.unresolved]
        return [*out, *_table(*ecosystem_column(header, rows, ecos, report, 1, "Ecosystem")), ""]

    def _remediation(self, report: AuditReport) -> list[str]:
        """Upgrade table and commands per package manager."""
        upgrades = remediation.upgrades(report)
        commands = remediation.commands(report)
        if not upgrades and not commands:
            return []
        out = ["## How to remediate", ""]
        if upgrades:
            rows = [
                (
                    item.package,
                    item.current,
                    f">={item.target}" if item.target else "no published fix",
                    _short_list(item.ids),
                )
                for item in upgrades
            ]
            out += [
                *_table(
                    *ecosystem_column(
                        ("Package", "Current", "Upgrade to", "Fixes"),
                        rows,
                        [u.ecosystem for u in upgrades],
                        report,
                        1,
                        "Ecosystem",
                    )
                ),
                "",
            ]
        no_fix = [item for item in upgrades if item.without_fix]
        for item in no_fix:
            out.append(
                f"- {item.package}: no fixed version is published for "
                f"{', '.join(item.without_fix)}; monitor the advisory and consider "
                "mitigation or replacement."
            )
        if no_fix:
            out.append("")
        if remediation.sbom_targets(report):
            out += [
                "Components read from an SBOM have no upgrade commands: the SBOM does not "
                "say which package manager built them. Raise them to the target version "
                "in the project that produced the SBOM.",
                "",
            ]
        detected = remediation.detected_tools(report)
        for tool in remediation.TOOLS:
            if tool in commands:
                mark = " (detected in project)" if tool in detected else ""
                out += [f"**{tool}**{mark}:", "", "```bash", *commands[tool], "```", ""]
        out.append("After upgrading, re-run the audit to confirm the result.")
        return [*out, ""]

    def _code(self, report: AuditReport) -> list[str]:
        """Bandit findings; low severity only counted."""
        if not report.code_issues:
            return []
        shown = [issue for issue in report.code_issues if issue.severity is not IssueLevel.LOW]
        low = len(report.code_issues) - len(shown)
        out = [
            "## Unsafe code patterns (Bandit)",
            "",
            "Static analysis is independent of dependencies and does not change the risk above.",
            "",
        ]
        if shown:
            rows = [
                (
                    issue.severity.value,
                    issue.confidence.value,
                    f"{issue.rule} {issue.title}",
                    issue.text,
                    f"CWE-{issue.cwe}" if issue.cwe else "—",
                    issue.evidence,
                )
                for issue in shown[:MAX_CODE_ISSUES]
            ]
            out += _table(
                ("Severity", "Confidence", "Rule", "Description", "CWE", "Evidence"),
                rows,
            )
        if low:
            out += ["", f"More {_n(low, 'low-severity finding', 'low-severity findings')}."]
        return [*out, ""]

    def _sources(self, report: AuditReport) -> list[str]:
        """Consulted sources with state and original query date, plus the NVD notice."""
        rows = [
            (
                source.name,
                source.state.value,
                _date(source.retrieved_at),
                source.detail or "—",
                source.url or "—",
            )
            for source in report.sources
        ]
        out = ["## Consulted sources", ""]
        if not rows:
            return [*out, "No sources consulted (no dependencies found).", ""]
        out += _table(("Source", "Status", "Query date", "Detail", "URL"), rows)
        if any(source.state is SourceState.STALE for source in report.sources):
            out += ["", "Expired-cache sources retain the original query date."]
        if any(source.name == nvd.NAME for source in report.sources):
            out += ["", nvd.ATTRIBUTION]
        return [*out, ""]

    def _limitations(self, report: AuditReport) -> list[str]:
        """Fixed limitations and manifest-reading warnings."""
        out = ["## Limitations and warnings", ""]
        out += [f"- {text}" for text in LIMITATIONS]
        warnings = list(report.warnings)
        if warnings:
            out += ["", "Manifest-reading warnings:", ""]
            out += [f"- {_cell(warning)}" for warning in warnings[:MAX_WARNINGS]]
            if len(warnings) > MAX_WARNINGS:
                out.append(f"- … {len(warnings) - MAX_WARNINGS} more warnings.")
        return [*out, ""]
