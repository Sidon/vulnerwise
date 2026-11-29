"""The "audit project" use case: from manifests to an `AuditReport`.

Steps, in order:

1. resolve the manifests into effective dependencies;
2. query every advisory source and merge the records by alias;
3. evaluate each dependency against each advisory of its package;
4. enrich the relevant findings: NVD for missing CVSS, CISA KEV, FIRST EPSS,
   probable usage;
5. split pinned findings from those of floating or unknown versions;
6. optionally run the code analyser (Bandit).

Every source's status is collected along the way, so the report can cite it and
decide whether the result is degraded. A source that raises is recorded as
UNAVAILABLE instead of stopping the audit.
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Callable, Sequence
from dataclasses import replace
from datetime import UTC, datetime

from vulnerwise.application.resolve import resolve
from vulnerwise.domain.aliases import merge
from vulnerwise.domain.code_issue import CodeIssue
from vulnerwise.domain.ecosystem import Ecosystem
from vulnerwise.domain.evaluation import evaluate
from vulnerwise.domain.finding import Finding
from vulnerwise.domain.package import Package, PinKind
from vulnerwise.domain.report import (
    AuditReport,
    ManifestInfo,
    SourceState,
    SourceStatus,
    UnresolvedPackage,
    suggest_floor,
)
from vulnerwise.domain.status import KevStatus, Status, Usage
from vulnerwise.domain.vulnerability import Vulnerability
from vulnerwise.ports.ecosystem_rules import EcosystemRules
from vulnerwise.ports.manifest_reader import ManifestResult
from vulnerwise.ports.vulnerability_source import (
    CodeAnalyzer,
    ExploitCatalog,
    ExploitPrediction,
    Query,
    SeverityProvider,
    UsageScanner,
    VulnerabilitySource,
)

_USABLE = {SourceState.OK, SourceState.CACHED, SourceState.STALE, SourceState.PARTIAL}


def _now() -> datetime:
    """Current time in UTC (replaced by a fixed clock in tests)."""
    return datetime.now(UTC)


class AuditProject:
    """Runs an audit with the sources and enrichers it is given.

    Every collaborator is a port, so tests pass fakes and the CLI passes real
    adapters. Optional ones may be None to skip that step.

    Args:
        sources: Advisory sources, queried in order (OSV.dev, then pip-audit).
        rules: Version rules, one per supported ecosystem. A package whose
            ecosystem has none is reported as indeterminate.
        kev: Exploitation catalog (CISA KEV). Without it, KEV stays "not queried".
        epss: Exploitation prediction (FIRST EPSS).
        severity: CVSS provider for findings without a score (NVD).
        usage: Import scanners for probable usage, one per ecosystem (a single one
            is accepted too).
        code: Static analyser of the project code (Bandit).
        clock: Source of the report time.
    """

    def __init__(
        self,
        sources: Sequence[VulnerabilitySource],
        *,
        rules: Sequence[EcosystemRules],
        kev: ExploitCatalog | None = None,
        epss: ExploitPrediction | None = None,
        severity: SeverityProvider | None = None,
        usage: UsageScanner | Sequence[UsageScanner] | None = None,
        code: CodeAnalyzer | None = None,
        clock: Callable[[], datetime] = _now,
    ) -> None:
        self._sources = sources
        self._rules = {r.ecosystem: r for r in rules}
        self._kev = kev
        self._epss = epss
        self._severity = severity
        if usage is None:
            self._usage: list[UsageScanner] = []
        elif isinstance(usage, Sequence):
            self._usage = list(usage)
        else:
            self._usage = [usage]
        self._code = code
        self._clock = clock

    def run(
        self,
        project: str,
        manifests: Sequence[ManifestResult],
        warnings: Sequence[str] = (),
        reader_statuses: Sequence[SourceStatus] = (),
    ) -> AuditReport:
        """Audit a project.

        Args:
            project: Name shown in the report title.
            manifests: Manifests read from the project (and ``pip freeze``, if any).
            warnings: Warnings raised before this step, e.g. unreadable files.
            reader_statuses: States of tools that read the manifests (osv-scanner),
                listed first among the consulted sources.

        Returns:
            The report: sorted findings, grouped unresolved dependencies, source
            states, warnings and code issues.
        """
        all_warnings = list(warnings)
        for m in manifests:
            all_warnings.extend(m.warnings)
        packages, resolve_warnings = resolve(manifests)
        all_warnings.extend(resolve_warnings)

        statuses: list[SourceStatus] = list(reader_statuses)
        vulns = self._query_sources(packages, statuses)
        findings = self._evaluate(packages, vulns)
        findings = self._enrich_severity(findings, statuses)
        findings = self._enrich_kev(findings, statuses)
        findings = self._enrich_epss(findings, statuses)
        findings = self._enrich_usage(findings, statuses)

        main, unresolved, not_affected = self._split(findings)
        code_issues: list[CodeIssue] = []
        if self._code is not None:
            code_status, code_issues = self._code.analyze()
            statuses.append(code_status)
        return AuditReport(
            project=project,
            generated_at=self._clock(),
            manifests=tuple(
                ManifestInfo(
                    m.source, m.kind.value, len(m.packages), m.ecosystem and m.ecosystem.value
                )
                for m in manifests
            ),
            packages=tuple(packages),
            findings=tuple(sorted(main, key=Finding.sort_key)),
            unresolved=tuple(unresolved),
            sources=tuple(statuses),
            warnings=tuple(dict.fromkeys(all_warnings)),
            not_affected=not_affected,
            code_issues=tuple(sorted(code_issues, key=CodeIssue.sort_key)),
            not_analysed=tuple(n for m in manifests for n in m.not_analysed),
        )

    # -- query -----------------------------------------------------------------

    def _query_sources(
        self, packages: Sequence[Package], statuses: list[SourceStatus]
    ) -> dict[tuple[Ecosystem, str], list[Vulnerability]]:
        """Query every source and merge the records by alias, grouped by package.

        Packages are keyed by ``(ecosystem, name)``: the same name in two ecosystems
        is two different packages.

        Pinned packages are queried at their version; others for every advisory.
        """
        queries = sorted(
            {
                Query(
                    p.name,
                    p.version.exact if p.version.pin is PinKind.PINNED else None,
                    p.ecosystem,
                )
                for p in packages
            }
        )
        found: list[Vulnerability] = []
        for source in self._sources:
            if not queries:
                break
            try:
                result = source.query(queries)
            except Exception as exc:  # a broken source does not bring down the audit
                statuses.append(SourceStatus(source.name, SourceState.UNAVAILABLE, str(exc)))
                continue
            statuses.append(result.status)
            found.extend(result.vulnerabilities)

        by_pkg: dict[tuple[Ecosystem, str], list[Vulnerability]] = defaultdict(list)
        for v in merge(found):
            by_pkg[(v.ecosystem, v.package)].append(v)
        return by_pkg

    def _evaluate(
        self, packages: Sequence[Package], vulns: dict[tuple[Ecosystem, str], list[Vulnerability]]
    ) -> list[Finding]:
        """Evaluate every package against every advisory of its name and ecosystem."""
        out: list[Finding] = []
        for p in packages:
            scheme = self._rules.get(p.ecosystem)
            for v in vulns.get((p.ecosystem, p.name), []):
                if scheme is None:
                    reason = f"no version rules for the {p.ecosystem.value} ecosystem"
                    out.append(Finding(p, v, Status.INDETERMINATE, reason))
                else:
                    out.append(evaluate(p, v, scheme))
        return out

    # -- enrichment ------------------------------------------------------------

    def _enrich_severity(
        self, findings: list[Finding], statuses: list[SourceStatus]
    ) -> list[Finding]:
        """Fetch CVSS from NVD only for relevant findings that have no score yet."""
        if self._severity is None:
            return findings
        missing = {
            cve
            for f in findings
            if f.status is not Status.NOT_AFFECTED
            and f.package.version.pin is PinKind.PINNED
            and not any(c.score is not None for c in f.vulnerability.cvss)
            for cve in f.vulnerability.cve_ids
        }
        if not missing:
            return findings
        status, scores = self._severity.scores(missing)
        statuses.append(status)
        out: list[Finding] = []
        for f in findings:
            extra = [s for cve in f.vulnerability.cve_ids for s in scores.get(cve, [])]
            if extra:
                cvss = tuple(dict.fromkeys((*f.vulnerability.cvss, *extra)))
                f = replace(f, vulnerability=replace(f.vulnerability, cvss=cvss))
            out.append(f)
        return out

    def _enrich_kev(self, findings: list[Finding], statuses: list[SourceStatus]) -> list[Finding]:
        """Mark KEV presence; if KEV is unusable, findings keep "not queried"."""
        if self._kev is None:
            return findings
        cves = {
            c
            for f in findings
            if f.status is not Status.NOT_AFFECTED
            for c in f.vulnerability.cve_ids
        }
        status, listed = self._kev.lookup(cves)
        statuses.append(status)
        if status.state not in _USABLE:
            return findings
        return [
            replace(
                f,
                kev=KevStatus.LISTED
                if listed.intersection(f.vulnerability.cve_ids)
                else KevStatus.NOT_LISTED,
            )
            for f in findings
        ]

    def _enrich_epss(self, findings: list[Finding], statuses: list[SourceStatus]) -> list[Finding]:
        """Attach the highest EPSS among each finding's CVEs. The risk level is unchanged."""
        if self._epss is None:
            return findings
        cves = {
            c
            for f in findings
            if f.status is not Status.NOT_AFFECTED
            for c in f.vulnerability.cve_ids
        }
        if not cves:
            return findings
        status, scores, checked = self._epss.predict(cves)
        statuses.append(status)
        out: list[Finding] = []
        for f in findings:
            ids = f.vulnerability.cve_ids
            found = [scores[c] for c in ids if c in scores]
            if found or (ids and all(c in checked for c in ids)):
                best = max(found, key=lambda e: (e.percentile, e.score)) if found else None
                f = replace(f, epss=best, epss_checked=True)
            out.append(f)
        return out

    def _enrich_usage(self, findings: list[Finding], statuses: list[SourceStatus]) -> list[Finding]:
        """Attach probable usage to findings of packages a scan could check.

        Each scanner looks only for packages of its own ecosystem (Python imports
        for PyPI, JavaScript imports for npm); a scanner with no package to look
        for is not run. Packages no scanner checked keep "unknown", which the
        reports show as "not checked".
        """
        for scanner in self._usage:
            ecosystem = getattr(scanner, "ecosystem", Ecosystem.PYPI)
            names = {
                f.package.name
                for f in findings
                if f.status is not Status.NOT_AFFECTED and f.package.ecosystem is ecosystem
            }
            if not names:
                continue
            status, evidence = scanner.scan(names)
            statuses.append(status)
            out: list[Finding] = []
            for f in findings:
                if f.package.ecosystem is ecosystem and f.package.name in evidence:
                    ev = evidence[f.package.name]
                    usage = Usage.PROBABLE if ev else Usage.NOT_FOUND
                    f = replace(f, usage=usage, usage_evidence=tuple(ev))
                out.append(f)
            findings = out
        return findings

    # -- grouping --------------------------------------------------------------

    def _split(self, findings: list[Finding]) -> tuple[list[Finding], list[UnresolvedPackage], int]:
        """Separate pinned findings from those of floating or unknown versions.

        Returns:
            The pinned findings (affected or indeterminate) for the main table; the
            other findings grouped per dependency, sorted by highest CVSS, then KEV
            count, then name; and the count of not-affected evaluations.
        """
        main: list[Finding] = []
        grouped: dict[Package, list[Finding]] = defaultdict(list)
        not_affected = 0
        for f in findings:
            if f.status is Status.NOT_AFFECTED:
                not_affected += 1
            elif f.package.version.pin is PinKind.PINNED:
                main.append(f)
            else:
                grouped[f.package].append(f)
        unresolved: list[UnresolvedPackage] = []
        for pkg, fs in grouped.items():
            ordered = tuple(sorted(fs, key=Finding.sort_key))
            scheme = self._rules.get(pkg.ecosystem)
            floor = suggest_floor(ordered, scheme) if scheme is not None else None
            unresolved.append(UnresolvedPackage(pkg, ordered, floor))
        unresolved.sort(key=lambda u: (-(u.max_cvss or -1.0), -u.kev_count, u.package.name))
        return main, unresolved, not_affected
