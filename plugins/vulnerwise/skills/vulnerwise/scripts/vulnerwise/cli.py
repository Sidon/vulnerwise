"""Command-line interface: ``python -m vulnerwise audit <path> [options]``.

This is the only composition root: it builds the concrete adapters (HTTP, cache,
sources, readers, writers) from the options and hands them to the use case.

Exit codes:

* 0: no confirmed vulnerability, and the analysis is complete;
* 1: at least one affected dependency;
* 2: usage error (path not found, no manifest, unreadable ``--freeze-file``);
* 3: nothing confirmed, but the analysis is incomplete (indeterminate versions or
  a degraded source). In CI this means "not proven clean", not success.
"""

from __future__ import annotations

import argparse
import os
import sys
from collections.abc import Callable, Sequence
from pathlib import Path

from vulnerwise import __version__
from vulnerwise.adapters.ecosystems import ALL_RULES
from vulnerwise.adapters.infra.bandit import BanditAnalyzer
from vulnerwise.adapters.infra.cache import CachedFetcher, JsonFileCache, default_cache_dir
from vulnerwise.adapters.infra.go_usage import GoImportScanner
from vulnerwise.adapters.infra.http import OfflineTransport, Transport, UrllibTransport
from vulnerwise.adapters.infra.js_usage import JsImportScanner
from vulnerwise.adapters.infra.usage import ImportScanner
from vulnerwise.adapters.manifests import default_readers, discover, read_pip_freeze
from vulnerwise.adapters.manifests.cyclonedx import CycloneDxReader
from vulnerwise.adapters.manifests.osv_scanner import OFFLINE, TURNED_OFF, OsvScannerReader
from vulnerwise.adapters.reports.json_report import JsonReportWriter
from vulnerwise.adapters.reports.markdown_en import MarkdownEnglishReportWriter
from vulnerwise.adapters.reports.markdown_pt import MarkdownPortugueseReportWriter
from vulnerwise.adapters.sources.epss import EpssPrediction
from vulnerwise.adapters.sources.kev import KevCatalog
from vulnerwise.adapters.sources.nvd import NvdSeverity
from vulnerwise.adapters.sources.osv import OsvSource
from vulnerwise.adapters.sources.pip_audit import PipAuditSource
from vulnerwise.application import AuditProject
from vulnerwise.domain.report import AuditReport
from vulnerwise.domain.risk import RiskLevel
from vulnerwise.domain.status import Status
from vulnerwise.ports import ManifestResult, ReportWriter, VulnerabilitySource

EXIT_OK, EXIT_AFFECTED, EXIT_ERROR, EXIT_INCOMPLETE = 0, 1, 2, 3

AuditFactory = Callable[[argparse.Namespace], AuditProject]


def build_audit(args: argparse.Namespace) -> AuditProject:
    """Build the use case with real adapters, as the options say.

    OSV.dev and CISA KEV are always used. pip-audit, NVD, EPSS and the import scan
    are on unless disabled (``--no-*``); Bandit only with ``--bandit``. With
    ``--offline`` the transport refuses every request and only the cache is used.

    Args:
        args: Parsed ``audit`` options.

    Returns:
        The configured use case.
    """
    cache = JsonFileCache(Path(args.cache_dir) if args.cache_dir else default_cache_dir())
    fetcher = CachedFetcher(cache, offline=args.offline)
    transport: Transport = OfflineTransport() if args.offline else UrllibTransport()
    sources: list[VulnerabilitySource] = [OsvSource(transport, fetcher)]
    if not args.no_pip_audit:
        sources.append(PipAuditSource(offline=args.offline))
    severity = None
    if not args.no_nvd:
        severity = NvdSeverity(transport, fetcher, api_key=os.environ.get("NVD_API_KEY"))
    root = Path(args.path).resolve()
    # The code an SBOM was built from may not be next to it: an import scan there
    # would report "import not found" with no evidence behind it.
    sbom = root.is_file() and CycloneDxReader().can_read(root)
    return AuditProject(
        sources,
        rules=ALL_RULES,
        kev=KevCatalog(transport, fetcher),
        epss=None if args.no_epss else EpssPrediction(transport, fetcher),
        severity=severity,
        usage=[]
        if args.no_usage or sbom
        else [ImportScanner(root), JsImportScanner(root), GoImportScanner(root)],
        code=BanditAnalyzer(root) if args.bandit else None,
    )


def exit_code(report: AuditReport) -> int:
    """Map a report to the process exit code (see the module docstring).

    Args:
        report: The audit result.

    Returns:
        1 when anything is affected; 0 only for a complete analysis with nothing
        confirmed (no dependency left not analysed); otherwise 3.
    """
    if any(f.status is Status.AFFECTED for f in report.findings):
        return EXIT_AFFECTED
    if report.overall is RiskLevel.NONE and not report.not_analysed:
        return EXIT_OK
    return EXIT_INCOMPLETE


def osv_scanner_reader(args: argparse.Namespace) -> OsvScannerReader:
    """The osv-scanner reader the options allow.

    It is not run with ``--no-osv-scanner``, nor with ``--offline``, since it
    queries osv.dev itself. It is never installed: see `OsvScannerReader`.
    """
    if args.no_osv_scanner:
        return OsvScannerReader(disabled=TURNED_OFF)
    return OsvScannerReader(disabled=OFFLINE if args.offline else None)


def _read_manifests(
    root: Path, osv_scanner: OsvScannerReader
) -> tuple[list[ManifestResult], list[str]]:
    """Discover and read the manifests; unreadable files become warnings."""
    base = root if root.is_dir() else root.parent
    results: list[ManifestResult] = []
    warnings: list[str] = []
    for path, reader in discover(root, default_readers(osv_scanner)):
        try:
            results.append(reader.read(path, base))
        except (OSError, UnicodeError) as exc:
            warnings.append(f"{path}: could not read ({exc})")
    return results, warnings


def _read_freeze(spec: str) -> ManifestResult:
    """Read ``pip freeze`` output from a file, or from stdin when `spec` is ``-``."""
    if spec == "-":
        return read_pip_freeze(sys.stdin.read(), "pip freeze (stdin)")
    path = Path(spec)
    return read_pip_freeze(path.read_text(encoding="utf-8"), f"pip freeze ({path.name})")


def _parser() -> argparse.ArgumentParser:
    """Build the argument parser (``audit`` subcommand and its options)."""
    parser = argparse.ArgumentParser(
        prog="vulnerwise",
        description=(
            "Audit known vulnerabilities in Python, npm, Cargo and Go project dependencies, "
            "or in a CycloneDX SBOM. More lock files (yarn, pnpm, bun, pdm) are read when "
            "osv-scanner 2 is installed."
        ),
    )
    parser.add_argument("--version", action="version", version=f"vulnerwise {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    audit = sub.add_parser("audit", help="audit a project or dependency file")
    audit.add_argument("path", nargs="?", default=".", help="project or manifest (default: .)")
    audit.add_argument("--format", choices=("md", "json"), default="md")
    audit.add_argument("--lang", choices=("en", "pt-BR"), default="en", help="Markdown language")
    audit.add_argument("-o", "--output", help="write the report to the given file")
    audit.add_argument(
        "--freeze-file",
        metavar="FILE",
        help="`pip freeze` output ('-' reads stdin)",
    )
    audit.add_argument(
        "--offline",
        action="store_true",
        help="do not access the network; use cache only",
    )
    audit.add_argument("--no-nvd", action="store_true", help="do not query NVD")
    audit.add_argument("--no-epss", action="store_true", help="do not query FIRST EPSS")
    audit.add_argument(
        "--no-pip-audit", action="store_true", help="do not run pip-audit (PyPI only)"
    )
    audit.add_argument(
        "--no-usage",
        action="store_true",
        help="do not search the code for imports (Python; JavaScript, TypeScript and Go, "
        "heuristic)",
    )
    audit.add_argument(
        "--no-osv-scanner",
        action="store_true",
        help="do not use an installed osv-scanner to read yarn, pnpm, bun, pdm and other "
        "lock files (it is optional and never installed by vulnerwise)",
    )
    audit.add_argument(
        "--bandit", action="store_true", help="run Bandit on the Python code if installed"
    )
    audit.add_argument("--cache-dir", help="cache directory (default: ~/.cache/vulnerwise)")
    return parser


def main(argv: Sequence[str] | None = None, audit_factory: AuditFactory = build_audit) -> int:
    """Run the CLI.

    The report goes to stdout, or to ``-o FILE``; errors go to stderr.

    Args:
        argv: Arguments without the program name; None reads ``sys.argv``.
        audit_factory: Builds the use case from the options. Tests pass a factory
            with fake or recorded sources.

    Returns:
        The exit code (0, 1, 2 or 3).
    """
    args = _parser().parse_args(argv)
    root = Path(args.path).resolve()
    if not root.exists():
        print(f"vulnerwise: path not found: {args.path}", file=sys.stderr)
        return EXIT_ERROR

    osv_scanner = osv_scanner_reader(args)
    manifests, warnings = _read_manifests(root, osv_scanner)
    if args.freeze_file:
        try:
            manifests.append(_read_freeze(args.freeze_file))
        except OSError as exc:
            print(f"vulnerwise: could not read {args.freeze_file}: {exc}", file=sys.stderr)
            return EXIT_ERROR
    if not manifests:
        print(
            "vulnerwise: no manifest found (Python: requirements*.txt, pyproject.toml, "
            "poetry.lock, uv.lock, Pipfile.lock, setup.cfg, setup.py; npm: "
            "package-lock.json, package.json; Cargo: Cargo.lock, Cargo.toml; Go: go.mod; "
            "with osv-scanner installed: yarn.lock, pnpm-lock.yaml, bun.lock, pdm.lock, "
            "pylock.toml and others). Pass a CycloneDX SBOM (bom.json, *.cdx.json) as the "
            "path, or pip freeze output with --freeze-file.",
            file=sys.stderr,
        )
        return EXIT_ERROR

    status = osv_scanner.status()
    report = audit_factory(args).run(root.name, manifests, warnings, (status,) if status else ())
    if args.format == "json":
        writer: ReportWriter = JsonReportWriter()
    elif args.lang == "pt-BR":
        writer = MarkdownPortugueseReportWriter()
    else:
        writer = MarkdownEnglishReportWriter()
    text = writer.render(report)
    if args.output:
        Path(args.output).write_text(text, encoding="utf-8")
        print(f"report written to {args.output}", file=sys.stderr)
    else:
        sys.stdout.write(text)
    return exit_code(report)
