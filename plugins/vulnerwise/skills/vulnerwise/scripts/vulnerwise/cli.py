"""CLI: `python -m vulnerwise audit <caminho> --format md|json`.

É a raiz de composição: monta os adaptadores e chama o caso de uso.

Códigos de saída:
  0  nenhuma vulnerabilidade confirmada e análise completa
  1  há dependência afetada
  2  erro de uso ou execução (caminho inexistente, nenhum manifesto)
  3  sem achado confirmado, mas resultado incompleto (indeterminado ou modo degradado)
"""

from __future__ import annotations

import argparse
import os
import sys
from collections.abc import Callable, Sequence
from pathlib import Path

from vulnerwise import __version__
from vulnerwise.adapters.infra.bandit import BanditAnalyzer
from vulnerwise.adapters.infra.cache import CachedFetcher, JsonFileCache, default_cache_dir
from vulnerwise.adapters.infra.http import OfflineTransport, Transport, UrllibTransport
from vulnerwise.adapters.infra.usage import ImportScanner
from vulnerwise.adapters.manifests import default_readers, discover, read_pip_freeze
from vulnerwise.adapters.reports.json_report import JsonReportWriter
from vulnerwise.adapters.reports.markdown_pt import MarkdownReportWriter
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
    return AuditProject(
        sources,
        kev=KevCatalog(transport, fetcher),
        severity=severity,
        usage=None if args.no_usage else ImportScanner(root),
        code=BanditAnalyzer(root) if args.bandit else None,
    )


def exit_code(report: AuditReport) -> int:
    if any(f.status is Status.AFFECTED for f in report.findings):
        return EXIT_AFFECTED
    if report.overall is RiskLevel.NONE:
        return EXIT_OK
    return EXIT_INCOMPLETE


def _read_manifests(root: Path) -> tuple[list[ManifestResult], list[str]]:
    base = root if root.is_dir() else root.parent
    results: list[ManifestResult] = []
    warnings: list[str] = []
    for path, reader in discover(root, default_readers()):
        try:
            results.append(reader.read(path, base))
        except (OSError, UnicodeError) as exc:
            warnings.append(f"{path}: não foi possível ler ({exc})")
    return results, warnings


def _read_freeze(spec: str) -> ManifestResult:
    if spec == "-":
        return read_pip_freeze(sys.stdin.read(), "pip freeze (stdin)")
    path = Path(spec)
    return read_pip_freeze(path.read_text(encoding="utf-8"), f"pip freeze ({path.name})")


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="vulnerwise",
        description="Audita vulnerabilidades conhecidas nas dependências de um projeto Python.",
    )
    parser.add_argument("--version", action="version", version=f"vulnerwise {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    audit = sub.add_parser("audit", help="audita um projeto ou um arquivo de dependências")
    audit.add_argument("path", nargs="?", default=".", help="diretório ou manifesto (padrão: .)")
    audit.add_argument("--format", choices=("md", "json"), default="md")
    audit.add_argument("-o", "--output", help="grava o relatório no arquivo indicado")
    audit.add_argument(
        "--freeze-file", metavar="ARQ", help="saída de `pip freeze` ('-' lê da entrada padrão)"
    )
    audit.add_argument("--offline", action="store_true", help="não acessa a rede; usa só o cache")
    audit.add_argument("--no-nvd", action="store_true", help="não consulta o NVD")
    audit.add_argument("--no-pip-audit", action="store_true", help="não executa o pip-audit")
    audit.add_argument(
        "--no-usage", action="store_true", help="não procura imports dos pacotes afetados"
    )
    audit.add_argument(
        "--bandit", action="store_true", help="roda o Bandit no código (se instalado)"
    )
    audit.add_argument("--cache-dir", help="diretório do cache (padrão: ~/.cache/vulnerwise)")
    return parser


def main(argv: Sequence[str] | None = None, audit_factory: AuditFactory = build_audit) -> int:
    args = _parser().parse_args(argv)
    root = Path(args.path).resolve()
    if not root.exists():
        print(f"vulnerwise: caminho não encontrado: {args.path}", file=sys.stderr)
        return EXIT_ERROR

    manifests, warnings = _read_manifests(root)
    if args.freeze_file:
        try:
            manifests.append(_read_freeze(args.freeze_file))
        except OSError as exc:
            print(f"vulnerwise: não foi possível ler {args.freeze_file}: {exc}", file=sys.stderr)
            return EXIT_ERROR
    if not manifests:
        print(
            "vulnerwise: nenhum manifesto encontrado (requirements*.txt, pyproject.toml, "
            "poetry.lock, uv.lock, Pipfile.lock, setup.cfg, setup.py). "
            "Informe a saída de `pip freeze` com --freeze-file.",
            file=sys.stderr,
        )
        return EXIT_ERROR

    report = audit_factory(args).run(root.name, manifests, warnings)
    writer: ReportWriter = JsonReportWriter() if args.format == "json" else MarkdownReportWriter()
    text = writer.render(report)
    if args.output:
        Path(args.output).write_text(text, encoding="utf-8")
        print(f"relatório gravado em {args.output}", file=sys.stderr)
    else:
        sys.stdout.write(text)
    return exit_code(report)
