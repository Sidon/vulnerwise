"""Portuguese (pt-BR) Markdown report, for ``--lang pt-BR``.

Same sections and evidence rules as the English report. Only the fixed labels are
translated (the `_RISK`, `_STATUS`, `_STATE`... maps); evaluation reasons, source
details and warnings come from the domain and stay in English.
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
    "Ausência de resultado não prova ausência de vulnerabilidades: a conclusão se limita "
    "às fontes consultadas, na data indicada, e às versões efetivamente identificadas.",
    "Uma CVE fora da CISA KEV não está demonstrada como não explorada; apenas não consta "
    "no catálogo.",
    "O EPSS é uma previsão, não uma evidência: uma nota baixa indica baixa probabilidade "
    "prevista de exploração, não prova que a falha não é explorada. Ele nunca altera o "
    "nível de risco.",
    '"Uso provável" indica que o pacote é importado no código; não demonstra que a função '
    "vulnerável é chamada nem que a falha é explorável.",
    "Versões flutuantes e desconhecidas geram resultado indeterminado. Fixe versões ou "
    "use um lock file para uma conclusão definitiva.",
    "A versão corrigida sugerida não é verificada contra advisories que não afetam a "
    "versão atual. Reexecute a auditoria após atualizar.",
)


# Domain enum values are English; this writer translates them.
_RISK = {
    RiskLevel.CRITICAL: "Crítico",
    RiskLevel.HIGH: "Alto",
    RiskLevel.MEDIUM: "Médio",
    RiskLevel.LOW: "Baixo",
    RiskLevel.INDETERMINATE: "Indeterminado",
    RiskLevel.NONE: "Nenhum confirmado",
}
_STATUS = {
    Status.AFFECTED: "afetado",
    Status.NOT_AFFECTED: "não afetado",
    Status.INDETERMINATE: "indeterminado",
}
_ISSUE = {
    IssueLevel.HIGH: "Alta",
    IssueLevel.MEDIUM: "Média",
    IssueLevel.LOW: "Baixa",
    IssueLevel.UNDEFINED: "Indefinida",
}
_STATE = {
    SourceState.OK: "consultada",
    SourceState.CACHED: "cache válido",
    SourceState.STALE: "cache expirado (sem rede)",
    SourceState.PARTIAL: "parcial",
    SourceState.UNAVAILABLE: "indisponível",
    SourceState.SKIPPED: "não executada",
}
_KIND = {"declared": "declarado", "environment": "ambiente", "lock": "lock", "sbom": "SBOM"}


def _n(count: int, singular: str, plural: str) -> str:
    """Count with the singular or plural noun, e.g. ``1 package``."""
    return f"{count} {singular if count == 1 else plural}"


def _cell(text: object) -> str:
    """Make text safe for a table cell: escape pipes, flatten newlines."""
    return str(text).replace("|", "\\|").replace("\n", " ").strip()


def _date(dt: datetime | None) -> str:
    """Format a query date in UTC; an em dash when unknown."""
    return dt.strftime("%Y-%m-%d %H:%M UTC") if dt else "—"


def _table(header: Sequence[str], rows: Iterable[Sequence[object]]) -> list[str]:
    """Render a Markdown table as lines."""
    lines = ["| " + " | ".join(header) + " |", "|" + "---|" * len(header)]
    lines += ["| " + " | ".join(_cell(c) for c in row) + " |" for row in rows]
    return lines


def _short_list(items: Sequence[str], limit: int = 5) -> str:
    """Join the first `limit` items and say how many more there are."""
    shown = ", ".join(items[:limit])
    return shown + (f" e mais {len(items) - limit}" if len(items) > limit else "")


def _not_analysed(items: Sequence[str]) -> str:
    """Summary cell for lock files not read and dependencies not audited, named."""
    files, deps = split_not_analysed(items)
    parts = []
    if files:
        noun = "arquivo de lock não lido" if len(files) == 1 else "arquivos de lock não lidos"
        parts.append(f"{len(files)} {noun}, sem verificação: {_short_list(files, 10)}")
    if deps:
        noun = "dependência" if len(deps) == 1 else "dependências"
        parts.append(
            f"{len(deps)} {noun} fora dos ecossistemas suportados (PyPI, npm, crates.io, Go), "
            f"sem verificação de vulnerabilidades: {_short_list(deps, 10)}"
        )
    return ". ".join(parts)


def _cvss(f: Finding) -> str:
    """CVSS cell: score, version and source; a dagger when sources disagree."""
    best = f.risk.cvss
    if best is None or best.score is None:
        return "sem nota"
    mark = " †" if severity_divergence(f.vulnerability.cvss) else ""
    return f"{best.score:.1f} (v{best.version}, {best.source}){mark}"


def _kev(f: Finding) -> str:
    """KEV cell: "Sim", "não consta" (never "não explorada") or "?" when not queried."""
    return {KevStatus.LISTED: "**Sim**", KevStatus.NOT_LISTED: "não consta"}.get(f.kev, "?")


def _epss(f: Finding) -> str:
    """EPSS cell: ``score (pNN)``, "sem nota", "sem CVE" or "?" when not queried."""
    if f.epss is not None:
        return f"{f.epss.score:.3f} (p{int(f.epss.percentile * 100)})"
    if not f.vulnerability.cve_ids:
        return "sem CVE"  # o EPSS só pontua CVEs
    return "sem nota" if f.epss_checked else "?"


def _usage(f: Finding) -> str:
    """Usage cell, with the first import locations; a heuristic scan says so."""
    ecosystem = f.package.ecosystem
    heuristic = ecosystem in HEURISTIC_USAGE
    if f.usage is Usage.PROBABLE:
        mark = ", heurística" if heuristic else ""
        return f"provável{mark} (" + ", ".join(f.usage_evidence[:2]) + ")"
    if f.usage is Usage.NOT_FOUND:
        text = "import não encontrado" if f.package.direct else "não importado diretamente"
        return f"{text} (heurística)" if heuristic else text
    if ecosystem is Ecosystem.PYPI:
        return "—"
    if ecosystem in USAGE_SCANNED:
        return "não verificado"
    return f"não verificado (sem busca de imports para {ecosystem.value})"


def _usage_summary(report: AuditReport) -> str | None:
    """Summary row on probable usage; None when usage was not checked."""
    affected = [f for f in report.findings if f.status is Status.AFFECTED]
    if not affected or all(f.usage is Usage.UNKNOWN for f in affected):
        return None
    probable = {f.package.name for f in affected if f.usage is Usage.PROBABLE}
    total = {f.package.name for f in affected}
    return (
        f"{len(probable)} de {_n(len(total), 'pacote afetado', 'pacotes afetados')} "
        "importados no código" + (f" ({', '.join(sorted(probable))})" if probable else "")
    )


def _ids(f: Finding) -> str:
    """Displayed ID followed by its aliases."""
    others = sorted(f.vulnerability.aliases)
    return f.vulnerability.id + (f" ({', '.join(others)})" if others else "")


def _code_summary(report: AuditReport) -> str:
    """Summary row on Bandit findings, counted by severity."""
    counts = {lv: sum(i.severity is lv for i in report.code_issues) for lv in IssueLevel}
    parts = [f"{_ISSUE[lv].lower()}: {counts[lv]}" for lv in IssueLevel if counts[lv]]
    return f"{len(report.code_issues)} (severidade: {', '.join(parts)})"


def _exploitation(report: AuditReport) -> str:
    """Summary row on known exploitation; KEV absence is "not found", never "not exploited"."""
    relevant = [f for f in report.findings if f.status is Status.AFFECTED]
    if any(f.kev is KevStatus.LISTED for f in relevant):
        n = sum(f.kev is KevStatus.LISTED for f in relevant)
        return f"**Sim**: {n} na CISA KEV"
    if any(f.kev is KevStatus.UNKNOWN for f in relevant):
        return "Indeterminada (KEV não consultada)"
    if relevant:
        return "Não localizada na CISA KEV"
    return "—"


class MarkdownPortugueseReportWriter:
    """Renders the report as Portuguese (pt-BR) Markdown."""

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
        out: list[str] = [f"# Auditoria de dependências: {report.project}", ""]
        out.append(f"Gerado por vulnerwise {__version__} em {_date(report.generated_at)}.")
        if report.degraded:
            failed = ", ".join(
                f"{s.name} ({_STATE[s.state]})" for s in report.sources if s.degraded
            )
            out += [
                "",
                f"> **Modo degradado**: {failed}. A conclusão está limitada e não deve ser "
                "lida como ausência de vulnerabilidades.",
            ]
        out += [""]
        out += self._summary(report)
        out += self._findings(report)
        out += self._unresolved(report)
        out += self._remediation(report)
        out += self._code(report)
        out += self._sources(report)
        out += self._limitations(report)
        return "\n".join(out).rstrip() + "\n"

    # -- sections ----------------------------------------------------------------

    def _summary(self, report: AuditReport) -> list[str]:
        """Risk summary table."""
        pk = report.packages
        direct = sum(p.direct for p in pk)
        by_pin = {k: sum(p.version.pin is k for p in pk) for k in PinKind}
        affected = [f for f in report.findings if f.status is Status.AFFECTED]
        indeterminate = [f for f in report.findings if f.status is Status.INDETERMINATE]
        risk = report.overall
        risk_txt = "Nenhuma vulnerabilidade confirmada" if risk is RiskLevel.NONE else _RISK[risk]
        if risk is RiskLevel.NONE and not pk and report.not_analysed:
            risk_txt = "Nada analisado"  # só dependências que não pôde verificar
        rows: list[tuple[str, str]] = [
            ("Risco geral", f"**{risk_txt}**"),
            (
                "Dependências analisadas",
                f"{len(pk)} ({_n(direct, 'direta', 'diretas')}, "
                f"{_n(len(pk) - direct, 'transitiva', 'transitivas')}; "
                f"{_n(by_pin[PinKind.PINNED], 'fixada', 'fixadas')}, "
                f"{_n(by_pin[PinKind.FLOATING], 'flutuante', 'flutuantes')}, "
                f"{_n(by_pin[PinKind.UNKNOWN], 'desconhecida', 'desconhecidas')})",
            ),
            (
                "Vulnerabilidades confirmadas",
                f"{len(affected)} em "
                + _n(len({f.package.name for f in affected}), "pacote", "pacotes")
                if affected
                else "nenhuma confirmada",
            ),
            (
                "Indeterminadas",
                f"{len(indeterminate)} em versões fixadas; "
                + _n(len(report.unresolved), "dependência", "dependências")
                + " sem versão determinada",
            ),
            ("Exploração ativa conhecida", _exploitation(report)),
            ("Fora do intervalo afetado", str(report.not_affected)),
            *((("Uso provável no código", u),) if (u := _usage_summary(report)) else ()),
            *(
                (("Padrões inseguros no código", _code_summary(report)),)
                if report.code_issues
                else ()
            ),
            *(
                (("Não analisado", _not_analysed(report.not_analysed)),)
                if report.not_analysed
                else ()
            ),
            (
                "Manifestos",
                "; ".join(
                    f"{m.source} ({_KIND.get(m.kind, m.kind)}, {m.packages})"
                    for m in report.manifests
                ),
            ),
        ]
        return ["## Resumo de risco", "", *_table(("Campo", "Resultado"), rows), ""]

    def _findings(self, report: AuditReport) -> list[str]:
        """Findings table for pinned versions, then details for the first `MAX_DETAILS`."""
        out = ["## Vulnerabilidades em versões fixadas", ""]
        if not report.findings:
            return [*out, "Nenhum achado nas versões fixadas.", ""]
        header = ("#", "Risco", "Pacote", "Versão", "IDs", "CVSS", "KEV", "EPSS",
                  "Corrigida em",
                  "Status", "Uso", "Evidência")  # fmt: skip
        rows = [
            (
                n,
                _RISK[f.risk.level],
                f.package.name + ("" if f.package.direct else " (transitiva)"),
                f.package.version.exact,
                _ids(f),
                _cvss(f),
                _kev(f),
                _epss(f),
                f.fixed_version or "sem correção publicada",
                _STATUS[f.status],
                _usage(f),
                f.package.evidence,
            )
            for n, f in enumerate(report.findings, start=1)
        ]
        ecos = [f.package.ecosystem for f in report.findings]
        out += _table(*ecosystem_column(header, rows, ecos, report, 3, "Ecossistema"))
        if any(severity_divergence(f.vulnerability.cvss) for f in report.findings):
            out += ["", "† As fontes divergem na severidade; foi adotada a maior nota."]
        if any(f.epss is not None for f in report.findings):
            out += [
                "",
                "EPSS: probabilidade de exploração nos próximos 30 dias prevista pela FIRST "
                "(pNN = percentil). Um valor baixo não é evidência de que a falha não é explorada.",
            ]
        out += ["", "### Detalhes", ""]
        for n, f in enumerate(report.findings[:MAX_DETAILS], start=1):
            v = f.vulnerability
            refs = [s.url for s in v.sources if s.url] + list(v.references[:2])
            consulted = ", ".join(
                dict.fromkeys(
                    f"{s.name} em {_date(s.retrieved_at)}" + (" (cache)" if s.from_cache else "")
                    for s in v.sources
                )
            )
            out.append(f"{n}. **{v.id}** em {f.package.name} {f.package.version.exact}: "
                       f"{_cell(v.summary) or 'sem resumo na fonte'}")  # fmt: skip
            out.append(f"   - Avaliação: {f.reason}. Risco: {'; '.join(f.risk.reasons)}.")
            if f.epss is not None:
                e = f.epss
                out.append(
                    f"   - EPSS: {e.score:.3f}, percentil {int(e.percentile * 100)} "
                    f"({e.cve}, modelo de {e.date}); uma previsão, não uma evidência."
                )
            if consulted:
                out.append(f"   - Consultado: {consulted}.")
            if refs:
                out.append("   - Fontes: " + " · ".join(dict.fromkeys(refs)))
        if len(report.findings) > MAX_DETAILS:
            out.append(
                f"\n… {len(report.findings) - MAX_DETAILS} achados omitidos; use --format json."
            )
        return [*out, ""]

    def _unresolved(self, report: AuditReport) -> list[str]:
        """Dependencies with no determined version, one row each."""
        if not report.unresolved:
            return []
        out = [
            "## Dependências sem versão determinada",
            "",
            "Resultado **indeterminado**: a faixa declarada (ou a falta de versão) admite "
            "versões afetadas. Fixe a versão, gere um lock file ou informe `pip freeze`.",
            "",
        ]
        header = ("Pacote", "Declaração", "Situação", "Advisories", "Maior CVSS", "Na KEV",
                  "Piso sugerido", "Evidência")  # fmt: skip
        rows = [
            (
                u.package.name,
                u.package.version.spec or "sem versão",
                u.reason,
                len(u.findings),
                f"{u.max_cvss:.1f}" if u.max_cvss is not None else "sem nota",
                u.kev_count,
                f">={u.suggested_floor}" if u.suggested_floor else "—",
                u.package.evidence,
            )
            for u in report.unresolved
        ]
        ecos = [u.package.ecosystem for u in report.unresolved]
        return [*out, *_table(*ecosystem_column(header, rows, ecos, report, 1, "Ecossistema")), ""]

    def _remediation(self, report: AuditReport) -> list[str]:
        """Upgrade table and commands per package manager."""
        ups = remediation.upgrades(report)
        cmds = remediation.commands(report)
        if not ups and not cmds:
            return []
        out = ["## Como corrigir", ""]
        if ups:
            rows = [
                (
                    u.package,
                    u.current,
                    f">={u.target}" if u.target else "sem correção publicada",
                    _short_list(u.ids),
                )
                for u in ups
            ]
            out += [
                *_table(
                    *ecosystem_column(
                        ("Pacote", "Atual", "Atualizar para", "Corrige"),
                        rows,
                        [u.ecosystem for u in ups],
                        report,
                        1,
                        "Ecossistema",
                    )
                ),
                "",
            ]
        no_fix = [u for u in ups if u.without_fix]
        for u in no_fix:
            out.append(
                f"- {u.package}: sem versão corrigida publicada para {', '.join(u.without_fix)}; "
                "acompanhe o advisory e avalie mitigação ou substituição."
            )
        if no_fix:
            out.append("")
        if remediation.sbom_targets(report):
            out += [
                "Componentes lidos de um SBOM não têm comandos de atualização: o SBOM não "
                "diz qual gerenciador de pacotes os instalou. Atualize-os para a versão-alvo "
                "no projeto que gerou o SBOM.",
                "",
            ]
        detected = remediation.detected_tools(report)
        for tool in remediation.TOOLS:
            if tool not in cmds:
                continue
            mark = " (detectado no projeto)" if tool in detected else ""
            out += [f"**{tool}**{mark}:", "", "```bash", *cmds[tool], "```", ""]
        out.append("Depois de atualizar, reexecute a auditoria para confirmar o resultado.")
        return [*out, ""]

    def _code(self, report: AuditReport) -> list[str]:
        """Bandit findings; low severity only counted."""
        if not report.code_issues:
            return []
        shown = [i for i in report.code_issues if i.severity is not IssueLevel.LOW]
        low = len(report.code_issues) - len(shown)
        out = [
            "## Padrões inseguros no código (Bandit)",
            "",
            "Análise estática independente das dependências: não altera o risco acima. "
            "Cada ocorrência deve ser revisada; pode haver falsos positivos.",
            "",
        ]
        if shown:
            rows = [
                (_ISSUE[i.severity], _ISSUE[i.confidence], f"{i.rule} {i.title}", i.text,
                 f"CWE-{i.cwe}" if i.cwe else "—", i.evidence)
                for i in shown[:MAX_CODE_ISSUES]
            ]  # fmt: skip
            out += _table(
                ("Severidade", "Confiança", "Regra", "Descrição", "CWE", "Evidência"), rows
            )
            if len(shown) > MAX_CODE_ISSUES:
                out.append(
                    f"\n… mais {len(shown) - MAX_CODE_ISSUES} ocorrências (use --format json)."
                )
        if low:
            out += ["", f"Mais {_n(low, 'ocorrência', 'ocorrências')} de severidade baixa "
                    "(lista completa em --format json)."]  # fmt: skip
        return [*out, ""]

    def _sources(self, report: AuditReport) -> list[str]:
        """Consulted sources with state and original query date, plus the NVD notice."""
        rows = [
            (s.name, _STATE[s.state], _date(s.retrieved_at), s.detail or "—", s.url or "—")
            for s in report.sources
        ]
        out = ["## Fontes consultadas", ""]
        if not rows:
            return [*out, "Nenhuma fonte consultada (nenhuma dependência encontrada).", ""]
        out += _table(("Fonte", "Situação", "Data da consulta", "Detalhe", "URL"), rows)
        if any(s.state is SourceState.STALE for s in report.sources):
            out += ["", "Fontes com cache expirado refletem a data da consulta original."]
        if any(s.name == nvd.NAME for s in report.sources):
            # The NVD terms of use ask for this exact notice, so it stays in English.
            out += ["", nvd.ATTRIBUTION]
        return [*out, ""]

    def _limitations(self, report: AuditReport) -> list[str]:
        """Fixed limitations and manifest-reading warnings."""
        out = ["## Limitações e avisos", ""]
        out += [f"- {text}" for text in LIMITATIONS]
        warnings = list(report.warnings)
        if warnings:
            out += ["", "Avisos da leitura dos manifestos:", ""]
            out += [f"- {_cell(w)}" for w in warnings[:MAX_WARNINGS]]
            if len(warnings) > MAX_WARNINGS:
                out.append(f"- … mais {len(warnings) - MAX_WARNINGS} avisos (use --format json).")
        return [*out, ""]
