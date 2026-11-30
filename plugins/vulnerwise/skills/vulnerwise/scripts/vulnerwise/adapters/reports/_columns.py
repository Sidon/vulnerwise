"""Table helpers shared by the Markdown writers."""

from __future__ import annotations

from collections.abc import Sequence

from vulnerwise.adapters.manifests.osv_scanner import FILE_LABELS
from vulnerwise.domain.ecosystem import Ecosystem
from vulnerwise.domain.report import AuditReport

USAGE_SCANNED = frozenset({Ecosystem.PYPI, Ecosystem.NPM, Ecosystem.GO})
"""Ecosystems with an import scan; the others' usage cell says there is none."""

HEURISTIC_USAGE = frozenset({Ecosystem.NPM, Ecosystem.GO})
"""Ecosystems whose import scan uses regular expressions, labelled "heuristic"."""


def split_not_analysed(items: Sequence[str]) -> tuple[list[str], list[str]]:
    """Split not-analysed entries into lock files not read and dependencies not checked.

    Example:
        >>> split_not_analysed(["yarn.lock (needs osv-scanner)", "rack@2.0.0 (RubyGems: x)"])
        (['yarn.lock (needs osv-scanner)'], ['rack@2.0.0 (RubyGems: x)'])
    """
    files = [i for i in items if i.endswith(FILE_LABELS)]
    return files, [i for i in items if not i.endswith(FILE_LABELS)]


def is_multi_ecosystem(report: AuditReport) -> bool:
    """True when the audited packages span more than one ecosystem."""
    return len({p.ecosystem for p in report.packages}) > 1


def ecosystem_column(
    header: Sequence[str],
    rows: Sequence[Sequence[object]],
    ecosystems: Sequence[Ecosystem],
    report: AuditReport,
    at: int,
    title: str = "Ecosystem",
) -> tuple[tuple[str, ...], list[tuple[object, ...]]]:
    """Insert an ecosystem column at `at`, only when the project has several.

    A Python-only project keeps its tables unchanged; in a mixed one, the same
    package name can appear once per ecosystem, and the column tells them apart.

    Args:
        header: Column titles.
        rows: One row per item, aligned with `ecosystems`.
        ecosystems: Ecosystem of each row.
        report: The audit result, to decide whether the column is needed.
        at: Index where the column goes.
        title: Column title (translated by the writer).

    Returns:
        The header and rows, with or without the column.
    """
    if not is_multi_ecosystem(report):
        return tuple(header), [tuple(r) for r in rows]
    head = (*header[:at], title, *header[at:])
    body = [(*r[:at], e.value, *r[at:]) for r, e in zip(rows, ecosystems, strict=True)]
    return head, body
