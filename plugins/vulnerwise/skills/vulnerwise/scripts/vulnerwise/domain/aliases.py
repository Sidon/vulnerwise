"""Unificação de vulnerabilidades que são a mesma por aliases (CVE/GHSA/PYSEC/OSV).

Ao unir registros de fontes diferentes, intervalos e versões afetadas são somados
(postura conservadora) e todas as notas CVSS são mantidas para expor divergências.
"""

from __future__ import annotations

from collections.abc import Iterable
from typing import TypeVar

from vulnerwise.domain.vulnerability import Vulnerability, preferred_id

T = TypeVar("T")


def _unique(items: Iterable[T]) -> tuple[T, ...]:
    return tuple(dict.fromkeys(items))


def _merge_group(group: list[Vulnerability]) -> Vulnerability:
    ids: set[str] = set()
    for v in group:
        ids |= v.all_ids
    main = preferred_id(ids)
    summary = next((v.summary for v in group if v.summary), "")
    return Vulnerability(
        id=main,
        package=group[0].package,
        aliases=frozenset(ids - {main}),
        summary=summary,
        ranges=_unique(r for v in group for r in v.ranges),
        versions=frozenset(x for v in group for x in v.versions),
        cvss=_unique(c for v in group for c in v.cvss),
        references=_unique(u for v in group for u in v.references),
        sources=_unique(s for v in group for s in v.sources),
        withdrawn=all(v.withdrawn for v in group),
    )


def merge(vulns: Iterable[Vulnerability]) -> list[Vulnerability]:
    """Agrupa por pacote e por componentes conexos de IDs compartilhados."""
    items = list(vulns)
    parent = list(range(len(items)))

    def find(i: int) -> int:
        while parent[i] != i:
            parent[i] = parent[parent[i]]
            i = parent[i]
        return i

    owner: dict[tuple[str, str], int] = {}
    for idx, v in enumerate(items):
        for i in v.all_ids:
            key = (v.package, i)
            if key in owner:
                parent[find(idx)] = find(owner[key])
            else:
                owner[key] = idx

    groups: dict[int, list[Vulnerability]] = {}
    for idx, v in enumerate(items):
        groups.setdefault(find(idx), []).append(v)
    return [_merge_group(g) for g in groups.values()]
