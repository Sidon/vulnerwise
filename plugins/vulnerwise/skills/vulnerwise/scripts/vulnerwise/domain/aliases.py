"""Merge records that describe the same vulnerability under different IDs.

OSV.dev, pip-audit and the advisory databases behind them often publish one flaw
several times: a CVE, a GHSA and a PYSEC record that list each other as aliases.
Reporting them separately would inflate the finding count, so records of the same
package, in the same ecosystem, that share any ID are merged into one `Vulnerability`.

The merge is deliberately conservative:

* affected ranges and listed versions are combined (a union), so a version that any
  source calls affected stays affected;
* every CVSS score is kept, so the report can show when sources disagree;
* the record is withdrawn only if every source withdrew it.
"""

from __future__ import annotations

from collections.abc import Iterable
from typing import TypeVar

from vulnerwise.domain.vulnerability import Vulnerability, preferred_id

T = TypeVar("T")


def _unique(items: Iterable[T]) -> tuple[T, ...]:
    """Drop duplicates while keeping the first-seen order (for stable reports)."""
    return tuple(dict.fromkeys(items))


def _merge_group(group: list[Vulnerability]) -> Vulnerability:
    """Combine records already known to be the same vulnerability.

    The displayed ID follows `preferred_id` (CVE > GHSA > PYSEC); every other ID
    becomes an alias. The first non-empty summary is kept.
    """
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
        ecosystem=group[0].ecosystem,
    )


def merge(vulns: Iterable[Vulnerability]) -> list[Vulnerability]:
    """Merge vulnerabilities of the same package that share any ID.

    Sharing is transitive: if A lists B as an alias and B lists C, all three become
    one record even when A and C never mention each other. The grouping is a
    union-find over `(ecosystem, package, id)` keys, so the same CVE in two different
    packages, or in same-named packages of two ecosystems, stays two findings.

    Args:
        vulns: Records from every source, in any order. Duplicates are allowed.

    Returns:
        One merged `Vulnerability` per group, in the order the groups were first seen.

    Example:
        >>> from vulnerwise.domain.vulnerability import Vulnerability
        >>> a = Vulnerability("GHSA-1", "pyyaml", aliases=frozenset({"CVE-1"}))
        >>> b = Vulnerability("PYSEC-1", "pyyaml", aliases=frozenset({"CVE-1"}))
        >>> [v.id for v in merge([a, b])]
        ['CVE-1']
    """
    items = list(vulns)
    parent = list(range(len(items)))

    def find(i: int) -> int:
        while parent[i] != i:
            parent[i] = parent[parent[i]]
            i = parent[i]
        return i

    owner: dict[tuple[str, str, str], int] = {}
    for idx, v in enumerate(items):
        for i in v.all_ids:
            key = (v.ecosystem.value, v.package, i)
            if key in owner:
                parent[find(idx)] = find(owner[key])
            else:
                owner[key] = idx

    groups: dict[int, list[Vulnerability]] = {}
    for idx, v in enumerate(items):
        groups.setdefault(find(idx), []).append(v)
    return [_merge_group(g) for g in groups.values()]
