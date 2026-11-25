"""Combina os manifestos lidos em uma lista de dependências efetivas.

Cada diretório é uma unidade (subprojetos de um monorepo não se misturam). Dentro da
unidade vale: ambiente (pip freeze) > lock > declarado. Do arquivo declarado herdam-se
a marcação de dependência direta e o grupo.
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Sequence
from dataclasses import replace
from pathlib import PurePosixPath

from vulnerwise.domain.package import Package, PinKind
from vulnerwise.ports.manifest_reader import ManifestKind, ManifestResult


def unit_of(source: str) -> str:
    parent = PurePosixPath(source).parent
    if parent.name == "requirements":
        parent = parent.parent
    return parent.as_posix()


def _dedupe(packages: Sequence[Package]) -> list[Package]:
    seen: set[tuple[str, str]] = set()
    out: list[Package] = []
    for p in packages:
        key = (p.name, p.version.spec)
        if key not in seen:
            seen.add(key)
            out.append(p)
    return out


def _pick_declared(entries: list[Package]) -> list[Package]:
    """Se houver versões fixadas para o nome, descarta as faixas (menos específicas)."""
    pinned = [p for p in entries if p.version.pin is PinKind.PINNED]
    return _dedupe(pinned or entries)


def _resolve_unit(results: list[ManifestResult], warnings: list[str]) -> list[Package]:
    by_kind: dict[ManifestKind, list[ManifestResult]] = defaultdict(list)
    for r in results:
        by_kind[r.kind].append(r)

    declared: dict[str, list[Package]] = defaultdict(list)
    for r in by_kind[ManifestKind.DECLARED]:
        for p in r.packages:
            declared[p.name].append(p)

    authority = by_kind[ManifestKind.ENVIRONMENT] or by_kind[ManifestKind.LOCK]
    if not authority:
        return [p for entries in declared.values() for p in _pick_declared(entries)]

    if by_kind[ManifestKind.ENVIRONMENT] and by_kind[ManifestKind.LOCK]:
        locks = ", ".join(r.source for r in by_kind[ManifestKind.LOCK])
        warnings.append(f"versões do ambiente (pip freeze) prevalecem sobre {locks}")

    out: list[Package] = []
    for r in authority:
        for p in r.packages:
            decl = declared.get(p.name)
            if decl:
                group = decl[0].group if decl[0].group is not None else p.group
                p = replace(p, direct=True, group=group, extras=p.extras | decl[0].extras)
            out.append(p)

    resolved = {p.name for p in out}
    sources = ", ".join(r.source for r in authority)
    for name, entries in declared.items():
        if name not in resolved:
            warnings.append(
                f"{name} declarado em {entries[0].evidence} não consta em {sources} "
                "(lock desatualizado ou marcador de plataforma); usada a declaração"
            )
            out.extend(_pick_declared(entries))
    return _dedupe(out)


def resolve(manifests: Sequence[ManifestResult]) -> tuple[list[Package], list[str]]:
    units: dict[str, list[ManifestResult]] = defaultdict(list)
    for m in manifests:
        units[unit_of(m.source)].append(m)
    warnings: list[str] = []
    packages: list[Package] = []
    for unit in sorted(units):
        packages.extend(_resolve_unit(units[unit], warnings))
    return packages, warnings
