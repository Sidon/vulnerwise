"""Combine the manifests read into one list of effective dependencies.

Each directory and ecosystem is a unit, so the subprojects of a monorepo do not
mix (a service pinning jinja2 3.1 does not hide the root pinning 2.10), and a
``package-lock.json`` never overrides the Python manifests next to it. Within a
unit, the most concrete evidence of the installed version wins:

    environment (``pip freeze``) > lock file > declaration

The declaration still contributes what the others lack: whether a dependency is
direct, its group (dev, optional) and its extras. A declared dependency missing
from the lock is kept from its declaration, with a warning, rather than dropped.
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Sequence
from dataclasses import replace
from pathlib import PurePosixPath

from vulnerwise.domain.package import Package, PinKind
from vulnerwise.ports.manifest_reader import ManifestKind, ManifestResult


def unit_of(source: str) -> str:
    """Return the unit (directory) a manifest belongs to.

    A ``requirements/`` directory belongs to its parent, so ``requirements/dev.txt``
    and a ``uv.lock`` next to it share a unit.

    Args:
        source: Manifest path relative to the project root.

    Returns:
        The unit's directory in POSIX form (``"."`` for the root).

    Example:
        >>> unit_of("service/requirements/dev.txt")
        'service'
        >>> unit_of("requirements.txt")
        '.'
    """
    parent = PurePosixPath(source).parent
    if parent.name == "requirements":
        parent = parent.parent
    return parent.as_posix()


def _dedupe(packages: Sequence[Package]) -> list[Package]:
    """Drop repeats of the same name and specifier, keeping the first (its evidence)."""
    seen: set[tuple[str, str]] = set()
    out: list[Package] = []
    for p in packages:
        key = (p.name, p.version.spec)
        if key not in seen:
            seen.add(key)
            out.append(p)
    return out


def _pick_declared(entries: list[Package]) -> list[Package]:
    """Choose among several declarations of one name: pinned ones beat ranges."""
    pinned = [p for p in entries if p.version.pin is PinKind.PINNED]
    return _dedupe(pinned or entries)


def _with_declarations(result: ManifestResult, declared: dict[str, list[Package]]) -> list[Package]:
    """Add what the declarations know (direct, group, extras) to the locked packages.

    When the lock already tells which copy of a name is direct (npm keeps nested
    copies of the same package), that answer stands; otherwise a declared name
    makes the locked package direct.
    """
    known_direct = {p.name for p in result.packages if p.direct}
    out: list[Package] = []
    for p in result.packages:
        decl = declared.get(p.name)
        if decl:
            group = decl[0].group if decl[0].group is not None else p.group
            direct = p.direct if p.name in known_direct else True
            p = replace(p, direct=direct, group=group, extras=p.extras | decl[0].extras)
        out.append(p)
    return out


def _resolve_unit(results: list[ManifestResult], warnings: list[str]) -> list[Package]:
    """Resolve the manifests of one directory, appending warnings to `warnings`."""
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
        warnings.append(f"environment versions (pip freeze) take precedence over {locks}")

    out = [p for r in authority for p in _with_declarations(r, declared)]

    resolved = {p.name for p in out}
    sources = ", ".join(r.source for r in authority)
    for name, entries in declared.items():
        if name not in resolved:
            warnings.append(
                f"{name} declared in {entries[0].evidence} is missing from {sources} "
                "(outdated lock or platform marker); using the declaration"
            )
            out.extend(_pick_declared(entries))
    return _dedupe(out)


def resolve(manifests: Sequence[ManifestResult]) -> tuple[list[Package], list[str]]:
    """Resolve every manifest into the dependencies to audit.

    Args:
        manifests: Everything the readers found, in any order.

    Returns:
        The effective packages, unit by unit in sorted order (directory, then
        ecosystem), and the warnings
        raised while resolving (precedence conflicts, outdated locks).
    """
    units: dict[tuple[str, str], list[ManifestResult]] = defaultdict(list)
    for m in manifests:
        units[(unit_of(m.source), m.ecosystem.value)].append(m)
    warnings: list[str] = []
    packages: list[Package] = []
    for unit in sorted(units):
        packages.extend(_resolve_unit(units[unit], warnings))
    return packages, warnings
