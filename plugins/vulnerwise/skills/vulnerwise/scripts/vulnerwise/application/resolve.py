"""Combine the manifests read into one list of effective dependencies.

Each directory and ecosystem is a unit, so the subprojects of a monorepo do not
mix (a service pinning jinja2 3.1 does not hide the root pinning 2.10), and a
``package-lock.json`` never overrides the Python manifests next to it. An SBOM is a
unit of its own: it describes one build, not the directory it sits in. Within a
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

from vulnerwise.domain.ecosystem import Ecosystem
from vulnerwise.domain.package import Package, PinKind
from vulnerwise.ports.manifest_reader import ManifestKind, ManifestResult

WORKSPACE_LOCKS = frozenset({Ecosystem.CRATES_IO})
"""Ecosystems whose lock, at a workspace root, pins the members below it.

A Cargo workspace has one ``Cargo.lock`` at its root, and every member's
``Cargo.toml`` sits below it without a lock of its own. Python is not listed: a
``docs/requirements.txt`` below a ``poetry.lock`` is often installed on its own.
"""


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
        ecosystem, then each SBOM), and the warnings
        raised while resolving (precedence conflicts, outdated locks).
    """
    units: dict[tuple[str, str], list[ManifestResult]] = defaultdict(list)
    sboms: list[ManifestResult] = []
    for m in manifests:
        if m.kind is ManifestKind.SBOM or m.ecosystem is None:
            sboms.append(m)
        else:
            units[(unit_of(m.source), m.ecosystem.value)].append(m)
    warnings: list[str] = []
    packages: list[Package] = []
    for unit in sorted(units):
        results = _covered_by_workspace_lock(unit, units)
        packages.extend(_resolve_unit(results, warnings))
    for sbom in sorted(sboms, key=lambda m: m.source):
        packages.extend(sbom.packages)
    return packages, warnings


def _covered_by_workspace_lock(
    unit: tuple[str, str], units: dict[tuple[str, str], list[ManifestResult]]
) -> list[ManifestResult]:
    """Drop a workspace member's declarations that the root lock already pins.

    Applies to `WORKSPACE_LOCKS` ecosystems, for a unit with only declarations
    below a directory whose unit has a lock: the lock reports those packages at
    their pinned versions, so the member's ranges would only repeat them as
    indeterminate. Declarations the lock does not hold are kept.
    """
    results = units[unit]
    directory, ecosystem = unit
    if Ecosystem(ecosystem) not in WORKSPACE_LOCKS or any(
        r.kind is not ManifestKind.DECLARED for r in results
    ):
        return results
    path = PurePosixPath(directory)
    for parent in path.parents if directory != "." else ():
        locks = [
            r for r in units.get((parent.as_posix(), ecosystem), [])
            if r.kind is ManifestKind.LOCK
        ]  # fmt: skip
        if locks:
            pinned = {p.name for r in locks for p in r.packages}
            return [
                replace(r, packages=[p for p in r.packages if p.name not in pinned])
                for r in results
            ]
    return results
