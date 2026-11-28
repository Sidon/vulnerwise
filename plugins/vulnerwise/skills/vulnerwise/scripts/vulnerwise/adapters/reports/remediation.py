"""Remediation plan: a target version per package and commands for pip, poetry and uv.

The target is the highest of the minimum fixed versions of a package's findings, so
one upgrade clears all of them. It is not checked against advisories that do not
affect the current version, which is why every report asks for a new audit after
upgrading. Commands are proposals: the skill applies them only after the user
confirms.
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass

from vulnerwise.adapters.ecosystems import BY_ECOSYSTEM
from vulnerwise.domain.ecosystem import Ecosystem
from vulnerwise.domain.finding import Finding
from vulnerwise.domain.report import AuditReport
from vulnerwise.domain.status import Status

TOOLS = ("pip", "poetry", "uv")


@dataclass(frozen=True)
class Upgrade:
    """Upgrade of a pinned, affected package.

    Attributes:
        package: Normalised name.
        current: Installed or locked version.
        target: Version that clears every finding with a published fix; None when no
            finding has one.
        direct: True when the project declares the package (any occurrence).
        ids: Displayed IDs of the findings it addresses.
        without_fix: IDs with no published fix; an upgrade cannot clear them.
        ecosystem: Where the package is published; commands are per ecosystem.
    """

    package: str
    current: str
    target: str | None
    direct: bool
    ids: tuple[str, ...]
    without_fix: tuple[str, ...]
    ecosystem: Ecosystem = Ecosystem.PYPI

    @property
    def spec(self) -> str:
        """Requirement string for the commands, e.g. ``"pyyaml>=5.4"``."""
        return f"{self.package}>={self.target}"


@dataclass(frozen=True)
class Floor:
    """Suggested lower bound for a dependency with a floating or unknown version.

    Attributes:
        package: Normalised name.
        declared: The specifier as declared (e.g. ``">=2.0"``).
        floor: Lower bound that clears every advisory the range allows.
        direct: True when the project declares the package.
        ecosystem: Where the package is published.
    """

    package: str
    declared: str
    floor: str
    direct: bool
    ecosystem: Ecosystem = Ecosystem.PYPI

    @property
    def spec(self) -> str:
        """Requirement string for the commands, e.g. ``"pytest>=7.2"``."""
        return f"{self.package}>={self.floor}"


def _max_version(values: list[str], ecosystem: Ecosystem) -> str | None:
    """Highest version in the list, by the ecosystem's rules.

    None when the list is empty or any value cannot be parsed (no target is better
    than a wrong one).
    """
    rules = BY_ECOSYSTEM.get(ecosystem)
    if rules is None or not values:
        return None
    parsed = [rules.parse(v) for v in values]
    if any(p is None for p in parsed):
        return None
    return str(max(p for p in parsed if p is not None))


def upgrades(report: AuditReport) -> list[Upgrade]:
    """Plan one upgrade per affected package and version.

    The same package pinned at different versions in different subprojects gives
    one upgrade per version.

    Args:
        report: The audit result.

    Returns:
        Upgrades sorted by package name.
    """
    groups: dict[tuple[Ecosystem, str, str], list[Finding]] = defaultdict(list)
    for f in report.findings:
        if f.status is Status.AFFECTED and f.package.version.exact:
            groups[(f.package.ecosystem, f.package.name, f.package.version.exact)].append(f)
    out: list[Upgrade] = []
    for (ecosystem, name, current), fs in groups.items():
        fixes = [f.fixed_version for f in fs if f.fixed_version]
        out.append(
            Upgrade(
                package=name,
                current=current,
                target=_max_version(fixes, ecosystem),
                direct=any(f.package.direct for f in fs),
                ids=tuple(dict.fromkeys(f.vulnerability.id for f in fs)),
                without_fix=tuple(f.vulnerability.id for f in fs if not f.fixed_version),
                ecosystem=ecosystem,
            )
        )
    return sorted(out, key=lambda u: (u.package, u.ecosystem.value))


def floors(report: AuditReport) -> list[Floor]:
    """Suggest lower bounds for unresolved dependencies that declare a range.

    Args:
        report: The audit result.

    Returns:
        One floor per unresolved dependency with a declared specifier and a
        suggested floor (every advisory has a published fix).
    """
    return [
        Floor(u.package.name, u.package.version.spec, floor, u.package.direct, u.package.ecosystem)
        for u in report.unresolved
        if (floor := u.suggested_floor) and u.package.version.spec
    ]


def detected_tools(report: AuditReport) -> list[str]:
    """Package managers the project uses, from its lock files (``poetry``, ``uv``)."""
    names = {m.source.rsplit("/", 1)[-1] for m in report.manifests}
    found = []
    if "poetry.lock" in names:
        found.append("poetry")
    if "uv.lock" in names:
        found.append("uv")
    return found


def _merged_specs(report: AuditReport, ecosystem: Ecosystem) -> list[tuple[str, str, bool]]:
    """Merge the upgrades and floors of one ecosystem into one ``(name, spec, direct)`` each.

    A package can appear at several versions, one per subproject. The highest
    target wins, and the package counts as direct if any occurrence is direct.
    """
    wanted: dict[str, tuple[str, bool]] = {}
    entries = [
        (u.package, u.target, u.direct)
        for u in upgrades(report)
        if u.target and u.ecosystem is ecosystem
    ]
    entries += [(f.package, f.floor, f.direct) for f in floors(report) if f.ecosystem is ecosystem]
    for name, version, direct in entries:
        if name in wanted:
            previous, was_direct = wanted[name]
            version = _max_version([previous, version], ecosystem) or previous
            direct = direct or was_direct
        wanted[name] = (version, direct)
    return [(name, f"{name}>={version}", direct) for name, (version, direct) in wanted.items()]


def commands(report: AuditReport) -> dict[str, list[str]]:
    """Build the upgrade commands for each package manager.

    pip, poetry and uv commands cover PyPI packages only. Direct dependencies get
    ``poetry add`` / ``uv add`` with the new lower bound.
    Transitive ones get ``poetry update`` / ``uv lock --upgrade-package``, since
    adding them would turn them into direct dependencies.

    Args:
        report: The audit result.

    Returns:
        ``{"pip": [...], "poetry": [...], "uv": [...]}``, or ``{}`` when there is
        nothing to upgrade. Each package appears once per tool.
    """
    specs = _merged_specs(report, Ecosystem.PYPI)
    if not specs:
        return {}

    quoted = " ".join(f'"{spec}"' for _, spec, _ in specs)
    out: dict[str, list[str]] = {"pip": [f"pip install --upgrade {quoted}"]}
    poetry: list[str] = []
    uv: list[str] = []
    direct = [spec for _, spec, is_direct in specs if is_direct]
    if direct:
        poetry.append("poetry add " + " ".join(f'"{s}"' for s in direct))
        uv.append("uv add " + " ".join(f'"{s}"' for s in direct))
    for name, spec, is_direct in specs:
        if not is_direct:
            poetry.append(f"poetry update {name}  # transitive: check the version in poetry.lock")
            uv.append(f'uv lock --upgrade-package "{spec}"')
    out["poetry"] = poetry
    out["uv"] = uv
    return out
