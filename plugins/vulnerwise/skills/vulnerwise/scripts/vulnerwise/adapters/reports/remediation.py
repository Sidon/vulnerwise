"""Remediation plan: a target version per package and commands for each package manager.

Commands cover pip, poetry, uv and pdm (PyPI), npm, yarn, pnpm and bun, cargo and
go. pdm, yarn, pnpm and bun commands appear only when their lock file is in the
project; the others whenever their ecosystem has something to upgrade. Components read from
an SBOM get a target version but no command, since the SBOM does not say which
package manager built them.

The target is the highest of the minimum fixed versions of a package's findings, so
one upgrade clears all of them. It is not checked against advisories that do not
affect the current version, which is why every report asks for a new audit after
upgrading. Commands are proposals: the skill applies them only after the user
confirms.
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, replace

from vulnerwise.adapters.ecosystems import BY_ECOSYSTEM
from vulnerwise.domain.ecosystem import Ecosystem
from vulnerwise.domain.finding import Finding
from vulnerwise.domain.report import AuditReport
from vulnerwise.domain.status import Status

TOOLS = ("pip", "poetry", "uv", "pdm", "npm", "yarn", "pnpm", "bun", "cargo", "go")

LOCK_TOOLS = {
    "poetry.lock": "poetry",
    "uv.lock": "uv",
    "pdm.lock": "pdm",
    "package-lock.json": "npm",
    "npm-shrinkwrap.json": "npm",
    "yarn.lock": "yarn",
    "pnpm-lock.yaml": "pnpm",
    "bun.lock": "bun",
    "Cargo.lock": "cargo",
    "go.mod": "go",
}
"""The package manager each lock file shows the project uses."""

ONLY_WHEN_DETECTED = frozenset({"pdm", "yarn", "pnpm", "bun"})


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
    """Package managers the project uses, from its lock files (`LOCK_TOOLS`), in `TOOLS` order."""
    found = {LOCK_TOOLS.get(m.source.rsplit("/", 1)[-1]) for m in report.manifests}
    return [tool for tool in TOOLS if tool in found]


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

    npm, cargo and go commands come from `npm_commands`, `cargo_commands` and
    `go_commands`.

    Returns:
        ``{"pip": [...], "poetry": [...], "uv": [...], "npm": [...], ...}`` with only
        the keys that have something to upgrade; ``{}`` when nothing does. Each
        package appears once per tool.
    """
    report = _without_sbom(report)
    detected = detected_tools(report)
    out: dict[str, list[str]] = {}
    specs = _merged_specs(report, Ecosystem.PYPI)
    if specs:
        out.update(_python_commands(specs))
        if "pdm" not in detected:
            del out["pdm"]
    for tool in NODE_TOOLS:
        node = node_commands(report, tool)
        if node and (tool not in ONLY_WHEN_DETECTED or tool in detected):
            out[tool] = node
    cargo = cargo_commands(report)
    if cargo:
        out["cargo"] = cargo
    go = go_commands(report)
    if go:
        out["go"] = go
    return out


def _sbom_sources(report: AuditReport) -> set[str]:
    """Sources of the SBOMs the report read."""
    return {m.source for m in report.manifests if m.kind == "sbom"}


def _without_sbom(report: AuditReport) -> AuditReport:
    """The report without the packages, findings and unresolved ones read from an SBOM."""
    sboms = _sbom_sources(report)
    if not sboms:
        return report
    return replace(
        report,
        packages=tuple(p for p in report.packages if p.source not in sboms),
        findings=tuple(f for f in report.findings if f.package.source not in sboms),
        unresolved=tuple(u for u in report.unresolved if u.package.source not in sboms),
    )


def sbom_targets(report: AuditReport) -> bool:
    """Whether any target version belongs to a component read from an SBOM.

    The report then says why those components have no command.
    """
    sboms = _sbom_sources(report)
    return any(
        f.package.source in sboms and f.status is Status.AFFECTED and f.fixed_version
        for f in report.findings
    ) or any(u.package.source in sboms and u.suggested_floor for u in report.unresolved)


def _python_commands(specs: list[tuple[str, str, bool]]) -> dict[str, list[str]]:
    """pip, poetry and uv commands for merged PyPI specs (see `commands`)."""
    quoted = " ".join(f'"{spec}"' for _, spec, _ in specs)
    out: dict[str, list[str]] = {"pip": [f"pip install --upgrade {quoted}"]}
    poetry: list[str] = []
    uv: list[str] = []
    pdm: list[str] = []
    direct = [spec for _, spec, is_direct in specs if is_direct]
    if direct:
        poetry.append("poetry add " + " ".join(f'"{s}"' for s in direct))
        uv.append("uv add " + " ".join(f'"{s}"' for s in direct))
        pdm.append("pdm add " + " ".join(f'"{s}"' for s in direct))
    for name, spec, is_direct in specs:
        if not is_direct:
            poetry.append(f"poetry update {name}  # transitive: check the version in poetry.lock")
            uv.append(f'uv lock --upgrade-package "{spec}"')
            floor = spec.removeprefix(name)
            pdm.append(
                f"pdm update {name}  # transitive: if pdm.lock still has a lower version, add "
                f'{name} = "{floor}" to [tool.pdm.resolution.overrides] in pyproject.toml'
            )
    out["poetry"] = poetry
    out["uv"] = uv
    out["pdm"] = pdm
    return out


def _targets(report: AuditReport, ecosystem: Ecosystem) -> dict[str, tuple[str, bool, str | None]]:
    """``{name: (target, direct, group)}`` for the packages of one ecosystem with a fix.

    The target is the highest fixed version over every affected occurrence and
    suggested floor; the group is the one of a direct occurrence, so the command
    keeps the dependency in its ``package.json`` section.
    """
    entries: list[tuple[str, str, bool, str | None]] = [
        (f.package.name, f.fixed_version, f.package.direct, f.package.group)
        for f in report.findings
        if f.package.ecosystem is ecosystem and f.status is Status.AFFECTED and f.fixed_version
    ]
    entries += [
        (u.package.name, u.suggested_floor, u.package.direct, u.package.group)
        for u in report.unresolved
        if u.package.ecosystem is ecosystem and u.suggested_floor
    ]
    out: dict[str, tuple[str, bool, str | None]] = {}
    for name, version, direct, group in entries:
        if name in out:
            previous, was_direct, was_group = out[name]
            version = _max_version([previous, version], ecosystem) or previous
            group = was_group if was_direct else group
            direct = direct or was_direct
        out[name] = (version, direct, group if direct else None)
    return out


@dataclass(frozen=True)
class _NodeTool:
    """How one JavaScript package manager adds, updates and forces a version."""

    add: str
    dev: str
    optional: str
    update: str  # command for a transitive package, before its name
    why: str  # command that shows the installed versions
    force: str  # where to force a version, with {name} and {version}


NODE_TOOLS = {
    "npm": _NodeTool(
        "npm install", " --save-dev", " --save-optional", "npm update", "npm ls",
        'add "overrides": {{"{name}": "^{version}"}} to package.json',
    ),
    "yarn": _NodeTool(
        "yarn add", " --dev", " --optional", "yarn up -R", "yarn why",
        'add "resolutions": {{"{name}": "^{version}"}} to package.json (on Yarn 1, '
        "which has no up -R, do only this)",
    ),
    "pnpm": _NodeTool(
        "pnpm add", " --save-dev", " --save-optional", "pnpm update", "pnpm why",
        'add "{name}": "^{version}" under overrides in pnpm-workspace.yaml',
    ),
    "bun": _NodeTool(
        "bun add", " --dev", " --optional", "bun update", "bun pm ls --all",
        'add "overrides": {{"{name}": "^{version}"}} to package.json',
    ),
}  # fmt: skip
"""npm and the alternatives that read the same ``package.json`` (official CLI docs)."""


def npm_commands(report: AuditReport) -> list[str]:
    """Npm commands that raise each affected package to its target; see `node_commands`."""
    return node_commands(report, "npm")


def node_commands(report: AuditReport, tool: str = "npm") -> list[str]:
    """Commands of one JavaScript package manager that raise each npm package to its target.

    Direct dependencies are added with a caret range on the target
    (``npm install "lodash@^4.17.19"``), with the dev or optional flag when that
    is their group, so they stay in the same ``package.json`` section. A peer
    dependency cannot be installed for the consumer, so its range is to be raised
    by hand. A transitive one gets the tool's update command; when its dependents'
    ranges keep it below the target, the tool's override forces it, which is
    stated next to the command.

    Args:
        report: The audit result.
        tool: A key of `NODE_TOOLS`.

    Returns:
        The commands, empty when no npm package has a target.
    """
    spec = NODE_TOOLS[tool]
    targets = sorted(_targets(report, Ecosystem.NPM).items())
    if not targets:
        return []
    flags = {None: "", "dev": spec.dev, "optional": spec.optional}
    by_flag: dict[str, list[str]] = {}
    notes: list[str] = []
    for name, (version, direct, group) in targets:
        if direct and group in flags:
            by_flag.setdefault(flags[group], []).append(f'"{name}@^{version}"')
        elif direct:
            notes.append(
                f'# {name} is a {group} dependency: raise its range in package.json to "^{version}"'
            )
        else:
            force = spec.force.format(name=name, version=version)
            notes.append(
                f"{spec.update} {name}  # transitive: if `{spec.why} {name}` still shows a "
                f"version below {version}, {force}"
            )
    lines = [
        f"{spec.add}{flag} {' '.join(by_flag[flag])}" for flag in flags.values() if flag in by_flag
    ]
    return lines + notes


def cargo_commands(report: AuditReport) -> list[str]:
    """Cargo commands that raise each affected crate to its target.

    Direct crates get ``cargo add "crate@<target>"`` (``--dev`` or ``--build`` for
    those groups), which updates both the requirement in ``Cargo.toml`` and the
    lock. A crate that only a workspace member declares gets ``cargo update
    --precise`` instead, since ``cargo add`` at the root would add it to the wrong
    package. Transitive crates get ``cargo update -p crate@<current> --precise
    <target>``, one per locked version, since a crate can be locked at several;
    cargo refuses it when a dependent's requirement excludes the target, and then
    that dependent is the one to upgrade, as the comment says.

    Args:
        report: The audit result.

    Returns:
        The commands, empty when no crate has a target.
    """
    flags = {None: "", "dev": " --dev", "build": " --build"}
    by_flag: dict[str, list[str]] = {}
    for name, (version, direct, group) in sorted(_targets(report, Ecosystem.CRATES_IO).items()):
        if direct and group in flags:
            by_flag.setdefault(flags[group], []).append(f'"{name}@{version}"')
    lines = [
        f"cargo add{flag} {' '.join(by_flag[flag])}" for flag in flags.values() if flag in by_flag
    ]
    member_only = {
        n for n, (_, direct, group) in _targets(report, Ecosystem.CRATES_IO).items()
        if direct and group not in flags
    }  # fmt: skip
    for u in upgrades(report):
        if u.ecosystem is Ecosystem.CRATES_IO and u.target and u.package in member_only:
            lines.append(
                f"cargo update -p {u.package}@{u.current} --precise {u.target}  # a workspace "
                "member's dependency: if its requirement excludes it, raise it in that "
                "member's Cargo.toml"
            )
    for u in upgrades(report):
        if u.ecosystem is Ecosystem.CRATES_IO and u.target and not u.direct:
            lines.append(
                f"cargo update -p {u.package}@{u.current} --precise {u.target}  # transitive: "
                "if a dependent's requirement excludes it, upgrade that dependent"
            )
    return lines


def go_commands(report: AuditReport) -> list[str]:
    """Go commands that raise each affected module to its target.

    ``go get module@v<target>`` works for direct and indirect modules alike (an
    indirect one stays marked ``// indirect``), and ``go mod tidy`` then drops what
    the new versions no longer need. A module that ``go.mod`` replaces is built
    from the replacement, so ``go get`` would not change it: the ``replace``
    directive is the one to raise, as the comment says.

    Args:
        report: The audit result.

    Returns:
        The commands, empty when no Go module has a target.
    """
    replaced = {
        p.name for p in report.packages if p.ecosystem is Ecosystem.GO and p.group == "replace"
    }
    wanted: list[str] = []
    notes: list[str] = []
    for name, (version, _, _) in sorted(_targets(report, Ecosystem.GO).items()):
        target = version if version.startswith("v") else f"v{version}"
        if name in replaced:
            notes.append(
                f"# {name} is a replace target in go.mod: raise its version there to {target}"
            )
        else:
            wanted.append(f"{name}@{target}")
    lines = [f"go get {' '.join(wanted)}", "go mod tidy"] if wanted else []
    return lines + notes
