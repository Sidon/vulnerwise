"""Remediation plan: target version per package and commands for pip, poetry and uv.

The target is the highest of the minimum fixed versions of the package's findings.
It is not checked against advisories that do not affect the current version, so the
report recommends re-running the audit after upgrading.
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass

from packaging.version import InvalidVersion
from packaging.version import Version as PkgVersion

from vulnerwise.domain.finding import Finding
from vulnerwise.domain.report import AuditReport
from vulnerwise.domain.status import Status

TOOLS = ("pip", "poetry", "uv")


@dataclass(frozen=True)
class Upgrade:
    package: str
    current: str
    target: str | None
    direct: bool
    ids: tuple[str, ...]
    without_fix: tuple[str, ...]

    @property
    def spec(self) -> str:
        return f"{self.package}>={self.target}"


@dataclass(frozen=True)
class Floor:
    package: str
    declared: str
    floor: str
    direct: bool

    @property
    def spec(self) -> str:
        return f"{self.package}>={self.floor}"


def _max_version(values: list[str]) -> str | None:
    try:
        return str(max(PkgVersion(v) for v in values)) if values else None
    except InvalidVersion:
        return None


def upgrades(report: AuditReport) -> list[Upgrade]:
    groups: dict[tuple[str, str], list[Finding]] = defaultdict(list)
    for f in report.findings:
        if f.status is Status.AFFECTED and f.package.version.exact:
            groups[(f.package.name, f.package.version.exact)].append(f)
    out: list[Upgrade] = []
    for (name, current), fs in groups.items():
        fixes = [f.fixed_version for f in fs if f.fixed_version]
        out.append(
            Upgrade(
                package=name,
                current=current,
                target=_max_version(fixes),
                direct=any(f.package.direct for f in fs),
                ids=tuple(dict.fromkeys(f.vulnerability.id for f in fs)),
                without_fix=tuple(f.vulnerability.id for f in fs if not f.fixed_version),
            )
        )
    return sorted(out, key=lambda u: u.package)


def floors(report: AuditReport) -> list[Floor]:
    return [
        Floor(u.package.name, u.package.version.spec, floor, u.package.direct)
        for u in report.unresolved
        if (floor := u.suggested_floor) and u.package.version.spec
    ]


def detected_tools(report: AuditReport) -> list[str]:
    names = {m.source.rsplit("/", 1)[-1] for m in report.manifests}
    found = []
    if "poetry.lock" in names:
        found.append("poetry")
    if "uv.lock" in names:
        found.append("uv")
    return found


def _merged_specs(report: AuditReport) -> list[tuple[str, str, bool]]:
    """One (name, spec, direct) per package: the same package can appear at several
    versions (one per subproject); keep the highest target, direct if any is direct."""
    wanted: dict[str, tuple[str, bool]] = {}
    entries = [(u.package, u.target, u.direct) for u in upgrades(report) if u.target]
    entries += [(f.package, f.floor, f.direct) for f in floors(report)]
    for name, version, direct in entries:
        if name in wanted:
            previous, was_direct = wanted[name]
            version = _max_version([previous, version]) or previous
            direct = direct or was_direct
        wanted[name] = (version, direct)
    return [(name, f"{name}>={version}", direct) for name, (version, direct) in wanted.items()]


def commands(report: AuditReport) -> dict[str, list[str]]:
    specs = _merged_specs(report)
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
