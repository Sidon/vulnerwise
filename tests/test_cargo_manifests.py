"""Cargo manifest readers and cargo commands (stage 14), on hand-written fixtures.

The workspace fixture covers what changes the result: two locked versions of one
crate, a git crate, a crate from another registry, workspace members and path
crates, renamed dependencies, ``workspace = true``, dev, build and target tables,
and a ``target/`` directory tagged with ``CACHEDIR.TAG`` that must not be read.
"""

from __future__ import annotations

from pathlib import Path

from fakes import NOW, FakeSource
from vulnerwise.adapters.ecosystems import ALL_RULES
from vulnerwise.adapters.ecosystems.cargo import cargo_version_from_spec
from vulnerwise.adapters.manifests import default_readers, discover
from vulnerwise.adapters.manifests.cargo import CargoLockReader, CargoTomlReader
from vulnerwise.adapters.reports import remediation
from vulnerwise.application import AuditProject
from vulnerwise.application.resolve import resolve
from vulnerwise.domain import AffectedRange, Ecosystem, PinKind, Vulnerability
from vulnerwise.domain.report import AuditReport

WS = Path(__file__).parent / "fixtures" / "cargo" / "ws"
CRATES = Ecosystem.CRATES_IO


def test_discovery_skips_cache_tagged_target() -> None:
    found = [p.relative_to(WS).as_posix() for p, _ in discover(WS, default_readers())]
    assert found == ["Cargo.lock", "Cargo.toml", "crates/core/Cargo.toml"]


def test_cargo_lock() -> None:
    lock = CargoLockReader().read(WS / "Cargo.lock", WS)
    assert lock.ecosystem is CRATES and not lock.warnings
    got = {(p.name, p.version.exact or p.version.spec, p.direct, p.line) for p in lock.packages}
    assert got == {
        ("cc", "1.0.83", True, 20),
        ("chrono", "0.4.19", True, 25),
        ("internal", "registry", False, 40),  # another registry: version unknown
        ("private", "git", True, 45),
        ("serde", "1.0.100", True, 50),
        ("smallvec", "1.6.0", True, 55),  # a dependency of the member crates/core
        ("time", "0.1.43", True, 60),
        ("time", "0.1.44", True, 65),  # direct by name: the lock lists "time 0.1.43"
        ("winapi", "0.3.9", True, 70),
        ("yaml-rust", "0.4.4", True, 75),
    }
    groups = {p.name: p.group for p in lock.packages}
    assert groups["smallvec"] == "workspace" and groups["time"] is None
    assert {p.version.pin for p in lock.packages if p.name in ("internal", "private")} == {
        PinKind.UNKNOWN
    }


def test_cargo_toml() -> None:
    decl = CargoTomlReader().read(WS / "Cargo.toml", WS)
    got = {(p.name, p.version.spec, p.version.pin, p.group) for p in decl.packages}
    assert got == {
        ("time", "0.1.43", PinKind.FLOATING, None),  # bare = caret
        ("serde", "1.0.100", PinKind.FLOATING, None),  # from [workspace.dependencies]
        ("yaml-rust", "=0.4.4", PinKind.PINNED, None),  # renamed: the real crate name
        ("private", "git", PinKind.UNKNOWN, None),
        ("anyver", "*", PinKind.UNKNOWN, None),
        ("unknownws", "workspace", PinKind.UNKNOWN, None),
        ("chrono", "=0.4.19", PinKind.PINNED, "dev"),
        ("cc", "1.0", PinKind.FLOATING, "build"),
        ("winapi", "0.3", PinKind.FLOATING, None),  # [target.'cfg(windows)'.dependencies]
    }  # the path crate `core` is the project's own and is skipped
    assert all(p.ecosystem is CRATES for p in decl.packages)


def test_cargo_spec_classification() -> None:
    cases = {"=1.2.3": ("pinned", "1.2.3"), "1.2.3": ("floating", None), "^1": ("floating", None),
             "": ("unknown", None), "*": ("unknown", None), "!=1": ("unknown", None)}  # fmt: skip
    for spec, expected in cases.items():
        v = cargo_version_from_spec(spec)
        assert (v.pin.value, v.exact) == expected, spec


def rv(vid: str, name: str, fixed: str) -> Vulnerability:
    return Vulnerability(vid, name, ranges=(AffectedRange(None, fixed),), ecosystem=CRATES)


def _report() -> AuditReport:
    root = WS
    manifests = [r.read(p, root) for p, r in discover(root, default_readers())]
    vulns = [
        rv("RUSTSEC-T", "time", "0.2.23"),
        rv("RUSTSEC-C", "chrono", "0.4.20"),
        rv("RUSTSEC-S", "smallvec", "1.6.1"),
        rv("RUSTSEC-W", "winapi", "0.3.10"),
    ]  # fmt: skip
    return AuditProject([FakeSource(vulns=vulns)], rules=ALL_RULES, clock=lambda: NOW).run(
        "app", manifests
    )


def test_resolution_and_findings() -> None:
    packages, _ = resolve([r.read(p, WS) for p, r in discover(WS, default_readers())])
    chrono = next(p for p in packages if p.name == "chrono" and p.ecosystem is CRATES)
    assert chrono.group == "dev"  # the group comes from Cargo.toml
    # crates/core has no lock of its own: the root Cargo.lock pins its smallvec, so
    # the member's declaration does not add a second, indeterminate finding.
    assert [p.source for p in packages if p.name == "smallvec"] == ["Cargo.lock"]
    rep = _report()
    affected = sorted((f.package.name, f.package.version.exact or "") for f in rep.findings)
    assert affected == [
        ("chrono", "0.4.19"), ("smallvec", "1.6.0"), ("time", "0.1.43"), ("time", "0.1.44"),
        ("winapi", "0.3.9"),
    ]  # fmt: skip


def test_cargo_commands() -> None:
    rep = _report()
    assert remediation.commands(rep)["cargo"] == [
        'cargo add "time@0.2.23" "winapi@0.3.10"',
        'cargo add --dev "chrono@0.4.20"',
        "cargo update -p smallvec@1.6.0 --precise 1.6.1  # a workspace member's dependency: "
        "if its requirement excludes it, raise it in that member's Cargo.toml",
    ]  # smallvec is declared by crates/core only: `cargo add` at the root would misplace it
    assert remediation.detected_tools(rep) == ["cargo"]


def test_cargo_transitive_update_per_locked_version() -> None:
    from vulnerwise.domain import Package, Version
    from vulnerwise.ports import ManifestKind, ManifestResult

    copies = [
        Package("time", Version.locked(v), "Cargo.lock", direct=False, ecosystem=CRATES)
        for v in ("0.1.43", "0.1.44")
    ]
    vuln = Vulnerability(
        "RUSTSEC-T", "time", ranges=(AffectedRange(None, "0.2.23"),), ecosystem=CRATES
    )
    lock = ManifestResult("Cargo.lock", ManifestKind.LOCK, copies, ecosystem=CRATES)
    rep = AuditProject([FakeSource(vulns=[vuln])], rules=ALL_RULES, clock=lambda: NOW).run(
        "x", [lock]
    )
    assert remediation.cargo_commands(rep) == [
        "cargo update -p time@0.1.43 --precise 0.2.23  # transitive: if a dependent's "
        "requirement excludes it, upgrade that dependent",
        "cargo update -p time@0.1.44 --precise 0.2.23  # transitive: if a dependent's "
        "requirement excludes it, upgrade that dependent",
    ]
