"""npm manifest readers (stage 13b), on small hand-written fixtures.

The fixtures cover the cases that change the result: nested copies of a package,
dev and optional flags, aliases, links to workspaces, git dependencies, scoped
names, lockfile v1, and a broken file.
"""

from __future__ import annotations

from pathlib import Path

from fakes import NOW, FakeSource
from vulnerwise.adapters.ecosystems import ALL_RULES
from vulnerwise.adapters.ecosystems.npm import npm_version_from_spec
from vulnerwise.adapters.manifests import default_readers, discover
from vulnerwise.adapters.manifests.npm import PackageJsonReader, PackageLockReader
from vulnerwise.application import AuditProject
from vulnerwise.application.resolve import resolve
from vulnerwise.domain import AffectedRange, Ecosystem, PinKind, Status, Vulnerability
from vulnerwise.ports import ManifestResult

NPM_DIR = Path(__file__).parent / "fixtures" / "npm"


def read(sub: str) -> list[ManifestResult]:
    root = NPM_DIR / sub
    return [reader.read(path, root) for path, reader in discover(root, default_readers())]


def test_discovery_finds_both_files() -> None:
    found = [(p.name, type(r).__name__) for p, r in discover(NPM_DIR / "v3", default_readers())]
    assert found == [
        ("package-lock.json", "PackageLockReader"),
        ("package.json", "PackageJsonReader"),
    ]


def test_lock_v3() -> None:
    lock = PackageLockReader().read(NPM_DIR / "v3/package-lock.json", NPM_DIR / "v3")
    assert lock.ecosystem is Ecosystem.NPM and not lock.warnings
    got = {
        (p.name, p.version.exact or p.version.pin.value, p.direct, p.group, p.line)
        for p in lock.packages
    }
    assert got == {
        ("@types/node", "20.1.7", True, "dev", 24),
        ("express", "4.17.1", True, None, 28),
        ("lodash", "4.17.10", False, None, 34),  # nested copy under express
        ("fsevents", "2.3.3", True, "optional", 37),
        ("lodash", "4.17.15", True, None, 41),
        ("my-utils", "unknown", True, None, 44),  # git source: no version
        ("qs", "6.7.0", False, None, 47),
        ("underscore", "1.12.0", False, None, 54),  # alias resolved to the real name
    }
    assert all(p.ecosystem is Ecosystem.NPM for p in lock.packages)


def test_package_json() -> None:
    decl = PackageJsonReader().read(NPM_DIR / "v3/package.json", NPM_DIR / "v3")
    got = {(p.name, p.version.pin, p.group, p.line) for p in decl.packages}
    assert got == {
        ("express", PinKind.FLOATING, None, 6),
        ("lodash", PinKind.PINNED, None, 7),
        ("my-utils", PinKind.UNKNOWN, None, 8),
        ("underscore-alias", PinKind.UNKNOWN, None, 9),
        ("@types/node", PinKind.FLOATING, "dev", 12),
        ("fsevents", PinKind.UNKNOWN, "optional", 15),
    }


def test_lock_wins_and_declaration_marks_direct() -> None:
    packages, warnings = resolve(read("v3"))
    lodash = sorted(p.version.exact or "" for p in packages if p.name == "lodash")
    assert lodash == ["4.17.10", "4.17.15"]
    assert {p.name for p in packages} >= {"express", "qs", "underscore", "@types/node"}
    # The alias name is not in the lock (it holds the real name), so it is kept from
    # package.json, with the usual warning.
    assert any("underscore-alias declared in package.json" in w for w in warnings)


def test_lock_v1_nested_and_alias() -> None:
    packages, _ = resolve(read("v1"))
    got = {(p.name, p.version.exact, p.direct, p.group) for p in packages}
    assert got == {
        ("minimist", "1.2.0", True, None),
        ("mocha", "8.0.1", True, "dev"),
        ("minimist", "0.0.8", True, "dev"),  # direct: the name is declared
        ("lodash", "4.17.4", False, None),
    }


def test_broken_lock_is_a_warning() -> None:
    [result] = read("broken")
    assert result.packages == []
    assert result.warnings and "invalid JSON ignored" in result.warnings[0]


def test_npm_spec_classification() -> None:
    cases = {
        "4.17.15": ("pinned", "4.17.15"),
        "=4.17.15": ("pinned", "4.17.15"),
        "v4.17.15": ("pinned", "4.17.15"),
        "^4.17.0": ("floating", None),
        ">=1 <2 || 3.x": ("floating", None),
        "": ("unknown", None),
        "*": ("unknown", None),
        "latest": ("unknown", None),
        "file:../lib": ("unknown", None),
        "workspace:*": ("unknown", None),
        "not a range": ("unknown", None),
    }
    for spec, expected in cases.items():
        v = npm_version_from_spec(spec)
        assert (v.pin.value, v.exact) == expected, spec


def test_nested_vulnerable_copy_is_found() -> None:
    vuln = Vulnerability(
        "CVE-2020-8203",
        "lodash",
        ranges=(AffectedRange("3.7.0", "4.17.19"),),
        ecosystem=Ecosystem.NPM,
    )
    report = AuditProject([FakeSource(vulns=[vuln])], rules=ALL_RULES, clock=lambda: NOW).run(
        "demo-web", read("v3")
    )
    found = sorted(
        (f.package.version.exact or "", f.package.direct, f.status) for f in report.findings
    )
    assert found == [("4.17.10", False, Status.AFFECTED), ("4.17.15", True, Status.AFFECTED)]
