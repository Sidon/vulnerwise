"""Cargo manifest readers: ``Cargo.lock`` and ``Cargo.toml``.

``Cargo.lock`` pins every crate in the build, so it is the authority. It does not
say which crates are dev or build dependencies; ``Cargo.toml`` adds that, and
which crates are direct. Without a lock, ``Cargo.toml`` requirements are floating
(a bare ``1.2`` means ``^1.2``), so their findings are indeterminate. Nothing is
built or run: both files are read as TOML.

Only crates from crates.io get a pinned version. Git sources and other registries
are UNKNOWN, since OSV's crates.io advisories may not describe them; path crates
and the workspace members themselves are the project, not dependencies.
"""

from __future__ import annotations

import re
import tomllib
from pathlib import Path
from typing import Any

from vulnerwise.adapters.ecosystems.cargo import CARGO, cargo_version_from_spec
from vulnerwise.adapters.manifests._common import find_line, load_toml, rel
from vulnerwise.domain.ecosystem import Ecosystem
from vulnerwise.domain.package import Package, PinKind, Version
from vulnerwise.ports.manifest_reader import ManifestKind, ManifestResult

_CRATES_IO = (
    "registry+https://github.com/rust-lang/crates.io-index",
    "sparse+https://index.crates.io/",
)
_SECTIONS = (("dependencies", None), ("dev-dependencies", "dev"), ("build-dependencies", "build"))
_DECL_LINE = r'^\s*"?{name}"?\s*(=|\.)'


def _block_lines(text: str) -> dict[tuple[str, str], int]:
    """Line of each ``name = "..."`` in ``Cargo.lock``, keyed by (name, version)."""
    lines: dict[tuple[str, str], int] = {}
    name: tuple[str, int] | None = None
    for n, line in enumerate(text.splitlines(), start=1):
        if line.startswith("[[package]]"):
            name = None
        elif m := re.match(r'\s*name\s*=\s*"([^"]+)"', line):
            name = (m.group(1), n)
        elif (m := re.match(r'\s*version\s*=\s*"([^"]+)"', line)) and name is not None:
            lines.setdefault((name[0], m.group(1)), name[1])
    return lines


def _root_package(manifest: Path) -> str | None:
    """Name of the ``[package]`` in a ``Cargo.toml``; None for a virtual workspace."""
    try:
        data = tomllib.loads(manifest.read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError):
        return None
    name = (data.get("package") or {}).get("name")
    return str(name) if name else None


def _dependency_name(entry: str) -> str:
    """Crate name of a ``Cargo.lock`` dependency entry: ``"time 0.1.43 (registry+...)"``."""
    return entry.split(" ", 1)[0]


class CargoLockReader:
    """Reads ``Cargo.lock`` (format versions 1 to 4).

    Direct crates are the dependencies of the workspace members (the packages
    without a ``source``); several versions of one crate each become a package. A
    crate that only other members depend on, not the root package named in the
    ``Cargo.toml`` next to the lock, gets the group ``workspace``, so an upgrade is
    not proposed for the wrong package.
    """

    name = "Cargo.lock"
    kind = ManifestKind.LOCK

    def can_read(self, path: Path) -> bool:
        """True for a file named ``Cargo.lock``."""
        return path.name == "Cargo.lock"

    def read(self, path: Path, root: Path) -> ManifestResult:
        """Read every locked crate except the workspace members; see `ManifestReader.read`."""
        source = rel(path, root)
        result = ManifestResult(source=source, kind=self.kind, ecosystem=Ecosystem.CRATES_IO)
        text, data = load_toml(path, source, result)
        packages = [p for p in data.get("package", []) if isinstance(p, dict)]
        members = [p for p in packages if "source" not in p]
        root_name = _root_package(path.parent / "Cargo.toml")
        root_deps = {
            _dependency_name(d)
            for m in members
            if m.get("name") == root_name
            for d in m.get("dependencies", [])
        }
        direct = {_dependency_name(d) for m in members for d in m.get("dependencies", [])}
        lines = _block_lines(text)
        for entry in packages:
            if "source" not in entry:
                continue  # a workspace member or path crate: the project itself
            name, version = str(entry.get("name", "")), str(entry.get("version", ""))
            src = str(entry["source"])
            if src.startswith(_CRATES_IO) and CARGO.parse(version) is not None:
                ver = Version.locked(version)
            else:
                ver = Version(src.split("+", 1)[0], PinKind.UNKNOWN)
            result.packages.append(
                Package(
                    name,
                    ver,
                    source,
                    direct=name in direct,
                    line=lines.get((name, version)),
                    group=None if name in root_deps or name not in direct else "workspace",
                    ecosystem=Ecosystem.CRATES_IO,
                )
            )
        return result


def _tables(data: dict[str, Any]) -> list[tuple[str | None, dict[str, Any]]]:
    """Every dependency table with its group, ``[target.'cfg(...)'.*]`` ones included."""
    scopes = [data, *(t for t in (data.get("target") or {}).values() if isinstance(t, dict))]
    out: list[tuple[str | None, dict[str, Any]]] = []
    for scope in scopes:
        for section, group in _SECTIONS:
            table = scope.get(section)
            if isinstance(table, dict):
                out.append((group, table))
    return out


class CargoTomlReader:
    """Reads the dependency tables of ``Cargo.toml``.

    ``[dependencies]`` is the main group, ``[dev-dependencies]`` and
    ``[build-dependencies]`` become ``dev`` and ``build``, including their
    ``[target.'cfg(...)']`` variants. A renamed dependency (``package = "..."``) is
    read under the real crate name. Path dependencies are skipped (they are the
    project's own crates). Git dependencies, and ``workspace = true`` ones whose
    version lives in another file, have an unknown version.
    """

    name = "Cargo.toml"
    kind = ManifestKind.DECLARED

    def can_read(self, path: Path) -> bool:
        """True for a file named ``Cargo.toml``."""
        return path.name == "Cargo.toml"

    def read(self, path: Path, root: Path) -> ManifestResult:
        """Read the declared requirements; see `ManifestReader.read`."""
        source = rel(path, root)
        result = ManifestResult(source=source, kind=self.kind, ecosystem=Ecosystem.CRATES_IO)
        text, data = load_toml(path, source, result)
        shared = (data.get("workspace") or {}).get("dependencies") or {}
        for group, table in _tables(data):
            for key, value in table.items():
                spec = self._spec(value, shared.get(key))
                if spec is None:
                    continue
                name = str(value.get("package", key)) if isinstance(value, dict) else key
                result.packages.append(
                    Package(
                        name,
                        spec,
                        source,
                        direct=True,
                        line=find_line(text, key, _DECL_LINE),
                        group=group,
                        ecosystem=Ecosystem.CRATES_IO,
                    )
                )
        return result

    @staticmethod
    def _spec(value: object, shared: object) -> Version | None:
        """The version of one dependency entry; None for a path dependency (skipped)."""
        if isinstance(value, str):
            return cargo_version_from_spec(value)
        if not isinstance(value, dict):
            return Version("", PinKind.UNKNOWN)
        if value.get("workspace") is True:
            if isinstance(shared, str | dict):
                return CargoTomlReader._spec(shared, None)
            return Version("workspace", PinKind.UNKNOWN)
        if "git" in value:
            return Version("git", PinKind.UNKNOWN)
        if "path" in value and "version" not in value:
            return None
        return cargo_version_from_spec(str(value.get("version", "")))
