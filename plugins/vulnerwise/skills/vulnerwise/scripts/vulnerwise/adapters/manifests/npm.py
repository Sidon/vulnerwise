"""npm manifest readers: ``package-lock.json``, ``npm-shrinkwrap.json`` and ``package.json``.

The lock gives the installed version of every package in the tree, so it is the
authority; ``package.json`` adds which dependencies are direct and their group.
Without a lock, ``package.json`` ranges are floating, so their findings are
indeterminate, as for Python. Nothing is installed or run: the files are read as
JSON.

Lock files of every version are read. v2 and v3 (npm 7 and later) list each
installed copy under ``packages``, keyed by its ``node_modules/`` path; v1 (npm 5
and 6) nests them under ``dependencies``. Workspaces are read, not resolved: a
workspace's own ``package.json`` is a separate unit, and the root lock does not
pin its ranges.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from vulnerwise.adapters.ecosystems.npm import NPM, npm_version_from_spec
from vulnerwise.adapters.manifests._common import rel
from vulnerwise.domain.ecosystem import Ecosystem
from vulnerwise.domain.package import Package, PinKind, Version
from vulnerwise.ports.manifest_reader import ManifestKind, ManifestResult

_KEY_LINE = re.compile(r'^\s*"((?:[^"\\]|\\.)*)"\s*:')
_SECTIONS = (
    ("dependencies", None),
    ("devDependencies", "dev"),
    ("optionalDependencies", "optional"),
    ("peerDependencies", "peer"),
)
_ROOT_DEPS = tuple(section for section, _ in _SECTIONS)


def _load(path: Path, source: str, result: ManifestResult) -> tuple[str, dict[str, Any]]:
    """Read a JSON manifest; an invalid file gives a warning and an empty dict."""
    text = path.read_text(encoding="utf-8")
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        result.warnings.append(f"{source}: invalid JSON ignored ({exc.msg}, line {exc.lineno})")
        return text, {}
    if not isinstance(data, dict):
        result.warnings.append(f"{source}: not a JSON object, ignored")
        return text, {}
    return text, data


def _key_lines(text: str) -> dict[str, int]:
    """First line of every JSON object key, for the evidence column."""
    lines: dict[str, int] = {}
    for n, line in enumerate(text.splitlines(), start=1):
        m = _KEY_LINE.match(line)
        if m:
            lines.setdefault(m.group(1), n)
    return lines


def _locked(version: object) -> Version:
    """A pinned version when the lock gives a valid SemVer one; UNKNOWN otherwise.

    Git, tarball and local sources carry a URL or path instead of a version.
    """
    text = str(version or "")
    if NPM.parse(text) is not None:
        return Version.locked(text)
    return Version(text, PinKind.UNKNOWN)


def _group(entry: dict[str, Any]) -> str | None:
    """Dependency group from a lock entry's flags."""
    if entry.get("dev") or entry.get("devOptional"):
        return "dev"
    if entry.get("optional"):
        return "optional"
    return None


class PackageLockReader:
    """Reads ``package-lock.json`` and ``npm-shrinkwrap.json`` (lockfile v1, v2, v3).

    Every installed copy becomes a package, nested ones included, so a vulnerable
    version deep in the tree is found. Links to workspace folders are skipped
    (their real entry is read where it lives), and so is the root project.
    """

    name = "package-lock.json"
    kind = ManifestKind.LOCK

    def can_read(self, path: Path) -> bool:
        """True for ``package-lock.json`` or ``npm-shrinkwrap.json``."""
        return path.name in ("package-lock.json", "npm-shrinkwrap.json")

    def read(self, path: Path, root: Path) -> ManifestResult:
        """Read every installed package; see `ManifestReader.read`."""
        source = rel(path, root)
        result = ManifestResult(source=source, kind=self.kind, ecosystem=Ecosystem.NPM)
        text, data = _load(path, source, result)
        if not data:
            return result
        version = data.get("lockfileVersion", 1)
        if isinstance(version, int) and version > 3:
            result.warnings.append(f"{source}: lockfileVersion {version} is newer; read as v3")
        packages = data.get("packages")
        if isinstance(packages, dict) and packages:
            self._read_packages(packages, text, source, result)
        elif isinstance(data.get("dependencies"), dict):
            self._read_v1(data["dependencies"], source, result)
        else:
            result.warnings.append(f"{source}: no packages found")
        return result

    @staticmethod
    def _read_packages(
        packages: dict[str, Any], text: str, source: str, result: ManifestResult
    ) -> None:
        """Lockfile v2/v3: one entry per ``node_modules/`` path."""
        root_entry = packages.get("", {})
        direct = {n for s in _ROOT_DEPS for n in root_entry.get(s, {}) or {}}
        lines = _key_lines(text)
        for key, entry in packages.items():
            if "node_modules/" not in key or not isinstance(entry, dict) or entry.get("link"):
                continue  # the root, workspace sources and links to them
            name = str(entry.get("name") or key.rsplit("node_modules/", 1)[1])
            top_level = key == f"node_modules/{name}"
            result.packages.append(
                Package(
                    name,
                    _locked(entry.get("version")),
                    source,
                    direct=top_level and name in direct,
                    line=lines.get(key),
                    group=_group(entry),
                    ecosystem=Ecosystem.NPM,
                )
            )

    @staticmethod
    def _read_v1(deps: dict[str, Any], source: str, result: ManifestResult) -> None:
        """Lockfile v1: nested ``dependencies``; which are direct comes from package.json."""
        stack = list(deps.items())
        while stack:
            name, entry = stack.pop(0)
            if not isinstance(entry, dict):
                continue
            version = str(entry.get("version", ""))
            if version.startswith("npm:"):  # alias: "npm:real-name@1.2.3"
                name, _, version = version[4:].rpartition("@")
            result.packages.append(
                Package(
                    name,
                    _locked(version),
                    source,
                    direct=False,
                    group=_group(entry),
                    ecosystem=Ecosystem.NPM,
                )
            )
            stack.extend((entry.get("dependencies") or {}).items())


class PackageJsonReader:
    """Reads the dependency sections of ``package.json``.

    ``dependencies`` are the main group; ``devDependencies``, ``optionalDependencies``
    and ``peerDependencies`` become the groups ``dev``, ``optional`` and ``peer``.
    """

    name = "package.json"
    kind = ManifestKind.DECLARED

    def can_read(self, path: Path) -> bool:
        """True for a file named ``package.json``."""
        return path.name == "package.json"

    def read(self, path: Path, root: Path) -> ManifestResult:
        """Read the declared ranges; see `ManifestReader.read`."""
        source = rel(path, root)
        result = ManifestResult(source=source, kind=self.kind, ecosystem=Ecosystem.NPM)
        text, data = _load(path, source, result)
        rows = text.splitlines()
        for section, group in _SECTIONS:
            deps = data.get(section)
            if not isinstance(deps, dict):
                continue
            start = next((n for n, line in enumerate(rows) if f'"{section}"' in line), len(rows))
            for name, spec in deps.items():
                if not isinstance(spec, str):
                    result.warnings.append(f"{source}: {section}.{name} is not a string, ignored")
                    continue
                line = next(
                    (n + 1 for n in range(start, len(rows)) if f'"{name}"' in rows[n]), None
                )
                result.packages.append(
                    Package(
                        name,
                        npm_version_from_spec(spec),
                        source,
                        direct=True,
                        line=line,
                        group=group,
                        ecosystem=Ecosystem.NPM,
                    )
                )
        return result
