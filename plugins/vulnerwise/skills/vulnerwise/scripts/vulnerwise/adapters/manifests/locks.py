"""Lock file readers: ``poetry.lock``, ``uv.lock`` and ``Pipfile.lock``.

Lock files pin every dependency, transitive ones included, so they turn floating
declarations into exact versions. Packages from git, a local path or a URL get an
UNKNOWN version: the number recorded for them does not guarantee a match with the
release published on PyPI.
"""

from __future__ import annotations

import json
import tomllib
from pathlib import Path
from typing import Any

from packaging.utils import canonicalize_name

from vulnerwise.adapters.ecosystems.pypi import version_from_spec
from vulnerwise.adapters.manifests._common import find_line, rel
from vulnerwise.domain.package import Package, PinKind, Version
from vulnerwise.ports.manifest_reader import ManifestKind, ManifestResult

_TOML_NAME_LINE = r'^\s*name\s*=\s*"{name}"\s*$'


def _load_toml(path: Path, source: str, result: ManifestResult) -> tuple[str, dict[str, Any]]:
    """Read and parse a TOML lock file; on invalid TOML add a warning and return ``{}``."""
    text = path.read_text(encoding="utf-8", errors="replace")
    try:
        return text, tomllib.loads(text)
    except tomllib.TOMLDecodeError as exc:
        result.warnings.append(f"{source}: invalid TOML ({exc})")
        return text, {}


class PoetryLockReader:
    """Reads ``poetry.lock``.

    Every package is recorded as transitive; the declaration in ``pyproject.toml``
    marks the direct ones when both are present. Groups other than ``main`` are
    kept (e.g. ``"dev"``).
    """

    name = "poetry.lock"
    kind = ManifestKind.LOCK

    def can_read(self, path: Path) -> bool:
        """True for a file named ``poetry.lock``."""
        return path.name == "poetry.lock"

    def read(self, path: Path, root: Path) -> ManifestResult:
        """Read every locked package; see `ManifestReader.read`."""
        source = rel(path, root)
        result = ManifestResult(source=source, kind=self.kind)
        text, data = _load_toml(path, source, result)
        for entry in data.get("package", []):
            name, version = entry.get("name"), entry.get("version")
            if not name:
                continue
            src_type = entry.get("source", {}).get("type")
            if src_type in ("git", "directory", "file", "url") or not version:
                ver = Version(f"{src_type or 'no version'}", PinKind.UNKNOWN)
            else:
                ver = Version.locked(str(version))
            groups = entry.get("groups") or [entry.get("category", "main")]
            group = None if "main" in groups else ",".join(groups)
            result.packages.append(
                Package(
                    name,
                    ver,
                    source,
                    direct=False,
                    line=find_line(text, name, _TOML_NAME_LINE),
                    group=group,
                )
            )
        return result


class UvLockReader:
    """Reads ``uv.lock``.

    Direct dependencies are the ones listed by the project's own entry (the
    editable or virtual package, including workspace members, optional and dev
    dependencies). Only registry packages get a pinned version.
    """

    name = "uv.lock"
    kind = ManifestKind.LOCK

    def can_read(self, path: Path) -> bool:
        """True for a file named ``uv.lock``."""
        return path.name == "uv.lock"

    def read(self, path: Path, root: Path) -> ManifestResult:
        """Read every locked package except the project itself; see `ManifestReader.read`."""
        source = rel(path, root)
        result = ManifestResult(source=source, kind=self.kind)
        text, data = _load_toml(path, source, result)
        packages = data.get("package", [])

        direct: set[str] = set()
        for entry in packages:
            src = entry.get("source", {})
            if "editable" in src or "virtual" in src:  # the project itself / workspace
                direct |= {canonicalize_name(d["name"]) for d in entry.get("dependencies", [])}
                for deps in entry.get("optional-dependencies", {}).values():
                    direct |= {canonicalize_name(d["name"]) for d in deps}
                for deps in entry.get("dev-dependencies", {}).values():
                    direct |= {canonicalize_name(d["name"]) for d in deps}

        for entry in packages:
            name, version = entry.get("name"), entry.get("version")
            src = entry.get("source", {})
            if not name or "editable" in src or "virtual" in src:
                continue
            if "registry" in src and version:
                ver = Version.locked(str(version))
            else:
                kind = next(iter(src), "no source")
                ver = Version(f"{kind}", PinKind.UNKNOWN)
            result.packages.append(
                Package(
                    name,
                    ver,
                    source,
                    direct=canonicalize_name(name) in direct,
                    line=find_line(text, name, _TOML_NAME_LINE),
                )
            )
        return result


class PipfileLockReader:
    """Reads ``Pipfile.lock`` (JSON): the ``default`` and ``develop`` sections."""

    name = "Pipfile.lock"
    kind = ManifestKind.LOCK

    def can_read(self, path: Path) -> bool:
        """True for a file named ``Pipfile.lock``."""
        return path.name == "Pipfile.lock"

    def read(self, path: Path, root: Path) -> ManifestResult:
        """Read both sections; invalid JSON gives a warning and no packages."""
        source = rel(path, root)
        result = ManifestResult(source=source, kind=self.kind)
        text = path.read_text(encoding="utf-8", errors="replace")
        try:
            data = json.loads(text)
        except json.JSONDecodeError as exc:
            result.warnings.append(f"{source}: invalid JSON ({exc})")
            return result
        for section, group in (("default", None), ("develop", "dev")):
            for name, info in data.get(section, {}).items():
                if not isinstance(info, dict):
                    continue
                spec = str(info.get("version", ""))
                if any(k in info for k in ("git", "path", "file", "editable")):
                    ver = Version("source not recorded", PinKind.UNKNOWN)
                elif spec.startswith("=="):
                    ver = Version.locked(spec[2:])
                else:
                    ver = version_from_spec(spec)
                result.packages.append(
                    Package(
                        name,
                        ver,
                        source,
                        direct=False,
                        line=find_line(text, name, r'^\s*"{name}"\s*:'),
                        group=group,
                    )
                )
        return result
