"""Lock files: poetry.lock, uv.lock e Pipfile.lock. Incluem dependências transitivas.

Pacotes vindos de git, caminho local ou URL ficam com versão desconhecida: o número
declarado não garante correspondência com o release publicado no PyPI.
"""

from __future__ import annotations

import json
import tomllib
from pathlib import Path
from typing import Any

from packaging.utils import canonicalize_name

from vulnerwise.adapters.manifests._common import find_line, rel
from vulnerwise.domain.package import Package, PinKind, Version
from vulnerwise.ports.manifest_reader import ManifestKind, ManifestResult

_TOML_NAME_LINE = r'^\s*name\s*=\s*"{name}"\s*$'


def _load_toml(path: Path, source: str, result: ManifestResult) -> tuple[str, dict[str, Any]]:
    text = path.read_text(encoding="utf-8", errors="replace")
    try:
        return text, tomllib.loads(text)
    except tomllib.TOMLDecodeError as exc:
        result.warnings.append(f"{source}: TOML inválido ({exc})")
        return text, {}


class PoetryLockReader:
    name = "poetry.lock"
    kind = ManifestKind.LOCK

    def can_read(self, path: Path) -> bool:
        return path.name == "poetry.lock"

    def read(self, path: Path, root: Path) -> ManifestResult:
        source = rel(path, root)
        result = ManifestResult(source=source, kind=self.kind)
        text, data = _load_toml(path, source, result)
        for entry in data.get("package", []):
            name, version = entry.get("name"), entry.get("version")
            if not name:
                continue
            src_type = entry.get("source", {}).get("type")
            if src_type in ("git", "directory", "file", "url") or not version:
                ver = Version(f"{src_type or 'sem versão'}", PinKind.UNKNOWN)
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
    name = "uv.lock"
    kind = ManifestKind.LOCK

    def can_read(self, path: Path) -> bool:
        return path.name == "uv.lock"

    def read(self, path: Path, root: Path) -> ManifestResult:
        source = rel(path, root)
        result = ManifestResult(source=source, kind=self.kind)
        text, data = _load_toml(path, source, result)
        packages = data.get("package", [])

        direct: set[str] = set()
        for entry in packages:
            src = entry.get("source", {})
            if "editable" in src or "virtual" in src:  # o próprio projeto / workspace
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
                kind = next(iter(src), "sem origem")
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
    name = "Pipfile.lock"
    kind = ManifestKind.LOCK

    def can_read(self, path: Path) -> bool:
        return path.name == "Pipfile.lock"

    def read(self, path: Path, root: Path) -> ManifestResult:
        source = rel(path, root)
        result = ManifestResult(source=source, kind=self.kind)
        text = path.read_text(encoding="utf-8", errors="replace")
        try:
            data = json.loads(text)
        except json.JSONDecodeError as exc:
            result.warnings.append(f"{source}: JSON inválido ({exc})")
            return result
        for section, group in (("default", None), ("develop", "dev")):
            for name, info in data.get(section, {}).items():
                if not isinstance(info, dict):
                    continue
                spec = str(info.get("version", ""))
                if any(k in info for k in ("git", "path", "file", "editable")):
                    ver = Version("origem não registrada", PinKind.UNKNOWN)
                elif spec.startswith("=="):
                    ver = Version.locked(spec[2:])
                else:
                    ver = Version.from_spec(spec)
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
