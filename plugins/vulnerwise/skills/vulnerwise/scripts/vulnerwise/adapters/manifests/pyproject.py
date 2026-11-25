"""pyproject.toml: PEP 621, PEP 735 (dependency-groups), uv e Poetry."""

from __future__ import annotations

import tomllib
from pathlib import Path
from typing import Any

from vulnerwise.adapters.manifests._common import find_line, rel, requirement_to_package
from vulnerwise.adapters.manifests.poetry_spec import poetry_to_pep440
from vulnerwise.domain.package import Package, PinKind, Version
from vulnerwise.ports.manifest_reader import ManifestKind, ManifestResult


class PyprojectReader:
    name = "pyproject"
    kind = ManifestKind.DECLARED

    def can_read(self, path: Path) -> bool:
        return path.name == "pyproject.toml"

    def read(self, path: Path, root: Path) -> ManifestResult:
        source = rel(path, root)
        result = ManifestResult(source=source, kind=self.kind)
        text = path.read_text(encoding="utf-8", errors="replace")
        try:
            data = tomllib.loads(text)
        except tomllib.TOMLDecodeError as exc:
            result.warnings.append(f"{source}: TOML inválido ({exc})")
            return result

        project = data.get("project", {})
        tool = data.get("tool", {})
        self._pep508_list(project.get("dependencies", []), None, source, text, result)
        for extra, reqs in project.get("optional-dependencies", {}).items():
            self._pep508_list(reqs, f"optional:{extra}", source, text, result)
        for group, reqs in data.get("dependency-groups", {}).items():
            self._pep508_list(reqs, group, source, text, result)
        uv = tool.get("uv", {})
        self._pep508_list(uv.get("dev-dependencies", []), "dev", source, text, result)

        poetry = tool.get("poetry", {})
        self._poetry_table(poetry.get("dependencies", {}), None, source, text, result)
        self._poetry_table(poetry.get("dev-dependencies", {}), "dev", source, text, result)
        for group, table in poetry.get("group", {}).items():
            self._poetry_table(table.get("dependencies", {}), group, source, text, result)

        if "dynamic" in project and "dependencies" in project["dynamic"]:
            result.warnings.append(
                f"{source}: [project] declara dependencies como dinâmicas; "
                "elas não podem ser lidas sem executar o build"
            )
        return result

    @staticmethod
    def _pep508_list(
        reqs: Any, group: str | None, source: str, text: str, result: ManifestResult
    ) -> None:
        if not isinstance(reqs, list):
            return
        for req in reqs:
            if not isinstance(req, str):
                continue  # ex.: {include-group = "..."} em PEP 735
            name = req.split(";")[0].split("[")[0]
            for sep in "<>=!~@ ":
                name = name.split(sep)[0]
            pkg, warning = requirement_to_package(
                req, source, find_line(text, name.strip()) if name.strip() else None, group=group
            )
            if pkg:
                result.packages.append(pkg)
            if warning:
                result.warnings.append(warning)

    @staticmethod
    def _poetry_table(
        table: Any, group: str | None, source: str, text: str, result: ManifestResult
    ) -> None:
        if not isinstance(table, dict):
            return
        for name, value in table.items():
            if name.lower() == "python":
                continue
            line = find_line(text, name, r"^\s*\"?{name}\"?\s*=")
            entries = value if isinstance(value, list) else [value]
            for entry in entries:
                version = PyprojectReader._poetry_version(entry)
                if version.pin is PinKind.UNKNOWN and version.spec:
                    result.warnings.append(
                        f"{source}:{line or '?'}: restrição Poetry não convertida para "
                        f"PEP 440 em {name} ({version.spec})"
                    )
                result.packages.append(Package(name, version, source, line=line, group=group))

    @staticmethod
    def _poetry_version(entry: Any) -> Version:
        if isinstance(entry, str):
            spec = entry
        elif isinstance(entry, dict):
            for key in ("git", "path", "url"):
                if key in entry:
                    return Version(f"{key} = {entry[key]}", PinKind.UNKNOWN)
            spec = str(entry.get("version", "*"))
        else:
            return Version("", PinKind.UNKNOWN)
        converted = poetry_to_pep440(spec)
        if converted is None:
            return Version(spec, PinKind.UNKNOWN)
        return Version.from_spec(converted)
