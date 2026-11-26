"""Readers for ``setup.cfg`` (configparser) and ``setup.py`` (``ast``, never executed).

``setup.py`` is a program, and running it could execute anything. It is parsed
statically instead: literal lists passed to ``setup(install_requires=...,
extras_require=...)`` are read, including through a module-level variable. Lists
built at runtime cannot be read, and the reader says so in a warning.
"""

from __future__ import annotations

import ast
import configparser
from pathlib import Path

from vulnerwise.adapters.manifests._common import find_line, rel, requirement_to_package
from vulnerwise.ports.manifest_reader import ManifestKind, ManifestResult


def _add(
    req: str, source: str, line: int | None, group: str | None, result: ManifestResult
) -> None:
    """Add one requirement string to `result`, or its warning."""
    pkg, warning = requirement_to_package(req, source, line, group=group)
    if pkg:
        result.packages.append(pkg)
    if warning:
        result.warnings.append(warning)


class SetupCfgReader:
    """Reads ``[options] install_requires`` and ``[options.extras_require]`` from ``setup.cfg``.

    ``file:`` references are not followed; they are reported.
    """

    name = "setup.cfg"
    kind = ManifestKind.DECLARED

    def can_read(self, path: Path) -> bool:
        """True for a file named ``setup.cfg``."""
        return path.name == "setup.cfg"

    def read(self, path: Path, root: Path) -> ManifestResult:
        """Read the requirements; invalid INI gives a warning. See `ManifestReader.read`."""
        source = rel(path, root)
        result = ManifestResult(source=source, kind=self.kind)
        text = path.read_text(encoding="utf-8", errors="replace")
        cfg = configparser.ConfigParser(interpolation=None)
        try:
            cfg.read_string(text)
        except configparser.Error as exc:
            result.warnings.append(f"{source}: invalid INI ({exc})")
            return result

        sections: list[tuple[str | None, str]] = []
        if cfg.has_option("options", "install_requires"):
            sections.append((None, cfg.get("options", "install_requires")))
        if cfg.has_section("options.extras_require"):
            for extra, value in cfg.items("options.extras_require"):
                sections.append((f"optional:{extra}", value))

        for group, value in sections:
            if value.strip().startswith("file:"):
                result.warnings.append(f"{source}: reference '{value.strip()}' not followed")
                continue
            for raw in value.splitlines():
                req = raw.split("#")[0].strip()
                if req:
                    _add(req, source, find_line(text, req.split(";")[0].strip()), group, result)
        return result


class SetupPyReader:
    """Reads literal dependency lists from ``setup.py`` without executing it."""

    name = "setup.py"
    kind = ManifestKind.DECLARED

    def can_read(self, path: Path) -> bool:
        """True for a file named ``setup.py``."""
        return path.name == "setup.py"

    def read(self, path: Path, root: Path) -> ManifestResult:
        """Parse the file and read every ``setup()`` call; see `ManifestReader.read`."""
        source = rel(path, root)
        result = ManifestResult(source=source, kind=self.kind)
        try:
            tree = ast.parse(path.read_text(encoding="utf-8", errors="replace"))
        except SyntaxError as exc:
            result.warnings.append(f"{source}: could not be parsed ({exc.msg})")
            return result

        assigned: dict[str, ast.expr] = {}
        for node in tree.body:
            if isinstance(node, ast.Assign) and len(node.targets) == 1:
                target = node.targets[0]
                if isinstance(target, ast.Name):
                    assigned[target.id] = node.value

        calls = [
            n
            for n in ast.walk(tree)
            if isinstance(n, ast.Call)
            and (
                (isinstance(n.func, ast.Name) and n.func.id == "setup")
                or (isinstance(n.func, ast.Attribute) and n.func.attr == "setup")
            )
        ]
        if not calls:
            result.warnings.append(f"{source}: setup() call not found")
        for call in calls:
            for kw in call.keywords:
                if kw.arg == "install_requires":
                    self._list(kw.value, None, assigned, source, result)
                elif kw.arg == "extras_require":
                    self._extras(kw.value, assigned, source, result)
        return result

    @staticmethod
    def _resolve(node: ast.expr, assigned: dict[str, ast.expr]) -> ast.expr:
        """Follow a name to its module-level assignment, one level deep."""
        if isinstance(node, ast.Name) and node.id in assigned:
            return assigned[node.id]
        return node

    def _list(
        self,
        node: ast.expr,
        group: str | None,
        assigned: dict[str, ast.expr],
        source: str,
        result: ManifestResult,
    ) -> None:
        """Read a literal list or tuple of strings; anything else becomes a warning."""
        node = self._resolve(node, assigned)
        if not isinstance(node, ast.List | ast.Tuple):
            result.warnings.append(
                f"{source}:{node.lineno}: dependencies computed dynamically; not read"
            )
            return
        for elt in node.elts:
            if isinstance(elt, ast.Constant) and isinstance(elt.value, str):
                _add(elt.value, source, elt.lineno, group, result)
            else:
                result.warnings.append(f"{source}:{elt.lineno}: non-literal item ignored")

    def _extras(
        self, node: ast.expr, assigned: dict[str, ast.expr], source: str, result: ManifestResult
    ) -> None:
        """Read a literal ``extras_require`` dict; each key becomes ``optional:<key>``."""
        node = self._resolve(node, assigned)
        if not isinstance(node, ast.Dict):
            result.warnings.append(f"{source}:{node.lineno}: dynamic extras_require; not read")
            return
        for key, value in zip(node.keys, node.values, strict=True):
            if isinstance(key, ast.Constant) and isinstance(key.value, str):
                self._list(value, f"optional:{key.value}", assigned, source, result)
