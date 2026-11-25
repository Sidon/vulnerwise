"""setup.cfg (configparser) e setup.py (análise estática com ast, nunca executado)."""

from __future__ import annotations

import ast
import configparser
from pathlib import Path

from vulnerwise.adapters.manifests._common import find_line, rel, requirement_to_package
from vulnerwise.ports.manifest_reader import ManifestKind, ManifestResult


def _add(
    req: str, source: str, line: int | None, group: str | None, result: ManifestResult
) -> None:
    pkg, warning = requirement_to_package(req, source, line, group=group)
    if pkg:
        result.packages.append(pkg)
    if warning:
        result.warnings.append(warning)


class SetupCfgReader:
    name = "setup.cfg"
    kind = ManifestKind.DECLARED

    def can_read(self, path: Path) -> bool:
        return path.name == "setup.cfg"

    def read(self, path: Path, root: Path) -> ManifestResult:
        source = rel(path, root)
        result = ManifestResult(source=source, kind=self.kind)
        text = path.read_text(encoding="utf-8", errors="replace")
        cfg = configparser.ConfigParser(interpolation=None)
        try:
            cfg.read_string(text)
        except configparser.Error as exc:
            result.warnings.append(f"{source}: INI inválido ({exc})")
            return result

        sections: list[tuple[str | None, str]] = []
        if cfg.has_option("options", "install_requires"):
            sections.append((None, cfg.get("options", "install_requires")))
        if cfg.has_section("options.extras_require"):
            for extra, value in cfg.items("options.extras_require"):
                sections.append((f"optional:{extra}", value))

        for group, value in sections:
            if value.strip().startswith("file:"):
                result.warnings.append(f"{source}: referência '{value.strip()}' não seguida")
                continue
            for raw in value.splitlines():
                req = raw.split("#")[0].strip()
                if req:
                    _add(req, source, find_line(text, req.split(";")[0].strip()), group, result)
        return result


class SetupPyReader:
    name = "setup.py"
    kind = ManifestKind.DECLARED

    def can_read(self, path: Path) -> bool:
        return path.name == "setup.py"

    def read(self, path: Path, root: Path) -> ManifestResult:
        source = rel(path, root)
        result = ManifestResult(source=source, kind=self.kind)
        try:
            tree = ast.parse(path.read_text(encoding="utf-8", errors="replace"))
        except SyntaxError as exc:
            result.warnings.append(f"{source}: não foi possível analisar ({exc.msg})")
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
            result.warnings.append(f"{source}: chamada setup() não encontrada")
        for call in calls:
            for kw in call.keywords:
                if kw.arg == "install_requires":
                    self._list(kw.value, None, assigned, source, result)
                elif kw.arg == "extras_require":
                    self._extras(kw.value, assigned, source, result)
        return result

    @staticmethod
    def _resolve(node: ast.expr, assigned: dict[str, ast.expr]) -> ast.expr:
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
        node = self._resolve(node, assigned)
        if not isinstance(node, ast.List | ast.Tuple):
            result.warnings.append(
                f"{source}:{node.lineno}: dependências calculadas dinamicamente; não lidas"
            )
            return
        for elt in node.elts:
            if isinstance(elt, ast.Constant) and isinstance(elt.value, str):
                _add(elt.value, source, elt.lineno, group, result)
            else:
                result.warnings.append(f"{source}:{elt.lineno}: item não literal ignorado")

    def _extras(
        self, node: ast.expr, assigned: dict[str, ast.expr], source: str, result: ManifestResult
    ) -> None:
        node = self._resolve(node, assigned)
        if not isinstance(node, ast.Dict):
            result.warnings.append(f"{source}:{node.lineno}: extras_require dinâmico; não lido")
            return
        for key, value in zip(node.keys, node.values, strict=True):
            if isinstance(key, ast.Constant) and isinstance(key.value, str):
                self._list(value, f"optional:{key.value}", assigned, source, result)
