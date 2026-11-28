"""The hexagonal boundaries hold: the domain depends on nothing but itself.

`domain/` must not know which ecosystem it compares (no ``packaging``) and must
not reach out to ports or adapters. Imports are read from the syntax tree, so
docstring examples, which may import adapters, do not count.
"""

from __future__ import annotations

import ast
from pathlib import Path

import pytest
from packaging.utils import canonicalize_name

from vulnerwise.domain.ecosystem import Ecosystem, normalize_name

DOMAIN = (
    Path(__file__).resolve().parents[1]
    / "plugins/vulnerwise/skills/vulnerwise/scripts/vulnerwise/domain"
)
FORBIDDEN = ("packaging", "vulnerwise.adapters", "vulnerwise.ports", "vulnerwise.application")


def _imports(path: Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    names: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names.update(a.name for a in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
            names.add(node.module)
    return names


@pytest.mark.parametrize("path", sorted(DOMAIN.glob("*.py")), ids=lambda p: p.name)
def test_domain_imports_only_the_domain_and_stdlib(path: Path) -> None:
    bad = sorted(
        n for n in _imports(path) if any(n == f or n.startswith(f + ".") for f in FORBIDDEN)
    )
    assert not bad, f"{path.name} imports {bad}"


@pytest.mark.parametrize(
    "name",
    ["Django", "PyYAML", "ruamel.yaml.clib", "zope.interface", "Flask_SQLAlchemy",
     "python-dateutil", "a__b..c--d", "requests", "jaraco.text", "backports_zoneinfo"],
)  # fmt: skip
def test_pypi_names_normalise_like_packaging(name: str) -> None:
    assert normalize_name(Ecosystem.PYPI, name) == canonicalize_name(name)
