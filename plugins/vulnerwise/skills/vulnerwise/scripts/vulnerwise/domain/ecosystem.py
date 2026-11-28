"""Package ecosystems, named exactly as OSV.dev names them.

The same name can mean different packages in different ecosystems (``requests`` on
PyPI and on npm), so every package, query and advisory carries its ecosystem, and
records are only compared or merged within one ecosystem.
"""

from __future__ import annotations

import enum
import re

_PEP503 = re.compile(r"[-_.]+")


class Ecosystem(enum.StrEnum):
    """An ecosystem whose dependencies vulnerwise can audit.

    The value is the OSV.dev ecosystem name, sent as is in queries and matched
    against the ``affected[].package.ecosystem`` field of OSV records. A `StrEnum`
    so that queries holding it stay sortable.
    """

    PYPI = "PyPI"
    NPM = "npm"
    CRATES_IO = "crates.io"
    GO = "Go"


def normalize_name(ecosystem: Ecosystem, name: str) -> str:
    """Normalise a package name so that equivalent spellings compare equal.

    PyPI follows PEP 503: ``-``, ``_`` and ``.`` are equivalent and case does not
    matter. Other ecosystems keep the name as written.

    Example:
        >>> normalize_name(Ecosystem.PYPI, "Ruamel.YAML_clib")
        'ruamel-yaml-clib'
    """
    if ecosystem is Ecosystem.PYPI:
        return _PEP503.sub("-", name).lower()
    return name
