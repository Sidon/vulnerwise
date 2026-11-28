"""Package ecosystems, named exactly as OSV.dev names them.

The same name can mean different packages in different ecosystems (``requests`` on
PyPI and on npm), so every package, query and advisory carries its ecosystem, and
records are only compared or merged within one ecosystem.
"""

from __future__ import annotations

import enum


class Ecosystem(enum.StrEnum):
    """An ecosystem whose dependencies vulnerwise can audit.

    The value is the OSV.dev ecosystem name, sent as is in queries and matched
    against the ``affected[].package.ecosystem`` field of OSV records. A `StrEnum`
    so that queries holding it stay sortable.
    """

    PYPI = "PyPI"
