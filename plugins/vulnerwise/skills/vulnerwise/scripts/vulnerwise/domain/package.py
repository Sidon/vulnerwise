"""Project dependencies and the classification of their versions.

Whether a version is *pinned* decides what the audit can conclude. Only a pinned
version can be called affected or not affected; a floating range (``>=2.0``) or an
unknown version is indeterminate whenever it allows an affected version. This is
the first evidence principle of the project, and `PinKind` is where it starts.
"""

from __future__ import annotations

import enum
from dataclasses import dataclass, field

from vulnerwise.domain.ecosystem import Ecosystem, normalize_name


class PinKind(enum.Enum):
    """How precisely a dependency's version is known.

    Attributes:
        PINNED: One exact version (``==1.2.3``, a lock file or ``pip freeze``).
        FLOATING: A range that may resolve to several versions (``>=``, ``~=``, ``==1.*``).
        UNKNOWN: No usable version (none declared, ``*``, URL, git, local path).
    """

    PINNED = "pinned"
    FLOATING = "floating"
    UNKNOWN = "unknown"


@dataclass(frozen=True)
class Version:
    """A declared version: the original specifier and how precise it is.

    The classification is done by the ecosystem's reader (for PyPI,
    `vulnerwise.adapters.ecosystems.pypi.version_from_spec`): PINNED only for one
    exact version, FLOATING for a range, UNKNOWN when nothing usable is declared.
    An unknown version is never guessed.

    Attributes:
        spec: The specifier as written in the manifest (``"==1.2.3"``, ``">=2,<3"``);
            empty when none was given.
        pin: The classification of `spec`.
        exact: The single version when `pin` is PINNED, otherwise None.
    """

    spec: str
    pin: PinKind
    exact: str | None = None

    @classmethod
    def locked(cls, version: str) -> Version:
        """Build a pinned version from a lock file or ``pip freeze`` entry.

        Args:
            version: The resolved version, e.g. ``"5.3.1"``.

        Returns:
            A PINNED version whose `spec` is ``"==<version>"``.
        """
        return cls(f"=={version}", PinKind.PINNED, version)


@dataclass(frozen=True)
class Package:
    """A dependency found in the project, with the evidence of where it was read.

    A PyPI name is normalised with PEP 503 rules on creation (``PyYAML`` becomes
    ``pyyaml``), so packages from different manifests compare equal.

    Attributes:
        name: Normalised distribution name.
        version: Declared or resolved version.
        source: Manifest path relative to the project (or ``"pip freeze (...)"``).
        direct: True when the project declares it; False for a transitive
            dependency found only in a lock file or ``pip freeze``.
        line: 1-based line in `source`, when the reader knows it.
        extras: Requested extras, e.g. ``{"security"}``.
        group: Dependency group (``"dev"``, ``"optional:docs"``); None for the main
            dependencies.
        ecosystem: Where the package is published; names are only compared within
            one ecosystem.
    """

    name: str
    version: Version
    source: str
    direct: bool = True
    line: int | None = None
    extras: frozenset[str] = field(default_factory=frozenset)
    group: str | None = None  # e.g. "dev", "optional:docs"; None = main
    ecosystem: Ecosystem = Ecosystem.PYPI

    def __post_init__(self) -> None:
        object.__setattr__(self, "name", normalize_name(self.ecosystem, self.name))

    @property
    def evidence(self) -> str:
        """Where the dependency was read, as ``source:line`` (or just ``source``)."""
        return f"{self.source}:{self.line}" if self.line else self.source
