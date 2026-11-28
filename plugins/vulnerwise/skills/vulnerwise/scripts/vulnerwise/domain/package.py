"""Project dependencies and the classification of their versions.

Whether a version is *pinned* decides what the audit can conclude. Only a pinned
version can be called affected or not affected; a floating range (``>=2.0``) or an
unknown version is indeterminate whenever it allows an affected version. This is
the first evidence principle of the project, and `PinKind` is where it starts.
"""

from __future__ import annotations

import enum
from dataclasses import dataclass, field

from packaging.specifiers import InvalidSpecifier, SpecifierSet
from packaging.utils import canonicalize_name
from packaging.version import InvalidVersion
from packaging.version import Version as PkgVersion

from vulnerwise.domain.ecosystem import Ecosystem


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

    PINNED only for exact equality (``==1.2.3``, ``===1.2.3``) or a lock file
    version. ``==1.*``, ``>=``, ``~=``, ``<`` and the like are FLOATING. Empty, URL or
    invalid specifiers are UNKNOWN, never guessed.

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
    def from_spec(cls, spec: str | None) -> Version:
        """Classify a PEP 440 specifier read from a manifest.

        A specifier set is pinned when any of its clauses is an exact ``==`` or
        ``===`` without a wildcard, since that clause alone fixes the version.

        Args:
            spec: The specifier text, or None/empty when the manifest gives none.

        Returns:
            The classified version. An invalid specifier becomes UNKNOWN instead of
            raising, so one bad line does not stop the audit.

        Example:
            >>> Version.from_spec("==1.2.3").exact
            '1.2.3'
            >>> Version.from_spec(">=2.0").pin
            <PinKind.FLOATING: 'floating'>
        """
        text = (spec or "").strip()
        if not text:
            return cls("", PinKind.UNKNOWN)
        try:
            specifiers = SpecifierSet(text)
        except InvalidSpecifier:
            return cls(text, PinKind.UNKNOWN)
        for s in specifiers:
            if s.operator in ("==", "===") and not s.version.endswith(".*"):
                return cls(text, PinKind.PINNED, s.version)
        return cls(text, PinKind.FLOATING)

    @classmethod
    def locked(cls, version: str) -> Version:
        """Build a pinned version from a lock file or ``pip freeze`` entry.

        Args:
            version: The resolved version, e.g. ``"5.3.1"``.

        Returns:
            A PINNED version whose `spec` is ``"==<version>"``.
        """
        return cls(f"=={version}", PinKind.PINNED, version)

    def parsed(self) -> PkgVersion | None:
        """Return the exact version as a comparable object.

        Returns:
            The parsed version, or None when the version is not pinned or is not
            valid PEP 440 (some lock files carry local or legacy versions).
        """
        if self.exact is None:
            return None
        try:
            return PkgVersion(self.exact)
        except InvalidVersion:
            return None

    def specifier(self) -> SpecifierSet | None:
        """Return the declared range, used to test floating versions.

        Returns:
            The specifier set, or None when nothing was declared or it is invalid.
        """
        try:
            return SpecifierSet(self.spec) if self.spec else None
        except InvalidSpecifier:
            return None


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
        if self.ecosystem is Ecosystem.PYPI:
            object.__setattr__(self, "name", canonicalize_name(self.name))

    @property
    def evidence(self) -> str:
        """Where the dependency was read, as ``source:line`` (or just ``source``)."""
        return f"{self.source}:{self.line}" if self.line else self.source
