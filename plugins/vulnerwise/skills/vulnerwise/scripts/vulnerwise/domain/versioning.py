"""What the domain needs to compare versions, without knowing the ecosystem.

Each ecosystem orders versions and writes ranges its own way (PEP 440 for PyPI,
SemVer for npm and Cargo, Go module versions). The evaluation rules are the same
for all of them, so the domain works with opaque `VersionKey` values and intervals
of them, and receives a `VersionScheme` that knows the ecosystem's grammar. The
schemes themselves are adapters (`vulnerwise.adapters.ecosystems`).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Protocol


class VersionKey(Protocol):
    """A parsed version: totally ordered within its scheme.

    ``str()`` gives the version as the scheme normalises it; reports show that form.
    """

    def __lt__(self, other: Any, /) -> bool: ...
    def __le__(self, other: Any, /) -> bool: ...
    def __gt__(self, other: Any, /) -> bool: ...
    def __ge__(self, other: Any, /) -> bool: ...


@dataclass(frozen=True)
class Bound:
    """One end of a version interval.

    Attributes:
        version: The bounding version.
        inclusive: Whether `version` itself belongs to the interval.
    """

    version: VersionKey
    inclusive: bool


@dataclass(frozen=True)
class Interval:
    """A version interval; a missing bound means unbounded on that side.

    Attributes:
        lower: Lowest bound, or None for "since the first version".
        upper: Highest bound, or None for "no upper limit".
    """

    lower: Bound | None
    upper: Bound | None

    def is_empty(self) -> bool:
        """True when no version can lie between the bounds (e.g. ``[2.0, 1.0)``)."""
        if self.lower is None or self.upper is None:
            return False
        lo, up = self.lower, self.upper
        if lo.version != up.version:
            return bool(lo.version > up.version)
        return not (lo.inclusive and up.inclusive)

    def intersect(self, other: Interval) -> Interval:
        """The versions in both intervals (possibly empty)."""
        return Interval(max_lower(self.lower, other.lower), min_upper(self.upper, other.upper))


def max_lower(a: Bound | None, b: Bound | None) -> Bound | None:
    """The tighter (higher) of two lower bounds; exclusive wins on a tie."""
    if a is None or b is None:
        return a or b
    if a.version != b.version:
        return a if a.version > b.version else b
    return a if not a.inclusive else b


def min_upper(a: Bound | None, b: Bound | None) -> Bound | None:
    """The tighter (lower) of two upper bounds; exclusive wins on a tie."""
    if a is None or b is None:
        return a or b
    if a.version != b.version:
        return a if a.version < b.version else b
    return a if not a.inclusive else b


class VersionScheme(Protocol):
    """An ecosystem's version grammar, as the evaluation rules need it.

    Every method answers None or False instead of raising on text it cannot read,
    and callers treat that as missing evidence (indeterminate), never as "safe".

    Attributes:
        grammar: Name of the version grammar for reason texts, e.g. ``"PEP 440"``.
    """

    grammar: str

    def parse(self, text: str) -> VersionKey | None:
        """Parse one version; None when it is not valid in this scheme."""
        ...

    def interval(self, spec: str) -> Interval | None:
        """Turn a declared range into the smallest interval that contains it.

        The interval may be wider than the range (a convex hull): that can only
        make a result indeterminate, never "not affected". None when the range
        cannot be read or compared.
        """
        ...

    def matches(self, spec: str, version: str) -> bool:
        """Tell whether a declared range allows one exact version, pre-releases included.

        False when either cannot be read.
        """
        ...
