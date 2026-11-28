"""Semantic Versioning 2.0 ordering, shared by the npm, Cargo and Go rules.

Precedence follows semver.org section 11: major, minor and patch numerically; a
pre-release sorts below its release; pre-release identifiers compare numerically
when numeric, lexically otherwise, numeric below alphanumeric, and a shorter list
below a longer one it prefixes. Build metadata never affects precedence.

Range grammars differ per ecosystem, so each one turns its ranges into the
`Comparator` sets defined here, and `set_interval` and `set_matches` evaluate them.
"""

from __future__ import annotations

import functools
import re
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any

from vulnerwise.domain.versioning import Bound, Interval

_IDENT = r"(?:0|[1-9]\d*|\d*[a-zA-Z-][0-9a-zA-Z-]*)"
_SEMVER = re.compile(
    rf"(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)"
    rf"(?:-({_IDENT}(?:\.{_IDENT})*))?"
    r"(?:\+([0-9a-zA-Z-]+(?:\.[0-9a-zA-Z-]+)*))?"
)
_PARTIAL = re.compile(
    r"(\d+|[xX*])(?:\.(\d+|[xX*]))?(?:\.(\d+|[xX*]))?"
    rf"(?:-({_IDENT}(?:\.{_IDENT})*))?"
    r"(?:\+[0-9a-zA-Z-]+(?:\.[0-9a-zA-Z-]+)*)?"
)


@functools.total_ordering
@dataclass(frozen=True, eq=False)
class SemVer:
    """A SemVer 2.0 version, ordered by precedence.

    Equality and hashing follow precedence too, so ``1.0.0+a == 1.0.0+b``.

    Attributes:
        major: Major version.
        minor: Minor version.
        patch: Patch version.
        pre: Pre-release identifiers; empty for a release.
        build: Build metadata, kept only for display (Go's ``+incompatible``).
        prefix: Display prefix, ``"v"`` for Go and empty elsewhere.
    """

    major: int
    minor: int
    patch: int
    pre: tuple[str, ...] = ()
    build: str = ""
    prefix: str = ""

    def _key(self) -> tuple[Any, ...]:
        """Precedence key: a release sorts after all of its pre-releases."""
        pre = tuple((0, int(i), "") if i.isdigit() else (1, 0, i) for i in self.pre)
        return (self.major, self.minor, self.patch, 0 if self.pre else 1, pre)

    def __eq__(self, other: object) -> bool:
        return isinstance(other, SemVer) and self._key() == other._key()

    def __lt__(self, other: object) -> bool:
        if not isinstance(other, SemVer):
            return NotImplemented
        return self._key() < other._key()

    def __hash__(self) -> int:
        return hash(self._key())

    def __str__(self) -> str:
        text = f"{self.prefix}{self.major}.{self.minor}.{self.patch}"
        if self.pre:
            text += "-" + ".".join(self.pre)
        if self.build:
            text += "+" + self.build
        return text


def parse_semver(text: str, prefix: str = "") -> SemVer | None:
    """Parse a full SemVer 2.0 version; None when it is not one.

    Args:
        text: The version, e.g. ``"1.2.3-beta.1+sha.5"``. Surrounding spaces are
            ignored; a leading ``v`` is not accepted here (callers strip it).
        prefix: Display prefix stored on the result.

    Example:
        >>> versions = ["1.0.0", "1.0.0-rc.1", "1.0.0-beta.11", "1.0.0-beta.2"]
        >>> [str(v) for v in sorted(parse_semver(x) for x in versions)]
        ['1.0.0-beta.2', '1.0.0-beta.11', '1.0.0-rc.1', '1.0.0']
        >>> parse_semver("1.2") is None
        True
    """
    m = _SEMVER.fullmatch(text.strip())
    if m is None:
        return None
    major, minor, patch, pre, build = m.groups()
    return SemVer(
        int(major),
        int(minor),
        int(patch),
        tuple(pre.split(".")) if pre else (),
        build or "",
        prefix,
    )


@dataclass(frozen=True)
class Partial:
    """A possibly incomplete version from a range: ``1``, ``1.2``, ``1.x``, ``*``.

    Attributes:
        major: Major, or None for a wildcard.
        minor: Minor, or None when absent or a wildcard.
        patch: Patch, or None when absent or a wildcard.
        pre: Pre-release identifiers, only with a full version.
    """

    major: int | None
    minor: int | None
    patch: int | None
    pre: tuple[str, ...] = ()

    def floor(self) -> SemVer:
        """The lowest version the partial allows, missing parts as zero."""
        return SemVer(self.major or 0, self.minor or 0, self.patch or 0, self.pre)


def parse_partial(text: str) -> Partial | None:
    """Parse a partial version; everything after a wildcard counts as a wildcard.

    Example:
        >>> parse_partial("1.x")
        Partial(major=1, minor=None, patch=None, pre=())
        >>> parse_partial("1.2.3-beta.2").pre
        ('beta', '2')
    """
    m = _PARTIAL.fullmatch(text.strip())
    if m is None:
        return None
    parts: list[int | None] = []
    wild = False
    for g in m.groups()[:3]:
        wild = wild or g is None or not g.isdigit()
        parts.append(None if wild else int(g))
    pre = m.group(4)
    if pre and parts[2] is None:
        return None  # a pre-release needs a full version
    return Partial(parts[0], parts[1], parts[2], tuple(pre.split(".")) if pre else ())


Comparator = tuple[str, SemVer]
"""A primitive comparison: an operator in ``<``, ``<=``, ``>``, ``>=``, ``=`` and a version."""

LOWEST = SemVer(0, 0, 0, ("0",))
"""The lowest SemVer version, ``0.0.0-0``."""

NOTHING: tuple[Comparator, ...] = ((">=", LOWEST), ("<", LOWEST))
"""A comparator set that no version satisfies."""


def _comparator_interval(op: str, v: SemVer) -> Interval:
    """The interval of one primitive comparator."""
    if op == "=":
        return Interval(Bound(v, True), Bound(v, True))
    if op in (">", ">="):
        return Interval(Bound(v, op == ">="), None)
    return Interval(None, Bound(v, op == "<="))


def set_interval(comparators: Sequence[Comparator]) -> Interval:
    """The interval of a comparator set (an AND); empty sets allow every version."""
    out = Interval(None, None)
    for op, v in comparators:
        out = out.intersect(_comparator_interval(op, v))
    return out


def set_matches(comparators: Sequence[Comparator], version: SemVer) -> bool:
    """Whether `version` satisfies every comparator of the set.

    Pre-release restrictions of npm and Cargo are not applied: the answer may say
    yes where the package manager says no, which can only add indeterminate results.
    """
    checks = {
        "=": version.__eq__,
        "<": version.__lt__,
        "<=": version.__le__,
        ">": version.__gt__,
        ">=": version.__ge__,
    }
    return all(checks[op](v) for op, v in comparators)


def _min_lower(a: Bound | None, b: Bound | None) -> Bound | None:
    """The looser (lower) of two lower bounds; inclusive wins on a tie."""
    if a is None or b is None:
        return None
    if a.version != b.version:
        return a if a.version < b.version else b
    return a if a.inclusive else b


def _max_upper(a: Bound | None, b: Bound | None) -> Bound | None:
    """The looser (higher) of two upper bounds; inclusive wins on a tie."""
    if a is None or b is None:
        return None
    if a.version != b.version:
        return a if a.version > b.version else b
    return a if a.inclusive else b


def hull(intervals: Sequence[Interval]) -> Interval:
    """The smallest interval containing every non-empty interval (a union's hull).

    With no non-empty interval, returns an empty one, so nothing overlaps it.
    """
    useful = [i for i in intervals if not i.is_empty()]
    if not useful:
        return Interval(Bound(LOWEST, True), Bound(LOWEST, False))
    lower, upper = useful[0].lower, useful[0].upper
    for i in useful[1:]:
        lower, upper = _min_lower(lower, i.lower), _max_upper(upper, i.upper)
    return Interval(lower, upper)


__all__ = [
    "LOWEST",
    "NOTHING",
    "Comparator",
    "Partial",
    "SemVer",
    "hull",
    "parse_partial",
    "parse_semver",
    "set_interval",
    "set_matches",
]
