"""Cargo rules: SemVer 2.0 versions and Cargo version requirements.

Requirements follow the Cargo reference ("Specifying dependencies"): a bare
version is a caret requirement (``1.2`` means ``^1.2``), requirements separated
by commas must all hold, and ``~``, ``*`` wildcards and ``=``, ``<``, ``<=``,
``>``, ``>=`` comparisons are supported. ``^1.2.3`` is ``>=1.2.3, <2.0.0``.

As for npm, pre-release restrictions are not applied, so an interval may be
wider than what Cargo would resolve: conservative, it can only add indeterminate
results.
"""

from __future__ import annotations

import re

from vulnerwise.adapters.ecosystems.semver import (
    Comparator,
    Partial,
    SemVer,
    parse_partial,
    parse_semver,
    set_interval,
    set_matches,
)
from vulnerwise.domain.ecosystem import Ecosystem
from vulnerwise.domain.package import PinKind, Version
from vulnerwise.domain.versioning import Interval

_REQ = re.compile(r"(=|>=|>|<=|<|~|\^)?\s*(.+)")
_WILDCARD = re.compile(r"[*xX]")


def _next(major: int, minor: int | None) -> SemVer:
    """The first version after a partial's last given part: ``1`` -> 2.0.0, ``1.2`` -> 1.3.0."""
    if minor is None:
        return SemVer(major + 1, 0, 0)
    return SemVer(major, minor + 1, 0)


def _caret(p: Partial, major: int) -> tuple[Comparator, ...]:
    """Changes that keep the left-most non-zero part (``^0.0`` and ``^0`` included)."""
    if major or p.minor is None:
        upper = SemVer(major + 1, 0, 0)
    elif p.minor or p.patch is None:
        upper = SemVer(0, p.minor + 1, 0)
    else:
        upper = SemVer(0, 0, p.patch + 1)
    return ((">=", p.floor()), ("<", upper))


def _requirement(text: str) -> tuple[Comparator, ...] | None:
    """Desugar one comma-separated requirement; None when it is not valid."""
    m = _REQ.fullmatch(text.strip())
    if m is None:
        return None
    op, body = m.group(1) or "", m.group(2).strip()
    p = parse_partial(body)
    if p is None:
        return None
    if p.major is None or _WILDCARD.search(body):
        # Wildcards: `*`, `1.*`, `1.2.*`; Cargo allows them only without an operator.
        if op:
            return None
        if p.major is None:
            return ()
        return ((">=", p.floor()), ("<", _next(p.major, p.minor)))
    major, full = p.major, p.patch is not None
    nxt = _next(major, p.minor)
    if op in ("", "^"):
        return _caret(p, major)
    if op == "~":
        upper = SemVer(major + 1, 0, 0) if p.minor is None else SemVer(major, p.minor + 1, 0)
        return ((">=", p.floor()), ("<", upper))
    if op == "=":
        return (("=", p.floor()),) if full else ((">=", p.floor()), ("<", nxt))
    if op == ">":
        return ((">", p.floor()),) if full else ((">=", nxt),)
    if op == "<=":
        return (("<=", p.floor()),) if full else (("<", nxt),)
    return ((op, p.floor()),)  # >= and < with missing parts as zero


def requirement_set(spec: str) -> tuple[Comparator, ...] | None:
    """Parse a Cargo version requirement into primitive comparators.

    Args:
        spec: The requirement from ``Cargo.toml``, e.g. ``">=1.2, <1.5"``; empty or
            ``*`` means any version.

    Returns:
        The comparators that must all hold, or None when any part is invalid.

    Example:
        >>> [(op, str(v)) for op, v in requirement_set("0.2")]
        [('>=', '0.2.0'), ('<', '0.3.0')]
        >>> [(op, str(v)) for op, v in requirement_set(">=1.2, <1.5")]
        [('>=', '1.2.0'), ('<', '1.5.0')]
        >>> requirement_set("!=1.2") is None
        True
    """
    if not spec.strip():
        return ()
    out: list[Comparator] = []
    for part in spec.split(","):
        req = _requirement(part)
        if req is None:
            return None
        out.extend(req)
    return tuple(out)


def cargo_version_from_spec(spec: str | None) -> Version:
    """Classify a version requirement from ``Cargo.toml``.

    PINNED only for an exact ``=1.2.3``: a bare ``1.2.3`` is a caret requirement
    in Cargo, so it is FLOATING. Empty and ``*`` are UNKNOWN, like a dependency
    with no version; an invalid requirement is UNKNOWN too.

    Example:
        >>> cargo_version_from_spec("=0.1.43").exact, cargo_version_from_spec("0.1.43").pin.value
        ('0.1.43', 'floating')
    """
    text = (spec or "").strip()
    if text in ("", "*"):
        return Version(text, PinKind.UNKNOWN)
    req = requirement_set(text)
    if req is None:
        return Version(text, PinKind.UNKNOWN)
    if len(req) == 1 and req[0][0] == "=":
        return Version(text, PinKind.PINNED, str(req[0][1]))
    return Version(text, PinKind.FLOATING)


class CargoRules:
    """`EcosystemRules` for crates.io. Stateless; use the shared `CARGO` instance."""

    ecosystem = Ecosystem.CRATES_IO
    grammar = "SemVer"

    def parse(self, text: str) -> SemVer | None:
        """Parse an exact version as written in ``Cargo.lock``."""
        return parse_semver(text)

    def interval(self, spec: str) -> Interval | None:
        """The interval of a requirement; None when it cannot be read.

        Example:
            >>> i = CARGO.interval("^0.0.3")
            >>> str(i.lower.version), str(i.upper.version)
            ('0.0.3', '0.0.4')
        """
        req = requirement_set(spec)
        return None if req is None else set_interval(req)

    def matches(self, spec: str, version: str) -> bool:
        """Whether the requirement allows `version` (pre-release rules not applied)."""
        req, v = requirement_set(spec), self.parse(version)
        return req is not None and v is not None and set_matches(req, v)


CARGO = CargoRules()
