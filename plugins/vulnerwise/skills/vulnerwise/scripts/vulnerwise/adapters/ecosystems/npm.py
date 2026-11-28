"""npm rules: SemVer 2.0 versions and node-semver ranges.

Ranges follow the node-semver grammar (https://github.com/npm/node-semver): sets
joined by ``||``, each a space-separated AND of comparators, hyphen ranges
(``1.2 - 2.3.4``), x-ranges (``1.x``, ``*``), tilde (``~1.2``) and caret (``^0.2.3``).
Each form is desugared into primitive comparators exactly as that documentation
lists, so ``^1.2.3`` is ``>=1.2.3 <2.0.0-0``.

Two simplifications, both conservative: a ``||`` union becomes its convex hull,
and npm's rule that pre-releases only match a comparator with the same
``[major, minor, patch]`` is not applied. Both can only make more versions
match, which turns some "not affected" results into "indeterminate", never the
reverse.
"""

from __future__ import annotations

import re

from vulnerwise.adapters.ecosystems.semver import (
    NOTHING,
    Comparator,
    Partial,
    SemVer,
    hull,
    parse_partial,
    parse_semver,
    set_interval,
    set_matches,
)
from vulnerwise.domain.ecosystem import Ecosystem
from vulnerwise.domain.package import PinKind, Version
from vulnerwise.domain.versioning import Interval

_OP = re.compile(r"(<=|>=|<|>|=|~>|~|\^)\s+")
_TOKEN = re.compile(r"(<=|>=|<|>|=|~>|~|\^)?v?=?(.*)")
_HYPHEN = re.compile(r"(\S+)\s+-\s+(\S+)")


def _floor0(major: int, minor: int, patch: int) -> SemVer:
    """The lowest pre-release of a version, ``X.Y.Z-0``: exclusive upper bounds use it."""
    return SemVer(major, minor, patch, ("0",))


def _xrange(p: Partial) -> tuple[Comparator, ...]:
    """``1.2.x``, ``1.2`` or ``*`` with no operator (or ``=``)."""
    if p.major is None:
        return ()
    if p.minor is None:
        return ((">=", p.floor()), ("<", _floor0(p.major + 1, 0, 0)))
    if p.patch is None:
        return ((">=", p.floor()), ("<", _floor0(p.major, p.minor + 1, 0)))
    return (("=", p.floor()),)


def _tilde(p: Partial) -> tuple[Comparator, ...]:
    """``~1.2.3`` allows patch-level changes; ``~1`` allows minor-level changes."""
    if p.major is None:
        return ()
    if p.minor is None:
        return ((">=", p.floor()), ("<", _floor0(p.major + 1, 0, 0)))
    return ((">=", p.floor()), ("<", _floor0(p.major, p.minor + 1, 0)))


def _caret(p: Partial) -> tuple[Comparator, ...]:
    """``^`` allows changes that keep the left-most non-zero part."""
    if p.major is None:
        return ()
    if p.minor is None:
        return ((">=", p.floor()), ("<", _floor0(p.major + 1, 0, 0)))
    if p.patch is None:
        upper = _floor0(p.major + 1, 0, 0) if p.major else _floor0(0, p.minor + 1, 0)
        return ((">=", p.floor()), ("<", upper))
    if p.major:
        upper = _floor0(p.major + 1, 0, 0)
    elif p.minor:
        upper = _floor0(0, p.minor + 1, 0)
    else:
        upper = _floor0(0, 0, p.patch + 1)
    return ((">=", p.floor()), ("<", upper))


def _compare(op: str, p: Partial) -> tuple[Comparator, ...]:
    """``<``, ``<=``, ``>``, ``>=`` with a possibly partial version."""
    full = p.patch is not None
    if p.major is None:  # >* and <* match nothing; >=* and <=* match everything
        return NOTHING if op in ("<", ">") else ()
    if full:
        return ((op, p.floor()),)
    nxt = _floor0(p.major + 1, 0, 0) if p.minor is None else _floor0(p.major, p.minor + 1, 0)
    if op == ">=":
        return ((">=", p.floor()),)
    if op == ">":
        return ((">=", SemVer(nxt.major, nxt.minor, nxt.patch)),)
    if op == "<":
        return (("<", _floor0(p.major, p.minor or 0, 0)),)
    return (("<", nxt),)  # <=


def _hyphen(low: Partial, high: Partial) -> tuple[Comparator, ...]:
    """``A - B``: from A (missing parts zero) up to B (a partial B is a whole x-range)."""
    out: list[Comparator] = []
    if low.major is not None:
        out.append((">=", low.floor()))
    if high.major is not None:
        if high.minor is None:
            out.append(("<", _floor0(high.major + 1, 0, 0)))
        elif high.patch is None:
            out.append(("<", _floor0(high.major, high.minor + 1, 0)))
        else:
            out.append(("<=", high.floor()))
    return tuple(out)


def _comparator_set(text: str) -> tuple[Comparator, ...] | None:
    """Desugar one ``||`` alternative into primitive comparators; None if invalid."""
    text = text.strip()
    hy = _HYPHEN.fullmatch(text)
    if hy:
        low, high = parse_partial(hy.group(1).lstrip("v=")), parse_partial(hy.group(2).lstrip("v="))
        return None if low is None or high is None else _hyphen(low, high)
    out: list[Comparator] = []
    for token in _OP.sub(r"\1", text).split():
        m = _TOKEN.fullmatch(token)
        p = parse_partial(m.group(2)) if m else None
        if m is None or p is None:
            return None
        op = m.group(1) or ""
        if op in ("", "="):
            out.extend(_xrange(p))
        elif op in ("~", "~>"):
            out.extend(_tilde(p))
        elif op == "^":
            out.extend(_caret(p))
        else:
            out.extend(_compare(op, p))
    return tuple(out)


def comparator_sets(spec: str) -> list[tuple[Comparator, ...]] | None:
    """Parse a node-semver range into ``||`` alternatives of primitive comparators.

    Args:
        spec: The range as written in ``package.json``; empty means any version.

    Returns:
        One comparator tuple per alternative (an empty tuple allows every
        version), or None when any part cannot be read.

    Example:
        >>> [[(op, str(v)) for op, v in s] for s in comparator_sets("^0.2.3 || 1.x")]
        [[('>=', '0.2.3'), ('<', '0.3.0-0')], [('>=', '1.0.0'), ('<', '2.0.0-0')]]
    """
    sets = [_comparator_set(part) for part in spec.split("||")]
    if any(s is None for s in sets):
        return None
    return [s for s in sets if s is not None]


_NO_VERSION = frozenset({"", "*", "x", "X", "latest"})


def npm_version_from_spec(spec: str | None) -> Version:
    """Classify a dependency range from ``package.json``.

    PINNED only for one exact version (``4.17.15``, ``=4.17.15``, ``v4.17.15``).
    Any valid node-semver range is FLOATING. Empty, ``*`` and dist-tags such as
    ``latest`` are UNKNOWN, like a Python dependency without a specifier, and so
    are sources that are not versions at all: ``git+https://...``,
    ``github:user/repo``, ``file:../x``, ``workspace:*`` and ``npm:other@1.0``
    aliases.

    Example:
        >>> npm_version_from_spec("^4.17.0").pin.value, npm_version_from_spec("=4.17.15").exact
        ('floating', '4.17.15')
        >>> npm_version_from_spec("github:lodash/lodash").pin.value
        'unknown'
    """
    text = (spec or "").strip()
    if text in _NO_VERSION or ":" in text or "/" in text:
        return Version(text, PinKind.UNKNOWN)
    exact = NPM.parse(text)
    if exact is not None:
        return Version(text, PinKind.PINNED, str(exact))
    if NPM.interval(text) is not None:
        return Version(text, PinKind.FLOATING)
    return Version(text, PinKind.UNKNOWN)


class NpmRules:
    """`EcosystemRules` for npm. Stateless; use the shared `NPM` instance."""

    ecosystem = Ecosystem.NPM
    grammar = "SemVer"

    def parse(self, text: str) -> SemVer | None:
        """Parse an exact version, allowing npm's leading ``v`` or ``=``."""
        return parse_semver(text.strip().lstrip("v="))

    def interval(self, spec: str) -> Interval | None:
        """Convex hull of the range's alternatives; None when it cannot be read.

        Example:
            >>> i = NPM.interval("1.2.3 - 2.3")
            >>> str(i.lower.version), str(i.upper.version), i.upper.inclusive
            ('1.2.3', '2.4.0-0', False)
        """
        sets = comparator_sets(spec)
        if sets is None:
            return None
        return hull([set_interval(s) for s in sets])

    def matches(self, spec: str, version: str) -> bool:
        """Whether the range allows `version` (pre-release restrictions not applied)."""
        sets, v = comparator_sets(spec), self.parse(version)
        if sets is None or v is None:
            return False
        return any(set_matches(s, v) for s in sets)


NPM = NpmRules()

__all__ = ["NPM", "NpmRules", "comparator_sets", "npm_version_from_spec"]
