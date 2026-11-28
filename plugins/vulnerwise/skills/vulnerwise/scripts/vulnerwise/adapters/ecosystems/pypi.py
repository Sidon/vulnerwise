"""PyPI rules: PEP 440 versions and specifiers, through the ``packaging`` library.

The domain compares versions only through `VersionScheme`; this module is the one
place where PEP 440 is interpreted. It also classifies a declared specifier as
pinned, floating or unknown for the PyPI manifest readers.
"""

from __future__ import annotations

from packaging.specifiers import InvalidSpecifier, SpecifierSet
from packaging.version import InvalidVersion
from packaging.version import Version as PkgVersion

from vulnerwise.domain.ecosystem import Ecosystem
from vulnerwise.domain.package import PinKind, Version
from vulnerwise.domain.versioning import Bound, Interval, max_lower, min_upper


def _bump(release: tuple[int, ...]) -> PkgVersion:
    """Return the first version after a release prefix, e.g. ``(1, 4)`` -> ``1.5.dev0``.

    Used for ``==1.4.*`` and ``~=1.4.2``, whose upper bound is exclusive and must sit
    below every pre-release of the next prefix.
    """
    head = (*release[:-1], release[-1] + 1)
    return PkgVersion(".".join(map(str, head)) + ".dev0")


def spec_interval(spec: SpecifierSet) -> Interval | None:
    """Turn a specifier set into the smallest interval that contains it.

    ``!=`` clauses are ignored, which widens the interval: a conservative choice,
    since a wider range can only make a result indeterminate, never "safe".

    Args:
        spec: A PEP 440 specifier set, e.g. ``SpecifierSet(">=1.0,<2.0")``.

    Returns:
        The interval, or None for forms that cannot be compared: arbitrary equality
        (``===``) or a version that is not valid PEP 440. Callers treat None as
        indeterminate.

    Example:
        >>> i = spec_interval(SpecifierSet("~=1.4.2"))
        >>> str(i.lower.version), i.lower.inclusive, str(i.upper.version), i.upper.inclusive
        ('1.4.2', True, '1.5.dev0', False)
    """
    lower: Bound | None = None
    upper: Bound | None = None
    try:
        for s in spec:
            op, text = s.operator, s.version
            if op == "!=":
                continue
            if op == "===":
                return None
            if op == "==" and text.endswith(".*"):
                prefix = PkgVersion(text[:-2])
                lower = max_lower(lower, Bound(PkgVersion(f"{prefix}.dev0"), True))
                upper = min_upper(upper, Bound(_bump(prefix.release), False))
                continue
            v = PkgVersion(text)
            if op in (">=", "=="):
                lower = max_lower(lower, Bound(v, True))
            if op == ">":
                lower = max_lower(lower, Bound(v, False))
            if op in ("<=", "=="):
                upper = min_upper(upper, Bound(v, True))
            if op == "<":
                upper = min_upper(upper, Bound(v, False))
            if op == "~=":
                lower = max_lower(lower, Bound(v, True))
                upper = min_upper(upper, Bound(_bump(v.release[:-1]), False))
    except InvalidVersion:
        return None
    return Interval(lower, upper)


def version_from_spec(spec: str | None) -> Version:
    """Classify a PEP 440 specifier read from a manifest.

    PINNED only for exact equality (``==1.2.3``, ``===1.2.3``): a specifier set is
    pinned when any of its clauses is an exact ``==`` or ``===`` without a wildcard,
    since that clause alone fixes the version. ``==1.*``, ``>=``, ``~=``, ``<`` and
    the like are FLOATING. Empty or invalid specifiers are UNKNOWN, never guessed.

    Args:
        spec: The specifier text, or None/empty when the manifest gives none.

    Returns:
        The classified version. An invalid specifier becomes UNKNOWN instead of
        raising, so one bad line does not stop the audit.

    Example:
        >>> version_from_spec("==1.2.3").exact
        '1.2.3'
        >>> version_from_spec(">=2.0").pin
        <PinKind.FLOATING: 'floating'>
    """
    text = (spec or "").strip()
    if not text:
        return Version("", PinKind.UNKNOWN)
    try:
        specifiers = SpecifierSet(text)
    except InvalidSpecifier:
        return Version(text, PinKind.UNKNOWN)
    for s in specifiers:
        if s.operator in ("==", "===") and not s.version.endswith(".*"):
            return Version(text, PinKind.PINNED, s.version)
    return Version(text, PinKind.FLOATING)


class PypiRules:
    """`EcosystemRules` for PyPI, backed by ``packaging``.

    Stateless; use the shared `PYPI` instance.
    """

    ecosystem = Ecosystem.PYPI
    grammar = "PEP 440"

    def parse(self, text: str) -> PkgVersion | None:
        """Parse a PEP 440 version; None for legacy or local forms it rejects."""
        try:
            return PkgVersion(text)
        except InvalidVersion:
            return None

    def interval(self, spec: str) -> Interval | None:
        """Convex hull of a specifier set; None when it is invalid (see `spec_interval`)."""
        try:
            return spec_interval(SpecifierSet(spec))
        except InvalidSpecifier:
            return None

    def matches(self, spec: str, version: str) -> bool:
        """Whether the specifier set allows `version`, pre-releases included."""
        try:
            return SpecifierSet(spec).contains(version, prereleases=True)
        except InvalidSpecifier:
            return False


PYPI = PypiRules()
