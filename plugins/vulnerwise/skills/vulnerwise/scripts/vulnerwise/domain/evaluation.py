"""Decide whether a dependency is affected by a vulnerability.

This is where the three statuses of the report come from. The rules never assume
safety:

* **Pinned version**: compare it with the affected ranges and versions published by
  the source. Inside: affected, with the first fixed version. Outside: not affected.
* **Floating version** (``>=2.0``, ``~=1.4``): never affected or safe by assumption.
  If the declared range overlaps an affected range, the finding is indeterminate,
  because the installed version may or may not be affected. If it overlaps no
  published range, it is not affected *according to the source*.
* **Unknown version**, or a source that publishes no affected range: indeterminate.
* **Withdrawn advisory**: not affected, with the reason stated.

Ranges are compared as intervals of PEP 440 versions. A specifier set becomes its
convex hull; ``!=`` exclusions are ignored, which widens the range and can only turn
a "not affected" into an "indeterminate", never the reverse.
"""

from __future__ import annotations

from dataclasses import dataclass

from packaging.specifiers import SpecifierSet
from packaging.version import InvalidVersion
from packaging.version import Version as PkgVersion

from vulnerwise.domain.finding import Finding
from vulnerwise.domain.package import Package, PinKind
from vulnerwise.domain.status import Status
from vulnerwise.domain.vulnerability import AffectedRange, Vulnerability


@dataclass(frozen=True)
class _Bound:
    """One end of a version interval; `inclusive` tells whether the version itself belongs."""

    version: PkgVersion
    inclusive: bool


@dataclass(frozen=True)
class _Interval:
    """A version interval; a missing bound means unbounded on that side."""

    lower: _Bound | None  # None = no lower bound
    upper: _Bound | None  # None = no upper bound

    def is_empty(self) -> bool:
        """True when no version can lie between the bounds (e.g. ``[2.0, 1.0)``)."""
        if self.lower is None or self.upper is None:
            return False
        lo, up = self.lower, self.upper
        if lo.version != up.version:
            return lo.version > up.version
        return not (lo.inclusive and up.inclusive)


def _max_lower(a: _Bound | None, b: _Bound | None) -> _Bound | None:
    """The tighter (higher) of two lower bounds; exclusive wins on a tie."""
    if a is None or b is None:
        return a or b
    if a.version != b.version:
        return a if a.version > b.version else b
    return a if not a.inclusive else b


def _min_upper(a: _Bound | None, b: _Bound | None) -> _Bound | None:
    """The tighter (lower) of two upper bounds; exclusive wins on a tie."""
    if a is None or b is None:
        return a or b
    if a.version != b.version:
        return a if a.version < b.version else b
    return a if not a.inclusive else b


def _bump(release: tuple[int, ...]) -> PkgVersion:
    """Return the first version after a release prefix, e.g. ``(1, 4)`` -> ``1.5.dev0``.

    Used for ``==1.4.*`` and ``~=1.4.2``, whose upper bound is exclusive and must sit
    below every pre-release of the next prefix.
    """
    head = (*release[:-1], release[-1] + 1)
    return PkgVersion(".".join(map(str, head)) + ".dev0")


def spec_interval(spec: SpecifierSet) -> _Interval | None:
    """Turn a specifier set into the smallest interval that contains it.

    ``!=`` clauses are ignored, which widens the interval: a conservative choice,
    since a wider range can only make a result indeterminate, never "safe".

    Args:
        spec: A PEP 440 specifier set, e.g. ``SpecifierSet(">=1.0,<2.0")``.

    Returns:
        The interval, or None for forms that cannot be compared: arbitrary equality
        (``===``) or a version that is not valid PEP 440. Callers treat None as
        indeterminate.
    """
    lower: _Bound | None = None
    upper: _Bound | None = None
    try:
        for s in spec:
            op, text = s.operator, s.version
            if op == "!=":
                continue
            if op == "===":
                return None
            if op == "==" and text.endswith(".*"):
                prefix = PkgVersion(text[:-2])
                lower = _max_lower(lower, _Bound(PkgVersion(f"{prefix}.dev0"), True))
                upper = _min_upper(upper, _Bound(_bump(prefix.release), False))
                continue
            v = PkgVersion(text)
            if op in (">=", "=="):
                lower = _max_lower(lower, _Bound(v, True))
            if op == ">":
                lower = _max_lower(lower, _Bound(v, False))
            if op in ("<=", "=="):
                upper = _min_upper(upper, _Bound(v, True))
            if op == "<":
                upper = _min_upper(upper, _Bound(v, False))
            if op == "~=":
                lower = _max_lower(lower, _Bound(v, True))
                upper = _min_upper(upper, _Bound(_bump(v.release[:-1]), False))
    except InvalidVersion:
        return None
    return _Interval(lower, upper)


def _range_interval(r: AffectedRange) -> _Interval | None:
    """Convert an OSV affected range to an interval; None if a version is invalid."""
    try:
        lower = None if r.introduced in (None, "0") else _Bound(PkgVersion(str(r.introduced)), True)
        if r.fixed is not None:
            upper: _Bound | None = _Bound(PkgVersion(r.fixed), False)
        elif r.last_affected is not None:
            upper = _Bound(PkgVersion(r.last_affected), True)
        else:
            upper = None
    except InvalidVersion:
        return None
    return _Interval(lower, upper)


def _valid(versions: frozenset[str]) -> list[str]:
    """Keep only the listed versions that parse as PEP 440."""
    out = []
    for x in versions:
        try:
            PkgVersion(x)
        except InvalidVersion:
            continue
        out.append(x)
    return out


def _fmt_range(r: AffectedRange) -> str:
    """Format a range for a reason text, e.g. ``[start, 5.4)`` or ``[1.0, no fix)``."""
    lo = r.introduced if r.introduced not in (None, "0") else "start"
    if r.fixed:
        return f"[{lo}, {r.fixed})"
    if r.last_affected:
        return f"[{lo}, {r.last_affected}]"
    return f"[{lo}, no fix)"


def _evaluate_floating(pkg: Package, vuln: Vulnerability) -> Finding:
    """Evaluate a floating range: indeterminate if it can reach an affected version.

    Both the published ranges and the explicitly listed versions are checked. The
    suggested fix is a lower bound that clears every overlapping range.
    """
    spec = pkg.version.specifier()
    interval = spec_interval(spec) if spec is not None else None
    if spec is None or interval is None:
        return Finding(pkg, vuln, Status.INDETERMINATE, "version range could not be parsed")

    overlapping: list[AffectedRange] = []
    for r in vuln.ranges:
        ri = _range_interval(r)
        if ri is None:
            return Finding(pkg, vuln, Status.INDETERMINATE, "source range could not be parsed")
        joint = _Interval(
            _max_lower(interval.lower, ri.lower), _min_upper(interval.upper, ri.upper)
        )
        if not joint.is_empty():
            overlapping.append(r)

    listed = sorted(
        (x for x in _valid(vuln.versions) if spec.contains(x, prereleases=True)), key=PkgVersion
    )
    if not overlapping and not listed:
        return Finding(
            pkg,
            vuln,
            Status.NOT_AFFECTED,
            f"range '{pkg.version.spec}' does not overlap the published affected versions",
        )

    parts = [f"range '{pkg.version.spec}' allows affected versions"]
    if overlapping:
        parts.append("range " + ", ".join(_fmt_range(r) for r in overlapping))
    elif listed:
        parts.append("e.g. " + ", ".join(listed[:3]))
    fixed = _fix_for_floating(vuln, overlapping)
    return Finding(pkg, vuln, Status.INDETERMINATE, "; ".join(parts), fixed_version=fixed)


def _fix_for_floating(vuln: Vulnerability, overlapping: list[AffectedRange]) -> str | None:
    """Suggest a lower bound for a floating range.

    The highest fix among the overlapping ranges; if that version is itself affected
    by another range, follow the chain with `Vulnerability.first_fix_after`. None
    when any overlapping range has no published fix.
    """
    fixes: list[PkgVersion] = []
    for r in overlapping:
        if r.fixed is None:
            return None
        try:
            fixes.append(PkgVersion(r.fixed))
        except InvalidVersion:
            return None
    if not fixes:
        return None
    candidate = max(fixes)
    if vuln.affects(candidate):
        return vuln.first_fix_after(candidate)
    return str(candidate)


def evaluate(pkg: Package, vuln: Vulnerability) -> Finding:
    """Evaluate one dependency against one vulnerability of the same package.

    Args:
        pkg: The dependency, with its version classification.
        vuln: A merged vulnerability for `pkg` (see `vulnerwise.domain.aliases.merge`).

    Returns:
        A finding with its status, a reason in plain English that the report shows
        as is, and the fixed version when one can be derived. KEV, EPSS and usage
        are left at their defaults; the application layer adds them later.

    Example:
        >>> from vulnerwise.domain.package import Version
        >>> pkg =Package("pyyaml", Version.locked("5.3"), "uv.lock")
        >>> vuln = Vulnerability("CVE-1", "pyyaml", ranges=(AffectedRange(None, "5.4"),))
        >>> finding = evaluate(pkg, vuln)
        >>> finding.status.value, finding.fixed_version
        ('affected', '5.4')
    """
    if vuln.withdrawn:
        return Finding(pkg, vuln, Status.NOT_AFFECTED, "advisory withdrawn by the source")
    if pkg.version.pin is PinKind.UNKNOWN:
        return Finding(pkg, vuln, Status.INDETERMINATE, "version not identified")
    if not vuln.has_affected_data:
        return Finding(pkg, vuln, Status.INDETERMINATE, "source publishes no affected range")
    if pkg.version.pin is PinKind.FLOATING:
        return _evaluate_floating(pkg, vuln)

    version = pkg.version.parsed()
    if version is None:
        return Finding(pkg, vuln, Status.INDETERMINATE, "pinned version is not PEP 440")
    if vuln.affects(version):
        return Finding(
            pkg,
            vuln,
            Status.AFFECTED,
            f"{version} is in the affected range published by the source",
            fixed_version=vuln.first_fix_after(version),
        )
    return Finding(
        pkg, vuln, Status.NOT_AFFECTED, f"{version} is outside the published affected ranges"
    )
