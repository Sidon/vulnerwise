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

Ranges are compared as intervals of the ecosystem's versions, through a
`VersionScheme`, so these rules do not depend on the ecosystem. A declared range
becomes its convex hull (for PyPI, ``!=`` exclusions are ignored), which widens it
and can only turn a "not affected" into an "indeterminate", never the reverse.
"""

from __future__ import annotations

from vulnerwise.domain.finding import Finding
from vulnerwise.domain.package import Package, PinKind
from vulnerwise.domain.status import Status
from vulnerwise.domain.versioning import Bound, Interval, VersionKey, VersionScheme
from vulnerwise.domain.vulnerability import AffectedRange, Vulnerability


def _range_interval(r: AffectedRange, scheme: VersionScheme) -> Interval | None:
    """Convert an OSV affected range to an interval; None if a version is invalid."""
    lower: Bound | None = None
    if r.introduced not in (None, "0"):
        low = scheme.parse(str(r.introduced))
        if low is None:
            return None
        lower = Bound(low, True)
    upper: Bound | None = None
    if r.fixed is not None:
        fixed = scheme.parse(r.fixed)
        if fixed is None:
            return None
        upper = Bound(fixed, False)
    elif r.last_affected is not None:
        last = scheme.parse(r.last_affected)
        if last is None:
            return None
        upper = Bound(last, True)
    return Interval(lower, upper)


def _fmt_range(r: AffectedRange) -> str:
    """Format a range for a reason text, e.g. ``[start, 5.4)`` or ``[1.0, no fix)``."""
    lo = r.introduced if r.introduced not in (None, "0") else "start"
    if r.fixed:
        return f"[{lo}, {r.fixed})"
    if r.last_affected:
        return f"[{lo}, {r.last_affected}]"
    return f"[{lo}, no fix)"


def _evaluate_floating(pkg: Package, vuln: Vulnerability, scheme: VersionScheme) -> Finding:
    """Evaluate a floating range: indeterminate if it can reach an affected version.

    Both the published ranges and the explicitly listed versions are checked. The
    suggested fix is a lower bound that clears every overlapping range.
    """
    spec = pkg.version.spec
    interval = scheme.interval(spec) if spec else None
    if interval is None:
        return Finding(pkg, vuln, Status.INDETERMINATE, "version range could not be parsed")

    overlapping: list[AffectedRange] = []
    for r in vuln.ranges:
        ri = _range_interval(r, scheme)
        if ri is None:
            return Finding(pkg, vuln, Status.INDETERMINATE, "source range could not be parsed")
        if not interval.intersect(ri).is_empty():
            overlapping.append(r)

    parsed = {x: key for x in vuln.versions if (key := scheme.parse(x)) is not None}
    listed = sorted((x for x in parsed if scheme.matches(spec, x)), key=parsed.__getitem__)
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
    fixed = _fix_for_floating(vuln, overlapping, scheme)
    return Finding(pkg, vuln, Status.INDETERMINATE, "; ".join(parts), fixed_version=fixed)


def _fix_for_floating(
    vuln: Vulnerability, overlapping: list[AffectedRange], scheme: VersionScheme
) -> str | None:
    """Suggest a lower bound for a floating range.

    The highest fix among the overlapping ranges; if that version is itself affected
    by another range, follow the chain with `Vulnerability.first_fix_after`. None
    when any overlapping range has no published fix.
    """
    fixes: list[VersionKey] = []
    for r in overlapping:
        if r.fixed is None:
            return None
        fix = scheme.parse(r.fixed)
        if fix is None:
            return None
        fixes.append(fix)
    if not fixes:
        return None
    candidate = max(fixes)
    if vuln.affects(candidate, scheme):
        return vuln.first_fix_after(candidate, scheme)
    return str(candidate)


def evaluate(pkg: Package, vuln: Vulnerability, scheme: VersionScheme) -> Finding:
    """Evaluate one dependency against one vulnerability of the same package.

    Args:
        pkg: The dependency, with its version classification.
        vuln: A merged vulnerability for `pkg` (see `vulnerwise.domain.aliases.merge`).
        scheme: The version grammar of the package's ecosystem.

    Returns:
        A finding with its status, a reason in plain English that the report shows
        as is, and the fixed version when one can be derived. KEV, EPSS and usage
        are left at their defaults; the application layer adds them later.

    Example:
        >>> from vulnerwise.adapters.ecosystems.pypi import PYPI
        >>> from vulnerwise.domain.package import Version
        >>> pkg = Package("pyyaml", Version.locked("5.3"), "uv.lock")
        >>> vuln = Vulnerability("CVE-1", "pyyaml", ranges=(AffectedRange(None, "5.4"),))
        >>> finding = evaluate(pkg, vuln, PYPI)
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
        return _evaluate_floating(pkg, vuln, scheme)

    version = scheme.parse(pkg.version.exact) if pkg.version.exact is not None else None
    if version is None:
        reason = f"pinned version is not {scheme.grammar}"
        return Finding(pkg, vuln, Status.INDETERMINATE, reason)
    if vuln.affects(version, scheme):
        return Finding(
            pkg,
            vuln,
            Status.AFFECTED,
            f"{version} is in the affected range published by the source",
            fixed_version=vuln.first_fix_after(version, scheme),
        )
    return Finding(
        pkg, vuln, Status.NOT_AFFECTED, f"{version} is outside the published affected ranges"
    )
