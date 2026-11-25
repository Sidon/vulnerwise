"""Decide se uma dependência é afetada por uma vulnerabilidade.

Regras:
- versão fixada: compara com os intervalos publicados pela fonte;
- versão flutuante: nunca vira "afetado" nem "seguro" por suposição. Se a faixa
  intersecta um intervalo afetado, o resultado é indeterminado; se não intersecta
  nenhum intervalo publicado, é "não afetado conforme a fonte";
- versão desconhecida ou fonte sem intervalos: indeterminado.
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
    version: PkgVersion
    inclusive: bool


@dataclass(frozen=True)
class _Interval:
    lower: _Bound | None  # None = sem limite inferior
    upper: _Bound | None  # None = sem limite superior

    def is_empty(self) -> bool:
        if self.lower is None or self.upper is None:
            return False
        lo, up = self.lower, self.upper
        if lo.version != up.version:
            return lo.version > up.version
        return not (lo.inclusive and up.inclusive)


def _max_lower(a: _Bound | None, b: _Bound | None) -> _Bound | None:
    if a is None or b is None:
        return a or b
    if a.version != b.version:
        return a if a.version > b.version else b
    return a if not a.inclusive else b


def _min_upper(a: _Bound | None, b: _Bound | None) -> _Bound | None:
    if a is None or b is None:
        return a or b
    if a.version != b.version:
        return a if a.version < b.version else b
    return a if not a.inclusive else b


def _bump(release: tuple[int, ...]) -> PkgVersion:
    """Primeira versão após o prefixo: (1, 4) -> 1.5.dev0."""
    head = (*release[:-1], release[-1] + 1)
    return PkgVersion(".".join(map(str, head)) + ".dev0")


def spec_interval(spec: SpecifierSet) -> _Interval | None:
    """Envoltória convexa da faixa. `!=` é ignorado (alarga a faixa: conservador).

    Retorna None para formas não suportadas (ex.: `===` arbitrário).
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
    out = []
    for x in versions:
        try:
            PkgVersion(x)
        except InvalidVersion:
            continue
        out.append(x)
    return out


def _fmt_range(r: AffectedRange) -> str:
    lo = r.introduced if r.introduced not in (None, "0") else "início"
    if r.fixed:
        return f"[{lo}, {r.fixed})"
    if r.last_affected:
        return f"[{lo}, {r.last_affected}]"
    return f"[{lo}, sem correção)"


def _evaluate_floating(pkg: Package, vuln: Vulnerability) -> Finding:
    spec = pkg.version.specifier()
    interval = spec_interval(spec) if spec is not None else None
    if spec is None or interval is None:
        return Finding(pkg, vuln, Status.INDETERMINATE, "faixa de versão não interpretável")

    overlapping: list[AffectedRange] = []
    for r in vuln.ranges:
        ri = _range_interval(r)
        if ri is None:
            return Finding(pkg, vuln, Status.INDETERMINATE, "intervalo da fonte não interpretável")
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
            f"faixa '{pkg.version.spec}' não intersecta versões afetadas publicadas pela fonte",
        )

    parts = [f"faixa '{pkg.version.spec}' admite versões afetadas"]
    if overlapping:
        parts.append("intervalo " + ", ".join(_fmt_range(r) for r in overlapping))
    elif listed:
        parts.append("ex.: " + ", ".join(listed[:3]))
    fixed = _fix_for_floating(vuln, overlapping)
    return Finding(pkg, vuln, Status.INDETERMINATE, "; ".join(parts), fixed_version=fixed)


def _fix_for_floating(vuln: Vulnerability, overlapping: list[AffectedRange]) -> str | None:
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
    if vuln.withdrawn:
        return Finding(pkg, vuln, Status.NOT_AFFECTED, "advisory retirado pela fonte (withdrawn)")
    if pkg.version.pin is PinKind.UNKNOWN:
        return Finding(pkg, vuln, Status.INDETERMINATE, "versão não identificada")
    if not vuln.has_affected_data:
        return Finding(pkg, vuln, Status.INDETERMINATE, "fonte não publica intervalo afetado")
    if pkg.version.pin is PinKind.FLOATING:
        return _evaluate_floating(pkg, vuln)

    version = pkg.version.parsed()
    if version is None:
        return Finding(pkg, vuln, Status.INDETERMINATE, "versão fixada não segue PEP 440")
    if vuln.affects(version):
        return Finding(
            pkg,
            vuln,
            Status.AFFECTED,
            f"{version} está no intervalo afetado publicado pela fonte",
            fixed_version=vuln.first_fix_after(version),
        )
    return Finding(
        pkg, vuln, Status.NOT_AFFECTED, f"{version} fora dos intervalos afetados publicados"
    )
