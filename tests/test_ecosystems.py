"""Version grammars of npm, Cargo and Go (stage 11).

The tables come from each grammar's own documentation: semver.org section 11 for
precedence, the node-semver README for range desugaring, the Cargo reference
("Specifying dependencies") for requirements, and the Go modules reference for
pseudo-versions. The property test ties `matches` to `interval`: every version a
range allows must lie inside its interval, the invariant the evaluation relies
on to never call an allowed version "not affected".
"""

from __future__ import annotations

import itertools

import pytest

from vulnerwise.adapters.ecosystems.cargo import CARGO, requirement_set
from vulnerwise.adapters.ecosystems.go import GO
from vulnerwise.adapters.ecosystems.npm import NPM, comparator_sets
from vulnerwise.adapters.ecosystems.semver import Comparator, parse_partial, parse_semver
from vulnerwise.domain.ecosystem import Ecosystem
from vulnerwise.domain.versioning import Interval, VersionKey

# --- SemVer precedence ---------------------------------------------------------

SEMVER_ORDER = [  # semver.org section 11, ascending
    "1.0.0-alpha",
    "1.0.0-alpha.1",
    "1.0.0-alpha.beta",
    "1.0.0-beta",
    "1.0.0-beta.2",
    "1.0.0-beta.11",
    "1.0.0-rc.1",
    "1.0.0",
    "2.0.0",
    "2.1.0",
    "2.1.1",
]


def test_semver_precedence() -> None:
    parsed = [parse_semver(v) for v in SEMVER_ORDER]
    assert all(p is not None for p in parsed)
    assert sorted(parsed, key=str) != parsed  # the order is not lexical
    shuffled = list(reversed(parsed))
    assert [str(v) for v in sorted(shuffled)] == SEMVER_ORDER  # type: ignore[type-var]


def test_semver_build_metadata_is_ignored() -> None:
    assert parse_semver("1.0.0+20130313144700") == parse_semver("1.0.0+exp.sha.5114f85")
    assert str(parse_semver("1.0.0+exp.sha.5114f85")) == "1.0.0+exp.sha.5114f85"


@pytest.mark.parametrize("bad", ["1.2", "01.2.3", "1.2.3-", "1.2.3-01", "v1.2.3", "", "1.2.3.4"])
def test_semver_rejects_invalid(bad: str) -> None:
    assert parse_semver(bad) is None


def test_partial_wildcards_propagate() -> None:
    p = parse_partial("1.x.3")
    assert p is not None and (p.major, p.minor, p.patch) == (1, None, None)
    assert parse_partial("1.2-beta") is None  # a pre-release needs a full version


# --- npm ranges (node-semver README) ----------------------------------------------


def _desugar(sets: list[tuple[Comparator, ...]] | None) -> str:
    assert sets is not None
    return " || ".join(" ".join(f"{op}{v}" for op, v in s) or "*" for s in sets)


@pytest.mark.parametrize(
    ("spec", "expected"),
    [
        ("1.2.3 - 2.3.4", ">=1.2.3 <=2.3.4"),
        ("1.2 - 2.3.4", ">=1.2.0 <=2.3.4"),
        ("1.2.3 - 2.3", ">=1.2.3 <2.4.0-0"),
        ("1.2.3 - 2", ">=1.2.3 <3.0.0-0"),
        ("*", "*"),
        ("", "*"),
        ("1.x", ">=1.0.0 <2.0.0-0"),
        ("1.2.x", ">=1.2.0 <1.3.0-0"),
        ("1", ">=1.0.0 <2.0.0-0"),
        ("1.2", ">=1.2.0 <1.3.0-0"),
        ("~1.2.3", ">=1.2.3 <1.3.0-0"),
        ("~1.2", ">=1.2.0 <1.3.0-0"),
        ("~1", ">=1.0.0 <2.0.0-0"),
        ("~0.2.3", ">=0.2.3 <0.3.0-0"),
        ("~0.2", ">=0.2.0 <0.3.0-0"),
        ("~0", ">=0.0.0 <1.0.0-0"),
        ("~1.2.3-beta.2", ">=1.2.3-beta.2 <1.3.0-0"),
        ("^1.2.3", ">=1.2.3 <2.0.0-0"),
        ("^0.2.3", ">=0.2.3 <0.3.0-0"),
        ("^0.0.3", ">=0.0.3 <0.0.4-0"),
        ("^1.2.3-beta.2", ">=1.2.3-beta.2 <2.0.0-0"),
        ("^0.0.3-beta", ">=0.0.3-beta <0.0.4-0"),
        ("^1.2.x", ">=1.2.0 <2.0.0-0"),
        ("^0.0.x", ">=0.0.0 <0.1.0-0"),
        ("^0.0", ">=0.0.0 <0.1.0-0"),
        ("^1.x", ">=1.0.0 <2.0.0-0"),
        ("^0.x", ">=0.0.0 <1.0.0-0"),
        (">1.2", ">=1.3.0"),
        ("<1.2", "<1.2.0-0"),
        ("<=1.2", "<1.3.0-0"),
        (">=1.2", ">=1.2.0"),
        (">= 1.2.7 < 1.3.0", ">=1.2.7 <1.3.0"),
        ("1.2.7 || >=1.2.9 <2.0.0", "=1.2.7 || >=1.2.9 <2.0.0"),
        ("v1.2.3", "=1.2.3"),
        ("=1.2.3", "=1.2.3"),
        ("~>1.2", ">=1.2.0 <1.3.0-0"),
    ],
)
def test_npm_desugaring(spec: str, expected: str) -> None:
    assert _desugar(comparator_sets(spec)) == expected


@pytest.mark.parametrize("bad", ["latest", "1.2.3 -", "^", "git+https://x/y.git", "1.2.3a"])
def test_npm_invalid_ranges(bad: str) -> None:
    assert comparator_sets(bad) is None
    assert NPM.interval(bad) is None
    assert not NPM.matches(bad, "1.2.3")


def test_npm_union_hull_and_nothing() -> None:
    i = NPM.interval("<1.0.0 || >=3.0.0")
    assert i == Interval(None, None)  # a hull: conservative
    assert NPM.interval(">*") is not None and NPM.interval(">*").is_empty()  # type: ignore[union-attr]
    assert not NPM.matches(">*", "1.0.0")
    assert NPM.matches("1.2.7 || >=1.2.9 <2.0.0", "1.2.7")
    assert not NPM.matches("1.2.7 || >=1.2.9 <2.0.0", "1.2.8")


def test_npm_parse_accepts_leading_v() -> None:
    assert str(NPM.parse("v1.2.3")) == "1.2.3"
    assert NPM.parse("1.2") is None


# --- Cargo requirements (Cargo reference) -----------------------------------------


@pytest.mark.parametrize(
    ("spec", "expected"),
    [
        ("1.2.3", ">=1.2.3 <2.0.0"),
        ("1.2", ">=1.2.0 <2.0.0"),
        ("1", ">=1.0.0 <2.0.0"),
        ("0.2.3", ">=0.2.3 <0.3.0"),
        ("0.2", ">=0.2.0 <0.3.0"),
        ("0.0.3", ">=0.0.3 <0.0.4"),
        ("0.0", ">=0.0.0 <0.1.0"),
        ("0", ">=0.0.0 <1.0.0"),
        ("^1.2.3", ">=1.2.3 <2.0.0"),
        ("~1.2.3", ">=1.2.3 <1.3.0"),
        ("~1.2", ">=1.2.0 <1.3.0"),
        ("~1", ">=1.0.0 <2.0.0"),
        ("*", "*"),
        ("1.*", ">=1.0.0 <2.0.0"),
        ("1.2.*", ">=1.2.0 <1.3.0"),
        (">= 1.2.0", ">=1.2.0"),
        ("> 1", ">=2.0.0"),
        ("< 2", "<2.0.0"),
        ("<= 1.2", "<1.3.0"),
        ("= 1.2.3", "=1.2.3"),
        ("=1.2", ">=1.2.0 <1.3.0"),
        (">= 1.2, < 1.5", ">=1.2.0 <1.5.0"),
        ("1.2.3-alpha.1", ">=1.2.3-alpha.1 <2.0.0"),
    ],
)
def test_cargo_requirements(spec: str, expected: str) -> None:
    req = requirement_set(spec)
    assert req is not None
    assert (" ".join(f"{op}{v}" for op, v in req) or "*") == expected


@pytest.mark.parametrize("bad", [">= *", "^1.*", "!=1.2", "1.2.3.4", "v1.2.3", "1.2,"])
def test_cargo_invalid_requirements(bad: str) -> None:
    assert requirement_set(bad) is None
    assert CARGO.interval(bad) is None


# --- Go module versions -------------------------------------------------------------


def test_go_versions() -> None:
    order = [
        "v0.0.0-20191109021931-daa7c04131f5",
        "v0.3.5",
        "v1.2.3",
        "v1.2.4-0.20191109021931-daa7c04131f5",
        "v1.2.4-pre",
        "v1.2.4-pre.0.20191109021931-daa7c04131f5",
        "v1.2.4",
        "v2.0.0+incompatible",
    ]
    parsed = [GO.parse(v) for v in order]
    assert all(p is not None for p in parsed)
    assert [str(v) for v in sorted(reversed(parsed))] == order  # type: ignore[type-var]
    assert GO.parse("0.3.7") == GO.parse("v0.3.7")  # OSV writes Go versions without the v
    assert str(GO.parse("0.3.7")) == "v0.3.7"
    assert GO.parse("v1.2") is None
    assert GO.matches("v0.3.5", "0.3.5") and not GO.matches("v0.3.5", "v0.3.6")
    i = GO.interval("v0.3.5")
    assert i is not None and i.lower is not None and i.upper is not None
    assert i.lower.version == i.upper.version == GO.parse("v0.3.5")


def test_rules_declare_their_ecosystem() -> None:
    assert (NPM.ecosystem, CARGO.ecosystem, GO.ecosystem) == (
        Ecosystem.NPM,
        Ecosystem.CRATES_IO,
        Ecosystem.GO,
    )


# --- property: the interval contains every version the range allows -----------------

GRID = [
    f"{a}.{b}.{c}{pre}"
    for a, b, c in itertools.product(range(3), range(3), range(3))
    for pre in ("", "-0", "-alpha", "-beta.2")
]

NPM_RANGES = [
    "^0.0.1", "^0.1.2", "^1.1.1", "~0.1", "~1", "1.x", "0.2.x", "*", ">=1.1.0 <2.1.0",
    ">0.1", "<1.2", "<=1.2", "1.0.0 - 1.2", "0.1.2 - 2", "<0.1.0 || >=2.2.0", "1.1.1",
    "^1.1.1-beta.2", ">*", "<0.0.0", ">=0.1.0-alpha <0.1.0",
]  # fmt: skip
CARGO_RANGES = [
    "0.0.1", "0.1", "1", "^1.1.1", "~0.1", "~1.2.0", "1.*", "*", ">=1.1, <2.1",
    "> 0.1", "< 1.2", "<= 1.2", "=1.1", "=1.1.1", "1.1.1-alpha",
]  # fmt: skip


def _inside(i: Interval, v: VersionKey) -> bool:
    if i.lower is not None and (
        v < i.lower.version or (v == i.lower.version and not i.lower.inclusive)
    ):
        return False
    return not (
        i.upper is not None
        and (v > i.upper.version or (v == i.upper.version and not i.upper.inclusive))
    )


@pytest.mark.parametrize(
    ("rules", "spec"), [(NPM, s) for s in NPM_RANGES] + [(CARGO, s) for s in CARGO_RANGES]
)
def test_interval_contains_every_allowed_version(rules: object, spec: str) -> None:
    interval = rules.interval(spec)  # type: ignore[attr-defined]
    assert interval is not None
    allowed = [v for v in GRID if rules.matches(spec, v)]  # type: ignore[attr-defined]
    for v in allowed:
        key = rules.parse(v)  # type: ignore[attr-defined]
        assert _inside(interval, key), (spec, v)
