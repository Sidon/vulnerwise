"""Go manifest reader and go commands (stage 15), on a hand-written ``go.mod``.

The fixture covers what changes the result: a ``require`` block and a single-line
``require``, ``// indirect`` with and without a trailing note, a pseudo-version, an
``+incompatible`` version, a quoted path, ``replace`` by another module, by a local
directory, for the required version and for another one only, ``exclude``, and
directives that do not name dependencies (``toolchain``, ``retract``).
"""

from __future__ import annotations

from pathlib import Path

from fakes import NOW, FakeSource
from vulnerwise.adapters.ecosystems import ALL_RULES
from vulnerwise.adapters.manifests import default_readers, discover
from vulnerwise.adapters.manifests.gomod import GoModReader
from vulnerwise.adapters.reports import remediation
from vulnerwise.application import AuditProject
from vulnerwise.domain import AffectedRange, Ecosystem, PinKind, Status, Vulnerability
from vulnerwise.domain.report import AuditReport

APP = Path(__file__).parent / "fixtures" / "go" / "app"
GO = Ecosystem.GO


def _read() -> dict[str, tuple[str, PinKind, bool, int | None, str | None]]:
    result = GoModReader().read(APP / "go.mod", APP)
    assert result.ecosystem is GO and result.warnings == []
    assert all(p.ecosystem is GO and p.source == "go.mod" for p in result.packages)
    return {
        p.name: (p.version.exact or p.version.spec, p.version.pin, p.direct, p.line, p.group)
        for p in result.packages
    }


def test_go_mod_requires() -> None:
    got = _read()
    assert got["github.com/gin-gonic/gin"] == ("v1.6.3", PinKind.PINNED, True, 9, None)
    assert got["golang.org/x/text"] == ("v0.3.5", PinKind.PINNED, False, 10, None)
    assert got["golang.org/x/net"][:3] == (
        "v0.0.0-20210226172049-e18ecbb05110", PinKind.PINNED, False,
    )  # fmt: skip
    assert got["github.com/dgrijalva/jwt-go"][:2] == ("v3.2.0+incompatible", PinKind.PINNED)
    assert got["github.com/quoted/mod"][:3] == ("v1.0.0", PinKind.PINNED, True)
    assert got["golang.org/x/crypto"][2:4] == (False, 20)  # single-line require


def test_go_mod_replace_and_exclude() -> None:
    got = _read()
    # The replacement is what gets built, so it is audited instead of the original.
    assert "github.com/old/lib" not in got
    assert got["github.com/new/lib"] == ("v1.5.0", PinKind.PINNED, False, 22, "replace")
    assert got["github.com/local/fork"] == ("local replace", PinKind.UNKNOWN, True, 25, "replace")
    # A replace for v1.1.0 only does not apply to the required v1.2.0.
    assert got["github.com/pinned/only"] == ("v1.2.0", PinKind.PINNED, True, 16, None)
    # The go command does not build an excluded version: which one it uses is unknown.
    assert got["github.com/skipped/mod"][:2] == ("excluded", PinKind.UNKNOWN)
    # ...while one for the required version does.
    assert got["github.com/exact/patched"] == ("v2.0.1", PinKind.PINNED, True, 35, "replace")
    assert len(got) == 11


def test_old_or_missing_go_directive_warns(tmp_path: Path) -> None:
    for header, expected in [
        ("go 1.16\n", "go.mod declares go 1.16: before go 1.17"),
        ("", "go.mod has no go directive: before go 1.17"),
    ]:
        (tmp_path / "go.mod").write_text(f"module m\n{header}require a.b/c v1.0.0\n")
        result = GoModReader().read(tmp_path / "go.mod", tmp_path)
        [warning] = result.warnings
        assert warning.startswith(expected)
        assert [p.name for p in result.packages] == ["a.b/c"]
    (tmp_path / "go.mod").write_text("module m\ngo 1.17\n")
    assert GoModReader().read(tmp_path / "go.mod", tmp_path).warnings == []


def test_go_mod_is_discovered() -> None:
    assert [(p.name, type(r)) for p, r in discover(APP, default_readers())] == [
        ("go.mod", GoModReader)
    ]


def _vuln(vid: str, module: str, fixed: str) -> Vulnerability:
    return Vulnerability(vid, module, ranges=(AffectedRange(None, fixed),), ecosystem=GO)


VULNS = [
    _vuln("GO-T1", "golang.org/x/text", "0.3.7"),
    _vuln("GO-G1", "github.com/gin-gonic/gin", "1.9.1"),
    _vuln("GO-N1", "github.com/new/lib", "1.6.0"),
    _vuln("GO-F1", "github.com/local/fork", "0.5.0"),
]


def _report() -> AuditReport:
    manifests = [r.read(p, APP) for p, r in discover(APP, default_readers())]
    return AuditProject([FakeSource(vulns=VULNS)], rules=ALL_RULES, clock=lambda: NOW).run(
        "app", manifests
    )


def test_findings() -> None:
    rep = _report()
    got = sorted((f.package.name, f.status, f.fixed_version) for f in rep.findings)
    assert got == [
        ("github.com/gin-gonic/gin", Status.AFFECTED, "v1.9.1"),
        ("github.com/new/lib", Status.AFFECTED, "v1.6.0"),
        ("golang.org/x/text", Status.AFFECTED, "v0.3.7"),
    ]
    # A local replacement may be a patched fork: its advisories stay indeterminate.
    [fork] = rep.unresolved
    assert fork.package.name == "github.com/local/fork"
    assert [f.status for f in fork.findings] == [Status.INDETERMINATE]


def test_go_commands() -> None:
    rep = _report()
    assert remediation.commands(rep)["go"] == [
        "go get github.com/gin-gonic/gin@v1.9.1 golang.org/x/text@v0.3.7",
        "go mod tidy",
        "# github.com/new/lib is a replace target in go.mod: raise its version there to v1.6.0",
    ]
    assert remediation.detected_tools(rep) == ["go"]
