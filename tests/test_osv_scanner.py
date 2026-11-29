"""osv-scanner reader (stage 19), on output recorded from osv-scanner 2.7.1.

The runner is faked: it answers ``--version`` and ``scan source`` from the files
in ``fixtures/osv_scanner/``, so no test runs a real osv-scanner (which would query
osv.dev). The conftest also makes the default locator find nothing.
"""

from __future__ import annotations

import json
import subprocess
from pathlib import Path
from typing import Any

import pytest

from fakes import NOW, FakeSource
from vulnerwise.adapters.ecosystems import ALL_RULES
from vulnerwise.adapters.manifests import default_readers, discover
from vulnerwise.adapters.manifests.osv_scanner import (
    INSTALL_URL,
    OFFLINE,
    TURNED_OFF,
    OsvScannerReader,
    candidate_dirs,
    locate_osv_scanner,
)
from vulnerwise.adapters.reports import remediation
from vulnerwise.adapters.reports.markdown_en import MarkdownEnglishReportWriter
from vulnerwise.adapters.reports.markdown_pt import MarkdownPortugueseReportWriter
from vulnerwise.application import AuditProject
from vulnerwise.application.resolve import resolve
from vulnerwise.cli import EXIT_INCOMPLETE, exit_code, main
from vulnerwise.domain import (
    AffectedRange,
    Ecosystem,
    Package,
    PinKind,
    Status,
    Version,
    Vulnerability,
)
from vulnerwise.domain.report import AuditReport, SourceState
from vulnerwise.ports import ManifestKind, ManifestResult

DIR = Path(__file__).parent / "fixtures" / "osv_scanner"
EXE = "/opt/bin/osv-scanner"
NPM = Ecosystem.NPM


class FakeRunner:
    """Answers like osv-scanner: `version` for ``--version``, the recorded JSON otherwise."""

    def __init__(
        self,
        version: str = "2.7.1",
        returncode: int = 1,
        stdout: str | None = None,
        stderr: str = "",
        error: Exception | None = None,
    ) -> None:
        self.version, self.returncode = version, returncode
        self.stdout, self.stderr = stdout, stderr
        self.error = error
        self.calls: list[list[str]] = []

    def __call__(self, cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        assert kwargs["timeout"] > 0 and kwargs["check"] is False
        self.calls.append(cmd)
        if cmd[1:] == ["--version"]:
            out = (DIR / f"version-{self.version}.txt").read_text()
            return subprocess.CompletedProcess(cmd, 0, out, "")
        if self.error:
            raise self.error
        lock = Path(cmd[-1].removeprefix(":"))
        out = self.stdout if self.stdout is not None else (lock.parent / "out.json").read_text()
        return subprocess.CompletedProcess(cmd, self.returncode, out, self.stderr)


def _reader(runner: FakeRunner | None = None, exe: str | None = EXE) -> OsvScannerReader:
    return OsvScannerReader(
        locate=lambda: (exe, ["PATH", "~/go/bin"]), runner=runner or FakeRunner()
    )


def _read(lock: str, runner: FakeRunner | None = None) -> Any:
    path = DIR / lock
    return _reader(runner).read(path, path.parent)


def _packages(result: Any) -> dict[str, tuple[Ecosystem, str, PinKind, bool, int | None]]:
    return {
        p.name: (p.ecosystem, p.version.exact or p.version.spec, p.version.pin, p.direct, p.line)
        for p in result.packages
    }


def test_yarn_lock() -> None:
    result = _read("yarn/yarn.lock")
    assert (result.source, result.kind, result.ecosystem) == ("yarn.lock", ManifestKind.LOCK, NPM)
    # package.json is next to it: packages start transitive, the declaration decides.
    assert _packages(result) == {
        "@babel/traverse": (NPM, "7.22.0", PinKind.PINNED, False, None),
        "lodash": (NPM, "4.17.15", PinKind.PINNED, False, None),
        "minimist": (NPM, "1.2.5", PinKind.PINNED, False, None),
    }
    assert result.warnings == [] and result.not_analysed == []


def test_lock_and_declaration_resolve_together() -> None:
    root = DIR / "pnpm"
    manifests = [r.read(p, root) for p, r in _discover(root)]
    packages, warnings = resolve(manifests)
    got = {p.name: (p.version.exact, p.direct, p.source) for p in packages}
    assert got == {
        "axios": ("0.21.0", True, "pnpm-lock.yaml"),
        "follow-redirects": ("1.13.0", False, "pnpm-lock.yaml"),
    }
    assert warnings == []
    yarn = DIR / "yarn"
    packages, _ = resolve([r.read(p, yarn) for p, r in _discover(yarn)])
    assert {p.name: (p.direct, p.group) for p in packages} == {
        "@babel/traverse": (True, None), "lodash": (True, None), "minimist": (True, "dev"),
    }  # fmt: skip


def _discover(root: Path) -> list[tuple[Path, Any]]:
    readers = [_reader() if isinstance(r, OsvScannerReader) else r for r in default_readers()]
    return discover(root, readers)


def test_without_a_declaration_all_are_direct() -> None:
    result = _read("pdm/pdm.lock")
    assert _packages(result) == {
        "jinja2": (Ecosystem.PYPI, "2.10", PinKind.PINNED, True, None),
        "markupsafe": (Ecosystem.PYPI, "1.1.1", PinKind.PINNED, True, None),
    }
    assert result.warnings == [
        "pdm.lock: osv-scanner does not say which packages are direct, and there is no "
        "pyproject.toml next to it, so all are counted as direct"
    ]


def test_ecosystem_without_version_rules_is_not_analysed() -> None:
    result = _read("ruby/Gemfile.lock")
    assert result.ecosystem is None and result.packages == [] and result.warnings == []
    assert result.not_analysed == [
        "mini_portile2@2.4.0 (RubyGems: no version rules)",
        "nokogiri@1.10.0 (RubyGems: no version rules)",
        "rack@2.0.0 (RubyGems: no version rules)",
    ]


def test_command_line_and_single_version_check() -> None:
    runner = FakeRunner()
    reader = _reader(runner)
    for lock in ("yarn/yarn.lock", "pnpm/pnpm-lock.yaml"):
        reader.read(DIR / lock, DIR)
    assert runner.calls[0] == [EXE, "--version"]
    assert runner.calls[1] == [
        EXE, "scan", "source", "--format", "json", "--all-packages", "--no-resolve",
        "--lockfile", f":{(DIR / 'yarn' / 'yarn.lock').resolve()}",
    ]  # fmt: skip
    assert len(runner.calls) == 3  # --version once, then one scan per file


@pytest.mark.parametrize(
    ("reader", "expected"),
    [
        (
            OsvScannerReader(locate=lambda: (None, ["PATH", "/h/go/bin"])),
            f"osv-scanner not found (looked in PATH, /h/go/bin); it is optional and vulnerwise "
            f"does not install it: {INSTALL_URL}",
        ),
        (
            _reader(FakeRunner(version="1.9.2")),
            f"osv-scanner at {EXE} is version 1.9.2; version 2 is needed ({INSTALL_URL})",
        ),
        (OsvScannerReader(disabled=TURNED_OFF), TURNED_OFF),
    ],
)
def test_no_usable_osv_scanner(reader: OsvScannerReader, expected: str) -> None:
    result = reader.read(DIR / "yarn" / "yarn.lock", DIR / "yarn")
    assert result.packages == []
    assert result.warnings == [f"yarn.lock: not read: {expected}"]
    assert result.not_analysed == ["yarn.lock (needs osv-scanner)"]


def test_turned_off_never_runs() -> None:
    def runner(*_: object, **__: object) -> subprocess.CompletedProcess[str]:
        raise AssertionError("osv-scanner was run")

    reader = OsvScannerReader(disabled=TURNED_OFF, locate=lambda: (EXE, []), runner=runner)
    reader.read(DIR / "yarn" / "yarn.lock", DIR)


@pytest.mark.parametrize(
    ("runner", "why"),
    [
        (
            FakeRunner(
                returncode=127, stdout="", stderr="x\nextraction failed on specified lockfile\n"
            ),
            "exit 127: extraction failed on specified lockfile",
        ),
        (FakeRunner(error=subprocess.TimeoutExpired("osv-scanner", 300)), "Command 'osv-scanner'"),
        (FakeRunner(returncode=1, stdout="{not json"), "gave invalid JSON"),
    ],
)
def test_failed_run(runner: FakeRunner, why: str) -> None:
    result = _read("yarn/yarn.lock", runner)
    assert result.packages == [] and result.not_analysed == ["yarn.lock (osv-scanner failed)"]
    [warning] = result.warnings
    assert warning.startswith("yarn.lock: not read: osv-scanner 2.7.1") and why in warning


def test_no_package_is_not_a_failure() -> None:
    result = _read("yarn/yarn.lock", FakeRunner(returncode=128, stdout=""))
    assert result.not_analysed == [] and result.packages == []
    assert result.warnings == ["yarn.lock: osv-scanner 2.7.1 found no package"]


def test_discovery_offers_only_the_files_native_readers_lack() -> None:
    found = [(p.name, type(r).__name__) for p, r in discover(DIR, default_readers())]
    assert found == [
        ("pdm.lock", "OsvScannerReader"),
        ("package.json", "PackageJsonReader"),
        ("pnpm-lock.yaml", "OsvScannerReader"),
        ("Gemfile.lock", "OsvScannerReader"),
        ("package.json", "PackageJsonReader"),
        ("yarn.lock", "OsvScannerReader"),
    ]
    # A native reader still wins for its own files.
    readers = default_readers()
    assert type(next(r for r in readers if r.can_read(Path("package-lock.json")))).__name__ == (
        "PackageLockReader"
    )


def test_candidate_dirs_follow_go_install() -> None:
    dirs = candidate_dirs({"GOBIN": "/gb", "GOPATH": "/g1:/g2"}, Path("/h"))
    assert [d.as_posix() for d in dirs][:4] == ["/gb", "/g1/bin", "/g2/bin", "/h/go/bin"]


def test_locate_outside_path(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    bin_dir = tmp_path / "go" / "bin"
    bin_dir.mkdir(parents=True)
    exe = bin_dir / "osv-scanner"
    exe.write_text("#!/bin/sh\n")
    exe.chmod(0o755)
    monkeypatch.setattr("shutil.which", lambda _: None)
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    monkeypatch.delenv("GOBIN", raising=False)
    monkeypatch.delenv("GOPATH", raising=False)
    found, looked = locate_osv_scanner()  # the real function, imported before the conftest patch
    assert found == str(exe) and looked[:2] == ["PATH", bin_dir.as_posix()]


def test_audit_with_a_yarn_lock_and_a_gemfile_lock() -> None:
    lodash = Vulnerability(
        "GHSA-p6mc-m468-83gw", "lodash", ranges=(AffectedRange(None, "4.17.19"),), ecosystem=NPM
    )
    yarn = DIR / "yarn"
    manifests = [r.read(p, yarn) for p, r in _discover(yarn)]
    rep = AuditProject([FakeSource(vulns=[lodash])], rules=ALL_RULES, clock=lambda: NOW).run(
        "yarn", manifests
    )
    [finding] = rep.findings
    assert (finding.package.name, finding.status, finding.package.evidence) == (
        "lodash", Status.AFFECTED, "yarn.lock",
    )  # fmt: skip
    ruby = _read("ruby/Gemfile.lock")
    rep = AuditProject([FakeSource(vulns=[])], rules=ALL_RULES, clock=lambda: NOW).run(
        "ruby", [ruby]
    )
    assert len(rep.not_analysed) == 3 and exit_code(rep) == EXIT_INCOMPLETE


# -- stage 20: status, options, report wording and commands --------------------------


def test_status_names_version_path_and_files() -> None:
    reader = _reader(FakeRunner())
    assert reader.status() is None  # nothing offered to it
    reader.read(DIR / "yarn" / "yarn.lock", DIR)
    reader.read(DIR / "ruby" / "Gemfile.lock", DIR)
    status = reader.status()
    assert status is not None and status.name == "osv-scanner"
    assert (status.state, status.required, status.degraded) == (SourceState.OK, False, False)
    assert status.detail == (
        f"version 2.7.1 at {EXE}; read yarn/yarn.lock (3), ruby/Gemfile.lock (3)"
    )
    assert status.url == "https://github.com/google/osv-scanner" and status.retrieved_at


def test_status_after_failures() -> None:
    reader = _reader(FakeRunner(returncode=127, stdout=""))
    reader.read(DIR / "yarn" / "yarn.lock", DIR)
    status = reader.status()
    assert status is not None and status.state is SourceState.UNAVAILABLE and not status.degraded
    assert status.detail.endswith("; failed on yarn/yarn.lock")
    mixed = _reader(FakeRunner())
    mixed.read(DIR / "yarn" / "yarn.lock", DIR)
    mixed._runner = FakeRunner(returncode=127, stdout="")
    mixed.read(DIR / "pdm" / "pdm.lock", DIR)
    status = mixed.status()
    assert status is not None and status.state is SourceState.PARTIAL


def _yarn_project(tmp_path: Path) -> Path:
    tmp_path.mkdir()
    for name in ("yarn.lock", "package.json"):
        (tmp_path / name).write_text((DIR / "yarn" / name).read_text())
    return tmp_path


def _factory(_: object) -> AuditProject:
    return AuditProject([FakeSource(vulns=[])], rules=ALL_RULES, clock=lambda: NOW)


@pytest.mark.parametrize(
    ("options", "why"),
    [
        ([], "osv-scanner not found (looked in PATH)"),
        (["--no-osv-scanner"], TURNED_OFF),
        (["--offline"], OFFLINE),
    ],
)
def test_cli_names_osv_scanner_when_it_was_not_run(
    tmp_path: Path, options: list[str], why: str
) -> None:
    out = tmp_path / "r.json"
    project = _yarn_project(tmp_path / "web")
    code = main(["audit", str(project), "--format", "json", "-o", str(out), *options],
                audit_factory=_factory)  # fmt: skip
    data = json.loads(out.read_text())
    assert code == EXIT_INCOMPLETE
    assert data["not_analysed"] == ["yarn.lock (needs osv-scanner)"]
    [status] = [s for s in data["sources"] if s["name"] == "osv-scanner"]
    assert status["state"] == "skipped" and status["detail"].startswith(
        f"yarn.lock not read: {why}"
    )


def test_nothing_analysed_wording() -> None:
    ruby = _read("ruby/Gemfile.lock")
    rep = AuditProject([FakeSource(vulns=[])], rules=ALL_RULES, clock=lambda: NOW).run(
        "ruby", [ruby]
    )
    assert "| Overall risk | **Nothing analysed** |" in MarkdownEnglishReportWriter().render(rep)
    assert "| Risco geral | **Nada analisado** |" in MarkdownPortugueseReportWriter().render(rep)
    # With something analysed, the usual wording stays.
    yarn = _read("yarn/yarn.lock")
    rep = AuditProject([FakeSource(vulns=[])], rules=ALL_RULES, clock=lambda: NOW).run(
        "mixed", [yarn, ruby]
    )
    assert "**No confirmed vulnerability**" in MarkdownEnglishReportWriter().render(rep)


def _lock_report(lock: str, packages: list[Package], ecosystem: Ecosystem) -> AuditReport:
    fixed = "2.0.0"
    vulns = [
        Vulnerability(
            f"V-{p.name}", p.name, ranges=(AffectedRange(None, fixed),), ecosystem=ecosystem
        )
        for p in packages
    ]
    manifest = ManifestResult(lock, ManifestKind.LOCK, packages, ecosystem=ecosystem)
    return AuditProject([FakeSource(vulns=vulns)], rules=ALL_RULES, clock=lambda: NOW).run(
        "app", [manifest]
    )


def _npm(lock: str, name: str, direct: bool = True, group: str | None = None) -> Package:
    return Package(name, Version.locked("1.0.0"), lock, direct, group=group, ecosystem=NPM)


@pytest.mark.parametrize(
    ("lock", "tool", "expected"),
    [
        ("yarn.lock", "yarn", [
            'yarn add "a@^2.0.0"',
            'yarn add --dev "b@^2.0.0"',
            "yarn up -R e  # transitive: if `yarn why e` still shows a version below 2.0.0, "
            'add "resolutions": {"e": "^2.0.0"} to package.json (on Yarn 1, which has no '
            "up -R, do only this)",
        ]),
        ("pnpm-lock.yaml", "pnpm", [
            'pnpm add "a@^2.0.0"',
            'pnpm add --save-dev "b@^2.0.0"',
            "pnpm update e  # transitive: if `pnpm why e` still shows a version below 2.0.0, "
            'add "e": "^2.0.0" under overrides in pnpm-workspace.yaml',
        ]),
        ("bun.lock", "bun", [
            'bun add "a@^2.0.0"',
            'bun add --dev "b@^2.0.0"',
            "bun update e  # transitive: if `bun pm ls --all e` still shows a version below "
            '2.0.0, add "overrides": {"e": "^2.0.0"} to package.json',
        ]),
    ],
)  # fmt: skip
def test_node_commands_for_the_detected_tool(lock: str, tool: str, expected: list[str]) -> None:
    rep = _lock_report(
        lock, [_npm(lock, "a"), _npm(lock, "b", group="dev"), _npm(lock, "e", direct=False)], NPM
    )
    cmds = remediation.commands(rep)
    assert cmds[tool] == expected
    # npm stays (package.json is npm's format); the other alternatives do not appear.
    assert set(cmds) == {"npm", tool}
    assert remediation.detected_tools(rep) == [tool]


def test_pdm_commands_only_with_a_pdm_lock() -> None:
    def py(lock: str, name: str, direct: bool) -> Package:
        return Package(name, Version.locked("1.0.0"), lock, direct)

    rep = _lock_report("pdm.lock", [py("pdm.lock", "a", True), py("pdm.lock", "t", False)],
                       Ecosystem.PYPI)  # fmt: skip
    assert remediation.commands(rep)["pdm"] == [
        'pdm add "a>=2.0.0"',
        "pdm update t  # transitive: if pdm.lock still has a lower version, add "
        't = ">=2.0.0" to [tool.pdm.resolution.overrides] in pyproject.toml',
    ]
    rep = _lock_report("uv.lock", [py("uv.lock", "a", True)], Ecosystem.PYPI)
    assert "pdm" not in remediation.commands(rep)


def test_not_analysed_row_tells_files_from_dependencies() -> None:
    missing = OsvScannerReader(locate=lambda: (None, ["PATH"]))
    yarn = missing.read(DIR / "yarn" / "yarn.lock", DIR / "yarn")
    ruby = _read("ruby/Gemfile.lock")
    rep = AuditProject([FakeSource(vulns=[])], rules=ALL_RULES, clock=lambda: NOW).run(
        "mixed", [yarn, ruby]
    )
    en = MarkdownEnglishReportWriter().render(rep)
    assert (
        "| Not analysed | 1 lock file not read, so not checked: yarn.lock (needs osv-scanner). "
        "3 dependencies outside the supported ecosystems"
    ) in en
    pt = MarkdownPortugueseReportWriter().render(rep)
    assert (
        "| Não analisado | 1 arquivo de lock não lido, sem verificação: yarn.lock (needs "
        "osv-scanner). 3 dependências fora dos ecossistemas suportados"
    ) in pt
