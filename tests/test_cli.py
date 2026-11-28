from __future__ import annotations

import argparse
import io
import json
from pathlib import Path

import pytest

from conftest import cvss
from fakes import NOW, FakeKev, FakeSource
from vulnerwise.adapters.ecosystems.pypi import PYPI
from vulnerwise.application import AuditProject
from vulnerwise.cli import EXIT_AFFECTED, EXIT_ERROR, EXIT_INCOMPLETE, EXIT_OK, main
from vulnerwise.domain import AffectedRange, Vulnerability

DJANGO = Vulnerability(
    id="CVE-2021-1",
    package="django",
    ranges=(AffectedRange(None, "3.2.20"),),
    cvss=(cvss("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8),),
)


def factory(*vulns: Vulnerability) -> object:
    def build(_: argparse.Namespace) -> AuditProject:
        return AuditProject(
            rules=[PYPI], sources=[FakeSource(vulns=list(vulns))], kev=FakeKev(), clock=lambda: NOW
        )

    return build


@pytest.fixture
def project(tmp_path: Path) -> Path:
    (tmp_path / "requirements.txt").write_text("Django==3.2.5\n")
    return tmp_path


def test_affected_exit_code_and_markdown(project: Path, capsys: pytest.CaptureFixture[str]) -> None:
    code = main(["audit", str(project)], audit_factory=factory(DJANGO))  # type: ignore[arg-type]
    assert code == EXIT_AFFECTED
    out = capsys.readouterr().out
    assert "# Python dependency audit" in out and "CVE-2021-1" in out


def test_pt_br_markdown(project: Path, capsys: pytest.CaptureFixture[str]) -> None:
    code = main(["audit", str(project), "--lang", "pt-BR"], audit_factory=factory(DJANGO))  # type: ignore[arg-type]
    assert code == EXIT_AFFECTED
    out = capsys.readouterr().out
    assert "# Auditoria de dependências Python" in out


def test_clean_exit_code_and_json_output_file(project: Path, tmp_path: Path) -> None:
    out = tmp_path / "r.json"
    code = main(["audit", str(project), "--format", "json", "-o", str(out)],
                audit_factory=factory())  # type: ignore[arg-type]  # fmt: skip
    assert code == EXIT_OK
    assert json.loads(out.read_text())["overall_risk"] == "none"


def test_offline_without_cache_is_incomplete(project: Path, tmp_path: Path) -> None:
    code = main(["audit", str(project), "--offline", "--cache-dir", str(tmp_path / "c"),
                 "--format", "json", "-o", str(tmp_path / "r.json")])  # fmt: skip
    data = json.loads((tmp_path / "r.json").read_text())
    assert code == EXIT_INCOMPLETE
    assert data["degraded"] is True
    assert data["overall_risk"] == "indeterminate"
    states = {s["name"]: s["state"] for s in data["sources"]}
    assert states["OSV.dev"] == "unavailable"
    assert states["pip-audit"] == "skipped"


def test_floating_only_is_incomplete(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    (tmp_path / "requirements.txt").write_text("Django>=3.0\n")
    assert main(["audit", str(tmp_path)], audit_factory=factory(DJANGO)) == EXIT_INCOMPLETE  # type: ignore[arg-type]


def test_freeze_from_stdin(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("sys.stdin", io.StringIO("Django==3.2.5\n"))
    code = main(["audit", str(tmp_path), "--freeze-file", "-"], audit_factory=factory(DJANGO))  # type: ignore[arg-type]
    assert code == EXIT_AFFECTED


def test_errors(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["audit", str(tmp_path / "does-not-exist")]) == EXIT_ERROR
    assert main(["audit", str(tmp_path)]) == EXIT_ERROR
    assert "no manifest found" in capsys.readouterr().err


def test_single_file_path(project: Path) -> None:
    code = main(["audit", str(project / "requirements.txt")], audit_factory=factory(DJANGO))  # type: ignore[arg-type]
    assert code == EXIT_AFFECTED
