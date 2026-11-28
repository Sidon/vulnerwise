"""Default output is English: no Portuguese in the Markdown or JSON report.

Runs the CLI over a project built to trigger reader warnings, every evaluation
status, source failures and offline mode, so that untranslated messages from any
layer would show up here.
"""

from __future__ import annotations

import argparse
import re
from pathlib import Path

import pytest

from test_sources import Clock, FakeTransport, fetcher, load, osv_transport
from vulnerwise.adapters.ecosystems.pypi import PYPI
from vulnerwise.adapters.infra.usage import ImportScanner
from vulnerwise.adapters.sources.kev import KEV_URL, KevCatalog
from vulnerwise.adapters.sources.nvd import NvdSeverity
from vulnerwise.adapters.sources.osv import OsvSource
from vulnerwise.application import AuditProject
from vulnerwise.cli import main

PORTUGUESE = re.compile(
    r"[ãõç]|\b(não|versão|versões|fonte|faixa|sem|nenhuma?|arquivo|modo|falhas?|consultad[ao]s?)\b",
    re.IGNORECASE,
)

REQUIREMENTS = """\
pyyaml==5.3
requests>=2.0
flask
-r missing.txt
-c constraints.txt
-e ./local
./dist/pkg.whl
invalid===
"""

SETUP_PY = """\
from setuptools import setup
REQS = ["django"]
setup(install_requires=REQS + ["x"], extras_require={"a": [f"y"]})
"""


@pytest.fixture
def project(tmp_path: Path) -> Path:
    root = tmp_path / "demo"
    root.mkdir()
    (root / "requirements.txt").write_text(REQUIREMENTS)
    (root / "setup.py").write_text(SETUP_PY)
    (root / "app.py").write_text("import yaml\n")
    (root / "broken.py").write_text("def (:\n")
    return root


def assert_english(text: str) -> None:
    hits = sorted({m.group(0) for m in PORTUGUESE.finditer(text)})
    assert not hits, f"Portuguese in default output: {hits}"


def recorded_audit(cache: Path) -> object:
    def build(args: argparse.Namespace) -> AuditProject:
        f = fetcher(cache, Clock())
        return AuditProject(
            rules=[PYPI],
            sources=[OsvSource(osv_transport(), f)],
            kev=KevCatalog(FakeTransport(gets={KEV_URL: load("kev.json")}), f),
            severity=NvdSeverity(FakeTransport(), f),
            usage=ImportScanner(Path(args.path)),
        )

    return build


@pytest.mark.parametrize("fmt", ["md", "json"])
def test_recorded_run_is_english(
    project: Path, tmp_path: Path, fmt: str, capsys: pytest.CaptureFixture[str]
) -> None:
    main(["audit", str(project), "--format", fmt], audit_factory=recorded_audit(tmp_path))  # type: ignore[arg-type]
    out = capsys.readouterr().out
    assert "GHSA-6757-jp84-gxfx" in out
    assert_english(out)


@pytest.mark.parametrize("fmt", ["md", "json"])
def test_offline_run_is_english(
    project: Path, tmp_path: Path, fmt: str, capsys: pytest.CaptureFixture[str]
) -> None:
    args = ["audit", str(project), "--format", fmt, "--offline", "--no-pip-audit"]
    main([*args, "--cache-dir", str(tmp_path / "cache")])
    captured = capsys.readouterr()
    assert "offline mode" in captured.out
    assert_english(captured.out + captured.err)
