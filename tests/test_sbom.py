"""CycloneDX SBOM reader (stage 16), on a hand-written CycloneDX 1.5 file.

The fixture mixes the four audited purl types with one that is not (``pkg:maven``)
and a component without a purl; it has an encoded npm scope, a purl with
qualifiers and no ``version`` field, a version npm cannot parse, ``optional`` and
``excluded`` scopes, a nested component listed twice, and a dependency graph.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from fakes import NOW, FakeSource
from vulnerwise.adapters.ecosystems import ALL_RULES
from vulnerwise.adapters.manifests import default_readers, discover
from vulnerwise.adapters.manifests.cyclonedx import CycloneDxReader, parse_purl
from vulnerwise.adapters.reports import remediation
from vulnerwise.adapters.reports.json_report import JsonReportWriter
from vulnerwise.adapters.reports.markdown_en import MarkdownEnglishReportWriter
from vulnerwise.adapters.reports.markdown_pt import MarkdownPortugueseReportWriter
from vulnerwise.application import AuditProject
from vulnerwise.application.resolve import resolve
from vulnerwise.domain import (
    AffectedRange,
    Ecosystem,
    Package,
    PinKind,
    Status,
    Version,
    Vulnerability,
)
from vulnerwise.domain.report import AuditReport
from vulnerwise.ports import ManifestKind, ManifestResult

DIR = Path(__file__).parent / "fixtures" / "sbom"
SBOM = DIR / "app.cdx.json"
NPM = Ecosystem.NPM


def _read() -> tuple[list[str], dict[tuple[Ecosystem, str], tuple[str, PinKind, bool, str | None]]]:
    result = CycloneDxReader().read(SBOM, DIR)
    assert result.kind is ManifestKind.SBOM and result.ecosystem is None
    packages = {
        (p.ecosystem, p.name): (p.version.exact or p.version.spec, p.version.pin, p.direct, p.group)
        for p in result.packages
    }
    return result.warnings, packages


def test_components_by_purl_type() -> None:
    _, got = _read()
    assert got == {
        (Ecosystem.PYPI, "jinja2"): ("2.10", PinKind.PINNED, True, None),
        (Ecosystem.NPM, "@babel/traverse"): ("7.22.0", PinKind.PINNED, False, None),
        (Ecosystem.NPM, "lodash"): ("4.17.15", PinKind.PINNED, False, "optional"),
        (Ecosystem.CRATES_IO, "time"): ("0.1.43", PinKind.PINNED, False, None),
        (Ecosystem.GO, "github.com/gin-gonic/gin"): ("v1.6.3", PinKind.PINNED, True, None),
        (Ecosystem.NPM, "local-pkg"): ("file:../local", PinKind.UNKNOWN, False, "excluded"),
        (Ecosystem.NPM, "plugin"): ("1.0.0", PinKind.PINNED, True, None),
        (Ecosystem.PYPI, "pyyaml"): ("5.3.1", PinKind.PINNED, False, None),
    }


def test_components_not_analysed_are_named() -> None:
    warnings, _ = _read()
    assert warnings == []
    result = CycloneDxReader().read(SBOM, DIR)
    assert result.not_analysed == ["log4j-core@2.14.1 (pkg:maven)", "vendored-lib@0.1 (no purl)"]


def test_evidence_line_is_the_purl() -> None:
    result = CycloneDxReader().read(SBOM, DIR)
    lines = SBOM.read_text().splitlines()
    for p in result.packages:
        assert p.line is not None and '"purl"' in lines[p.line - 1]


@pytest.mark.parametrize(
    ("data", "expected"),
    [
        ({"bomFormat": "SPDX"}, "x.cdx.json: not a CycloneDX JSON SBOM (no bomFormat)"),
        (
            {"bomFormat": "CycloneDX", "specVersion": "1.2", "components": []},
            "x.cdx.json: CycloneDX 1.2 is outside 1.4 to 1.6; read as 1.6",
        ),
    ],
)
def test_format_checks(tmp_path: Path, data: dict[str, object], expected: str) -> None:
    (tmp_path / "x.cdx.json").write_text(json.dumps(data))
    assert CycloneDxReader().read(tmp_path / "x.cdx.json", tmp_path).warnings[0] == expected


def test_without_graph_all_components_are_direct(tmp_path: Path) -> None:
    data = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "components": [{"name": "a", "purl": "pkg:npm/a@1.0.0"}],
    }
    (tmp_path / "bom.json").write_text(json.dumps(data))
    result = CycloneDxReader().read(tmp_path / "bom.json", tmp_path)
    assert [p.direct for p in result.packages] == [True]
    assert "no dependency graph" in result.warnings[0]


def test_purl_parsing() -> None:
    assert parse_purl("pkg:npm/@babel/core@7.0.0") == parse_purl("pkg:npm/%40babel/core@7.0.0")
    p = parse_purl("pkg:pypi/django@4.2%2Blocal#src/django")
    assert p is not None and (p.name, p.version) == ("django", "4.2+local")
    assert parse_purl("pkg:npm") is None
    assert parse_purl("pkg:cargo/time") is not None


def test_discovery_reads_an_sbom_only_when_given() -> None:
    assert discover(DIR, default_readers()) == []
    [(path, reader)] = discover(SBOM, default_readers())
    assert path == SBOM and isinstance(reader, CycloneDxReader)
    for name in ("bom.json", "app.bom.json", "app-sbom.json", "x.cdx.json"):
        assert CycloneDxReader().can_read(Path(name))
    assert not CycloneDxReader().can_read(Path("package.json"))


def test_an_sbom_is_its_own_unit() -> None:
    sbom = CycloneDxReader().read(SBOM, DIR)
    # The nested copy of jinja2 is the same component: one package, direct (the
    # first copy is), whatever order the copies come in.
    assert [p.direct for p in sbom.packages if p.name == "jinja2"] == [True]
    lock = ManifestResult(
        "package-lock.json",
        ManifestKind.LOCK,
        [Package("lodash", Version.locked("4.17.21"), "package-lock.json", ecosystem=NPM)],
        ecosystem=NPM,
    )
    packages, warnings = resolve([sbom, lock])
    # The lock in the same directory does not override the SBOM, nor the reverse.
    assert sorted(p.version.exact or "" for p in packages if p.name == "lodash") == [
        "4.17.15", "4.17.21",
    ]  # fmt: skip
    assert len(packages) == 9 and warnings == []


def _vuln(vid: str, name: str, eco: Ecosystem, fixed: str) -> Vulnerability:
    return Vulnerability(vid, name, ranges=(AffectedRange(None, fixed),), ecosystem=eco)


def _report() -> AuditReport:
    vulns = [
        _vuln("PYSEC-J", "jinja2", Ecosystem.PYPI, "2.10.1"),
        _vuln("GHSA-L", "lodash", Ecosystem.NPM, "4.17.21"),
        _vuln("RUSTSEC-T", "time", Ecosystem.CRATES_IO, "0.2.23"),
        _vuln("GO-G", "github.com/gin-gonic/gin", Ecosystem.GO, "1.9.1"),
    ]
    manifest = CycloneDxReader().read(SBOM, DIR)
    return AuditProject([FakeSource(vulns=vulns)], rules=ALL_RULES, clock=lambda: NOW).run(
        "app.cdx.json", [manifest]
    )


def test_targets_without_commands() -> None:
    rep = _report()
    assert sorted((f.package.ecosystem.value, f.status) for f in rep.findings) == [
        ("Go", Status.AFFECTED), ("PyPI", Status.AFFECTED), ("crates.io", Status.AFFECTED),
        ("npm", Status.AFFECTED),
    ]  # fmt: skip
    assert {u.package: u.target for u in remediation.upgrades(rep)} == {
        "github.com/gin-gonic/gin": "v1.9.1",
        "jinja2": "2.10.1",
        "lodash": "4.17.21",
        "time": "0.2.23",
    }
    assert remediation.commands(rep) == {}
    assert remediation.sbom_targets(rep)


def test_reports_name_the_sbom() -> None:
    rep = _report()
    en = MarkdownEnglishReportWriter().render(rep)
    assert "app.cdx.json (sbom, 8)" in en
    assert (
        "| Not analysed | 2 dependencies outside the supported ecosystems (PyPI, npm, "
        "crates.io, Go), so not checked for vulnerabilities: log4j-core@2.14.1 (pkg:maven), "
        "vendored-lib@0.1 (no purl) |"
    ) in en
    assert "Components read from an SBOM have no upgrade commands" in en
    assert "| Ecosystem |" in en
    pt = MarkdownPortugueseReportWriter().render(rep)
    assert "app.cdx.json (SBOM, 8)" in pt
    assert "| Não analisado | 2 dependências fora dos ecossistemas suportados" in pt
    assert "Componentes lidos de um SBOM não têm comandos" in pt
    data = json.loads(JsonReportWriter().render(rep))
    assert data["not_analysed"] == ["log4j-core@2.14.1 (pkg:maven)", "vendored-lib@0.1 (no purl)"]
    assert data["manifests"] == [
        {"source": "app.cdx.json", "kind": "sbom", "ecosystem": None, "packages": 8}
    ]


def test_not_analysed_makes_a_clean_audit_incomplete() -> None:
    from vulnerwise.cli import EXIT_INCOMPLETE, exit_code

    manifest = CycloneDxReader().read(SBOM, DIR)
    rep = AuditProject([FakeSource(vulns=[])], rules=ALL_RULES, clock=lambda: NOW).run(
        "app.cdx.json", [manifest]
    )
    assert rep.findings == () and rep.not_analysed
    assert exit_code(rep) == EXIT_INCOMPLETE  # nothing found is not "clean" here


def test_no_usage_scan_for_an_sbom() -> None:
    from types import SimpleNamespace

    from vulnerwise.cli import build_audit

    args = SimpleNamespace(
        path=str(SBOM), cache_dir=None, offline=True, no_pip_audit=True, no_nvd=True,
        no_epss=True, no_usage=False, bandit=False,
    )  # fmt: skip
    assert build_audit(args)._usage is None  # type: ignore[arg-type]
    args.path = str(DIR)
    assert build_audit(args)._usage is not None  # type: ignore[arg-type]
