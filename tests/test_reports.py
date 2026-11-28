from __future__ import annotations

import json
from dataclasses import replace
from typing import Any

from conftest import cvss
from fakes import NOW, FakeEpss, FakeKev, FakeSource
from vulnerwise.adapters.ecosystems.pypi import PYPI, version_from_spec
from vulnerwise.adapters.reports import remediation
from vulnerwise.adapters.reports.json_report import JsonReportWriter
from vulnerwise.adapters.reports.markdown_en import MarkdownEnglishReportWriter
from vulnerwise.adapters.reports.markdown_pt import MarkdownPortugueseReportWriter
from vulnerwise.adapters.sources import nvd
from vulnerwise.application import AuditProject
from vulnerwise.domain import AffectedRange, EpssScore, Package, Version, Vulnerability
from vulnerwise.domain.report import AuditReport, SourceState, SourceStatus
from vulnerwise.ports import ManifestKind, ManifestResult

V98 = cvss("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8)
V53 = cvss("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N", 5.3, source="NVD")


def vuln(id: str, pkg: str, *ranges: AffectedRange, **kw: Any) -> Vulnerability:
    return Vulnerability(id=id, package=pkg, ranges=ranges, **kw)


VULNS = [
    vuln("CVE-2020-1747", "pyyaml", AffectedRange("5.1b7", "5.3.1"), cvss=(V98,),
         aliases=frozenset({"GHSA-6757-jp84-gxfx"}), summary="Code execution | yaml"),
    vuln("CVE-2020-14343", "pyyaml", AffectedRange(None, "5.4"), cvss=(V98, V53)),
    vuln("CVE-2099-1", "urllib3", AffectedRange("1.0"), cvss=(V53,)),
    vuln("CVE-2021-1", "django", AffectedRange(None, "3.2.20"), cvss=(V98,)),
]  # fmt: skip


def report(kev: FakeKev | None = None, state: SourceState = SourceState.OK) -> AuditReport:
    lock = ManifestResult(
        "uv.lock",
        ManifestKind.LOCK,
        [
            Package("pyyaml", Version.locked("5.3"), "uv.lock", direct=True, line=10),
            Package("urllib3", Version.locked("1.26.4"), "uv.lock", direct=False, line=20),
        ],
    )
    reqs = ManifestResult(
        "svc/requirements.txt",
        ManifestKind.DECLARED,
        [Package("django", version_from_spec(">=3.0"), "svc/requirements.txt", line=1)],
        warnings=["svc/requirements.txt:3: invalid requirement ignored"],
    )
    audit = AuditProject(
        rules=[PYPI],
        sources=[FakeSource(vulns=VULNS, state=state)],
        kev=kev or FakeKev(frozenset({"CVE-2020-14343"})),
        clock=lambda: NOW,
    )
    return audit.run("demo", [lock, reqs])


def test_remediation_targets_and_commands() -> None:
    r = report()
    ups = {u.package: u for u in remediation.upgrades(r)}
    assert ups["pyyaml"].target == "5.4"  # highest of 5.3.1 and 5.4
    assert ups["urllib3"].target is None
    assert ups["urllib3"].without_fix == ("CVE-2099-1",)
    cmds = remediation.commands(r)
    assert cmds["pip"] == ['pip install --upgrade "pyyaml>=5.4" "django>=3.2.20"']
    assert cmds["uv"] == ['uv add "pyyaml>=5.4" "django>=3.2.20"']
    assert cmds["poetry"][0] == 'poetry add "pyyaml>=5.4" "django>=3.2.20"'
    assert remediation.detected_tools(r) == ["uv"]


def test_transitive_commands() -> None:
    r = report()
    object.__setattr__(r.findings[0].package, "direct", False)  # pretend pyyaml is transitive
    cmds = remediation.commands(r)
    assert 'uv lock --upgrade-package "pyyaml>=5.4"' in cmds["uv"]
    assert any(c.startswith("poetry update pyyaml") for c in cmds["poetry"])


def test_markdown_sections_and_order() -> None:
    md = MarkdownPortugueseReportWriter().render(report())
    for section in ("## Resumo de risco", "## Vulnerabilidades em versões fixadas",
                    "## Dependências sem versão determinada", "## Como corrigir",
                    "## Fontes consultadas", "## Limitações e avisos"):  # fmt: skip
        assert section in md
    assert "| Risco geral | **Crítico** |" in md
    assert "**Sim**: 1 na CISA KEV" in md
    # KEV first, then CVSS
    assert md.index("CVE-2020-14343") < md.index("CVE-2020-1747") < md.index("CVE-2099-1")
    assert "Code execution \\| yaml" in md  # escaped pipe
    assert "sem correção publicada" in md
    assert "**uv** (detectado no projeto)" in md
    assert "Ausência de resultado não prova ausência" in md
    assert "invalid requirement ignored" in md
    assert "† As fontes divergem" in md
    assert "2026-11-24 12:00 UTC" in md
    assert "Modo degradado" not in md


def test_markdown_degraded_banner_and_kev_unknown() -> None:
    md = MarkdownPortugueseReportWriter().render(
        report(kev=FakeKev(state=SourceState.UNAVAILABLE), state=SourceState.STALE)
    )
    assert "> **Modo degradado**: FakeOSV (cache expirado (sem rede)), FakeKEV (indisponível)" in md
    assert "Indeterminada (KEV não consultada)" in md


def test_markdown_clean_report_never_says_safe() -> None:
    clean = AuditProject(
        rules=[PYPI], sources=[FakeSource()], kev=FakeKev(), clock=lambda: NOW
    ).run(
        "demo",
        [
            ManifestResult(
                "r.txt",
                ManifestKind.DECLARED,
                [Package("x", version_from_spec("==1"), "r.txt")],
            )
        ],
    )
    md = MarkdownPortugueseReportWriter().render(clean)
    assert "**Nenhuma vulnerabilidade confirmada**" in md
    assert "seguro" not in md.lower()
    assert "## Como corrigir" not in md


def test_json_report_is_complete_and_machine_readable() -> None:
    data = json.loads(JsonReportWriter().render(report()))
    assert data["schema_version"] == "1"
    assert data["overall_risk"] == "critical"
    assert data["counts"]["affected"] == 3
    f = data["findings"][0]
    assert f["id"] == "CVE-2020-14343" and f["kev"] == "listed" and f["status"] == "affected"
    assert f["package"]["evidence"] == "uv.lock:10"
    assert f["package"]["ecosystem"] == "PyPI"
    [u] = data["unresolved"]
    assert u["package"]["name"] == "django" and u["suggested_floor"] == "3.2.20"
    assert u["findings"][0]["status"] == "indeterminate"
    assert data["sources"][0]["retrieved_at"] == NOW.isoformat()
    assert data["remediation"]["commands"]["uv"]
    assert data["limitations"]


def test_english_markdown_is_default_style() -> None:
    md = MarkdownEnglishReportWriter().render(report())
    assert "# Python dependency audit: demo" in md
    assert "## Risk summary" in md
    assert "## Vulnerabilities in pinned versions" in md
    assert "## How to remediate" in md
    assert "No confirmed vulnerability" not in md


def test_english_clean_report_never_says_safe() -> None:
    clean = AuditProject(
        rules=[PYPI], sources=[FakeSource()], kev=FakeKev(), clock=lambda: NOW
    ).run(
        "demo",
        [
            ManifestResult(
                "r.txt", ManifestKind.DECLARED, [Package("x", version_from_spec("==1"), "r.txt")]
            )
        ],
    )
    md = MarkdownEnglishReportWriter().render(clean)
    assert "**No confirmed vulnerability**" in md
    assert "safe" not in md.lower()


def test_commands_list_each_package_once() -> None:
    root = ManifestResult(
        "requirements.txt",
        ManifestKind.DECLARED,
        [Package("pyyaml", version_from_spec("==5.3"), "requirements.txt", direct=True)],
    )
    service = ManifestResult(
        "service/uv.lock",
        ManifestKind.LOCK,
        [Package("pyyaml", Version.locked("5.4"), "service/uv.lock", direct=False)],
    )
    vulns = [*VULNS, vuln("CVE-2099-2", "pyyaml", AffectedRange("5.4", "6.0"), cvss=(V53,))]
    r = AuditProject(
        rules=[PYPI], sources=[FakeSource(vulns=vulns)], kev=FakeKev(), clock=lambda: NOW
    ).run("demo", [root, service])
    assert {u.current for u in remediation.upgrades(r)} == {"5.3", "5.4"}
    cmds = remediation.commands(r)
    assert cmds["pip"] == ['pip install --upgrade "pyyaml>=6.0"']
    assert cmds["uv"] == ['uv add "pyyaml>=6.0"']


def test_english_remediation_is_readable() -> None:
    ids = [f"CVE-2099-{n}" for n in range(10, 17)]
    vulns = [vuln(i, "pyyaml", AffectedRange(None, "5.4"), cvss=(V53,)) for i in ids]
    vulns.append(vuln("CVE-2099-99", "pyyaml", AffectedRange(None), cvss=(V53,)))
    lock = ManifestResult(
        "uv.lock", ManifestKind.LOCK, [Package("pyyaml", Version.locked("5.3"), "uv.lock")]
    )
    md = MarkdownEnglishReportWriter().render(
        AuditProject(
            rules=[PYPI], sources=[FakeSource(vulns=vulns)], kev=FakeKev(), clock=lambda: NOW
        ).run("demo", [lock])
    )
    assert "and 3 more" in md
    assert "replacement.\n\n**pip**" in md


def _epss_report() -> AuditReport:
    epss = FakeEpss(
        {
            "CVE-2020-1747": EpssScore("CVE-2020-1747", 0.0624, 0.94326, "2026-11-25"),
            "CVE-2099-1": EpssScore("CVE-2099-1", 0.00043, 0.0512, "2026-11-25"),
        }
    )
    lock = ManifestResult(
        "uv.lock",
        ManifestKind.LOCK,
        [
            Package("pyyaml", Version.locked("5.3"), "uv.lock", direct=True, line=10),
            Package("urllib3", Version.locked("1.26.4"), "uv.lock", direct=False, line=20),
        ],
    )
    audit = AuditProject(
        rules=[PYPI],
        sources=[
            FakeSource(vulns=[*VULNS, vuln("GHSA-aaaa-bbbb-cccc", "urllib3", AffectedRange("1.0"))])
        ],
        kev=FakeKev(frozenset()),
        epss=epss,
        clock=lambda: NOW,
    )
    return audit.run("demo", [lock])


def test_epss_in_markdown_and_json() -> None:
    rep = _epss_report()
    en = MarkdownEnglishReportWriter().render(rep)
    assert "| EPSS |" in en and "0.062 (p94)" in en and "0.000 (p5)" in en
    assert "no score" in en  # CVE-2020-14343 was checked, no score published
    assert "| no CVE |" in en  # GHSA-only finding: EPSS scores CVEs only
    assert "EPSS: 0.062, percentile 94 (CVE-2020-1747, model date 2026-11-25)" in en
    pt = MarkdownPortugueseReportWriter().render(rep)
    assert "| EPSS |" in pt and "0.062 (p94)" in pt and "sem nota" in pt
    data = json.loads(JsonReportWriter().render(rep))
    by_id = {f["id"]: f for f in data["findings"]}
    assert by_id["CVE-2020-1747"]["epss"] == {
        "cve": "CVE-2020-1747",
        "score": 0.0624,
        "percentile": 0.94326,
        "date": "2026-11-25",
    }
    assert by_id["CVE-2020-14343"]["epss"] is None and by_id["CVE-2020-14343"]["epss_checked"]


def test_epss_wording_never_claims_safety() -> None:
    rep = _epss_report()
    for md in (
        MarkdownEnglishReportWriter().render(rep),
        MarkdownPortugueseReportWriter().render(rep),
    ):
        lines = [line.lower() for line in md.splitlines() if "epss" in line.lower()]
        assert lines
        for line in lines:
            for claim in ("safe", "seguro", "unlikely", "improvável", "no risk", "sem risco"):
                assert claim not in line
            if "not exploited" in line:
                assert "not evidence" in line or "not proof" in line
            if "não é explorada" in line:
                assert "não é evidência" in line or "não prova" in line


def test_nvd_attribution_only_when_nvd_was_consulted() -> None:
    # The NVD terms of use ask for this notice; it must not appear when NVD was not used.
    without = report()
    with_nvd = replace(
        without,
        sources=(*without.sources, SourceStatus(nvd.NAME, SourceState.OK, required=False)),
    )
    for writer in (MarkdownEnglishReportWriter(), MarkdownPortugueseReportWriter()):
        assert nvd.ATTRIBUTION not in writer.render(without)
        assert nvd.ATTRIBUTION in writer.render(with_nvd)
