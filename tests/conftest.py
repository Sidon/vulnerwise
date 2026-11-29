from __future__ import annotations

from collections.abc import Callable

import pytest

from vulnerwise.adapters.ecosystems.pypi import version_from_spec
from vulnerwise.adapters.manifests import osv_scanner
from vulnerwise.domain import AffectedRange, CvssScore, Package, Vulnerability

VulnFactory = Callable[..., Vulnerability]


@pytest.fixture(autouse=True)
def no_real_osv_scanner(monkeypatch: pytest.MonkeyPatch) -> None:
    """Tests never run an installed osv-scanner (it queries osv.dev): none is found."""
    monkeypatch.setattr(osv_scanner, "locate_osv_scanner", lambda: (None, ["PATH"]))


@pytest.fixture
def make_vuln() -> VulnFactory:
    def factory(
        *ranges: tuple[str | None, str | None] | AffectedRange,
        id: str = "PYSEC-0000-1",
        package: str = "demo",
        **kwargs: object,
    ) -> Vulnerability:
        rs = tuple(
            r if isinstance(r, AffectedRange) else AffectedRange(introduced=r[0], fixed=r[1])
            for r in ranges
        )
        return Vulnerability(id=id, package=package, ranges=rs, **kwargs)  # type: ignore[arg-type]

    return factory


def pkg(spec: str, name: str = "demo") -> Package:
    return Package(name=name, version=version_from_spec(spec), source="requirements.txt", line=1)


def cvss(vector: str, score: float | None, source: str = "OSV") -> CvssScore:
    return CvssScore(version=vector.split("/")[0][5:], vector=vector, score=score, source=source)
