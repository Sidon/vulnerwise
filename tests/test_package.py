import pytest

from vulnerwise.adapters.ecosystems.pypi import PYPI, version_from_spec
from vulnerwise.domain import Package, PinKind, Version


@pytest.mark.parametrize(
    ("spec", "pin", "exact"),
    [
        ("==1.2.3", PinKind.PINNED, "1.2.3"),
        ("===1.2.3", PinKind.PINNED, "1.2.3"),
        ("==1.2.3,!=1.2.4", PinKind.PINNED, "1.2.3"),
        ("==1.*", PinKind.FLOATING, None),
        (">=1.0", PinKind.FLOATING, None),
        ("~=2.2", PinKind.FLOATING, None),
        ("<3", PinKind.FLOATING, None),
        ("", PinKind.UNKNOWN, None),
        (None, PinKind.UNKNOWN, None),
        ("git+https://example.org/x.git", PinKind.UNKNOWN, None),
    ],
)
def test_classification(spec: str | None, pin: PinKind, exact: str | None) -> None:
    v = version_from_spec(spec)
    assert v.pin is pin
    assert v.exact == exact


def test_locked_version_is_pinned() -> None:
    v = Version.locked("4.2.1")
    assert v.pin is PinKind.PINNED
    assert str(PYPI.parse(v.exact or "")) == "4.2.1"


def test_package_name_is_canonical_and_keeps_evidence() -> None:
    p = Package("PyYAML", version_from_spec("==5.3"), "requirements.txt", line=4)
    assert p.name == "pyyaml"
    assert p.evidence == "requirements.txt:4"
