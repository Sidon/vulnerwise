from __future__ import annotations

from pathlib import Path

import pytest

from vulnerwise.adapters.manifests import default_readers, discover, read_pip_freeze
from vulnerwise.adapters.manifests.locks import PipfileLockReader, PoetryLockReader, UvLockReader
from vulnerwise.adapters.manifests.poetry_spec import poetry_to_pep440
from vulnerwise.adapters.manifests.pyproject import PyprojectReader
from vulnerwise.adapters.manifests.requirements import RequirementsReader
from vulnerwise.adapters.manifests.setup_files import SetupCfgReader, SetupPyReader
from vulnerwise.domain import Package, PinKind
from vulnerwise.ports import ManifestKind

FIX = Path(__file__).parent / "fixtures" / "manifests"


def by_name(packages: list[Package]) -> dict[str, Package]:
    return {p.name: p for p in packages}


# --- requirements -----------------------------------------------------------


def test_requirements_parsing() -> None:
    root = FIX / "req"
    res = RequirementsReader().read(root / "requirements.txt", root)
    pk = by_name(res.packages)

    assert res.kind is ManifestKind.DECLARED
    assert pk["django"].version.pin is PinKind.PINNED
    assert pk["django"].evidence == "requirements.txt:5"
    assert pk["requests"].version.pin is PinKind.FLOATING  # continuation + --hash
    assert pk["requests"].line == 6
    assert pk["pyyaml"].version.spec == "~=5.3"
    assert pk["flask"].version.pin is PinKind.UNKNOWN
    assert pk["pkg"].version.pin is PinKind.UNKNOWN  # URL direta
    assert pk["ylib"].version.pin is PinKind.UNKNOWN  # editable
    assert pk["numpy"].version.exact == "1.21.0"  # a marker does not prevent reading
    # -r include, with evidence in the source file and no infinite loop
    assert pk["urllib3"].evidence == "requirements-base.txt:2"
    assert "invalid" not in pk

    warnings = "\n".join(res.warnings)
    assert "constraints file (-c)" in warnings
    assert "path or URL" in warnings
    assert "not found (missing.txt)" in warnings
    assert "invalid requirement" in warnings


@pytest.mark.parametrize(
    ("path", "expected"),
    [
        ("requirements.txt", True),
        ("requirements-dev.txt", True),
        ("requirements_test.txt", True),
        ("requirements/prod.txt", True),
        ("reqs.txt", False),
        ("requirements.in", False),
    ],
)
def test_requirements_matching(path: str, expected: bool) -> None:
    assert RequirementsReader().can_read(Path(path)) is expected


def test_pip_freeze_is_environment_and_transitive() -> None:
    text = "Django==3.2.5\nsqlparse==0.4.1\n-e git+https://x/y.git@abc#egg=mylib\n"
    text += "foo @ file:///tmp/foo-1.0.tar.gz\n"
    res = read_pip_freeze(text)
    pk = by_name(res.packages)
    assert res.kind is ManifestKind.ENVIRONMENT
    assert pk["sqlparse"].version.exact == "0.4.1"
    assert not pk["django"].direct
    assert pk["mylib"].version.pin is PinKind.UNKNOWN
    assert pk["foo"].version.pin is PinKind.UNKNOWN


# --- pyproject ---------------------------------------------------------------


def test_pyproject_pep621_and_groups() -> None:
    root = FIX / "pep621"
    res = PyprojectReader().read(root / "pyproject.toml", root)
    pk = by_name(res.packages)
    assert pk["pyyaml"].version.pin is PinKind.PINNED
    assert pk["pyyaml"].line == 6
    assert pk["requests"].version.pin is PinKind.FLOATING
    assert pk["urllib3"].version.pin is PinKind.UNKNOWN
    assert pk["flask"].group == "optional:web"
    assert pk["pytest"].group == "dev"
    assert pk["ruff"].group == "lint"
    assert pk["mypy"].group == "dev"  # tool.uv.dev-dependencies
    assert res.warnings == []


def test_pyproject_poetry() -> None:
    root = FIX / "poetry"
    res = PyprojectReader().read(root / "pyproject.toml", root)
    pk = by_name(res.packages)
    assert "python" not in pk
    assert pk["django"].version.spec == ">=3.2,<4.0.0"
    assert pk["django"].line == 7
    assert pk["requests"].version.exact == "2.25.0"  # a bare Poetry version means exact
    assert pk["pyyaml"].version.spec == ">=5.3,<5.4"
    assert pk["mylib"].version.pin is PinKind.UNKNOWN
    assert pk["weird"].version.pin is PinKind.UNKNOWN
    assert pk["pytest"].group == "dev"
    assert pk["pytest"].version.pin is PinKind.UNKNOWN  # "*"
    assert any("weird" in w for w in res.warnings)


@pytest.mark.parametrize(
    ("constraint", "expected"),
    [
        ("^1.2.3", ">=1.2.3,<2.0.0"),
        ("^1.2", ">=1.2,<2.0.0"),
        ("^0.2.3", ">=0.2.3,<0.3.0"),
        ("^0.0.3", ">=0.0.3,<0.0.4"),
        ("^0", ">=0,<1.0.0"),
        ("~1.2.3", ">=1.2.3,<1.3"),
        ("~1.2", ">=1.2,<1.3"),
        ("~1", ">=1,<2"),
        ("1.2.3", "==1.2.3"),
        ("1.2.*", "==1.2.*"),
        (">=1.0, <2.0", ">=1.0,<2.0"),
        (">=1.0 <2.0", ">=1.0,<2.0"),
        ("~=1.4", "~=1.4"),
        ("*", ""),
        (">=1 || <0.5", None),
        ("latest", None),
    ],
)
def test_poetry_constraints(constraint: str, expected: str | None) -> None:
    assert poetry_to_pep440(constraint) == expected


# --- locks ------------------------------------------------------------------


def test_poetry_lock() -> None:
    root = FIX / "poetry"
    res = PoetryLockReader().read(root / "poetry.lock", root)
    pk = by_name(res.packages)
    assert res.kind is ManifestKind.LOCK
    assert pk["django"].version.exact == "3.2.5"
    assert pk["django"].line == 2
    assert pk["django"].group is None
    assert pk["pytest"].group == "dev"
    assert pk["sqlparse"].group is None  # formato antigo: category = "main"
    assert pk["mylib"].version.pin is PinKind.UNKNOWN  # git


def test_uv_lock_marks_direct_and_skips_project() -> None:
    root = FIX / "uv"
    res = UvLockReader().read(root / "uv.lock", root)
    pk = by_name(res.packages)
    assert "demo" not in pk
    assert pk["requests"].direct and pk["pyyaml"].direct and pk["pytest"].direct
    assert not pk["urllib3"].direct  # transitiva
    assert pk["urllib3"].version.exact == "1.26.4"
    assert pk["mylib"].version.pin is PinKind.UNKNOWN


def test_pipfile_lock() -> None:
    root = FIX / "pipenv"
    res = PipfileLockReader().read(root / "Pipfile.lock", root)
    pk = by_name(res.packages)
    assert pk["jinja2"].version.exact == "2.10"
    assert pk["jinja2"].line == 4
    assert pk["pytest"].group == "dev"
    assert pk["mylib"].version.pin is PinKind.UNKNOWN


def test_invalid_lock_reports_warning(tmp_path: Path) -> None:
    (tmp_path / "uv.lock").write_text("[[package]\n")
    res = UvLockReader().read(tmp_path / "uv.lock", tmp_path)
    assert res.packages == []
    assert "invalid TOML" in res.warnings[0]


# --- setuptools ---------------------------------------------------------------


def test_setup_cfg() -> None:
    root = FIX / "setuptools"
    res = SetupCfgReader().read(root / "setup.cfg", root)
    pk = by_name(res.packages)
    assert pk["requests"].version.exact == "2.25.0"
    assert pk["requests"].line == 6
    assert pk["pyyaml"].version.pin is PinKind.FLOATING
    assert "importlib-metadata" in pk
    assert pk["flask"].group == "optional:web"


def test_setup_py_static_analysis_never_executes() -> None:
    root = FIX / "setuptools"
    res = SetupPyReader().read(root / "setup.py", root)
    pk = by_name(res.packages)
    # install_requires = REQS + [...] is dynamic: not read, and a warning says so
    assert "django" not in pk
    assert pk["pyyaml"].group == "optional:yaml"
    assert pk["pyyaml"].line == 14
    assert any("dynamically" in w for w in res.warnings)
    assert any("non-literal" in w for w in res.warnings)


def test_setup_py_resolves_module_level_list() -> None:
    root = FIX / "setuptools"
    res = SetupPyReader().read(root / "setup_simple.py", root)
    pk = by_name(res.packages)
    assert pk["django"].version.exact == "3.2.5"
    assert pk["pillow"].version.pin is PinKind.FLOATING


# --- descoberta -------------------------------------------------------------


def test_discover_skips_virtualenvs_and_vendor_dirs() -> None:
    root = FIX / "discover"
    found = sorted(p.relative_to(root).as_posix() for p, _ in discover(root, default_readers()))
    assert found == ["requirements.txt", "requirements/dev.txt", "sub/pyproject.toml"]


def test_discover_single_file() -> None:
    path = FIX / "uv" / "uv.lock"
    [(p, reader)] = discover(path, default_readers())
    assert p == path and reader.name == "uv.lock"
