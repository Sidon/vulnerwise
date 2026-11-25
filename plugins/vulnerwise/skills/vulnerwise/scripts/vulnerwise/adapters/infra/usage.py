"""Varredura estática de imports (ast) para indicar "uso provável" de um pacote.

O nome importável de uma distribuição vem, em ordem:
1. `top_level.txt`/`RECORD` do ambiente virtual do projeto (.venv, venv, env), se existir;
2. uma tabela de casos conhecidos em que o nome difere (PyYAML -> yaml);
3. o nome normalizado (`python-dateutil` -> `python_dateutil`, `dateutil`).

Indica apenas que o módulo é importado; não demonstra chamada da função vulnerável.
"""

from __future__ import annotations

import ast
import os
from collections.abc import Collection, Iterator
from pathlib import Path

from packaging.utils import canonicalize_name

from vulnerwise.adapters.manifests import SKIP_DIRS
from vulnerwise.domain.report import SourceState, SourceStatus

NAME = "Uso no código (ast)"
MAX_FILES = 5000
MAX_BYTES = 1_000_000
MAX_EVIDENCE = 5

KNOWN_IMPORTS: dict[str, tuple[str, ...]] = {
    "pyyaml": ("yaml",),
    "pillow": ("PIL",),
    "beautifulsoup4": ("bs4",),
    "scikit-learn": ("sklearn",),
    "scikit-image": ("skimage",),
    "python-dateutil": ("dateutil",),
    "opencv-python": ("cv2",),
    "opencv-python-headless": ("cv2",),
    "opencv-contrib-python": ("cv2",),
    "pyjwt": ("jwt",),
    "python-jose": ("jose",),
    "pycryptodome": ("Crypto",),
    "pycryptodomex": ("Cryptodome",),
    "pycrypto": ("Crypto",),
    "protobuf": ("google.protobuf",),
    "attrs": ("attr", "attrs"),
    "setuptools": ("setuptools", "pkg_resources"),
    "mysqlclient": ("MySQLdb",),
    "psycopg2-binary": ("psycopg2",),
    "psycopg-binary": ("psycopg",),
    "python-multipart": ("multipart", "python_multipart"),
    "pyopenssl": ("OpenSSL",),
    "python-ldap": ("ldap",),
    "pyserial": ("serial",),
    "dnspython": ("dns",),
    "gitpython": ("git",),
    "websocket-client": ("websocket",),
    "python-magic": ("magic",),
    "ruamel-yaml": ("ruamel.yaml",),
    "msgpack-python": ("msgpack",),
    "pywin32": ("win32api", "win32con", "pywintypes"),
    "djangorestframework": ("rest_framework",),
    "django-cors-headers": ("corsheaders",),
    "flask-sqlalchemy": ("flask_sqlalchemy",),
    "sqlalchemy": ("sqlalchemy",),
    "pymongo": ("pymongo", "bson", "gridfs"),
    "python-dotenv": ("dotenv",),
    "pyzmq": ("zmq",),
    "pyasn1": ("pyasn1",),
    "grpcio": ("grpc",),
    "google-cloud-storage": ("google.cloud.storage",),
    "markdown": ("markdown",),
    "lxml": ("lxml",),
    "tensorflow-cpu": ("tensorflow",),
    "torch": ("torch",),
}


def _venv_site_packages(root: Path) -> list[Path]:
    found: list[Path] = []
    for env in (".venv", "venv", "env"):
        base = root / env
        if not base.is_dir():
            continue
        found += [p for p in base.glob("lib/python*/site-packages") if p.is_dir()]
        if (base / "Lib" / "site-packages").is_dir():
            found.append(base / "Lib" / "site-packages")
    return found


def venv_import_names(root: Path) -> dict[str, set[str]]:
    """Mapa distribuição -> módulos de topo, lido dos metadados instalados no projeto."""
    out: dict[str, set[str]] = {}
    for site in _venv_site_packages(root):
        for info in site.glob("*.dist-info"):
            dist = canonicalize_name(info.name[: -len(".dist-info")].rsplit("-", 1)[0])
            names: set[str] = set()
            top = info / "top_level.txt"
            record = info / "RECORD"
            try:
                if top.is_file():
                    names = {n.strip() for n in top.read_text().splitlines() if n.strip()}
                elif record.is_file():
                    for line in record.read_text().splitlines():
                        first = line.split(",", 1)[0].split("/", 1)[0]
                        if first.endswith(".py"):
                            names.add(first[:-3])
                        elif (
                            first
                            and not first.endswith((".dist-info", ".data"))
                            and "." not in first
                        ):
                            names.add(first)
            except OSError:
                continue
            names.discard("__pycache__")
            if names:
                out.setdefault(dist, set()).update(names)
    return out


def candidate_modules(dist: str, venv_map: dict[str, set[str]]) -> set[str]:
    name = canonicalize_name(dist)
    if name in venv_map:
        return set(venv_map[name])
    if name in KNOWN_IMPORTS:
        return set(KNOWN_IMPORTS[name])
    base = name.replace("-", "_")
    out = {base}
    for prefix in ("python_", "py_"):
        if base.startswith(prefix):
            out.add(base[len(prefix) :])
    if base.endswith("_python"):
        out.add(base[: -len("_python")])
    return out


def _imports(tree: ast.AST) -> Iterator[tuple[str, int]]:
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                yield alias.name, node.lineno
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            yield node.module, node.lineno
        elif (
            isinstance(node, ast.Call)
            and node.args
            and isinstance(node.args[0], ast.Constant)
            and isinstance(node.args[0].value, str)
            and (
                (isinstance(node.func, ast.Name) and node.func.id == "__import__")
                or (isinstance(node.func, ast.Attribute) and node.func.attr == "import_module")
            )
        ):
            yield node.args[0].value, node.lineno


def _matches(module: str, candidate: str) -> bool:
    return module == candidate or module.startswith(candidate + ".")


class ImportScanner:
    name = NAME

    def __init__(self, root: Path, max_files: int = MAX_FILES) -> None:
        self._root = root if root.is_dir() else root.parent
        self._max_files = max_files

    def _python_files(self) -> Iterator[Path]:
        for dirpath, dirnames, filenames in os.walk(self._root):
            dirnames[:] = sorted(
                d for d in dirnames if d not in SKIP_DIRS and not d.endswith(".egg-info")
            )
            for f in sorted(filenames):
                if f.endswith(".py"):
                    yield Path(dirpath) / f

    def scan(self, package_names: Collection[str]) -> tuple[SourceStatus, dict[str, list[str]]]:
        venv_map = venv_import_names(self._root)
        wanted = {name: candidate_modules(name, venv_map) for name in package_names}
        evidence: dict[str, list[str]] = {name: [] for name in package_names}
        files = errors = 0
        truncated = False
        for path in self._python_files():
            if files >= self._max_files:
                truncated = True
                break
            files += 1
            try:
                if path.stat().st_size > MAX_BYTES:
                    continue
                tree = ast.parse(path.read_bytes(), filename=str(path))
            except (OSError, SyntaxError, ValueError):
                errors += 1
                continue
            rel = path.relative_to(self._root).as_posix()
            for module, line in _imports(tree):
                for name, candidates in wanted.items():
                    if len(evidence[name]) < MAX_EVIDENCE and any(
                        _matches(module, c) for c in candidates
                    ):
                        ref = f"{rel}:{line}"
                        if ref not in evidence[name]:
                            evidence[name].append(ref)

        detail = f"{files} {'arquivo .py analisado' if files == 1 else 'arquivos .py analisados'}"
        if venv_map:
            detail += "; nomes de módulo lidos do ambiente virtual do projeto"
        if errors:
            detail += f"; {errors} não analisados (sintaxe/leitura)"
        state = SourceState.OK
        if truncated:
            state = SourceState.PARTIAL
            detail += f"; limite de {self._max_files} arquivos atingido"
        status = SourceStatus(NAME, state, detail, required=False)
        return status, evidence
