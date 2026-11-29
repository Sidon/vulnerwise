"""Static import scan (``ast``) that flags "probable usage" of a package.

The project's ``.py`` files are parsed, never executed, and their imports matched
against the importable names of each affected distribution. Those names come from,
in order:

1. ``top_level.txt`` or ``RECORD`` in the project virtualenv (``.venv``, ``venv``,
   ``env``), when there is one;
2. a table of known cases where the names differ (PyYAML -> ``yaml``);
3. the normalised name and common variants (``python-dateutil`` ->
   ``python_dateutil``, ``dateutil``).

Probable usage only shows that the module is imported, not that the vulnerable
function is called. It is context for the reader and never changes the risk level.
"""

from __future__ import annotations

import ast
import os
from collections.abc import Collection, Iterator
from pathlib import Path

from packaging.utils import canonicalize_name

from vulnerwise.adapters.manifests import skip_dir
from vulnerwise.domain.ecosystem import Ecosystem
from vulnerwise.domain.report import SourceState, SourceStatus

NAME = "Code usage (ast)"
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
    """Find ``site-packages`` directories of virtualenvs at the project root."""
    found: list[Path] = []
    for env in (".venv", "venv", "env"):
        base = root / env
        if not base.is_dir():
            continue
        found += [p for p in base.glob("lib/python*/site-packages") if p.is_dir()]
        if (base / "Lib" / "site-packages").is_dir():
            found.append(base / "Lib" / "site-packages")
    return found


def _record_module(entry: str) -> str | None:
    """Return the top-level module a ``RECORD`` entry installs, or None.

    ``pkg/__init__.py`` gives ``pkg`` and ``mod.py`` gives ``mod``. Metadata
    (``*.dist-info``), data (``*.data``) and dotted directory names are not modules.
    """
    first = entry.split(",", 1)[0].split("/", 1)[0]
    if first.endswith(".py"):
        return first[:-3]
    if first and not first.endswith((".dist-info", ".data")) and "." not in first:
        return first
    return None


def _dist_modules(info: Path) -> set[str]:
    """Read the top-level modules of one ``*.dist-info`` directory.

    ``top_level.txt`` is preferred; ``RECORD`` is the fallback for wheels that do
    not ship it. ``__pycache__`` is never a module.

    Raises:
        OSError: When the metadata file exists but cannot be read.
    """
    top = info / "top_level.txt"
    record = info / "RECORD"
    names: set[str] = set()
    if top.is_file():
        names = {n.strip() for n in top.read_text().splitlines() if n.strip()}
    elif record.is_file():
        names = {m for line in record.read_text().splitlines() if (m := _record_module(line))}
    names.discard("__pycache__")
    return names


def venv_import_names(root: Path) -> dict[str, set[str]]:
    """Read which top-level modules each installed distribution provides.

    Args:
        root: Project root, where a virtualenv may live.

    Returns:
        ``{normalised distribution name: {module, ...}}``; empty when the project
        has no virtualenv. Unreadable metadata is skipped.
    """
    out: dict[str, set[str]] = {}
    for site in _venv_site_packages(root):
        for info in site.glob("*.dist-info"):
            dist = canonicalize_name(info.name[: -len(".dist-info")].rsplit("-", 1)[0])
            try:
                names = _dist_modules(info)
            except OSError:
                continue
            if names:
                out.setdefault(dist, set()).update(names)
    return out


def candidate_modules(dist: str, venv_map: dict[str, set[str]]) -> set[str]:
    """Return the module names a distribution is likely imported as.

    Args:
        dist: Distribution name, in any spelling.
        venv_map: Result of `venv_import_names`; it takes precedence when it knows
            the distribution.

    Returns:
        Candidate module names.

    Example:
        >>> sorted(candidate_modules("python-dateutil", {}))
        ['dateutil']
        >>> sorted(candidate_modules("some-lib", {}))
        ['some_lib']
    """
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
    """Yield ``(module, line)`` for every import the scan can see statically.

    Covers ``import x``, absolute ``from x import y``, and calls to ``__import__`` or
    ``importlib.import_module`` with a literal name. Relative imports are skipped:
    they never name a third-party package.
    """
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
    """True when `module` is `candidate` or one of its submodules."""
    return module == candidate or module.startswith(candidate + ".")


class ImportScanner:
    """Finds imports of packages in the project's Python files.

    Virtualenvs, caches and build directories are skipped, files above 1 MB are not
    parsed, and at most 5 locations are kept per package.

    Args:
        root: Project directory, or a file whose parent is used.
        max_files: Files to parse before stopping; beyond it the scan is PARTIAL.
    """

    name = NAME
    ecosystem = Ecosystem.PYPI

    def __init__(self, root: Path, max_files: int = MAX_FILES) -> None:
        self._root = root if root.is_dir() else root.parent
        self._max_files = max_files

    def _python_files(self) -> Iterator[Path]:
        """Yield the project's ``.py`` files in a stable order."""
        for dirpath, dirnames, filenames in os.walk(self._root):
            dirnames[:] = sorted(d for d in dirnames if not skip_dir(Path(dirpath), d))
            for f in sorted(filenames):
                if f.endswith(".py"):
                    yield Path(dirpath) / f

    def scan(self, package_names: Collection[str]) -> tuple[SourceStatus, dict[str, list[str]]]:
        """Find where each package is imported.

        Args:
            package_names: Normalised names of packages with findings.

        Returns:
            The status and, for every package, its ``file:line`` evidence (empty
            when no import was found). Files that fail to parse are counted in the
            status detail.
        """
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
                tree = _parse(path)
            except (OSError, SyntaxError, ValueError):
                errors += 1
                continue
            if tree is not None:
                _collect(tree, path.relative_to(self._root).as_posix(), wanted, evidence)
        return self._status(files, errors, truncated, bool(venv_map)), evidence

    def _status(self, files: int, errors: int, truncated: bool, from_venv: bool) -> SourceStatus:
        """Build the scan status: OK, or PARTIAL when the file limit was reached."""
        detail = f"{files} {'.py file analyzed' if files == 1 else '.py files analyzed'}"
        if from_venv:
            detail += "; module names read from the project virtualenv"
        if errors:
            detail += f"; {errors} not analyzed (syntax/read error)"
        state = SourceState.OK
        if truncated:
            state = SourceState.PARTIAL
            detail += f"; limit of {self._max_files} files reached"
        return SourceStatus(NAME, state, detail, required=False)


def _parse(path: Path) -> ast.AST | None:
    """Parse a file without running it; None for a file above `MAX_BYTES`.

    Raises:
        OSError: The file cannot be read.
        SyntaxError: The file is not valid Python.
        ValueError: The source contains null bytes.
    """
    if path.stat().st_size > MAX_BYTES:
        return None
    return ast.parse(path.read_bytes(), filename=str(path))


def _collect(
    tree: ast.AST, rel: str, wanted: dict[str, set[str]], evidence: dict[str, list[str]]
) -> None:
    """Add this file's matching imports to `evidence`, at most `MAX_EVIDENCE` per package."""
    for module, line in _imports(tree):
        ref = f"{rel}:{line}"
        for name, candidates in wanted.items():
            found = evidence[name]
            if len(found) >= MAX_EVIDENCE or ref in found:
                continue
            if any(_matches(module, c) for c in candidates):
                found.append(ref)
