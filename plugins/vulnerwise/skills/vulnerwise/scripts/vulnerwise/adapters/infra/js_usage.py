"""Heuristic import scan of JavaScript and TypeScript files, for npm packages (decision E8).

The project's ``.js``, ``.mjs``, ``.cjs``, ``.jsx``, ``.ts``, ``.mts``, ``.cts`` and
``.tsx`` files are searched with regular expressions, never parsed or run, for
``import ... from "x"``, ``import "x"``, ``export ... from "x"``, ``import("x")`` and
``require("x")``. A specifier names the package ``x`` or ``@scope/x``, followed by
an optional subpath; relative and absolute paths, ``node:`` and Node built-ins,
URLs and ``#`` subpath imports name no npm package. Declaration files
(``.d.ts``), minified bundles (``.min.js``), ``node_modules`` and build output are
skipped.

Being regular expressions, the scan can be fooled: an import inside a string or a
template is counted, one built at runtime is missed, and a bundler alias that looks
like a package name is taken as one. The report labels it a heuristic. Probable
usage only shows that the package is imported, never that the vulnerable function
is called, and it never changes the risk level.
"""

from __future__ import annotations

import os
import re
from collections.abc import Collection, Iterator
from pathlib import Path

from vulnerwise.adapters.manifests import skip_dir
from vulnerwise.domain.ecosystem import Ecosystem
from vulnerwise.domain.report import SourceState, SourceStatus

NAME = "Code usage (JS/TS imports, heuristic)"
MAX_FILES = 5000
MAX_BYTES = 1_000_000
MAX_EVIDENCE = 5

EXTENSIONS = (".js", ".mjs", ".cjs", ".jsx", ".ts", ".mts", ".cts", ".tsx")
_SKIPPED_SUFFIXES = (".d.ts", ".d.mts", ".d.cts", ".min.js", ".min.mjs", ".min.cjs")

NODE_BUILTINS = frozenset(
    {
        "assert", "async_hooks", "buffer", "child_process", "cluster", "console",
        "constants", "crypto", "dgram", "diagnostics_channel", "dns", "domain", "events",
        "fs", "http", "http2", "https", "inspector", "module", "net", "os", "path",
        "perf_hooks", "process", "punycode", "querystring", "readline", "repl", "stream",
        "string_decoder", "sys", "timers", "tls", "trace_events", "tty", "url", "util",
        "v8", "vm", "wasi", "worker_threads", "zlib",
    }
)  # fmt: skip
"""Node core modules: ``require("events")`` loads the built-in, not the npm package."""

_Q = r"""(['"])([^'"\n]+)\1"""
_PATTERNS = (
    re.compile(r"\bimport\s+(?:type\s+)?(?:[\w$*{}\s,]+?\s+from\s*)?" + _Q),
    re.compile(r"\bexport\s+(?:type\s+)?(?:\*(?:\s+as\s+[\w$]+)?|\{[^}]*\})\s*from\s*" + _Q),
    re.compile(r"\b(?:require|import)\s*\(\s*" + _Q + r"\s*\)"),
)
_BLOCK_COMMENT = re.compile(r"/\*.*?\*/", re.DOTALL)
_LINE_COMMENT = re.compile(r"^\s*//.*$", re.MULTILINE)


def package_of(specifier: str) -> str | None:
    """The npm package a module specifier names, or None when it names none.

    Example:
        >>> package_of("lodash/fp/get")
        'lodash'
        >>> package_of("@babel/traverse/lib/index.js")
        '@babel/traverse'
        >>> [package_of(s) for s in ("./util", "node:fs", "fs", "#lib", "@/app")]
        [None, None, None, None, None]
    """
    if specifier.startswith((".", "/", "#", "~")) or ":" in specifier:
        return None
    parts = specifier.split("/")
    if specifier.startswith("@"):
        if len(parts) < 2 or len(parts[0]) < 2 or not parts[1]:
            return None
        return f"{parts[0]}/{parts[1]}"
    return None if parts[0] in NODE_BUILTINS else parts[0]


def _blank(match: re.Match[str]) -> str:
    """A comment replaced by spaces and its newlines, so line numbers stay right."""
    return re.sub(r"[^\n]", " ", match.group(0))


def imports(text: str) -> Iterator[tuple[str, int]]:
    r"""Yield ``(package, line)`` for every import the patterns find in one file.

    The line is where the statement starts, as in the Python scan. Comments are
    blanked first, so a commented-out ``require`` is not counted.

    Example:
        >>> src = 'import x from "lodash";\n// require("axios")\nconst a = require("a/b")'
        >>> list(imports(src))
        [('lodash', 1), ('a', 3)]
    """
    text = _LINE_COMMENT.sub(_blank, _BLOCK_COMMENT.sub(_blank, text))
    found: list[tuple[int, str]] = []
    for pattern in _PATTERNS:
        for m in pattern.finditer(text):
            package = package_of(m.group(m.lastindex or 0))
            if package:
                found.append((m.start(), package))  # the statement's first line
    for start, package in sorted(found):
        yield package, text.count("\n", 0, start) + 1


class JsImportScanner:
    """Finds imports of npm packages in the project's JavaScript and TypeScript files.

    Skipped directories are those of manifest discovery (``node_modules``, build
    output, caches), files above 1 MB are not read, and at most 5 locations are
    kept per package.

    Args:
        root: Project directory, or a file whose parent is used.
        max_files: Files to read before stopping; beyond it the scan is PARTIAL.
    """

    name = NAME
    ecosystem = Ecosystem.NPM

    def __init__(self, root: Path, max_files: int = MAX_FILES) -> None:
        self._root = root if root.is_dir() else root.parent
        self._max_files = max_files

    def _files(self) -> Iterator[Path]:
        """Yield the project's JavaScript and TypeScript files in a stable order."""
        for dirpath, dirnames, filenames in os.walk(self._root):
            dirnames[:] = sorted(d for d in dirnames if not skip_dir(Path(dirpath), d))
            for f in sorted(filenames):
                if f.endswith(EXTENSIONS) and not f.endswith(_SKIPPED_SUFFIXES):
                    yield Path(dirpath) / f

    def scan(self, package_names: Collection[str]) -> tuple[SourceStatus, dict[str, list[str]]]:
        """Find where each npm package is imported; see `UsageScanner.scan`.

        Returns:
            The status (OK, or PARTIAL at the file limit; unreadable files are
            counted in its detail) and each package's ``file:line`` evidence.
        """
        evidence: dict[str, list[str]] = {name: [] for name in package_names}
        files = errors = 0
        truncated = False
        for path in self._files():
            if files >= self._max_files:
                truncated = True
                break
            files += 1
            try:
                if path.stat().st_size > MAX_BYTES:
                    continue
                text = path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                errors += 1
                continue
            rel = path.relative_to(self._root).as_posix()
            for package, line in imports(text):
                found = evidence.get(package)
                ref = f"{rel}:{line}"
                if found is not None and len(found) < MAX_EVIDENCE and ref not in found:
                    found.append(ref)
        detail = f"{files} JavaScript/TypeScript {'file' if files == 1 else 'files'} searched"
        if errors:
            detail += f"; {errors} not read"
        state = SourceState.OK
        if truncated:
            state = SourceState.PARTIAL
            detail += f"; limit of {self._max_files} files reached"
        return SourceStatus(NAME, state, detail, required=False), evidence
