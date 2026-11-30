"""Heuristic import scan of Go files, for Go modules (decision E8).

The project's ``.go`` files are searched with regular expressions, never parsed,
built or run, for ``import "path"``, ``import alias "path"`` and ``import ( ... )``
blocks. An import path belongs to the module whose path is its longest prefix
(``golang.org/x/text/language`` is in ``golang.org/x/text``), among the modules of
every ``go.mod`` in the project, so a nested module is not credited to its parent.
Standard library paths match no module. ``vendor/`` and ``testdata/`` are
skipped, as the go command skips them.

Being regular expressions, the scan can be fooled: an ``import`` written inside
a string literal is counted, and a module replaced in ``go.mod`` is audited under
the replacement's path while the code still imports the original one, so its
usage reads "import not found". The report labels it a heuristic. Probable usage
only shows that a package of the module is imported, never that the vulnerable
symbol is called (``govulncheck`` answers that), and it never changes the risk
level.
"""

from __future__ import annotations

import re
from collections.abc import Collection, Iterable, Iterator
from pathlib import Path

from vulnerwise.adapters.infra._text_scan import (
    MAX_FILES,
    blank_comments,
    scan_files,
    source_files,
)
from vulnerwise.adapters.manifests.gomod import GoModReader
from vulnerwise.domain.ecosystem import Ecosystem
from vulnerwise.domain.report import SourceStatus

NAME = "Code usage (Go imports, heuristic)"
SKIPPED_DIRS = frozenset({"vendor", "testdata"})

_PATH = r"""(?:"([^"\n]+)"|`([^`\n]+)`)"""
_SINGLE = re.compile(r"\bimport[ \t]+(?:[\w.]+[ \t]+)?" + _PATH)
_BLOCK = re.compile(r"\bimport[ \t]*\(([^)]*)\)")
_IN_BLOCK = re.compile(r"(?:^|\n)[ \t]*(?:[\w.]+[ \t]+)?" + _PATH)


def import_paths(text: str) -> Iterator[tuple[str, int]]:
    r"""Yield ``(import path, line)`` for every import in one Go file.

    The line is the one that names the path. Comments are blanked first.

    Example:
        >>> src = 'import (\n\t"fmt"\n\t// "x/y"\n\tg "github.com/a/b/c"\n)\nimport _ "z.io/m"'
        >>> list(import_paths(src))
        [('fmt', 2), ('github.com/a/b/c', 4), ('z.io/m', 6)]
    """
    text = blank_comments(text)
    found: list[tuple[int, str]] = []
    for m in _SINGLE.finditer(text):
        found.append((m.start(), m.group(1) or m.group(2)))
    for block in _BLOCK.finditer(text):
        for m in _IN_BLOCK.finditer(block.group(1)):
            found.append((block.start(1) + m.end() - 1, m.group(1) or m.group(2)))
    for start, path in sorted(found):
        yield path, text.count("\n", 0, start) + 1


def owner(path: str, modules: Iterable[str]) -> str | None:
    """The module an import path belongs to: the longest module path that prefixes it.

    Example:
        >>> owner("golang.org/x/text/language", ["golang.org/x/text", "golang.org/x"])
        'golang.org/x/text'
        >>> owner("golang.org/x/textual", ["golang.org/x/text"]) is None
        True
    """
    matches = [m for m in modules if path == m or path.startswith(m + "/")]
    return max(matches, key=len) if matches else None


class GoImportScanner:
    """Finds imports of Go modules in the project's ``.go`` files.

    Skipped directories are those of manifest discovery plus ``vendor`` and
    ``testdata``; files above 1 MB are not read, and at most 5 locations are kept
    per module.

    Args:
        root: Project directory, or a file whose parent is used.
        max_files: Files to read before stopping; beyond it the scan is PARTIAL.
    """

    name = NAME
    ecosystem = Ecosystem.GO

    def __init__(self, root: Path, max_files: int = MAX_FILES) -> None:
        self._root = root if root.is_dir() else root.parent
        self._max_files = max_files

    def _project_modules(self) -> set[str]:
        """Module paths required by every ``go.mod`` in the project, for longest-prefix."""
        reader = GoModReader()
        modules: set[str] = set()
        for path in source_files(self._root, lambda f: f == "go.mod", SKIPPED_DIRS):
            try:
                modules.update(p.name for p in reader.read(path, self._root).packages)
            except (OSError, UnicodeError):
                continue
        return modules

    def scan(self, package_names: Collection[str]) -> tuple[SourceStatus, dict[str, list[str]]]:
        """Find where each Go module is imported; see `UsageScanner.scan`.

        Returns:
            The status (OK, or PARTIAL at the file limit; unreadable files are
            counted in its detail) and each module's ``file:line`` evidence.
        """
        modules = self._project_modules() | set(package_names)

        def extract(text: str) -> Iterator[tuple[str, int]]:
            for path, line in import_paths(text):
                module = owner(path, modules)
                if module:
                    yield module, line

        files = source_files(self._root, lambda f: f.endswith(".go"), SKIPPED_DIRS)
        return scan_files(self._root, files, extract, package_names, (NAME, "Go", self._max_files))
