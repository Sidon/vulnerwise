"""Shared walk and bookkeeping of the regular-expression import scans (npm, Go).

The heuristic scans read source files as text, never parse or run them. They
share how files are walked (the directories manifest discovery skips, plus any a
scan adds), the limits (`MAX_FILES`, `MAX_BYTES`, `MAX_EVIDENCE`), comment
blanking and how the status is reported.
"""

from __future__ import annotations

import os
import re
from collections.abc import Callable, Collection, Iterable, Iterator
from pathlib import Path

from vulnerwise.adapters.manifests import skip_dir
from vulnerwise.domain.report import SourceState, SourceStatus

MAX_FILES = 5000
MAX_BYTES = 1_000_000
MAX_EVIDENCE = 5

_BLOCK_COMMENT = re.compile(r"/\*.*?\*/", re.DOTALL)
_LINE_COMMENT = re.compile(r"^\s*//.*$", re.MULTILINE)

Extractor = Callable[[str], Iterable[tuple[str, int]]]


def _blank(match: re.Match[str]) -> str:
    """A comment replaced by spaces and its newlines, so line numbers stay right."""
    return re.sub(r"[^\n]", " ", match.group(0))


def blank_comments(text: str) -> str:
    r"""Blank ``/* */`` comments and whole-line ``//`` comments, keeping line numbers.

    A ``//`` after code on the same line is kept: telling it from ``//`` inside a
    string would need a tokenizer.

    Example:
        >>> blank_comments('a /* x\ny */ b\n  // c\nd // e').splitlines()
        ['a     ', '     b', '      ', 'd // e']
    """
    return _LINE_COMMENT.sub(_blank, _BLOCK_COMMENT.sub(_blank, text))


def source_files(
    root: Path, accept: Callable[[str], bool], skip: frozenset[str] = frozenset()
) -> Iterator[Path]:
    """Yield the files under `root` whose name `accept` takes, in a stable order.

    Args:
        root: Directory to walk.
        accept: Tells, from a file name, whether to read it.
        skip: Directory names skipped besides those of `skip_dir`.
    """
    for dirpath, dirnames, filenames in os.walk(root):
        parent = Path(dirpath)
        dirnames[:] = sorted(d for d in dirnames if d not in skip and not skip_dir(parent, d))
        for f in sorted(filenames):
            if accept(f):
                yield parent / f


def scan_files(
    root: Path,
    files: Iterable[Path],
    extract: Extractor,
    package_names: Collection[str],
    status: tuple[str, str, int],
) -> tuple[SourceStatus, dict[str, list[str]]]:
    """Run `extract` on each file and collect ``file:line`` evidence per package.

    Args:
        root: Project directory; evidence paths are relative to it.
        files: Files to read, in order.
        extract: Gives ``(package, line)`` for each import found in a file's text.
        package_names: Packages to look for; others are ignored.
        status: ``(scan name, file kind for the detail, file limit)``.

    Returns:
        The status (OK, or PARTIAL at the file limit; unread files are counted in
        its detail) and, for every package, its first `MAX_EVIDENCE` locations.
        Files above `MAX_BYTES` are counted but not read.
    """
    name, kind, max_files = status
    evidence: dict[str, list[str]] = {n: [] for n in package_names}
    count = errors = 0
    truncated = False
    for path in files:
        if count >= max_files:
            truncated = True
            break
        count += 1
        try:
            if path.stat().st_size > MAX_BYTES:
                continue
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            errors += 1
            continue
        rel = path.relative_to(root).as_posix()
        for package, line in extract(text):
            found = evidence.get(package)
            ref = f"{rel}:{line}"
            if found is not None and len(found) < MAX_EVIDENCE and ref not in found:
                found.append(ref)
    detail = f"{count} {kind} {'file' if count == 1 else 'files'} searched"
    if errors:
        detail += f"; {errors} not read"
    state = SourceState.OK
    if truncated:
        state = SourceState.PARTIAL
        detail += f"; limit of {max_files} files reached"
    return SourceStatus(name, state, detail, required=False), evidence
