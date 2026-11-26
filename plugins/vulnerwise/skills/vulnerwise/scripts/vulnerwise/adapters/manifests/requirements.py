"""Readers for ``requirements*.txt`` files and ``pip freeze`` output (same format).

Supported: PEP 508 lines, backslash line continuations, comments, ``--hash`` options,
``-r``/``--requirement`` includes (followed recursively, once per file), and
``-e``/``--editable`` with ``#egg=name`` (version unknown). Constraint files
(``-c``) are reported but not audited, since they install nothing. Global options
(``--index-url`` and the like) are ignored.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from pathlib import Path

from vulnerwise.adapters.manifests._common import rel, requirement_to_package
from vulnerwise.domain.package import Package, PinKind, Version
from vulnerwise.ports.manifest_reader import ManifestKind, ManifestResult

_NAME = re.compile(r"^requirements.*\.txt$", re.IGNORECASE)
_COMMENT = re.compile(r"(^|\s)#.*$")
_HASH = re.compile(r"\s--hash[=\s]\S+")
_EGG = re.compile(r"#egg=([A-Za-z0-9][A-Za-z0-9._-]*)")


def _logical_lines(text: str) -> Iterator[tuple[int, str]]:
    """Yield ``(first line number, text)`` for each logical line.

    Backslash continuations are joined, comments removed, and empty lines skipped.
    """
    buffer: list[str] = []
    start = 0
    for n, raw in enumerate(text.splitlines(), start=1):
        if not buffer:
            start = n
        line = raw.rstrip()
        if line.endswith("\\"):
            buffer.append(line[:-1])
            continue
        buffer.append(line)
        joined = _COMMENT.sub("", " ".join(buffer)).strip()
        buffer = []
        if joined:
            yield start, joined


def _option(line: str, short: str, long: str) -> str | None:
    """Read an option's value in any spelling.

    Accepts ``-r f``, ``-rf``, ``--requirement f`` and ``--requirement=f``.

    Returns:
        The value; ``""`` when the option has no value; None when the line is not
        this option.
    """
    for flag in (long, short):
        if line == flag:
            return ""
        if line.startswith(flag + "=") or line.startswith(flag + " "):
            return line[len(flag) + 1 :].strip()
        if flag == short and line.startswith(flag) and not line.startswith("--"):
            return line[len(flag) :].strip()
    return None


def parse_requirements(
    text: str,
    source: str,
    *,
    kind: ManifestKind = ManifestKind.DECLARED,
    base_dir: Path | None = None,
    root: Path | None = None,
    _seen: set[Path] | None = None,
) -> ManifestResult:
    """Parse requirements text, following ``-r`` includes.

    Args:
        text: File content.
        source: Path used as evidence.
        kind: DECLARED for a requirements file, ENVIRONMENT for ``pip freeze``.
        base_dir: Directory that ``-r`` paths are relative to; without it includes
            are reported as not resolved.
        root: Project root, to record included files relative to it.
        _seen: Files already read, so include cycles stop (internal).

    Returns:
        Packages from this file and its includes, and every warning.
    """
    result = ManifestResult(source=source, kind=kind)
    seen = _seen if _seen is not None else set()

    for line_no, line in _logical_lines(text):
        where = f"{source}:{line_no}"

        if (target := _option(line, "-r", "--requirement")) is not None:
            _include(target, where, base_dir, root, seen, result)
            continue
        if _option(line, "-c", "--constraint") is not None:
            result.warnings.append(f"{where}: constraints file (-c) is not audited")
            continue
        if (editable := _option(line, "-e", "--editable")) is not None:
            m = _EGG.search(editable)
            if m:
                result.packages.append(
                    Package(
                        m.group(1), Version(f"-e {editable}", PinKind.UNKNOWN), source, line=line_no
                    )
                )
            else:
                result.warnings.append(f"{where}: editable install without a name ignored")
            continue
        if line.startswith("-"):
            continue  # global options: --index-url, --find-links, --pre...

        line = _HASH.sub("", line).strip()
        if line.startswith((".", "/")) or ("://" in line and "@" not in line):
            result.warnings.append(f"{where}: path or URL without a package name ignored")
            continue
        pkg, warning = requirement_to_package(line, source, line_no)
        if pkg:
            result.packages.append(pkg)
        if warning:
            result.warnings.append(warning)
    return result


def _include(
    target: str,
    where: str,
    base_dir: Path | None,
    root: Path | None,
    seen: set[Path],
    result: ManifestResult,
) -> None:
    """Read one ``-r`` include into `result`; missing files become warnings."""
    if base_dir is None or not target:
        result.warnings.append(f"{where}: -r include not resolved")
        return
    path = (base_dir / target).resolve()
    if path in seen:
        return
    if not path.is_file():
        result.warnings.append(f"{where}: included file not found ({target})")
        return
    seen.add(path)
    sub = parse_requirements(
        path.read_text(encoding="utf-8", errors="replace"),
        rel(path, root) if root else path.as_posix(),
        kind=result.kind,
        base_dir=path.parent,
        root=root,
        _seen=seen,
    )
    result.packages.extend(sub.packages)
    result.warnings.extend(sub.warnings)


class RequirementsReader:
    """Reads ``requirements*.txt`` and any ``.txt`` inside a ``requirements/`` directory."""

    name = "requirements"
    kind = ManifestKind.DECLARED

    def can_read(self, path: Path) -> bool:
        """True for ``requirements*.txt`` or ``requirements/*.txt``."""
        if _NAME.match(path.name):
            return True
        return path.suffix == ".txt" and path.parent.name == "requirements"

    def read(self, path: Path, root: Path) -> ManifestResult:
        """Read the file and its includes; see `ManifestReader.read`."""
        resolved = path.resolve()
        return parse_requirements(
            path.read_text(encoding="utf-8", errors="replace"),
            rel(path, root),
            base_dir=path.parent,
            root=root,
            _seen={resolved},
        )


def read_pip_freeze(text: str, source: str = "pip freeze") -> ManifestResult:
    """Read ``pip freeze`` output: every installed version, transitive ones included.

    Its versions take precedence over lock files and declarations in the same
    directory. All packages are marked transitive; a declaration marks the direct
    ones when both are present.

    Args:
        text: The output of ``pip freeze``.
        source: Label used as evidence, e.g. ``"pip freeze (stdin)"``.

    Returns:
        An ENVIRONMENT manifest.
    """
    result = parse_requirements(text, source, kind=ManifestKind.ENVIRONMENT)
    for i, pkg in enumerate(result.packages):
        result.packages[i] = Package(
            pkg.name, pkg.version, pkg.source, direct=False, line=pkg.line, extras=pkg.extras
        )
    return result
