"""Go manifest reader: ``go.mod``.

Since Go 1.17, ``go.mod`` lists every module in the build at the version minimal
version selection picked, direct ones and those marked ``// indirect``, so it is
both the declaration and the lock (decision D3). ``go.sum`` is not read: it holds
checksums for versions that were considered, not only the ones selected.

``replace`` directives are applied, since the replacement is what gets built: a
replacement by another module is audited under that module and version, and a
replacement by a local directory has an unknown version. A required version that
an ``exclude`` directive removes is not the one built either, so it is unknown.
The file is parsed as text; the go command is never run.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

from vulnerwise.adapters.ecosystems.go import GO
from vulnerwise.adapters.manifests._common import rel
from vulnerwise.domain.ecosystem import Ecosystem
from vulnerwise.domain.package import Package, PinKind, Version
from vulnerwise.ports.manifest_reader import ManifestKind, ManifestResult

_TOKEN = re.compile(r'"(?:[^"\\]|\\.)*"|`[^`]*`|=>|[^\s"`]+')
_FULL_GRAPH = (1, 17)
"""First ``go`` version whose ``go.mod`` lists every module in the build."""


@dataclass(frozen=True)
class _Line:
    """One directive line: its verb, arguments, trailing comment and line number."""

    verb: str
    args: list[str]
    comment: str
    number: int


def _unquote(token: str) -> str:
    """Strip the quotes of a Go string token (``"..."`` or a raw string)."""
    if len(token) >= 2 and token[0] == token[-1] and token[0] in '"`':
        return token[1:-1].replace('\\"', '"') if token[0] == '"' else token[1:-1]
    return token


def _directives(text: str) -> list[_Line]:
    r"""Split ``go.mod`` into directive lines, expanding ``verb ( ... )`` blocks.

    Example:
        >>> [(d.verb, d.args, d.comment) for d in _directives(
        ...     'module m\nrequire (\n\ta v1.0.0 // indirect\n)\n')]
        [('module', ['m'], ''), ('require', ['a', 'v1.0.0'], 'indirect')]
    """
    out: list[_Line] = []
    block: str | None = None
    for number, raw in enumerate(text.splitlines(), start=1):
        code, _, comment = raw.partition("//")
        tokens = [_unquote(t) for t in _TOKEN.findall(code)]
        if not tokens:
            continue
        if block is not None:
            if tokens == [")"]:
                block = None
            else:
                out.append(_Line(block, tokens, comment.strip(), number))
        elif tokens[-1] == "(" and len(tokens) == 2:
            block = tokens[0]
        else:
            out.append(_Line(tokens[0], tokens[1:], comment.strip(), number))
    return out


def _is_indirect(comment: str) -> bool:
    """Whether a require comment marks the module indirect, as the go command reads it."""
    return comment == "indirect" or comment.startswith("indirect;")


def _go_version(text: str) -> tuple[int, int] | None:
    """Major and minor of a ``go`` directive (``1.21``, ``1.21.0``, ``1.21rc1``)."""
    m = re.match(r"(\d+)\.(\d+)", text)
    return (int(m.group(1)), int(m.group(2))) if m else None


@dataclass(frozen=True)
class _Replacement:
    """Target of a ``replace`` directive: a module and version, or a local directory."""

    path: str
    version: str | None
    number: int


def _replacements(lines: list[_Line]) -> dict[tuple[str, str | None], _Replacement]:
    """Replacements keyed by ``(module, version)``; version None replaces every version."""
    out: dict[tuple[str, str | None], _Replacement] = {}
    for d in lines:
        if d.verb != "replace" or "=>" not in d.args:
            continue
        i = d.args.index("=>")
        old, new = d.args[:i], d.args[i + 1 :]
        if not old or not new:
            continue
        version = old[1] if len(old) > 1 else None
        out[(old[0], version)] = _Replacement(new[0], new[1] if len(new) > 1 else None, d.number)
    return out


class GoModReader:
    """Reads ``go.mod``: ``require``, ``replace`` and ``exclude`` directives.

    Every required module has an exact version. Modules without ``// indirect``
    are direct. A replaced module gets the group ``replace``, so the upgrade is
    stated for the ``replace`` directive instead of ``go get``. A ``go`` directive
    below 1.17 (or none) adds a warning: such a file may omit indirect modules.
    """

    name = "go.mod"
    kind = ManifestKind.LOCK

    def can_read(self, path: Path) -> bool:
        """True for a file named ``go.mod``."""
        return path.name == "go.mod"

    def read(self, path: Path, root: Path) -> ManifestResult:
        """Read every required module; see `ManifestReader.read`."""
        source = rel(path, root)
        result = ManifestResult(source=source, kind=self.kind, ecosystem=Ecosystem.GO)
        lines = _directives(path.read_text(encoding="utf-8", errors="replace"))
        go = next((_go_version(d.args[0]) for d in lines if d.verb == "go" and d.args), None)
        if go is None or go < _FULL_GRAPH:
            declared = "has no go directive" if go is None else f"declares go {go[0]}.{go[1]}"
            result.warnings.append(
                f"{source} {declared}: before go 1.17 it may not list every module in the "
                "build, so indirect dependencies can be missing (run `go mod tidy` with "
                "go 1.17 or later)"
            )
        replaced = _replacements(lines)
        excluded = {
            (d.args[0], d.args[1]) for d in lines if d.verb == "exclude" and len(d.args) > 1
        }
        for d in lines:
            if d.verb == "require" and len(d.args) >= 2:
                result.packages.append(self._package(d, source, replaced, excluded))
        return result

    @staticmethod
    def _package(
        d: _Line,
        source: str,
        replaced: dict[tuple[str, str | None], _Replacement],
        excluded: set[tuple[str, str]],
    ) -> Package:
        """The package one ``require`` line builds, after ``replace`` and ``exclude``."""
        module, version = d.args[0], d.args[1]
        direct = not _is_indirect(d.comment)
        rep = replaced.get((module, version)) or replaced.get((module, None))
        if rep is not None:
            if rep.version is None:
                ver = Version("local replace", PinKind.UNKNOWN)
                return Package(
                    module, ver, source, direct, rep.number, group="replace", ecosystem=Ecosystem.GO
                )
            module, version, number, group = rep.path, rep.version, rep.number, "replace"
        else:
            number, group = d.number, None
        if (d.args[0], d.args[1]) in excluded:
            ver = Version("excluded", PinKind.UNKNOWN)
        elif GO.parse(version) is None:
            ver = Version(version, PinKind.UNKNOWN)
        else:
            ver = Version.locked(version)
        return Package(module, ver, source, direct, number, group=group, ecosystem=Ecosystem.GO)
