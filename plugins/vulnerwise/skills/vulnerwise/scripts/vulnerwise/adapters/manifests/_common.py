"""Helpers shared by the manifest readers."""

from __future__ import annotations

import re
from pathlib import Path

from packaging.requirements import InvalidRequirement, Requirement

from vulnerwise.domain.package import Package, PinKind, Version


def rel(path: Path, root: Path) -> str:
    try:
        return path.resolve().relative_to(root.resolve()).as_posix()
    except ValueError:
        return path.as_posix()


def _name_pattern(name: str) -> str:
    # PEP 503: '-', '_' and '.' are equivalent, and case does not matter.
    parts = re.split(r"[-_.]+", name)
    return r"[-_.]+".join(re.escape(p) for p in parts)


def find_line(text: str, name: str, template: str = r"(?<![\w.-]){name}(?![\w.-])") -> int | None:
    """Line (1-based) of the first occurrence of the name; used only as evidence."""
    pattern = re.compile(template.format(name=_name_pattern(name)), re.IGNORECASE)
    for n, line in enumerate(text.splitlines(), start=1):
        if pattern.search(line):
            return n
    return None


def requirement_to_package(
    text: str,
    source: str,
    line: int | None,
    *,
    direct: bool = True,
    group: str | None = None,
) -> tuple[Package | None, str | None]:
    """Convert a PEP 508 string into a Package. Return (package, warning)."""
    try:
        req = Requirement(text)
    except InvalidRequirement as exc:
        where = f"{source}:{line}" if line else source
        return None, f"{where}: invalid requirement ignored ({text!r}: {exc})"
    if req.url:
        version = Version(spec=f"@ {req.url}", pin=PinKind.UNKNOWN)
    else:
        version = Version.from_spec(str(req.specifier))
    pkg = Package(
        name=req.name,
        version=version,
        source=source,
        direct=direct,
        line=line,
        extras=frozenset(req.extras),
        group=group,
    )
    return pkg, None
