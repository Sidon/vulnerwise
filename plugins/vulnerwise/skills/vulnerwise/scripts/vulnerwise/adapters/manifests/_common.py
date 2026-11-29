"""Helpers shared by the manifest readers: paths, evidence lines, versions, PEP 508."""

from __future__ import annotations

import re
import tomllib
from pathlib import Path
from typing import Any

from packaging.requirements import InvalidRequirement, Requirement

from vulnerwise.adapters.ecosystems import BY_ECOSYSTEM
from vulnerwise.adapters.ecosystems.pypi import version_from_spec
from vulnerwise.domain.ecosystem import Ecosystem
from vulnerwise.domain.package import Package, PinKind, Version
from vulnerwise.ports.manifest_reader import ManifestResult


def rel(path: Path, root: Path) -> str:
    """Path relative to the project root, in POSIX form; absolute when outside it."""
    try:
        return path.resolve().relative_to(root.resolve()).as_posix()
    except ValueError:
        return path.as_posix()


def load_toml(path: Path, source: str, result: ManifestResult) -> tuple[str, dict[str, Any]]:
    """Read and parse a TOML manifest; on invalid TOML add a warning and return ``{}``.

    Returns:
        The raw text (for line numbers) and the parsed document.
    """
    text = path.read_text(encoding="utf-8", errors="replace")
    try:
        return text, tomllib.loads(text)
    except tomllib.TOMLDecodeError as exc:
        result.warnings.append(f"{source}: invalid TOML ({exc})")
        return text, {}


def _name_pattern(name: str) -> str:
    """Regex that matches a package name in any PEP 503-equivalent spelling."""
    # PEP 503: '-', '_' and '.' are equivalent, and case does not matter.
    parts = re.split(r"[-_.]+", name)
    return r"[-_.]+".join(re.escape(p) for p in parts)


def find_line(text: str, name: str, template: str = r"(?<![\w.-]){name}(?![\w.-])") -> int | None:
    r"""Find the line where a package is named, for the report's evidence column.

    Used for formats whose parser does not keep line numbers (TOML, JSON). The
    result is evidence only; it never affects the evaluation.

    Args:
        text: File content.
        name: Package name; ``-``, ``_`` and ``.`` match each other, any case.
        template: Regex with a ``{name}`` placeholder, to match only the right
            context (e.g. a ``name = "..."`` line in a lock file).

    Returns:
        The 1-based line of the first match, or None.

    Example:
        >>> find_line("flask==2.0\nPyYAML==5.3\n", "pyyaml")
        2
    """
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
    """Convert a PEP 508 requirement string into a package.

    A direct URL reference (``name @ https://...``) gets an UNKNOWN version: the
    URL does not tell which published release it matches.

    Args:
        text: Requirement, e.g. ``"requests[socks]>=2.31; python_version>'3.8'"``.
            Environment markers are kept out of the evaluation (see limitations).
        source: Manifest path, for the evidence.
        line: Line in the manifest, if known.
        direct: Whether the project declares it.
        group: Dependency group, or None for the main dependencies.

    Returns:
        ``(package, None)`` on success, or ``(None, warning)`` for an invalid
        requirement, so the caller can skip it and go on.
    """
    try:
        req = Requirement(text)
    except InvalidRequirement as exc:
        where = f"{source}:{line}" if line else source
        return None, f"{where}: invalid requirement ignored ({text!r}: {exc})"
    if req.url:
        version = Version(spec=f"@ {req.url}", pin=PinKind.UNKNOWN)
    else:
        version = version_from_spec(str(req.specifier))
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


def exact_version(ecosystem: Ecosystem, value: str | None) -> Version:
    """The version a lock file or SBOM records, pinned when the ecosystem parses it.

    A value the ecosystem's grammar rejects (``file:../x``, a Git URL) or a missing
    one gives an UNKNOWN version, so its findings are indeterminate rather than
    evaluated against a version that is not one.

    Example:
        >>> exact_version(Ecosystem.NPM, "4.17.15").pin.name
        'PINNED'
        >>> exact_version(Ecosystem.NPM, "file:../x").pin.name
        'UNKNOWN'
    """
    if not value:
        return Version("no version", PinKind.UNKNOWN)
    rules = BY_ECOSYSTEM.get(ecosystem)
    if rules is None or rules.parse(value) is None:
        return Version(value, PinKind.UNKNOWN)
    return Version.locked(value)
