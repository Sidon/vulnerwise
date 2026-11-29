"""SBOM reader: CycloneDX JSON (spec versions 1.4 to 1.6).

An SBOM lists the components of one build, from any number of ecosystems. Each
component's ecosystem comes from its package URL (purl): ``pkg:pypi``, ``pkg:npm``,
``pkg:cargo`` and ``pkg:golang`` are audited (decision D5). A component without a
purl, or with another purl type (``pkg:maven``, ``pkg:deb``...), is not analysed,
and the report names it in its summary rather than counting it as clean.

Versions are those the SBOM records, so they are pinned when the ecosystem's
grammar accepts them and unknown otherwise. The SBOM does not say which package
manager built the project, so no upgrade command is proposed for its components;
target versions still are.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any
from urllib.parse import unquote

from vulnerwise.adapters.ecosystems import BY_ECOSYSTEM
from vulnerwise.adapters.manifests._common import rel
from vulnerwise.domain.ecosystem import Ecosystem
from vulnerwise.domain.package import Package, PinKind, Version
from vulnerwise.ports.manifest_reader import ManifestKind, ManifestResult

PURL_TYPES = {
    "pypi": Ecosystem.PYPI,
    "npm": Ecosystem.NPM,
    "cargo": Ecosystem.CRATES_IO,
    "golang": Ecosystem.GO,
}
"""purl types audited, and the OSV ecosystem each maps to."""

SPEC_VERSIONS = frozenset({"1.4", "1.5", "1.6"})


@dataclass(frozen=True)
class Purl:
    """The parts of a package URL that identify a package.

    Attributes:
        type: Lowercase purl type (``"npm"``).
        namespace: Decoded namespace (``"@babel"``, ``"github.com/gin-gonic"``), or
            ``""``.
        name: Decoded name.
        version: Decoded version, or None when the purl has none.
    """

    type: str
    namespace: str
    name: str
    version: str | None


def parse_purl(text: str) -> Purl | None:
    """Parse a package URL, ignoring its qualifiers and subpath.

    The version follows the last ``@``, as the purl spec splits it, except an
    ``@`` that starts a path segment: that is an unencoded npm scope
    (``pkg:npm/@babel/core``), not a version. A version with an unencoded ``/``
    (``file:../x``) is still read whole.

    Args:
        text: The purl, e.g. ``"pkg:npm/%40babel/core@7.0.0?arch=x"``.

    Returns:
        Its parts; None when it is not a ``pkg:`` URL with a type and a name.

    Example:
        >>> parse_purl("pkg:npm/%40babel/core@7.0.0?arch=x")
        Purl(type='npm', namespace='@babel', name='core', version='7.0.0')
        >>> parse_purl("pkg:golang/github.com/gin-gonic/gin@v1.6.3").namespace
        'github.com/gin-gonic'
        >>> parse_purl("pkg:npm/@babel/core").version is None
        True
        >>> parse_purl("pkg:npm/local@file:../x").version
        'file:../x'
        >>> parse_purl("npm/core@1.0") is None
        True
    """
    if not text.startswith("pkg:"):
        return None
    rest = text[4:].lstrip("/").split("#", 1)[0].split("?", 1)[0]
    version: str | None = None
    at = rest.rfind("@")
    if at > 0 and rest[at - 1] != "/":
        rest, version = rest[:at], unquote(rest[at + 1 :]) or None
    kind, _, path = rest.partition("/")
    segments = [unquote(s) for s in path.strip("/").split("/") if s]
    if not kind or not segments:
        return None
    return Purl(kind.lower(), "/".join(segments[:-1]), segments[-1], version)


def _package_name(purl: Purl) -> str:
    """Name of the package as its ecosystem (and OSV) writes it.

    An npm scope keeps its ``@`` (``@babel/core``); a Go module path joins the
    namespace and the name (``github.com/gin-gonic/gin``).
    """
    if purl.type == "npm" and purl.namespace:
        scope = purl.namespace if purl.namespace.startswith("@") else f"@{purl.namespace}"
        return f"{scope}/{purl.name}"
    if purl.type == "golang" and purl.namespace:
        return f"{purl.namespace}/{purl.name}"
    return purl.name


def _components(items: object) -> list[dict[str, Any]]:
    """Every component, including those nested under another one (assemblies)."""
    out: list[dict[str, Any]] = []
    for item in items if isinstance(items, list) else []:
        if isinstance(item, dict):
            out.append(item)
            out.extend(_components(item.get("components")))
    return out


def _direct_refs(data: dict[str, Any]) -> set[str] | None:
    """``bom-ref`` of the components the main component depends on.

    None when the SBOM has no main component or no ``dependencies`` entry for it,
    so direct and transitive cannot be told apart.
    """
    root = (data.get("metadata") or {}).get("component") or {}
    ref = root.get("bom-ref") if isinstance(root, dict) else None
    for dep in data.get("dependencies") or []:
        if isinstance(dep, dict) and ref is not None and dep.get("ref") == ref:
            return {str(d) for d in dep.get("dependsOn") or []}
    return None


def _line_of(text: str, needle: str) -> int | None:
    """1-based line of the first occurrence of `needle` (the purl, as written)."""
    at = text.find(needle)
    return None if at < 0 else text.count("\n", 0, at) + 1


def _version(ecosystem: Ecosystem, value: str | None) -> Version:
    """Pinned when the ecosystem's grammar parses `value`; unknown otherwise."""
    if not value:
        return Version("no version", PinKind.UNKNOWN)
    rules = BY_ECOSYSTEM.get(ecosystem)
    if rules is None or rules.parse(value) is None:
        return Version(value, PinKind.UNKNOWN)
    return Version.locked(value)


class CycloneDxReader:
    """Reads a CycloneDX JSON SBOM.

    Files named ``bom.json``, ``*.bom.json``, ``*sbom.json`` or ``*.cdx.json`` are
    accepted, but only when passed as the path to audit: discovery does not pick
    an SBOM out of a project directory, where it would repeat the lock files'
    findings or describe an older build. The main component (``metadata.component``)
    is the subject of the SBOM, not a dependency. Direct components are the ones
    the main component depends on in the ``dependencies`` graph; without that
    graph, every component counts as direct and a warning says so. A component
    whose ``scope`` is ``optional`` or ``excluded`` gets that as its group.
    """

    name = "CycloneDX"
    kind = ManifestKind.SBOM

    def can_read(self, path: Path) -> bool:
        """True for the CycloneDX file names in the class docstring."""
        name = path.name.lower()
        return name.endswith(("bom.json", ".cdx.json"))

    def read(self, path: Path, root: Path) -> ManifestResult:
        """Read every component with an audited purl type; see `ManifestReader.read`."""
        source = rel(path, root)
        result = ManifestResult(source=source, kind=self.kind, ecosystem=None)
        text = path.read_text(encoding="utf-8", errors="replace")
        try:
            data = json.loads(text)
        except json.JSONDecodeError as exc:
            result.warnings.append(f"{source}: invalid JSON ({exc})")
            return result
        if not isinstance(data, dict) or data.get("bomFormat") != "CycloneDX":
            result.warnings.append(f"{source}: not a CycloneDX JSON SBOM (no bomFormat)")
            return result
        spec = str(data.get("specVersion", ""))
        if spec not in SPEC_VERSIONS:
            result.warnings.append(
                f"{source}: CycloneDX {spec or 'without specVersion'} is outside 1.4 to 1.6; "
                "read as 1.6"
            )
        direct = _direct_refs(data)
        if direct is None:
            result.warnings.append(
                f"{source}: no dependency graph for the main component, so direct and "
                "transitive components are not told apart (all counted as direct)"
            )
        skipped: list[str] = []
        seen: dict[tuple[Ecosystem, str, str], int] = {}
        for comp in _components(data.get("components")):
            package = self._package(comp, source, text, direct)
            if package is None:
                skipped.append(self._label(comp))
                continue
            key = (package.ecosystem, package.name, package.version.spec)
            if key in seen:  # the same component nested twice: one package, direct if any is
                first = result.packages[seen[key]]
                result.packages[seen[key]] = replace(first, direct=first.direct or package.direct)
                continue
            seen[key] = len(result.packages)
            result.packages.append(package)
        result.not_analysed.extend(skipped)
        return result

    @staticmethod
    def _package(
        comp: dict[str, Any], source: str, text: str, direct: set[str] | None
    ) -> Package | None:
        """The package of one component; None when its purl is missing or not audited."""
        raw = comp.get("purl")
        purl = parse_purl(raw) if isinstance(raw, str) else None
        if purl is None or purl.type not in PURL_TYPES:
            return None
        ecosystem = PURL_TYPES[purl.type]
        value = purl.version or (str(comp["version"]) if comp.get("version") else None)
        scope = comp.get("scope")
        return Package(
            _package_name(purl),
            _version(ecosystem, value),
            source,
            direct=direct is None or str(comp.get("bom-ref")) in direct,
            line=_line_of(text, json.dumps(raw)[1:-1]),
            group=scope if scope in ("optional", "excluded") else None,
            ecosystem=ecosystem,
        )

    @staticmethod
    def _label(comp: dict[str, Any]) -> str:
        """How a component not analysed is named: ``name@version (purl type)``."""
        name = str(comp.get("name") or comp.get("bom-ref") or "unnamed")
        version = f"@{comp['version']}" if comp.get("version") else ""
        raw = comp.get("purl")
        purl = parse_purl(raw) if isinstance(raw, str) else None
        kind = f"pkg:{purl.type}" if purl else "no purl"
        return f"{name}{version} ({kind})"
