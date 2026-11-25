"""Utilitários compartilhados pelos leitores de manifesto."""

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
    # PEP 503: '-', '_' e '.' são equivalentes e sem diferença de caixa.
    parts = re.split(r"[-_.]+", name)
    return r"[-_.]+".join(re.escape(p) for p in parts)


def find_line(text: str, name: str, template: str = r"(?<![\w.-]){name}(?![\w.-])") -> int | None:
    """Linha (1-based) da primeira ocorrência do nome; usada só como evidência."""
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
    """Converte uma string PEP 508 em Package. Retorna (pacote, aviso)."""
    try:
        req = Requirement(text)
    except InvalidRequirement as exc:
        where = f"{source}:{line}" if line else source
        return None, f"{where}: requisito inválido ignorado ({text!r}: {exc})"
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
