"""requirements*.txt e saída de `pip freeze` (mesmo formato)."""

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
    """Junta continuações com '\\' e remove comentários; devolve (linha inicial, texto)."""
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
    """Valor de `-r arq`, `-rarq`, `--requirement arq` ou `--requirement=arq`."""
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
    result = ManifestResult(source=source, kind=kind)
    seen = _seen if _seen is not None else set()

    for line_no, line in _logical_lines(text):
        where = f"{source}:{line_no}"

        if (target := _option(line, "-r", "--requirement")) is not None:
            _include(target, where, base_dir, root, seen, result)
            continue
        if _option(line, "-c", "--constraint") is not None:
            result.warnings.append(f"{where}: arquivo de restrições (-c) não é auditado")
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
                result.warnings.append(f"{where}: instalação editável sem nome ignorada")
            continue
        if line.startswith("-"):
            continue  # opções globais: --index-url, --find-links, --pre...

        line = _HASH.sub("", line).strip()
        if line.startswith((".", "/")) or ("://" in line and "@" not in line):
            result.warnings.append(f"{where}: caminho ou URL sem nome de pacote ignorado")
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
    if base_dir is None or not target:
        result.warnings.append(f"{where}: inclusão -r não resolvida")
        return
    path = (base_dir / target).resolve()
    if path in seen:
        return
    if not path.is_file():
        result.warnings.append(f"{where}: arquivo incluído não encontrado ({target})")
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
    name = "requirements"
    kind = ManifestKind.DECLARED

    def can_read(self, path: Path) -> bool:
        if _NAME.match(path.name):
            return True
        return path.suffix == ".txt" and path.parent.name == "requirements"

    def read(self, path: Path, root: Path) -> ManifestResult:
        resolved = path.resolve()
        return parse_requirements(
            path.read_text(encoding="utf-8", errors="replace"),
            rel(path, root),
            base_dir=path.parent,
            root=root,
            _seen={resolved},
        )


def read_pip_freeze(text: str, source: str = "pip freeze") -> ManifestResult:
    """Saída de `pip freeze`: versões instaladas, inclui transitivas."""
    result = parse_requirements(text, source, kind=ManifestKind.ENVIRONMENT)
    for i, pkg in enumerate(result.packages):
        result.packages[i] = Package(
            pkg.name, pkg.version, pkg.source, direct=False, line=pkg.line, extras=pkg.extras
        )
    return result
