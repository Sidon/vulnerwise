"""Dependência declarada e classificação da sua versão."""

from __future__ import annotations

import enum
from dataclasses import dataclass, field

from packaging.specifiers import InvalidSpecifier, SpecifierSet
from packaging.utils import canonicalize_name
from packaging.version import InvalidVersion
from packaging.version import Version as PkgVersion


class PinKind(enum.Enum):
    PINNED = "fixada"
    FLOATING = "flutuante"
    UNKNOWN = "desconhecida"


@dataclass(frozen=True)
class Version:
    """Versão declarada: o especificador original e sua classificação.

    Só é PINNED quando há igualdade exata (`==1.2.3`, `===1.2.3`) ou vem de lock file.
    `==1.*`, `>=`, `~=`, `<` etc. são FLOATING. Vazio, URL ou inválido é UNKNOWN.
    """

    spec: str
    pin: PinKind
    exact: str | None = None

    @classmethod
    def from_spec(cls, spec: str | None) -> Version:
        text = (spec or "").strip()
        if not text:
            return cls("", PinKind.UNKNOWN)
        try:
            specifiers = SpecifierSet(text)
        except InvalidSpecifier:
            return cls(text, PinKind.UNKNOWN)
        for s in specifiers:
            if s.operator in ("==", "===") and not s.version.endswith(".*"):
                return cls(text, PinKind.PINNED, s.version)
        return cls(text, PinKind.FLOATING)

    @classmethod
    def locked(cls, version: str) -> Version:
        return cls(f"=={version}", PinKind.PINNED, version)

    def parsed(self) -> PkgVersion | None:
        if self.exact is None:
            return None
        try:
            return PkgVersion(self.exact)
        except InvalidVersion:
            return None

    def specifier(self) -> SpecifierSet | None:
        try:
            return SpecifierSet(self.spec) if self.spec else None
        except InvalidSpecifier:
            return None


@dataclass(frozen=True)
class Package:
    """Dependência encontrada, com a evidência de onde foi lida."""

    name: str
    version: Version
    source: str
    direct: bool = True
    line: int | None = None
    extras: frozenset[str] = field(default_factory=frozenset)
    group: str | None = None  # ex.: "dev", "optional:docs"; None = principal

    def __post_init__(self) -> None:
        object.__setattr__(self, "name", canonicalize_name(self.name))

    @property
    def evidence(self) -> str:
        return f"{self.source}:{self.line}" if self.line else self.source
