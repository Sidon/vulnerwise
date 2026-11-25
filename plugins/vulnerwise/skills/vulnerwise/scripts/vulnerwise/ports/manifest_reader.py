"""Porta de leitura de manifestos de dependências."""

from __future__ import annotations

import enum
from dataclasses import dataclass, field
from pathlib import Path
from typing import Protocol

from vulnerwise.domain.package import Package


class ManifestKind(enum.Enum):
    """Define a precedência: lock > ambiente (pip freeze) > declaração."""

    DECLARED = "declared"
    ENVIRONMENT = "environment"
    LOCK = "lock"


@dataclass
class ManifestResult:
    source: str
    kind: ManifestKind
    packages: list[Package] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)


class ManifestReader(Protocol):
    name: str
    kind: ManifestKind

    def can_read(self, path: Path) -> bool:
        """Indica se o arquivo pertence a este formato (apenas pelo nome)."""
        ...

    def read(self, path: Path, root: Path) -> ManifestResult:
        """Lê o arquivo. `root` serve para registrar a evidência com caminho relativo."""
        ...
