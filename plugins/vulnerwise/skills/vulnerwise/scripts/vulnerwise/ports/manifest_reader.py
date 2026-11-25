"""Port for reading dependency manifests."""

from __future__ import annotations

import enum
from dataclasses import dataclass, field
from pathlib import Path
from typing import Protocol

from vulnerwise.domain.package import Package


class ManifestKind(enum.Enum):
    """Defines precedence: environment (pip freeze) > lock > declaration."""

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
        """Whether the file belongs to this format (by name only)."""
        ...

    def read(self, path: Path, root: Path) -> ManifestResult:
        """Read the file. `root` is used to record evidence as a relative path."""
        ...
