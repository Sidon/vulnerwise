"""Input port: reading dependency manifests.

A reader turns one file (``requirements.txt``, ``uv.lock``, ``pyproject.toml``...)
into packages with their evidence. Readers never execute project code: even
``setup.py`` is parsed statically.
"""

from __future__ import annotations

import enum
from dataclasses import dataclass, field
from pathlib import Path
from typing import Protocol

from vulnerwise.domain.ecosystem import Ecosystem
from vulnerwise.domain.package import Package


class ManifestKind(enum.Enum):
    """What a manifest describes, which sets its precedence.

    Within one directory, environment (``pip freeze``) beats a lock file, which
    beats a declaration: the more concrete source of the installed version wins.

    Attributes:
        DECLARED: Declared requirements (``requirements.txt``, ``pyproject.toml``).
        ENVIRONMENT: An installed environment (``pip freeze`` output).
        LOCK: A resolved lock file (``uv.lock``, ``poetry.lock``, ``Pipfile.lock``).
        SBOM: A software bill of materials (CycloneDX JSON): the components of one
            build, possibly from several ecosystems. It is its own unit and is
            never merged with the manifests of the directory it sits in.
    """

    DECLARED = "declared"
    ENVIRONMENT = "environment"
    LOCK = "lock"
    SBOM = "sbom"


@dataclass
class ManifestResult:
    """What a reader found in one manifest.

    Attributes:
        source: Path of the manifest relative to the project root.
        kind: What the manifest describes.
        packages: Dependencies read, each with its line when known.
        warnings: Plain-English problems that did not stop the read (invalid lines,
            ``-c`` constraint files, dynamic dependencies).
        not_analysed: Entries the reader recognised as dependencies but cannot
            audit, named as ``name@version (reason)``: an SBOM component without a
            purl or with an unsupported purl type. They are reported, never
            counted as clean.
        ecosystem: Ecosystem of the manifest's packages; precedence between
            manifests applies only within one ecosystem. None for an SBOM, whose
            packages each carry their own.
    """

    source: str
    kind: ManifestKind
    packages: list[Package] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    ecosystem: Ecosystem | None = Ecosystem.PYPI
    not_analysed: list[str] = field(default_factory=list)


class ManifestReader(Protocol):
    """Reads one manifest format.

    Readers must not raise on malformed content: they skip what they cannot parse
    and add a warning, so one bad line does not stop the audit. I/O errors may
    propagate; the caller turns them into warnings.

    Attributes:
        name: Format name, used in messages.
        kind: What this format describes.
    """

    name: str
    kind: ManifestKind

    def can_read(self, path: Path) -> bool:
        """Tell whether a file is in this reader's format.

        Args:
            path: Candidate file.

        Returns:
            True when the file name matches; the content is not opened.
        """
        ...

    def read(self, path: Path, root: Path) -> ManifestResult:
        """Read the dependencies of one manifest.

        Args:
            path: The manifest file.
            root: Project root; evidence is recorded relative to it.

        Returns:
            The packages and warnings found.
        """
        ...
