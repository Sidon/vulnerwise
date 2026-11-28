"""Manifest readers and the discovery of manifests in a project.

Readers never execute project code. Discovery walks the project up to four levels
deep, skipping virtualenvs, VCS metadata, caches and build output (`SKIP_DIRS`), so
an installed copy of a dependency is never mistaken for a declaration.
"""

from __future__ import annotations

import os
from collections.abc import Sequence
from pathlib import Path

from vulnerwise.adapters.manifests.locks import PipfileLockReader, PoetryLockReader, UvLockReader
from vulnerwise.adapters.manifests.npm import PackageJsonReader, PackageLockReader
from vulnerwise.adapters.manifests.pyproject import PyprojectReader
from vulnerwise.adapters.manifests.requirements import RequirementsReader, read_pip_freeze
from vulnerwise.adapters.manifests.setup_files import SetupCfgReader, SetupPyReader
from vulnerwise.ports.manifest_reader import ManifestReader

SKIP_DIRS = frozenset(
    {
        ".git", ".hg", ".svn", ".venv", "venv", "env", ".env", ".tox", ".nox",
        "node_modules", "__pycache__", "site-packages", "build", "dist",
        ".mypy_cache", ".pytest_cache", ".ruff_cache", ".eggs",
    }
)  # fmt: skip


def default_readers() -> list[ManifestReader]:
    """Return one reader per supported format; the first match wins in `discover`."""
    return [
        RequirementsReader(),
        PyprojectReader(),
        PoetryLockReader(),
        UvLockReader(),
        PipfileLockReader(),
        SetupCfgReader(),
        SetupPyReader(),
        PackageLockReader(),
        PackageJsonReader(),
    ]


def discover(
    root: Path, readers: Sequence[ManifestReader], max_depth: int = 4
) -> list[tuple[Path, ManifestReader]]:
    """Find the manifests of a project.

    Args:
        root: Project directory, or a single manifest file.
        readers: Readers to try, in order.
        max_depth: Directory levels to descend below `root`.

    Returns:
        ``(path, reader)`` pairs in a stable, sorted order. For a file, at most one
        pair; an empty list when nothing matches.
    """
    if root.is_file():
        return [(root, r) for r in readers if r.can_read(root)][:1]
    found: list[tuple[Path, ManifestReader]] = []
    base_depth = len(root.resolve().parts)
    for dirpath, dirnames, filenames in os.walk(root):
        current = Path(dirpath)
        depth = len(current.resolve().parts) - base_depth
        dirnames[:] = sorted(
            d for d in dirnames if d not in SKIP_DIRS and not d.endswith(".egg-info")
        )
        if depth >= max_depth:
            dirnames[:] = []
        for filename in sorted(filenames):
            path = current / filename
            reader = next((r for r in readers if r.can_read(path)), None)
            if reader is not None:
                found.append((path, reader))
    return found


__all__ = ["SKIP_DIRS", "default_readers", "discover", "read_pip_freeze"]
