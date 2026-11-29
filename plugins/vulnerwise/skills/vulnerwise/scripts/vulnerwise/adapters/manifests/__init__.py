"""Manifest readers and the discovery of manifests in a project.

Readers never execute project code. Discovery walks the project up to four levels
deep, skipping virtualenvs, VCS metadata, caches and build output (`SKIP_DIRS`), so
an installed copy of a dependency is never mistaken for a declaration.
"""

from __future__ import annotations

import os
from collections.abc import Sequence
from pathlib import Path

from vulnerwise.adapters.manifests.cargo import CargoLockReader, CargoTomlReader
from vulnerwise.adapters.manifests.cyclonedx import CycloneDxReader
from vulnerwise.adapters.manifests.gomod import GoModReader
from vulnerwise.adapters.manifests.locks import PipfileLockReader, PoetryLockReader, UvLockReader
from vulnerwise.adapters.manifests.npm import PackageJsonReader, PackageLockReader
from vulnerwise.adapters.manifests.osv_scanner import OsvScannerReader
from vulnerwise.adapters.manifests.pyproject import PyprojectReader
from vulnerwise.adapters.manifests.requirements import RequirementsReader, read_pip_freeze
from vulnerwise.adapters.manifests.setup_files import SetupCfgReader, SetupPyReader
from vulnerwise.ports.manifest_reader import ManifestKind, ManifestReader

SKIP_DIRS = frozenset(
    {
        ".git", ".hg", ".svn", ".venv", "venv", "env", ".env", ".tox", ".nox",
        "node_modules", "__pycache__", "site-packages", "build", "dist",
        ".mypy_cache", ".pytest_cache", ".ruff_cache", ".eggs",
    }
)  # fmt: skip


def skip_dir(parent: Path, name: str) -> bool:
    """Tell whether discovery and the import scan should not descend into a directory.

    Skipped: the names in `SKIP_DIRS`, ``*.egg-info``, and any directory tagged as
    a cache by a ``CACHEDIR.TAG`` file (the Cache Directory Tagging Specification),
    which is how Cargo marks its ``target/`` build output, so the copies of
    ``Cargo.toml`` it holds are never read as the project's.
    """
    if name in SKIP_DIRS or name.endswith(".egg-info"):
        return True
    return (parent / name / "CACHEDIR.TAG").is_file()


def default_readers(osv_scanner: OsvScannerReader | None = None) -> list[ManifestReader]:
    """Return one reader per supported format; the first match wins in `discover`.

    Args:
        osv_scanner: The osv-scanner reader to use, so the caller can configure it
            and read its `OsvScannerReader.status` afterwards; None makes a default
            one. It comes last, so native readers keep their own files.
    """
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
        CargoLockReader(),
        CargoTomlReader(),
        GoModReader(),
        CycloneDxReader(),
        osv_scanner or OsvScannerReader(),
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
        pair; an empty list when nothing matches. An SBOM is read only when it is
        `root` itself: inside a directory it would repeat what the lock files say,
        or describe another build.
    """
    if root.is_file():
        return [(root, r) for r in readers if r.can_read(root)][:1]
    readers = [r for r in readers if r.kind is not ManifestKind.SBOM]
    found: list[tuple[Path, ManifestReader]] = []
    base_depth = len(root.resolve().parts)
    for dirpath, dirnames, filenames in os.walk(root):
        current = Path(dirpath)
        depth = len(current.resolve().parts) - base_depth
        dirnames[:] = sorted(d for d in dirnames if not skip_dir(current, d))
        if depth >= max_depth:
            dirnames[:] = []
        for filename in sorted(filenames):
            path = current / filename
            reader = next((r for r in readers if r.can_read(path)), None)
            if reader is not None:
                found.append((path, reader))
    return found


__all__ = ["SKIP_DIRS", "default_readers", "discover", "read_pip_freeze", "skip_dir"]
