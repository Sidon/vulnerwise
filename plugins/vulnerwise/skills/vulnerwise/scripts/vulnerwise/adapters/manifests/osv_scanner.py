"""Lock files read through osv-scanner, when the user has installed it (decisions E1 to E6).

osv-scanner (github.com/google/osv-scanner, Apache-2.0) reads lock files that
vulnerwise has no reader for: ``yarn.lock``, ``pnpm-lock.yaml``, ``bun.lock``,
``pdm.lock``, ``pylock.toml``, and those of ecosystems vulnerwise has no version
rules for (``Gemfile.lock``, ``composer.lock``...). Only its package list is used:
advisories are queried and evaluated by vulnerwise as for any other manifest, so
statuses, citations and the cache stay the same. osv-scanner still queries
osv.dev itself, since it has no packages-only mode.

vulnerwise never installs or downloads it. The binary is looked for on ``PATH``,
then in the usual install directories (`candidate_dirs`), because an agent's shell
often lacks the user's login ``PATH``. Only version 2 is used: its JSON output is
stable within a major version. Without it, or when a run fails, the lock file is
named as not analysed, never counted as clean.

Command, per file: ``osv-scanner scan source --format json --all-packages
--no-resolve --lockfile :<path>``. ``--all-packages`` keeps packages without an
advisory; ``--no-resolve`` stops ``pom.xml`` resolution through deps.dev; the
leading ``:`` lets osv-scanner infer the format from the file name even when the
path has a colon. Exit 0 (no advisory) and 1 (advisories) are both a read; 128
means no package; anything else is a failure, with an empty output.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from vulnerwise.adapters.manifests._common import exact_version, rel
from vulnerwise.domain.ecosystem import Ecosystem
from vulnerwise.domain.package import Package
from vulnerwise.ports.manifest_reader import ManifestKind, ManifestResult

NAME = "osv-scanner"
INSTALL_URL = "https://google.github.io/osv-scanner/installation/"
SUPPORTED_MAJOR = 2
TIMEOUT = 300.0

LOCK_FILES: dict[str, Ecosystem | None] = {
    "yarn.lock": Ecosystem.NPM,
    "pnpm-lock.yaml": Ecosystem.NPM,
    "bun.lock": Ecosystem.NPM,
    "pdm.lock": Ecosystem.PYPI,
    "pylock.toml": Ecosystem.PYPI,
    "Gemfile.lock": None,
    "gems.locked": None,
    "composer.lock": None,
    "gradle.lockfile": None,
    "buildscript-gradle.lockfile": None,
    "packages.lock.json": None,
    "pubspec.lock": None,
    "mix.lock": None,
    "renv.lock": None,
    "conan.lock": None,
    "cabal.project.freeze": None,
    "stack.yaml.lock": None,
}
"""Files handed to osv-scanner, and the ecosystem of their packages.

None marks an ecosystem vulnerwise has no version rules for: its packages are
listed as not analysed (decision E3).
"""

DECLARATIONS = {Ecosystem.NPM: "package.json", Ecosystem.PYPI: "pyproject.toml"}
"""The manifest next to a lock file that tells which of its packages are direct."""

OSV_ECOSYSTEMS = {e.value: e for e in Ecosystem}

_VERSION = re.compile(r"osv-scanner version:\s*(\d+)\.(\d+)\.(\d+)")

Runner = Callable[..., "subprocess.CompletedProcess[str]"]
Locator = Callable[[], tuple[str | None, list[str]]]


def candidate_dirs(env: Mapping[str, str], home: Path) -> list[Path]:
    """Directories osv-scanner is usually installed in, besides ``PATH``.

    ``go install`` writes to ``$GOBIN``, else to ``bin`` under each ``$GOPATH``
    entry, else to ``~/go/bin``; Homebrew to ``/home/linuxbrew/.linuxbrew/bin`` or
    ``/opt/homebrew/bin``.

    Args:
        env: Environment variables.
        home: The user's home directory.

    Returns:
        The directories, without repeats, in the order they are tried.

    Example:
        >>> [d.as_posix() for d in candidate_dirs({"GOPATH": "/g"}, Path("/h"))][:2]
        ['/g/bin', '/h/go/bin']
    """
    dirs = [Path(env["GOBIN"])] if env.get("GOBIN") else []
    dirs += [Path(p) / "bin" for p in env.get("GOPATH", "").split(os.pathsep) if p]
    dirs += [
        home / "go" / "bin",
        Path("/home/linuxbrew/.linuxbrew/bin"),
        Path("/opt/homebrew/bin"),
        Path("/usr/local/bin"),
    ]
    return list(dict.fromkeys(dirs))


def locate_osv_scanner() -> tuple[str | None, list[str]]:
    """Find the osv-scanner executable: ``PATH`` first, then `candidate_dirs`.

    Returns:
        The executable's path, or None, and the places looked in (for the warning
        when it is not found).
    """
    exe_name = "osv-scanner.exe" if os.name == "nt" else NAME
    found = shutil.which(exe_name)
    dirs = candidate_dirs(os.environ, Path.home())
    looked = ["PATH", *(d.as_posix() for d in dirs)]
    if found:
        return found, looked
    for d in dirs:
        exe = d / exe_name
        if exe.is_file() and os.access(exe, os.X_OK):
            return str(exe), looked
    return None, looked


def parse_version(text: str) -> tuple[int, int, int] | None:
    r"""Read the version from ``osv-scanner --version`` output.

    Example:
        >>> parse_version("osv-scanner version: 2.7.1\nosv-scalibr version: 0.5.3")
        (2, 7, 1)
        >>> parse_version("unknown flag") is None
        True
    """
    m = _VERSION.search(text)
    return (int(m[1]), int(m[2]), int(m[3])) if m else None


@dataclass(frozen=True)
class Scanner:
    """A usable osv-scanner: where it is and its version (``"2.7.1"``)."""

    path: str
    version: str


class OsvScannerReader:
    """Reads the `LOCK_FILES` through an installed osv-scanner 2.x.

    The binary is looked for and its version checked once, on the first read.
    osv-scanner gives no line and no direct flag: the evidence is the file, and
    when the `DECLARATIONS` manifest sits next to the lock, the packages start as
    transitive and the declaration marks the direct ones when the directory is
    resolved; without it, all count as direct and a warning says so.

    Args:
        enabled: False skips osv-scanner entirely (``--no-osv-scanner``); its files
            are then named as not analysed.
        locate: Finds the executable; defaults to `locate_osv_scanner` (replaced
            in tests).
        runner: Runs the subprocess (replaced in tests).
        timeout: Seconds before one run is abandoned.
    """

    name = NAME
    kind = ManifestKind.LOCK

    def __init__(
        self,
        enabled: bool = True,
        locate: Locator | None = None,
        runner: Runner = subprocess.run,
        timeout: float = TIMEOUT,
    ) -> None:
        self._enabled = enabled
        self._locate = locate
        self._runner = runner
        self._timeout = timeout
        self._probe: Scanner | str | None = None

    def can_read(self, path: Path) -> bool:
        """True for the file names in `LOCK_FILES`; osv-scanner is not run here."""
        return path.name in LOCK_FILES

    @property
    def scanner(self) -> Scanner | str:
        """The osv-scanner used, or why there is none (checked once, then kept)."""
        if self._probe is None:
            self._probe = self._find()
        return self._probe

    def _find(self) -> Scanner | str:
        """Locate the binary and check that it is version 2; a string says why not."""
        if not self._enabled:
            return "osv-scanner is turned off (--no-osv-scanner)"
        exe, looked = (self._locate or locate_osv_scanner)()
        if exe is None:
            return (
                f"osv-scanner not found (looked in {', '.join(looked)}); it is optional "
                f"and vulnerwise does not install it: {INSTALL_URL}"
            )
        try:
            proc = self._run([exe, "--version"])
        except (OSError, subprocess.TimeoutExpired) as exc:
            return f"osv-scanner at {exe} did not run ({exc})"
        version = parse_version(proc.stdout or "")
        if version is None:
            return f"osv-scanner at {exe} gave no version ({_tail(proc)})"
        text = ".".join(map(str, version))
        if version[0] != SUPPORTED_MAJOR:
            return (
                f"osv-scanner at {exe} is version {text}; version {SUPPORTED_MAJOR} is needed "
                f"({INSTALL_URL})"
            )
        return Scanner(exe, text)

    def _run(self, cmd: list[str]) -> subprocess.CompletedProcess[str]:
        """Run one command with a timeout, capturing text output."""
        return self._runner(cmd, capture_output=True, text=True, timeout=self._timeout, check=False)

    def read(self, path: Path, root: Path) -> ManifestResult:
        """Read one lock file through osv-scanner; see `ManifestReader.read`.

        A missing or unusable osv-scanner, or a failed run, leaves the file in
        `ManifestResult.not_analysed` with a warning, so the audit is incomplete
        rather than clean.
        """
        source = rel(path, root)
        ecosystem = LOCK_FILES.get(path.name)
        result = ManifestResult(source=source, kind=self.kind, ecosystem=ecosystem)
        scanner = self.scanner
        if isinstance(scanner, str):
            return _not_read(result, scanner, "needs osv-scanner")
        cmd = [scanner.path, "scan", "source", "--format", "json", "--all-packages",
               "--no-resolve", "--lockfile", f":{path.resolve()}"]  # fmt: skip
        try:
            proc = self._run(cmd)
        except (OSError, subprocess.TimeoutExpired) as exc:
            return _not_read(result, f"osv-scanner {scanner.version} failed ({exc})")
        if proc.returncode == 128:
            result.warnings.append(f"{source}: osv-scanner {scanner.version} found no package")
            return result
        if proc.returncode not in (0, 1):
            detail = f"exit {proc.returncode}: {_tail(proc)}"
            return _not_read(result, f"osv-scanner {scanner.version} failed ({detail})")
        try:
            data = json.loads(proc.stdout)
        except json.JSONDecodeError:
            return _not_read(result, f"osv-scanner {scanner.version} gave invalid JSON")
        declaration = DECLARATIONS.get(ecosystem) if ecosystem else None
        declared = declaration is not None and (path.parent / declaration).is_file()
        self._add_packages(result, data, direct=not declared)
        if result.packages and not declared:
            result.warnings.append(
                f"{source}: osv-scanner does not say which packages are direct, and there "
                f"is no {declaration or 'manifest'} next to it, so all are counted as direct"
            )
        return result

    @staticmethod
    def _add_packages(result: ManifestResult, data: Any, *, direct: bool) -> None:
        """Turn osv-scanner's packages into `Package` objects or not-analysed names."""
        seen: set[tuple[str, str, str]] = set()
        for entry in _entries(data):
            name, version, eco_name = (
                str(entry.get(k) or "") for k in ("name", "version", "ecosystem")
            )
            if not name or (eco_name, name, version) in seen:
                continue
            seen.add((eco_name, name, version))
            ecosystem = OSV_ECOSYSTEMS.get(eco_name)
            if ecosystem is None:
                label = f"{name}@{version}" if version else name
                result.not_analysed.append(
                    f"{label} ({eco_name or 'no ecosystem'}: no version rules)"
                )
                continue
            result.packages.append(
                Package(
                    name,
                    exact_version(ecosystem, version or None),
                    result.source,
                    direct=direct,
                    ecosystem=ecosystem,
                )
            )


def _entries(data: Any) -> list[dict[str, Any]]:
    """The ``results[].packages[].package`` objects of osv-scanner's JSON output."""
    out: list[dict[str, Any]] = []
    results = data.get("results") if isinstance(data, dict) else None
    for res in results if isinstance(results, list) else []:
        packages = res.get("packages") if isinstance(res, dict) else None
        for item in packages if isinstance(packages, list) else []:
            package = item.get("package") if isinstance(item, dict) else None
            if isinstance(package, dict):
                out.append(package)
    return out


def _not_read(
    result: ManifestResult, why: str, label: str = "osv-scanner failed"
) -> ManifestResult:
    """Mark a lock file as not read: a warning, and its name in `not_analysed`."""
    result.warnings.append(f"{result.source}: not read: {why}")
    result.not_analysed.append(f"{result.source} ({label})")
    return result


def _tail(proc: subprocess.CompletedProcess[str]) -> str:
    """Last line of stderr (or stdout), to explain a failure in one line."""
    lines = (proc.stderr or proc.stdout or "").strip().splitlines()
    return lines[-1][:200] if lines else "no output"
