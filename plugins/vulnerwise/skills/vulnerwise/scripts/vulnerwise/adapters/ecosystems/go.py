"""Go rules: module versions as ``go.mod`` and the Go toolchain write them.

A Go module version is a SemVer 2.0 version with a ``v`` prefix: ``v1.2.3``,
``v2.0.0+incompatible`` for a module without a ``go.mod`` at a major version of
2 or more, and pseudo-versions such as ``v0.0.0-20191109021931-daa7c04131f5``
or ``v1.2.4-0.20191109021931-daa7c04131f5`` for untagged commits. Pseudo-versions
are pre-releases, so SemVer precedence already places them after the tag they
build on and before the next release, which is how the Go toolchain orders them.
Build metadata (``+incompatible``) is ignored in comparisons.

OSV.dev writes Go versions without the ``v``; both forms are accepted, and
versions are shown with it.

``go.mod`` records the exact version selected for every module in the build, so
the Go "range" of a dependency is a single version.
"""

from __future__ import annotations

from vulnerwise.adapters.ecosystems.semver import SemVer, parse_semver
from vulnerwise.domain.ecosystem import Ecosystem
from vulnerwise.domain.versioning import Bound, Interval


class GoRules:
    """`EcosystemRules` for Go modules. Stateless; use the shared `GO` instance."""

    ecosystem = Ecosystem.GO
    grammar = "a Go module version"

    def parse(self, text: str) -> SemVer | None:
        """Parse a full module version, with or without the ``v`` prefix.

        Example:
            >>> pseudo = GO.parse("v1.2.4-0.20191109021931-daa7c04131f5")
            >>> GO.parse("v1.2.3") < pseudo < GO.parse("1.2.4")
            True
            >>> str(GO.parse("2.0.0+incompatible"))
            'v2.0.0+incompatible'
        """
        text = text.strip()
        return parse_semver(text[1:] if text.startswith("v") else text, prefix="v")

    def interval(self, spec: str) -> Interval | None:
        """The single selected version as a point interval; None if it is not one."""
        v = self.parse(spec)
        return None if v is None else Interval(Bound(v, True), Bound(v, True))

    def matches(self, spec: str, version: str) -> bool:
        """Whether `version` is the selected version."""
        a, b = self.parse(spec), self.parse(version)
        return a is not None and b is not None and a == b


GO = GoRules()

__all__ = ["GO", "GoRules", "SemVer"]
