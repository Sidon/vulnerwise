"""Version grammars of each ecosystem, behind the `EcosystemRules` port."""

from __future__ import annotations

from vulnerwise.adapters.ecosystems.cargo import CARGO
from vulnerwise.adapters.ecosystems.go import GO
from vulnerwise.adapters.ecosystems.npm import NPM
from vulnerwise.adapters.ecosystems.pypi import PYPI
from vulnerwise.domain.ecosystem import Ecosystem
from vulnerwise.ports.ecosystem_rules import EcosystemRules

ALL_RULES: tuple[EcosystemRules, ...] = (PYPI, NPM, CARGO, GO)
"""Rules of every supported ecosystem, as `cli.py` passes them to the audit."""

BY_ECOSYSTEM: dict[Ecosystem, EcosystemRules] = {r.ecosystem: r for r in ALL_RULES}
"""The same rules, looked up by ecosystem (used by the remediation plan)."""

__all__ = ["ALL_RULES", "BY_ECOSYSTEM", "CARGO", "GO", "NPM", "PYPI"]
