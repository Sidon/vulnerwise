"""Port for the per-ecosystem rules the application needs.

The domain declares the version operations it needs as `VersionScheme`; this port
adds which ecosystem a set of rules belongs to, so the application can pick the
rules of each package. Implementations live in `vulnerwise.adapters.ecosystems`,
and `cli.py` passes them in.
"""

from __future__ import annotations

from typing import Protocol

from vulnerwise.domain.ecosystem import Ecosystem
from vulnerwise.domain.versioning import VersionScheme


class EcosystemRules(VersionScheme, Protocol):
    """The version grammar of one ecosystem.

    Attributes:
        ecosystem: The ecosystem these rules apply to.
    """

    ecosystem: Ecosystem
