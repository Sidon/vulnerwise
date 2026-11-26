"""States of a finding: evaluation status, KEV presence and code usage.

The enum values are English display labels used by the reports. Machine-readable
output (JSON) uses the member names instead, so the labels can change wording.
"""

from __future__ import annotations

import enum


class Status(enum.Enum):
    """Result of evaluating a dependency version against an advisory.

    Attributes:
        AFFECTED: A pinned version inside the published affected range.
        NOT_AFFECTED: Outside every published range, or the advisory was withdrawn.
        INDETERMINATE: Cannot be decided: floating range that reaches an affected
            version, unknown version, or no published range. Never shown as safe.
    """

    AFFECTED = "affected"
    NOT_AFFECTED = "not affected"
    INDETERMINATE = "indeterminate"


class KevStatus(enum.Enum):
    """Presence of a finding's CVEs in the CISA Known Exploited Vulnerabilities catalog.

    Attributes:
        LISTED: At least one CVE is in the catalog: known active exploitation.
        NOT_LISTED: None is in the catalog. This is not evidence of no exploitation.
        UNKNOWN: KEV was not queried or was unavailable.
    """

    LISTED = "in KEV"
    # Not in KEV does not mean "not exploited": only absent from the catalog.
    NOT_LISTED = "not in the KEV catalog"
    UNKNOWN = "KEV not queried"


class Usage(enum.Enum):
    """Whether the project code imports the affected package.

    Probable usage is context for the reader; it never changes the risk level.

    Attributes:
        PROBABLE: An import was found (not proof that vulnerable code is reached).
        NOT_FOUND: No import found. Transitive dependencies are rarely imported.
        UNKNOWN: The scan did not run for this package.
    """

    PROBABLE = "probable usage"
    NOT_FOUND = "import not found"
    UNKNOWN = "not checked"
