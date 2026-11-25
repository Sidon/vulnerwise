"""State enumerations of a finding."""

from __future__ import annotations

import enum


class Status(enum.Enum):
    AFFECTED = "affected"
    NOT_AFFECTED = "not affected"
    INDETERMINATE = "indeterminate"


class KevStatus(enum.Enum):
    LISTED = "in KEV"
    # Not in KEV does not mean "not exploited": only absent from the catalog.
    NOT_LISTED = "not in the KEV catalog"
    UNKNOWN = "KEV not queried"


class Usage(enum.Enum):
    PROBABLE = "probable usage"
    NOT_FOUND = "import not found"
    UNKNOWN = "not checked"
