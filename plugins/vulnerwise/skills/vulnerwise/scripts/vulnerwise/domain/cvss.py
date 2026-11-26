"""CVSS base scores and qualitative severity bands.

OSV.dev often publishes only a CVSS vector, not the score. This module computes the
CVSS 3.0 and 3.1 base score from the vector, following the FIRST specification
(https://www.first.org/cvss/v3.1/specification-document), including the different
round-up rules of the two versions.

CVSS 4.0 is not computed: its formula depends on large lookup tables. A 4.0 score is
used only when a source (e.g. NVD) publishes it.
"""

from __future__ import annotations

import enum
import math

_AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
_AC = {"L": 0.77, "H": 0.44}
_UI = {"N": 0.85, "R": 0.62}
_CIA = {"H": 0.56, "L": 0.22, "N": 0.0}
_PR_UNCHANGED = {"N": 0.85, "L": 0.62, "H": 0.27}
_PR_CHANGED = {"N": 0.85, "L": 0.68, "H": 0.5}
_REQUIRED = ("AV", "AC", "PR", "UI", "S", "C", "I", "A")


class Severity(enum.Enum):
    """Qualitative CVSS severity, as published by the standard.

    This is the published severity of a score. The risk level of a finding is a
    separate notion (see `vulnerwise.domain.risk.RiskLevel`), which also considers
    CISA KEV.
    """

    CRITICAL = "Critical"
    HIGH = "High"
    MEDIUM = "Medium"
    LOW = "Low"
    NONE = "None"


def severity_from_score(score: float) -> Severity:
    """Map a CVSS score to its official qualitative band.

    The bands are the same in CVSS v3 and v4: 9.0-10.0 Critical, 7.0-8.9 High,
    4.0-6.9 Medium, 0.1-3.9 Low, 0.0 None.

    Args:
        score: Base score between 0.0 and 10.0.

    Returns:
        The severity band that contains the score.
    """
    if score >= 9.0:
        return Severity.CRITICAL
    if score >= 7.0:
        return Severity.HIGH
    if score >= 4.0:
        return Severity.MEDIUM
    if score > 0.0:
        return Severity.LOW
    return Severity.NONE


def vector_version(vector: str) -> str | None:
    """Read the CVSS version from a vector's ``CVSS:x.y/`` prefix.

    Args:
        vector: A CVSS vector string.

    Returns:
        The version text (``"3.0"``, ``"3.1"``, ``"4.0"``...), or None when the
        vector has no version prefix (CVSS v2 vectors have none).

    Example:
        >>> vector_version("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
        '3.1'
    """
    head = vector.split("/", 1)[0]
    if head.startswith("CVSS:"):
        return head[5:] or None
    return None


def _roundup_31(value: float) -> float:
    """CVSS 3.1 Roundup: integer arithmetic that avoids floating-point drift."""
    int_input = round(value * 100_000)
    if int_input % 10_000 == 0:
        return int_input / 100_000
    return (math.floor(int_input / 10_000) + 1) / 10.0


def _roundup_30(value: float) -> float:
    """CVSS 3.0 Roundup: the smallest one-decimal number not below the value."""
    return math.ceil(value * 10) / 10


def _parse_metrics(vector: str) -> dict[str, str] | None:
    """Split a vector into its metrics; None if malformed or a base metric is missing."""
    parts = vector.split("/")
    metrics: dict[str, str] = {}
    for part in parts[1:]:
        key, sep, val = part.partition(":")
        if not sep:
            return None
        metrics[key] = val
    if any(k not in metrics for k in _REQUIRED):
        return None
    return metrics


def base_score_v3(vector: str) -> float | None:
    """Compute the base score of a CVSS 3.0 or 3.1 vector.

    Temporal and environmental metrics in the vector are ignored: only the base
    score is published by the sources and compared across them.

    Args:
        vector: A vector such as ``"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"``.

    Returns:
        The base score rounded as the vector's version specifies, or None when the
        vector is not 3.0/3.1, misses a base metric, or has an unknown value. An
        invalid vector never raises: the finding is then shown without a score.

    Example:
        >>> base_score_v3("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
        9.8
    """
    version = vector_version(vector)
    if version not in ("3.0", "3.1"):
        return None
    m = _parse_metrics(vector)
    if m is None:
        return None
    try:
        changed = {"U": False, "C": True}[m["S"]]
        pr_table = _PR_CHANGED if changed else _PR_UNCHANGED
        av, ac, ui = _AV[m["AV"]], _AC[m["AC"]], _UI[m["UI"]]
        pr = pr_table[m["PR"]]
        c, i, a = _CIA[m["C"]], _CIA[m["I"]], _CIA[m["A"]]
    except KeyError:
        return None

    iss = 1 - (1 - c) * (1 - i) * (1 - a)
    impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15 if changed else 6.42 * iss
    exploitability = 8.22 * av * ac * pr * ui
    if impact <= 0:
        return 0.0
    roundup = _roundup_31 if version == "3.1" else _roundup_30
    raw = 1.08 * (impact + exploitability) if changed else impact + exploitability
    return roundup(min(raw, 10.0))
