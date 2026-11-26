"""Unsafe code patterns found by static analysis of the project (e.g. Bandit).

These findings are about the project's own code, not about its dependencies. They
are reported in a separate section and never change the dependency risk level: a
pattern such as `yaml.load` without a safe loader is a hint to review, not a
confirmed vulnerability.
"""

from __future__ import annotations

import enum
from dataclasses import dataclass


class IssueLevel(enum.Enum):
    """Severity or confidence of a code issue, as the analyser reports it.

    Declaration order is priority order (HIGH first), which `rank` exposes for
    sorting. The values are English display labels.
    """

    HIGH = "High"
    MEDIUM = "Medium"
    LOW = "Low"
    UNDEFINED = "Undefined"

    @classmethod
    def parse(cls, text: str) -> IssueLevel:
        """Read a level from analyser output, case-insensitively.

        Args:
            text: Level name such as ``"HIGH"`` or ``"medium"``.

        Returns:
            The matching level, or `UNDEFINED` for anything unrecognised, so an
            unexpected value never stops the audit.
        """
        return cls.__members__.get(text.strip().upper(), cls.UNDEFINED)

    @property
    def rank(self) -> int:
        """Sort position: 0 for HIGH, increasing towards UNDEFINED."""
        return list(IssueLevel).index(self)


@dataclass(frozen=True)
class CodeIssue:
    """One unsafe pattern at a given place in the project's code.

    Attributes:
        file: Path of the file, relative to the analysed directory.
        line: 1-based line number.
        rule: Analyser rule ID (for Bandit, e.g. ``"B506"``).
        title: Short rule name (e.g. ``"yaml_load"``).
        severity: How harmful the pattern can be.
        confidence: How sure the analyser is that the pattern is really there.
        text: The analyser's explanation.
        cwe: CWE number when the analyser maps the rule to one.
        url: Documentation link for the rule, if any.
    """

    file: str
    line: int
    rule: str
    title: str
    severity: IssueLevel
    confidence: IssueLevel
    text: str
    cwe: int | None = None
    url: str = ""

    @property
    def evidence(self) -> str:
        """Location as ``file:line``, the form used in every report."""
        return f"{self.file}:{self.line}"

    def sort_key(self) -> tuple[int, int, str, int]:
        """Order by severity, then confidence, then file and line."""
        return (self.severity.rank, self.confidence.rank, self.file, self.line)
