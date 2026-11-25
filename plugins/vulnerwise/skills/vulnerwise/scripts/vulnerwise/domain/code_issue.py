"""Unsafe pattern found in the project's code (static analysis, e.g. Bandit).

Independent of dependency vulnerabilities: it does not change their risk.
"""

from __future__ import annotations

import enum
from dataclasses import dataclass


class IssueLevel(enum.Enum):
    HIGH = "High"
    MEDIUM = "Medium"
    LOW = "Low"
    UNDEFINED = "Undefined"

    @classmethod
    def parse(cls, text: str) -> IssueLevel:
        return cls.__members__.get(text.strip().upper(), cls.UNDEFINED)

    @property
    def rank(self) -> int:
        return list(IssueLevel).index(self)


@dataclass(frozen=True)
class CodeIssue:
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
        return f"{self.file}:{self.line}"

    def sort_key(self) -> tuple[int, int, str, int]:
        return (self.severity.rank, self.confidence.rank, self.file, self.line)
