"""Padrão inseguro encontrado no código do projeto (análise estática, ex.: Bandit).

Independente das vulnerabilidades de dependências: não altera o risco delas.
"""

from __future__ import annotations

import enum
from dataclasses import dataclass


class IssueLevel(enum.Enum):
    HIGH = "Alta"
    MEDIUM = "Média"
    LOW = "Baixa"
    UNDEFINED = "Indefinida"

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
