"""Cálculo da nota base CVSS 3.x a partir do vetor (especificação FIRST CVSS v3.1).

CVSS 4.0 não é calculado aqui: a fórmula depende de tabelas extensas. Para 4.0 a nota
só é usada quando uma fonte (ex.: NVD) a publica.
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
    CRITICAL = "Crítica"
    HIGH = "Alta"
    MEDIUM = "Média"
    LOW = "Baixa"
    NONE = "Nenhuma"


def severity_from_score(score: float) -> Severity:
    """Faixas qualitativas oficiais do CVSS v3/v4."""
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
    """Retorna '3.0', '3.1', '4.0' etc. a partir do prefixo 'CVSS:x.y/'."""
    head = vector.split("/", 1)[0]
    if head.startswith("CVSS:"):
        return head[5:] or None
    return None


def _roundup_31(value: float) -> float:
    int_input = round(value * 100_000)
    if int_input % 10_000 == 0:
        return int_input / 100_000
    return (math.floor(int_input / 10_000) + 1) / 10.0


def _roundup_30(value: float) -> float:
    return math.ceil(value * 10) / 10


def _parse_metrics(vector: str) -> dict[str, str] | None:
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
    """Nota base de um vetor CVSS 3.0/3.1. Retorna None se o vetor for inválido."""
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
