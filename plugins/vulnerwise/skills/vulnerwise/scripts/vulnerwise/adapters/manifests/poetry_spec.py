"""Conversão de restrições de versão do Poetry para especificadores PEP 440.

Referência: https://python-poetry.org/docs/dependency-specification/
"""

from __future__ import annotations

import re

_VERSION = re.compile(r"^\d+(\.\d+)*([a-zA-Z0-9.+-]*)$")


def _release(text: str) -> list[int] | None:
    m = re.match(r"^(\d+(?:\.\d+)*)", text)
    return [int(x) for x in m.group(1).split(".")] if m else None


def _caret(text: str) -> str | None:
    rel = _release(text)
    if rel is None:
        return None
    padded = rel + [0] * (3 - len(rel)) if len(rel) < 3 else rel
    # Incrementa o primeiro componente não nulo entre os especificados.
    idx = next((i for i, x in enumerate(rel) if x != 0), len(rel) - 1)
    upper = padded[: idx + 1]
    upper[idx] += 1
    upper += [0] * (len(padded) - len(upper))
    return f">={text},<{'.'.join(map(str, upper))}"


def _tilde(text: str) -> str | None:
    rel = _release(text)
    if rel is None:
        return None
    idx = 0 if len(rel) == 1 else 1
    upper = rel[: idx + 1]
    upper[idx] += 1
    return f">={text},<{'.'.join(map(str, upper))}"


def _one(clause: str) -> str | None:
    clause = clause.strip()
    if clause in ("", "*"):
        return ""
    if clause.startswith("^"):
        return _caret(clause[1:].strip())
    if clause.startswith("~") and not clause.startswith("~="):
        return _tilde(clause[1:].strip())
    if re.match(r"^(==|!=|<=|>=|<|>|~=|===)", clause):
        return re.sub(r"\s+", "", clause)
    if clause.endswith(".*"):
        return f"=={clause}"
    if _VERSION.match(clause):
        return f"=={clause}"  # versão nua no Poetry é igualdade exata
    return None


def poetry_to_pep440(constraint: str) -> str | None:
    """Retorna o especificador PEP 440 ou None se não for representável (ex.: '||')."""
    if "||" in constraint or "|" in constraint:
        return None
    clauses = [c for c in re.split(r"\s*,\s*|\s+(?=[<>=!~^])", constraint.strip()) if c]
    out: list[str] = []
    for c in clauses or ["*"]:
        converted = _one(c)
        if converted is None:
            return None
        if converted:
            out.append(converted)
    return ",".join(out)
