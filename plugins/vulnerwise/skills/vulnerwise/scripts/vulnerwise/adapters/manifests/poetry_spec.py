"""Convert Poetry version constraints into PEP 440 specifiers.

Poetry adds operators that PEP 440 lacks: caret (``^1.2``), tilde (``~1.2``) and a
bare version meaning exact equality. They are rewritten as PEP 440 ranges so the
same evaluation applies. Alternatives (``||``) have no PEP 440 equivalent and are
left unconverted, which makes the version unknown rather than guessed.

Reference: https://python-poetry.org/docs/dependency-specification/
"""

from __future__ import annotations

import re

_VERSION = re.compile(r"^\d+(\.\d+)*([a-zA-Z0-9.+-]*)$")


def _release(text: str) -> list[int] | None:
    """Leading numeric release of a version, e.g. ``"1.2.3b1"`` -> ``[1, 2, 3]``."""
    m = re.match(r"^(\d+(?:\.\d+)*)", text)
    return [int(x) for x in m.group(1).split(".")] if m else None


def _caret(text: str) -> str | None:
    """``^x.y.z``: allow changes that do not modify the left-most non-zero component."""
    rel = _release(text)
    if rel is None:
        return None
    padded = rel + [0] * (3 - len(rel)) if len(rel) < 3 else rel
    # Increment the first non-zero component among those given.
    idx = next((i for i, x in enumerate(rel) if x != 0), len(rel) - 1)
    upper = padded[: idx + 1]
    upper[idx] += 1
    upper += [0] * (len(padded) - len(upper))
    return f">={text},<{'.'.join(map(str, upper))}"


def _tilde(text: str) -> str | None:
    """``~x.y.z``: allow patch-level changes (minor-level for ``~x``)."""
    rel = _release(text)
    if rel is None:
        return None
    idx = 0 if len(rel) == 1 else 1
    upper = rel[: idx + 1]
    upper[idx] += 1
    return f">={text},<{'.'.join(map(str, upper))}"


def _one(clause: str) -> str | None:
    """Convert one clause; ``""`` means "any version", None means not convertible."""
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
        return f"=={clause}"  # a bare Poetry version means exact equality
    return None


def poetry_to_pep440(constraint: str) -> str | None:
    """Convert a Poetry constraint into a PEP 440 specifier.

    Args:
        constraint: Poetry constraint, e.g. ``"^1.2"``, ``">=1.0 <2.0"``, ``"1.4.2"``.

    Returns:
        The PEP 440 specifier (``""`` for any version), or None when the constraint
        cannot be expressed, such as alternatives with ``||``.

    Example:
        >>> poetry_to_pep440("^1.2.3")
        '>=1.2.3,<2.0.0'
        >>> poetry_to_pep440("^0.2.3")
        '>=0.2.3,<0.3.0'
        >>> poetry_to_pep440("~1.2")
        '>=1.2,<1.3'
        >>> poetry_to_pep440("1.4.2")
        '==1.4.2'
        >>> poetry_to_pep440("^1.0 || ^2.0") is None
        True
    """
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
