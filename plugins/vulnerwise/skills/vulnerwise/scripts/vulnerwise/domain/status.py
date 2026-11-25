"""Enumerações de estado de um achado."""

from __future__ import annotations

import enum


class Status(enum.Enum):
    AFFECTED = "afetado"
    NOT_AFFECTED = "não afetado"
    INDETERMINATE = "indeterminado"


class KevStatus(enum.Enum):
    LISTED = "na KEV"
    # Fora da KEV não significa "não explorada": apenas não consta no catálogo.
    NOT_LISTED = "não consta na KEV"
    UNKNOWN = "KEV não consultada"


class Usage(enum.Enum):
    PROBABLE = "uso provável"
    NOT_FOUND = "import não encontrado"
    UNKNOWN = "não verificado"
