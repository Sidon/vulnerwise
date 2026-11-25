"""Porta de saída: renderização do relatório."""

from __future__ import annotations

from typing import Protocol

from vulnerwise.domain.report import AuditReport


class ReportWriter(Protocol):
    format: str

    def render(self, report: AuditReport) -> str: ...
