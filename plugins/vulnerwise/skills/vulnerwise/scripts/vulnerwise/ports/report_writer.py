"""Output port: rendering an audit report."""

from __future__ import annotations

from typing import Protocol

from vulnerwise.domain.report import AuditReport


class ReportWriter(Protocol):
    """Renders an `AuditReport` as text (Markdown or JSON).

    Writers must keep the evidence principles: cite each source with its original
    query date, show a degraded notice, and never turn missing evidence into a claim
    of safety.

    Attributes:
        format: Short format name, e.g. ``"md"`` or ``"json"``.
    """

    format: str

    def render(self, report: AuditReport) -> str:
        """Render the whole report.

        Args:
            report: The audit result.

        Returns:
            The report text, ending with a newline.
        """
        ...
