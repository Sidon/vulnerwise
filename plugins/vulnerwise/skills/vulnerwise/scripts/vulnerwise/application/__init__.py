"""Application layer: the audit use case, which orchestrates ports and domain rules.

It depends only on the domain and on port protocols, never on concrete adapters;
`vulnerwise.cli` injects those.
"""

from vulnerwise.application.audit_project import AuditProject
from vulnerwise.application.resolve import resolve

__all__ = ["AuditProject", "resolve"]
