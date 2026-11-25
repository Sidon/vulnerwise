# vulnerwise

> Work in progress (v0.1). Full documentation is coming in the next steps.

A Claude Code plugin that audits known vulnerabilities in project dependencies and reports them with evidence: every ID, CVSS score, fixed version and KEV status comes from a cited source with its query date, floating versions are reported as indeterminate instead of safe, and offline runs say so.

Currently supports Python projects. License: MIT.

See [docs/PROPOSAL.md](docs/PROPOSAL.md) for the goals, design decisions and roadmap.
