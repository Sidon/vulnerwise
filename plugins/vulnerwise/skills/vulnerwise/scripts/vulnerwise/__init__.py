"""vulnerwise: audit known vulnerabilities in a Python project's dependencies.

The package is the engine behind the vulnerwise Claude Code skill. It reads the
project's manifests, queries OSV.dev, CISA KEV, NVD and FIRST EPSS, evaluates each
dependency, and writes a report in which every claim carries its source and query
date. Run it as ``python -m vulnerwise audit <path>``; see `vulnerwise.cli`.

Layout (hexagonal): `domain` holds the pure rules, `ports` the contracts, `adapters`
the I/O, `application` the use case, and `cli` wires them together.
"""

__version__ = "0.2.0"
