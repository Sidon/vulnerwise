# Changelog

All notable changes are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added

- JSON report: `packages[].ecosystem` (the OSV ecosystem name, `PyPI` for now). Packages, queries and advisories carry their ecosystem, so same-named packages of two ecosystems are never mixed.
- Native install in GitHub Copilot CLI (`copilot plugin marketplace add Sidon/vulnerwise`) and Google Antigravity (`agy plugin install`), through an [Agent Plugins](https://agent-plugins.org) 1.0 manifest at `plugins/vulnerwise/plugin.json`.

## [0.1.0] - 2026-11-28

First release. Python projects only.

### Added

- `vulnerwise audit` CLI and the `vulnerwise` skill. `SKILL.md` follows the open Agent Skills format, so agents other than Claude Code can load it. Tested with OpenAI Codex CLI and GitHub Copilot CLI; install with `npx skills add Sidon/vulnerwise` or by copying the skill folder.
- Manifests: `requirements*.txt` (with `-r` includes), `pyproject.toml` (PEP 621, PEP 735 groups, Poetry, uv), `poetry.lock`, `uv.lock`, `Pipfile.lock`, `setup.cfg`, `setup.py` (read statically) and `pip freeze` output.
- Sources: OSV.dev and CISA KEV (required), NVD for missing CVSS scores, FIRST EPSS for predicted exploitation, and pip-audit when installed (optional).
- Three finding statuses (affected, not affected, indeterminate). Floating or unknown versions are never reported as safe.
- Risk level from published CVSS, raised to Critical by a CISA KEV listing. Findings are ordered by risk, then KEV, then EPSS percentile, then CVSS.
- Degraded mode when a required source fails, with exit code 3 for "not proven clean".
- Local cache with a stale-cache fallback and `--offline`. Cached data keeps its original query date.
- Probable usage (import scan) and optional Bandit analysis, neither of which changes the risk level.
- Remediation table with commands for pip, poetry and uv.
- Markdown reports in English (default) and Portuguese (`--lang pt-BR`), and a JSON report.
- The NVD attribution notice required by its terms of use, printed whenever NVD was consulted.

[Unreleased]: https://github.com/Sidon/vulnerwise/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/Sidon/vulnerwise/releases/tag/v0.1.0
