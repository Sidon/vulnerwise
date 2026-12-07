# vulnerwise

Evidence-based audit of known vulnerabilities in project dependencies, as a skill for Claude Code and other agents.

Ask "do my dependencies have known vulnerabilities?" in a Python, npm, Rust or Go project, or about a CycloneDX SBOM. The skill runs a local, deterministic CLI and answers from its report: affected versions, fixed versions, CVSS with its source, CISA KEV listing, FIRST EPSS, probable usage in the code, and upgrade commands for the package manager the project uses. Nothing is installed and project code is never run; commands are applied only after you confirm.

## Install

```
/plugin install vulnerwise --marketplace Sidon/vulnerwise
```

On older Claude Code versions: `/plugin marketplace add Sidon/vulnerwise`, then `/plugin install vulnerwise@vulnerwise`.

In GitHub Copilot CLI, from the [Awesome Copilot](https://github.com/github/awesome-copilot) marketplace: `copilot plugin install vulnerwise@awesome-copilot`.

## How it answers

The report never overstates: a floating version is "indeterminate", a CVE missing from KEV is "not in the catalog", a failed source marks the report "degraded", and every claim carries its source and query date.

## What it needs and what it sends

- [uv](https://docs.astral.sh/uv/), or Python 3.11+ with `packaging`. No account or API key (`NVD_API_KEY` is optional).
- Network access to public vulnerability databases. Package names, versions and CVE IDs are sent to OSV.dev, NVD and FIRST EPSS; the CISA KEV catalog is downloaded whole. No source code, file contents or personal data leave the machine, and there is no telemetry. Responses are cached locally; `--offline` uses the cache only. See [reference/sources.md](skills/vulnerwise/reference/sources.md).
- Optional tools, used only if you already installed them, never installed by vulnerwise: osv-scanner 2 (more lock files: yarn, pnpm, bun, pdm), pip-audit, Bandit.

## More

Documentation, examples and the CLI options: https://github.com/Sidon/vulnerwise. License: MIT.
