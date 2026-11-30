# vulnerwise: project proposal

Status: draft, v0.1 in progress · Last updated: 2026-11-25 · Execution plan: [PLAN.md](PLAN.md)

## Summary

vulnerwise is a Claude Code plugin that answers one question for a software project: **which of my dependencies have known vulnerabilities, how risky are they, and what exactly should I change?** It answers with evidence. Every ID, CVSS score, fixed version and exploitation flag comes from a named source with its query date. When the tool cannot know something, it says so instead of guessing.

It covers Python, npm, Cargo and Go projects, and CycloneDX SBOMs (v0.2).

## Problem

Dependency vulnerability data is plentiful, but turning it into a trustworthy answer is still manual work:

- Scanners report raw matches. Someone still has to decide what is actually affected, what is uncertain, what is being exploited, and which upgrade fixes it.
- AI agents asked "do my dependencies have CVEs?" tend to answer from memory, or treat "no results" as "safe". A floating constraint like `requests>=2.0` is often reported as fine without anyone checking which versions it allows.
- Offline or partial runs often look the same as complete ones.

## What exists today

Surveyed on 2026-11-24.

| Tool | What it does well | Gap vulnerwise targets |
|---|---|---|
| [osv-scanner](https://github.com/google/osv-scanner) (Google) | 19+ lockfile types across 11+ ecosystems, offline database, guided remediation (npm, Maven), call analysis (Go) | A data tool, not an agent workflow; no KEV/EPSS-based prioritisation or evidence-graded narrative |
| [pip-audit](https://github.com/pypa/pip-audit) and skills that wrap it ([sca-pip-audit](https://skills.lc/NeverSight/learn-skills.dev/neversight-learn-skills-dev-data-skills-md-vchirrav-product-security-ai-skills-sca-pip-audit-skill-md), [dependency-audit](https://skills.lc/manastalukdar/claude-devstudio/manastalukdar-claude-devstudio-skills-dependency-audit-skill-md), others) | Accurate matches for resolved Python environments | Thin wrappers: no handling of floating versions, no exploitation data, no degraded-mode signalling |
| [security-audit-skill](https://github.com/sohampatwardhan/security-audit-skill) | Closest match: OSV + KEV, JSON/Markdown evidence, CI exit codes, npm/pip/Cargo/Go/SBOM | Network required, no cache or offline mode; floating versions not handled; reachability evidence must be supplied by hand; English only; plain skill, not a plugin |
| [Sonatype Guide](https://www.claudeai.directory/plugins/sonatype-guide), Endor Labs, JFrog, Aikido (official marketplace) | Commercial supply-chain intelligence | Require an account on the vendor platform |
| [Claude Security](https://claude.com/marketplace/plugins/claude-security) (Anthropic) | Deep scanning of first-party code | Its page does not claim third-party dependency CVE auditing |

## Positioning

vulnerwise does not compete on lockfile breadth; osv-scanner already wins there. It is the **judgement layer an agent needs on top of vulnerability data**:

1. **Evidence discipline.** There are three statuses: affected, not affected, indeterminate. A floating range is checked against the published affected ranges and is never called safe. A failed source marks the report as degraded and the conclusion is limited.
2. **Prioritisation beyond CVSS.** The tool uses CISA KEV (known exploitation) and, from v0.1, FIRST EPSS (exploitation probability). Probable usage (the package is imported in the code) is shown, but it never raises or lowers the risk level.
3. **Fixes you can run.** For each package, the report gives the minimum fixed version and the commands for the project's package manager.
4. **Zero account, zero install.** The CLI needs only the standard library and `packaging`, runs in an ephemeral `uv` environment, and keeps a local cache that supports offline runs.
5. **Agent-ready output.** The JSON report is stable, and the SKILL.md stops the agent from claiming anything the report does not support.

## Principles

These are non-negotiable, and tests enforce them.

- Never invent a CVE, version, fixed version, score or exploitation status.
- Absence of findings is not proof of safety. The report says "no confirmed vulnerability in the sources consulted", limited to the identified versions.
- A CVE missing from KEV is "not in the catalog", not "not exploited".
- Cite the source and query date of every data point, including cached ones (the original query date, not today's).
- Keep published CVSS separate from the tool's consolidated risk level, and show divergence between sources.
- "Probable usage" means the package is imported. It is never presented as proof of exploitability.

## Scope

v0.x covers:

- Manifests: requirements*.txt, pyproject.toml (PEP 621, Poetry, uv), poetry.lock, uv.lock, Pipfile.lock, setup.cfg, setup.py (static `ast`, never executed) and `pip freeze` output.
- Sources:
  - OSV.dev (primary; batch API, includes PyPA and GitHub advisories);
  - CISA KEV;
  - NVD (CVSS fallback);
  - pip-audit and Bandit, when installed;
  - EPSS, planned for v0.1.
- Reports: Markdown (English default, pt-BR available) and JSON.

Not goals:

- Applying upgrades automatically. The agent proposes commands and the user confirms them.
- Exploit verification or runtime testing.
- Replacing osv-scanner's lockfile coverage. From v0.3 it is reused as an optional adapter instead.
- Container images and OS packages.

## How it works

1. **Discover manifests** under the target path, skipping virtualenvs and build directories.
2. **Resolve dependencies per directory.** `pip freeze` takes precedence over the lock file, which takes precedence over declarations. The lock entry inherits "direct" and its group from the declaration.
3. **Query sources.** Pinned versions are queried by exact version; floating or unknown ones by name. The tool is cache-first, falls back to stale cache when there is no network, and marks the report as degraded when it does.
4. **Merge aliases.** CVE, GHSA and PYSEC IDs that point to the same vulnerability become one finding.
5. **Evaluate each pair:**
   - pinned version: affected or not affected;
   - floating range: indeterminate if it overlaps an affected range, not affected otherwise;
   - unknown version: indeterminate.
6. **Enrich:** NVD CVSS where missing, KEV, probable usage, and optionally Bandit.
7. **Report:** risk summary, table sorted by risk, then KEV, then CVSS; unresolved dependencies grouped with a suggested lower bound; fix commands; sources with dates; limitations.

CLI exit codes:

| Code | Meaning |
|---|---|
| 0 | Clean and complete |
| 1 | Affected dependency found |
| 2 | Usage error |
| 3 | Nothing confirmed, but the result is incomplete |

## Architecture

Hexagonal. The core is small and does no I/O.

```
plugins/vulnerwise/skills/vulnerwise/
  SKILL.md, reference/            agent instructions, loaded on demand
  scripts/vulnerwise/
    domain/        Package, Version, Vulnerability, Finding, RiskScore, CVSS 3.x, evaluation, aliases
    ports/         ManifestReader, VulnerabilitySource, ReportWriter (+ ExploitCatalog, SeverityProvider, UsageScanner, CodeAnalyzer)
    adapters/      manifests/, sources/ (OSV, KEV, NVD, pip-audit), reports/, infra/ (HTTP, cache, imports, Bandit)
    application/   AuditProject use case, manifest resolution
    cli.py         composition root
tests/             offline, recorded real API responses
examples/          vulnerable sample project for manual testing
```

The plugin directory is the only part copied on install, so tests, examples and development tooling live outside it.

## Decisions

| Date | Decision | Why |
|---|---|---|
| 2026-11-24 | Name **vulnerwise** | Says what it does and stresses judgement. Not tied to Python. Free on PyPI and GitHub when checked. |
| 2026-11-24 | MIT license | Simple and permissive. |
| 2026-11-24 | English by default, pt-BR available | Wider audience. The original pyvulner was Portuguese-only. |
| 2026-11-24 | Differentiate on judgement, not lockfile breadth | osv-scanner already covers breadth. Reuse it as an adapter in v0.3. |
| 2026-11-25 | New repository instead of evolving pyvulner | Clean public history; the layout, name and language all changed. |
| 2026-11-25 | Marketplace at repo root, plugin in `plugins/vulnerwise` | Only the plugin folder is copied on install (about 700 KB vs 101 MB when dev files sat inside it). |
| inherited | Python 3.11+, standard library + `packaging` only | `tomllib` is in the standard library from 3.11. No install step for users. |
| inherited | Floating versions are indeterminate, never safe | Core evidence principle. |
| inherited | Probable usage does not change the risk level | An import is weak evidence. Use it to order findings, not to rate them. |

## Roadmap

Each stage is small, reviewed and committed on its own.

### v0.1: Python, publish-ready

| Stage | Content | Done when |
|---|---|---|
| 1 ✅ | Import from pyvulner, rename, new layout, MIT | 172 tests pass, ruff and mypy are clean, the plugin validates, an isolated install works (commit `0e21a3d`) |
| 2 ✅ | English by default: SKILL.md (the agent replies in the user's language), reference/, CLI help, warnings; report `--lang en\|pt-BR` | No Portuguese in default output; pt-BR report still covered by tests (commits `0fe2073`..`bec1c21`) |
| 3 ✅ | README.md in English, README.pt-BR.md | Install, usage, exit codes and limitations documented in both languages |
| 4 ✅ | EPSS enrichment ([FIRST API](https://api.first.org/epss/), free, no key) | EPSS score and percentile per CVE, with date; cached; offline-safe; recorded-response tests |
| 5 ✅ | Repository hygiene: GitHub Actions CI (ruff, mypy, pytest), SECURITY.md, CHANGELOG, attribution for recorded OSV/GHSA test data | CI green on a push; licenses of test data verified |
| 6 ✅ | First public release | Repository published, v0.1.0 tagged, install from GitHub verified |

### v0.2: more ecosystems ✅

Detailed and done in [PLAN.md](PLAN.md) (stages 9 to 17); `go.sum` is not read (decision D3).

- A version-comparator port: PEP 440, SemVer (npm, Cargo), Go modules.
- Readers for package-lock.json, Cargo.lock, go.mod/go.sum and CycloneDX SBOM.
- Fix commands for npm, cargo and go.

### v0.3: breadth and usage ✅

Detailed and done in [PLAN.md](PLAN.md) (stages 18 to 23, decisions E1 to E8).

- An optional osv-scanner reader, used only when the user has installed osv-scanner 2, never installed by vulnerwise: yarn, pnpm, bun, pdm and pylock lock files are audited; Ruby, PHP, Maven/Gradle, .NET and other ecosystems' packages are named as not analysed, since vulnerwise has no version rules for them.
- Import heuristics for JavaScript/TypeScript and Go, marked as heuristics.
- yarn, pnpm, bun and pdm upgrade commands.

## Open questions

- The EPSS batch size and rate limits need confirming against FIRST's documentation (stage 4).
- How EPSS should affect ordering. Proposal: KEV first, then EPSS percentile, then CVSS, with no change to the risk level.
- Whether to publish the CLI on PyPI (`pipx run vulnerwise`), or keep it plugin-only for v0.1.
- Should the report suggest a single target version that clears every advisory, which needs a full advisory scan per candidate, instead of the current maximum of the minimum fixes?

## Origin

vulnerwise started as **pyvulner**, a Portuguese-only Python audit skill built step by step in November 2026. That project stays as a private reference. This repository was created from it in a single import commit.
