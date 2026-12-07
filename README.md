# vulnerwise

[Português (Brasil)](README.pt-BR.md)

A Claude Code plugin that answers one question about a Python, npm, Rust or Go project, or a CycloneDX SBOM: **which dependencies have known vulnerabilities, how risky are they, and what exactly should I change?**

It answers with evidence. Every ID, CVSS score, fixed version, exploitation flag and EPSS score comes from a named source with its query date. When it cannot know something, the report says so:

- a floating constraint such as `requests>=2.0` is **indeterminate** if the range allows an affected version, never "safe";
- a CVE missing from CISA KEV is "not in the catalog", not "not exploited";
- if a required source fails, the report is marked **degraded** and its conclusion is limited.

vulnerwise does not try to cover every lockfile format; [osv-scanner](https://github.com/google/osv-scanner) already does that, and vulnerwise uses it, when you have installed it, to read the lock files it has no reader for. It is the layer that turns vulnerability data into an answer an agent can give without overstating it. See [docs/PROPOSAL.md](docs/PROPOSAL.md) for the goals and design.

Status: v0.3.1 released: Python, npm, Cargo and Go projects, CycloneDX SBOMs, and yarn, pnpm, bun and pdm lock files through an optional, user-installed osv-scanner; heuristic import checks for JavaScript, TypeScript and Go. See the [roadmap](docs/PROPOSAL.md#roadmap).

## Install

Requirements: [Claude Code](https://claude.com/claude-code) (or another agent, see [Other agents](#other-agents)) and [uv](https://docs.astral.sh/uv/) (or Python 3.11+ with `packaging`). No account or API key is needed.

In Claude Code:

```
/plugin marketplace add Sidon/vulnerwise
/plugin install vulnerwise@vulnerwise
```

From a shell:

```bash
claude plugin marketplace add Sidon/vulnerwise
claude plugin install vulnerwise@vulnerwise
```

To install from a local clone, give the marketplace an absolute path: `claude plugin marketplace add /path/to/vulnerwise`.

## Use it from Claude Code

Ask in your own words, in any language. For example:

- "Do my dependencies have known vulnerabilities?"
- "Audit `services/api/requirements.txt` and tell me what to upgrade."
- "Here is my `pip freeze` output. Is anything affected?"
- "Audit this project offline."
- "Also look for unsafe code patterns with Bandit."

Claude runs the CLI, reads the full report, and replies with the risk summary, the most severe findings, the indeterminate dependencies, the upgrade commands for your package manager, and the sources with their dates. It proposes upgrades but only applies them if you confirm.

## Other agents

The plugin also installs natively in GitHub Copilot CLI. It is listed in the [Awesome Copilot](https://github.com/github/awesome-copilot) marketplace:

```bash
copilot plugin install vulnerwise@awesome-copilot
```

If Copilot CLI does not know that marketplace yet, add it first with `copilot plugin marketplace add github/awesome-copilot`. Awesome Copilot pins each listed version, so a new vulnerwise release reaches it a little later. To get the latest release at once, use this repository as the marketplace, the same one Claude Code uses:

```bash
copilot plugin marketplace add Sidon/vulnerwise
copilot plugin install vulnerwise@vulnerwise
```

In Google Antigravity:

```bash
agy plugin install https://github.com/Sidon/vulnerwise/tree/main/plugins/vulnerwise
```

`plugins/vulnerwise/plugin.json` follows the open [Agent Plugins](https://agent-plugins.org) format, and the skill follows [Agent Skills](https://agentskills.io), so any agent that reads `SKILL.md` can use it. For Codex, Cursor and others, install the skill with [`skills`](https://github.com/vercel-labs/skills):

```bash
npx skills add Sidon/vulnerwise                            # this project, for the agents it detects
npx skills add Sidon/vulnerwise -g                         # your user, for every project
npx skills add Sidon/vulnerwise -a codex github-copilot    # chosen agents only
```

Or copy the folder `plugins/vulnerwise/skills/vulnerwise` by hand, keeping its `scripts/` and `reference/` subfolders, to `.agents/skills/vulnerwise` in a project or to `~/.agents/skills/vulnerwise` for every project.

Then ask as you would in Claude Code. The agent needs permission to run shell commands and network access to the sources (or use `--offline` with a warm cache).

| Agent | Install | State |
|---|---|---|
| GitHub Copilot CLI | plugin (marketplace) or `npx skills` | Tested 2026-11-28: installs, loads the skill, runs the CLI, answers from the report |
| OpenAI Codex CLI | `npx skills` or copy | Tested 2026-11-26: same |
| Google Antigravity | plugin | Tested 2026-11-28: same (interactive mode; `agy -p` cannot ask for the command permission) |
| Cursor | `npx skills` or copy | Not tested yet (reads `.agents/skills`) |

## Use the CLI directly

The CLI needs only the standard library and `packaging`. From a clone of this repository:

```bash
PYTHONPATH=plugins/vulnerwise/skills/vulnerwise/scripts uv run --no-project --python ">=3.11" \
  --with "packaging>=23" python -m vulnerwise audit path/to/project
```

| Option | Effect |
|---|---|
| `path` | Project directory or a single manifest (default: `.`) |
| `--format md\|json` | Markdown (default) or JSON |
| `--lang en\|pt-BR` | Language of the Markdown report (default: `en`) |
| `-o FILE` | Write the report to a file instead of stdout |
| `--freeze-file FILE` | Audit `pip freeze` output; `-` reads stdin |
| `--offline` | Never touch the network; use the cache only |
| `--no-nvd` | Do not query NVD for missing CVSS scores |
| `--no-epss` | Do not query FIRST EPSS |
| `--no-pip-audit` | Do not run pip-audit even if it is installed (it only checks PyPI packages) |
| `--no-usage` | Do not scan the code for imports (Python; JavaScript, TypeScript and Go, heuristic) |
| `--no-osv-scanner` | Do not run osv-scanner even if it is installed |
| `--bandit` | Run Bandit on the Python code, if it is installed |
| `--cache-dir DIR` | Cache directory (default: `~/.cache/vulnerwise`) |

### Exit codes

| Code | Meaning |
|---|---|
| 0 | No confirmed vulnerability, and the analysis is complete |
| 1 | At least one affected dependency |
| 2 | Usage error: path not found, or no manifest |
| 3 | Nothing confirmed, but the result is incomplete (indeterminate versions, a degraded source, or lock files and dependencies not analysed) |

Code 3 is deliberate: in CI, treat it as "not proven clean", not as success.

## Example

Excerpt from a real run on [examples/vulnerable-project](examples/vulnerable-project) on 2026-11-25 (exit code 1). The numbers change as the sources are updated.

```markdown
| Field | Result |
|---|---|
| Overall risk | **Critical** |
| Dependencies analyzed | 19 (9 direct; 10 transitive; 18 pinned, 1 floating, 0 unknown) |
| Confirmed vulnerabilities | 166 in 10 packages |
| Indeterminate | 0 in pinned versions; 1 dependency with no determined version |
| Known active exploitation | **Yes**: 1 in CISA KEV |
| Probable code usage | flask, jinja2, pillow, pyyaml, requests |
```

```markdown
| # | Risk | Package | Version | IDs | CVSS | KEV | EPSS | Fixed in | Status | Usage | Evidence |
|---|---|---|---|---|---|---|---|---|---|---|
| 1 | Critical | pillow | 8.0.0 | CVE-2023-4863 (… GHSA-j7hp-h8jx-5ppr …) | 8.8 (v3.1, OSV.dev (GHSA)) | **Yes** | 0.528 (p99) | 10.0.1 | affected | probable (app.py:13) | requirements.txt:7 |
| 2 | Critical | django | 3.2.5 | CVE-2022-34265 (… GHSA-p64x-8rxx-wf6q …) | 9.8 (v3.1, OSV.dev (GHSA)) | not listed | 0.213 (p98) | 3.2.14 | affected | import not found | requirements.txt:8 |
```

Within a risk level, KEV comes first, then the EPSS percentile, then CVSS: the django row ranks above other 9.8 findings because its predicted probability of exploitation is higher. EPSS never changes the level itself.

The full report continues with every finding and its details, the dependencies whose version could not be determined (here `pytest>=6`, with a suggested lower bound), a remediation table with pip, poetry and uv commands, the sources consulted with their dates, and the limitations.

## What it reads

- `requirements*.txt`, including `-r` includes (`-c` constraints files are reported, not audited)
- `pyproject.toml`: PEP 621, PEP 735 dependency groups, Poetry and uv
- `poetry.lock`, `uv.lock`, `Pipfile.lock`
- `setup.cfg`, and `setup.py` read statically with `ast` (never executed)
- `pip freeze` output
- npm: `package-lock.json` and `npm-shrinkwrap.json` (lockfile v1, v2 and v3, nested copies included), and `package.json`
- Cargo: `Cargo.lock` and `Cargo.toml` (dev, build and target tables, renamed and workspace dependencies; workspace members are covered by the root lock)
- Go: `go.mod` (`require`, `// indirect`, `replace` and `exclude`; `go.sum` is not a version source)
- CycloneDX JSON SBOMs (1.4 to 1.6), passed as the path: `bom.json`, `*.bom.json`, `*sbom.json` or `*.cdx.json`. Each component's ecosystem comes from its purl (`pkg:pypi`, `pkg:npm`, `pkg:cargo`, `pkg:golang`); other components are named as not analysed. An SBOM gets target versions but no commands, since it does not say which package manager built it, and no import scan
- With [osv-scanner](https://github.com/google/osv-scanner) 2 installed (optional, see below): `yarn.lock`, `pnpm-lock.yaml`, `bun.lock`, `pdm.lock` and `pylock.toml`, plus the lock files of Ruby, PHP, Gradle, .NET, Dart, Elixir, R, Conan and Haskell, whose packages are named as not analysed

### osv-scanner (optional)

vulnerwise never installs osv-scanner. If you want the lock files above read, install it yourself from its [official instructions](https://google.github.io/osv-scanner/installation/) (for example `go install github.com/google/osv-scanner/v2/cmd/osv-scanner@latest`, or `brew install osv-scanner`). vulnerwise looks for it on `PATH`, then in `$GOBIN`, `$GOPATH/bin`, `~/go/bin` and the Homebrew directories, and uses only version 2.

Only its package list is used: advisories are still queried and evaluated by vulnerwise, so the report reads the same as for any other lock file. osv-scanner queries osv.dev itself, so it is not run with `--offline`; `--no-osv-scanner` turns it off. Without it, a `yarn.lock` is named in the summary as not analysed (`yarn.lock (needs osv-scanner)`) and the audit exits with 3. The report's sources table shows the version and path used. `examples/vulnerable-yarn` is a project to try it on.

Within each directory and ecosystem, `pip freeze` takes precedence over a lock file, which takes precedence over declarations; a `package-lock.json` never overrides the Python manifests next to it. Virtualenvs, `node_modules`, build directories and cache-tagged directories such as Cargo's `target/` are skipped. Probable usage is checked for Python packages, and for npm packages and Go modules with a heuristic scan of JavaScript, TypeScript and Go imports that the report labels as such; Rust findings show "not checked". `examples/vulnerable-node`, `examples/vulnerable-rust` and `examples/vulnerable-go` are projects to try it on, and `examples/vulnerable-sbom/bom.cdx.json` is an SBOM.

## Sources, cache and offline mode

| Source | Used for | Required |
|---|---|---|
| [OSV.dev](https://osv.dev) | Advisories (includes PyPA and GitHub advisories) | yes |
| [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | Known active exploitation | yes |
| [FIRST EPSS](https://www.first.org/epss/) | Predicted probability of exploitation in the next 30 days; orders findings, never changes the risk level | no |
| [NVD](https://nvd.nist.gov) | CVSS when OSV has no usable score | no |
| pip-audit, Bandit | Extra checks, only if installed | no |
| [osv-scanner](https://github.com/google/osv-scanner) | Reads yarn, pnpm, bun, pdm and other lock files, only if installed | no |

This product uses the NVD API but is not endorsed or certified by the NVD. Reports print this notice whenever NVD was consulted.

Responses are cached (OSV queries 6 h, OSV records 7 days, KEV, EPSS and NVD 24 h). When the network fails, a stale cache entry is used and the report is marked degraded. Cached data keeps its original query date.

`--offline` uses the cache only. Run the same audit once with network access to prepare it; with no cache, an offline run is degraded and exits with code 3.

EPSS scores are by [FIRST](https://www.first.org/epss/).

NVD allows 5 requests per 30 s without a key, so the CLI looks up at most 10 CVEs per run. Set `NVD_API_KEY` ([request one](https://nvd.nist.gov/developers/request-an-api-key)) to raise that to 100.

## Limitations

- PyPI, npm, crates.io and Go only. System packages, container images, other ecosystems and other indexes are not evaluated; other ecosystems' packages found by osv-scanner are named as not analysed.
- Without a lock file or `pip freeze`, transitive dependencies are unknown.
- Environment markers are not evaluated: a dependency is audited even if it does not apply to your platform.
- EPSS predicts exploitation of a CVE in general, not in your project. A low score is not evidence that the flaw is not exploited.
- "Probable usage" means the package is imported. It is not evidence that the vulnerable code is reachable, and it never changes the risk level.
- The suggested fixed version is not checked against advisories that do not affect your current version. Re-run the audit after upgrading.
- Evaluation reasons and warnings are in English in every report language.

The full list is in [reference/limitations.md](plugins/vulnerwise/skills/vulnerwise/reference/limitations.md). The report fields are described in [reference/report.md](plugins/vulnerwise/skills/vulnerwise/reference/report.md).

## Development

```bash
uv run pytest                                        # offline; uses recorded API responses
uv run ruff check . && uv run ruff format --check .
uv run mypy                                          # strict
claude plugin validate .
```

Only `plugins/vulnerwise/` is installed; tests, examples and tooling stay outside it. The recorded source responses used by the tests are third-party data; their origin and licences are listed in [tests/fixtures/README.md](tests/fixtures/README.md). [CLAUDE.md](CLAUDE.md) has the layout and behaviour rules, and [docs/PLAN.md](docs/PLAN.md) the current plan.

## Security

To report a vulnerability in vulnerwise itself, see [SECURITY.md](SECURITY.md). Changes are listed in [CHANGELOG.md](CHANGELOG.md).

## License

[MIT](LICENSE). The recorded test data keeps its own licences; see [tests/fixtures/README.md](tests/fixtures/README.md).
