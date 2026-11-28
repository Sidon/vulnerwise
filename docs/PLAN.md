# vulnerwise: execution plan

Status: active · Last updated: 2026-11-26 · Source: [PROPOSAL.md](PROPOSAL.md)

This file turns the roadmap in PROPOSAL.md into concrete, ordered work. PROPOSAL.md says *what* and *why*; this file says *how*, *in which order* and *how we know it is done*. When a stage finishes, tick it here and in PROPOSAL.md's roadmap table.

Working rules (from CLAUDE.md and how the project has run so far):

- One stage at a time. Each stage is shown, approved, then committed on its own.
- Every stage ends with the same gate: `uv run pytest`, `uv run ruff check . && uv run ruff format --check .`, `uv run mypy`, `claude plugin validate .`, all green.
- Tests stay offline. A new source gets a fake transport and a real response recorded in `tests/fixtures/`.
- The evidence principles are never relaxed to make a stage easier.

## Where we are

| Item | State |
|---|---|
| Stage 1 (import, rename, layout, MIT) | Done, commit `0e21a3d` |
| Proposal and CLAUDE.md | Done, commit `af6d438` |
| Stage 2 (English default) | Done, commits `0fe2073` (2a), `06aafcd` (2b), `9f9d21b` (2c), `bec1c21` (2d) |
| Execution plan | Commit `44900f8` |
| Stage 3 (README) | Done; see stage 3 below for the commits |
| Stage 4 (EPSS) | Done; see stage 4 below |
| Stage 5 (hygiene) | Done, commit `85be9a4`; first CI run green on 3.11 and 3.13 |
| Stage 7 (docstrings) | Done: every public definition documented, 11 doctests |
| Stage 8a (agent-neutral SKILL.md) | Done |
| Stage 8b (universal install) | Done: tested in Codex CLI and Copilot CLI |
| Stage 6 (release) | Done 2026-11-28: public repo, v0.1.0 released |
| Stage 8c (native packages) | Done 2026-11-28: Copilot and Antigravity |
| Tests | 215 pass (including 11 doctests) |
| Remote / push | Private repo github.com/Sidon/vulnerwise created and pushed on 2026-11-25 at the user's request. Public since 2026-11-28 (stage 6) |

Stages are numbered in the order they were added, not run. Stages 7 and 8 were added on 2026-11-26 and run before stage 6. Order from here:

1. ~~Stage 8b~~ ✅ universal install for other agents.
2. ~~Stage 6~~ ✅ first public release, v0.1.0 on 2026-11-28.
3. ~~Stage 8c~~ ✅ native packages: Copilot and Antigravity via Agent Plugins 1.0.
4. ~~Pending~~ ✅ SonarLint complexity refactor.
5. **v0.2** (next): more ecosystems (npm, Cargo, Go, SBOM), then **v0.3**.

## v0.1: Python, publish-ready

### Stage 2: English by default ✅

Done on 2026-11-25. Outcome beyond the original plan: the domain enum labels (risk level, status, KEV, usage, source state, pin kind) were Portuguese too and reached the English report and the JSON `label` fields; they are now English and the pt-BR writer translates them. The guard test is `tests/test_language.py`.


Split into four small commits so each diff stays reviewable.

**2a. Commit what is done.** CLI, `--lang`, English writer, SKILL.md, tests. Optional cleanup in the same commit: `markdown_pt.py` keeps a `MarkdownReportWriter` alias that only `tests/test_reports.py` and `tests/test_code_analysis.py` use; switch them to `MarkdownPortugueseReportWriter` and drop the alias.

**2b. Runtime messages in English.** Translate every string listed above under "still in Portuguese" (warnings, evaluation reasons, NetworkError texts, source details, remediation comments). Update the tests that assert on them.

- Decision needed: what the pt-BR report does with these dynamic messages. Recommendation: they stay in English in both languages. The pt-BR writer translates its fixed labels only, and `reference/` documents this. Making them translatable would require message codes in the domain, which is a refactor out of proportion for v0.1. Revisit if pt-BR users complain.
- Add a guard test: run the full audit on the recorded fixtures with the default language and assert that the Markdown and JSON outputs contain no Portuguese markers (for example `ção`, `ões`, `não`, `versão`). This is the "done when" of PROPOSAL.md made executable.

**2c. reference/ in English.** Rename to `reference/report.md`, `reference/sources.md`, `reference/limitations.md`, translate, and update the links in SKILL.md. No pt-BR copy of `reference/`: it is read by the agent, which then answers in the user's language.

**2d. Docstrings and comments in English.** Mechanical pass over `scripts/vulnerwise/` and `tests/`. No behaviour change, so the diff should only touch comments and docstrings. Can be merged into 2b if the diff stays small.

Done when: the guard test passes, `--lang pt-BR` tests still pass, `grep` for Portuguese markers in `plugins/` finds only `markdown_pt.py`.

### Stage 3: README ✅

Done on 2026-11-25. Every CLI command and exit code in the READMEs was run (online, cached, offline, stdin freeze, missing path, floating-only project), and the local-clone install was verified in an isolated config. The GitHub install (`Sidon/vulnerwise`) can only be verified after stage 6.

The real run on the example project exposed two report problems, fixed in their own commit before the README: duplicate specs in the fix commands, and gaps in the English writer (long Fixes column, missing blank line, plurals).

Known issue left for later: fix commands mix subprojects. A package that is direct in one directory and transitive in another gets a single `uv add`/`poetry add`, and the commands do not say which directory to run them in. Per-directory commands belong with the v0.2 remediation work.


- `README.md` (English) and `README.pt-BR.md`, each linking to the other.
- Sections: what it is and what it is not (one paragraph, positioning from PROPOSAL.md); install (`claude plugin marketplace add` + `install`); usage from Claude Code (example prompts) and from the CLI; sample output excerpt from `examples/vulnerable-project`; exit codes table; offline mode and cache; `NVD_API_KEY`; supported manifests; limitations; license.
- The sample output must come from a real run, not be written by hand.

Done when: both files cover install, usage, exit codes and limitations, and every command in them has been run once.

### Stage 4: EPSS enrichment ✅

Done. What the FIRST docs and a real request confirmed (2026-11-25): endpoint `https://api.first.org/data/v1/epss`, CVEs comma-separated in `cve` (at most 2000 characters), default `limit` 100, 1000 requests/minute without a key, `epss` and `percentile` sent as strings, CVEs without a score omitted. The adapter sends at most 100 CVEs per request with `limit` set, and caches each CVE for 24 h, including "no score". A finding shows the highest-percentile EPSS among its CVEs; "no CVE" when it has none. The FIRST terms of use still need checking for the fixture attribution (stage 5).


Design, following the existing hexagonal layout:

- Domain: an `EpssScore` value (score, percentile, date of the model) attached to a finding per CVE. No effect on the risk level.
- Port: reuse the enrichment shape of `ExploitCatalog`, or add an `ExploitPrediction` port if the signatures differ. Decide when reading `ports/`.
- Adapter: `adapters/sources/epss.py`, using the shared HTTP transport and cache. Cache-first, stale cache when offline, original query date preserved.
- EPSS is an **optional** source: if it fails, the report notes it in sources and limitations, but the run is not marked degraded (degraded stays reserved for required sources: OSV). Confirm this matches how NVD is treated today.
- Ordering: risk level, then KEV, then EPSS percentile, then CVSS (answers the open question in PROPOSAL.md). The risk level itself does not change.
- Reports: EPSS column (percentile, score) in both Markdown writers and in JSON; source entry with date; wording that a low EPSS is "low predicted probability", never "not exploited".
- `--no-epss` flag, consistent with `--no-nvd`.

Before coding, confirm against FIRST's documentation: the batch endpoint and how many CVEs fit in one request, rate limits, and the exact response fields. Record one real response in `tests/fixtures/sources/`.

Tests: recorded-response parsing, batching, cache hit, offline with stale cache, offline with no cache (source unavailable, run not degraded), ordering, and a report test that no EPSS wording claims safety.

Done when: the items listed in PROPOSAL.md stage 4 are covered by tests and the example project shows EPSS values.

### Stage 5: repository hygiene ✅

Done. The workflow pins `actions/checkout` v7.0.1 and `astral-sh/setup-uv` v10.4.0 by commit SHA, uses read-only permissions, and also checks that the plugin manifests are valid JSON (`claude plugin validate` needs the Claude CLI, so it stays a local step). Every step except the Python 3.11/3.13 matrix was run locally (venv is 3.14). Licences checked on 2026-11-25:

- GHSA and PyPA Advisory Database: CC BY 4.0. CISA KEV: CC0 1.0 (not "public domain" as first assumed).
- FIRST EPSS: no data licence; the FIRST Services Terms of Use grant a limited licence for preventative cybersecurity uses, and the EPSS FAQ asks for attribution. The fixture is kept and attributed; if that is judged insufficient, replace it with synthetic values that keep the real structure.
- NVD: the terms page renders with JavaScript and could not be read automatically. The usual NVD notice is recorded; confirm it in a browser before the release.


- `.github/workflows/ci.yml`: `uv` setup, Python 3.11 and 3.13, ruff, ruff format check, mypy, pytest. No network in tests, so no secrets needed.
- `SECURITY.md`: how to report a vulnerability in vulnerwise itself.
- `CHANGELOG.md` (Keep a Changelog format) with the 0.1.0 entry.
- Test data attribution: list where each file in `tests/fixtures/sources/` comes from and its license (OSV data is CC-BY 4.0; GHSA content is CC-BY 4.0; CISA KEV is public domain; NVD is public domain; EPSS terms to check). Put it in `tests/fixtures/README.md` and reference it from the README.
- Check that `plugin.json` / `marketplace.json` versions say 0.1.0.

Done when: CI is green on the first push (this happens in stage 6, so for now: the workflow runs locally with `act` or is reviewed line by line) and the licences are recorded.

### Stage 6: first public release ✅

Only after explicit approval, since it is outward-facing:

1. ~~Create the GitHub repository and push `main`~~ (done 2026-11-25, private). Make it public and enable private vulnerability reporting, which SECURITY.md relies on.
   ~~Confirm the NVD terms of use~~ (done 2026-11-28: read from the site's own bundle, since the page needs JavaScript. NVD data is public domain; the API terms ask for the notice "This product uses the NVD API but is not endorsed or certified by the NVD.", which the reports now print whenever NVD was consulted. Content that is modified may not be attributed to NVD; the fixture is the unmodified API response).
2. Confirm CI is green.
3. Tag `v0.1.0`, create the release with the CHANGELOG entry.
4. In a clean config, install from GitHub (not from the local path) and run an audit on `examples/vulnerable-project`.
5. Check that the README install commands (`Sidon/vulnerwise`, both `/plugin` and `claude plugin` forms) work as written, in both READMEs.
6. Check `npx skills add Sidon/vulnerwise` with the GitHub shorthand (stage 8b could only test the SSH URL while the repo was private).

Done when: step 4 works from a fresh `CLAUDE_CONFIG_DIR`.

Result (2026-11-28): commit history checked (only the GitHub noreply address, no secrets); repo made public; private vulnerability reporting enabled; description and topics updated; CI green on `cea8ff2`; tag `v0.1.0` and release https://github.com/Sidon/vulnerwise/releases/tag/v0.1.0. In a fresh `CLAUDE_CONFIG_DIR`, `claude plugin marketplace add Sidon/vulnerwise` and `claude plugin install vulnerwise@vulnerwise` installed 0.1.0 (only `.claude-plugin/` and `skills/`, no bytecode); the CLI run from the installed copy on `examples/vulnerable-project` gave exit 1, Critical, 166 findings, with the NVD notice. `npx skills add Sidon/vulnerwise` installed the skill with the GitHub shorthand. The `/plugin` form is the same command inside Claude Code and was not run separately.

### Stage 7: rich docstrings (before stage 6) ✅

Decided 2026-11-26: Google style, enforced by ruff (`D` rules, google convention; `D105` and `D107` ignored because constructor arguments go in the class docstring). At the start, 133 of 180 public definitions had no docstring and 36 had one line.

- 7a ✅ Guideline in CLAUDE.md, ruff `D` enabled. Package directories not yet documented are listed in `per-file-ignores`; each stage removes its lines.
- 7b ✅ `domain/` and `ports/`. Docstring examples now run as doctests (`--doctest-modules`; `__main__.py` and `tests/fixtures` excluded, since importing them would run code).
- 7c ✅ `adapters/`: each source adapter names its endpoint, limits, cache TTL and failure state.
- 7d ✅ `application/`, `cli.py`, package `__init__`/`__main__`. No `D` ignores left for the package.

No behaviour change: every stage keeps the test suite unchanged and green.

### Stage 8: install in other agents

The skill follows the open Agent Skills format, which Copilot, Codex, Cursor and Gemini/Antigravity also read. Research on 2026-11-26 (official docs):

| Agent | Reads `SKILL.md` | Install from GitHub | Looks in |
|---|---|---|---|
| GitHub Copilot (CLI, VS Code) | yes | `copilot plugin install` with its own `plugin.json` | `.github/skills`, `.claude/skills`, `.agents/skills`, `~/.copilot/skills`, `~/.agents/skills` |
| OpenAI Codex | yes | no command found for an arbitrary repo | `~/.agents/skills`, `<repo>/.agents/skills` |
| Cursor | yes | plugin with `.cursor-plugin/marketplace.json` | `.cursor/skills`, `.agents/skills`, plus the Claude and Codex dirs |
| Gemini CLI / Antigravity | yes, inside an extension | `gemini extensions install <url>` with `gemini-extension.json` | `~/.gemini/extensions/<name>/skills/` |
| Many (vercel-labs/skills) | — | `npx skills add Sidon/vulnerwise` | per agent |

Blocks to portability: `${CLAUDE_SKILL_DIR}` exists only in Claude Code (the standard uses paths relative to the skill folder), and `argument-hint` is not in the standard (other agents ignore it).

- 8a ✅ Agent-neutral `SKILL.md`: commands use `<skill-dir>/scripts`, with a note that in Claude Code it is `${CLAUDE_SKILL_DIR}`; standard `license` and `compatibility` fields added; `argument-hint` removed, because the official `skills-ref` validator rejects any field outside its six (`name`, `description`, `license`, `compatibility`, `metadata`, `allowed-tools`). `tests/test_skill_manifest.py` applies the same rules as the validator: allowed fields, name format and folder match, lengths, relative links, no Claude-only path in a command.
- 8b ✅ Universal install, with no new manifest (the skill folder is enough):
  1. Install instructions for agents other than Claude Code: `npx skills add Sidon/vulnerwise` (vercel-labs/skills) and a manual copy of `plugins/vulnerwise/skills/vulnerwise` to `~/.agents/skills/` (Codex, Copilot, Cursor) or to a project's `.agents/skills/`.
  2. Real test in Codex and Copilot: copy the skill into `.agents/skills/` of a temporary copy of `examples/vulnerable-project` (never into the user's home), ask each agent whether the dependencies have CVEs, and check that it loads the skill, runs the CLI from the skill folder and answers from the report. `npx skills add` from GitHub only works once the repo is public; before that, test it with a local path if the tool accepts one, otherwise in stage 6.
  3. An "Other agents" section in README.md and README.pt-BR.md, listing what was tested and what was not.

  Done when: Codex and Copilot both produce an answer from the report on the example project, and both READMEs say how to install in other agents.

  Result (2026-11-26): `npx skills add git@github.com:Sidon/vulnerwise.git -s vulnerwise -a codex github-copilot --copy -y` worked with the private repo over SSH and installed into `.agents/skills/vulnerwise` (shared by both agents). Codex CLI (`codex exec`, model `gpt-5.6-terra`, workspace-write sandbox with network) and Copilot CLI (`copilot -p --allow-all-tools`) each loaded the skill, replaced `<skill-dir>` with the absolute path, ran the CLI through `uv` and answered from the report: Critical, 166 findings, Pillow CVE-2023-4863 in KEV with EPSS p99, sources dated, NVD partial. Codex first tried `python3` without `packaging` and fell back to `uv` as `SKILL.md` says. "Other agents" section added to both READMEs.
- 8c ✅ (2026-11-28) Native packages, only where an installed CLI could verify the format:
  - **One neutral manifest instead of one per agent.** `plugins/vulnerwise/plugin.json` follows Agent Plugins 1.0 (agent-plugins.org: root `plugin.json`, closed field set, `$schema` fixed, skills in `skills/<name>/SKILL.md`). `agy plugin validate --strict` passes. `claude plugin validate` still passes; Claude Code reads `.claude-plugin/plugin.json`. A test keeps the two manifests in sync.
  - **Copilot CLI:** `copilot plugin marketplace add Sidon/vulnerwise` + `copilot plugin install vulnerwise@vulnerwise` read the existing Claude marketplace and installed 0.1.0 (isolated `COPILOT_HOME`). A `copilot -p` run used the installed skill and answered from the report. The direct form `Sidon/vulnerwise:plugins/vulnerwise` also works but Copilot marks it deprecated.
  - **Antigravity:** `agy plugin install https://github.com/Sidon/vulnerwise/tree/main/plugins/vulnerwise` installed the skill (isolated `HOME`). `agy` cannot parse the Claude `marketplace.json` (string `source`), so there is no marketplace form. Full run done by the user on 2026-11-28 in interactive mode (`agy -i`; `agy -p` auto-denies the command permission): it loaded the skill, also audited the project venv through `pip freeze`, kept the floating range indeterminate, and answered with KEV "not in the catalog", EPSS as a prediction and dated sources.
  - **Gemini CLI:** no longer installed; replaced by Antigravity, which reads `.gemini-plugin/` too. No separate `gemini-extension.json`.
  - **Cursor:** no agent CLI installed (only the editor), so a `.cursor-plugin/` package cannot be verified. Cursor reads `.agents/skills`, which `npx skills add` covers.

## Pending

- ~~**Refactor for SonarLint cognitive complexity**~~ ✅ (2026-11-28). `venv_import_names` and `ImportScanner.scan` in `adapters/infra/usage.py` were split into `_record_module`, `_dist_modules`, `_parse`, `_collect` and `ImportScanner._status`. Characterization tests were written first and passed on the old code (RECORD filtering, top_level.txt over RECORD, the Windows layout, the 5-location cap and de-duplication, files above 1 MB, the exact status detail). The JSON report on `examples/vulnerable-project` (offline, same cache) is identical before and after.

## v0.2: more ecosystems (outline)

Planned in detail once v0.1 ships. Expected order:

1. **Version-comparator port.** Move PEP 440 logic behind a port; add SemVer (npm, Cargo) and Go module versions. The evaluation code in `domain/` must not know which ecosystem it is comparing. This is the riskiest refactor; it goes first and alone, with no new reader.
2. **Readers,** one per commit: `package-lock.json`, `Cargo.lock`, `go.mod`/`go.sum`, CycloneDX SBOM (JSON).
3. **Fix commands** for npm, cargo and go in `remediation.py`.
4. Usage detection stays Python-only until v0.3; reports say so for other ecosystems.

## v0.3: breadth and usage (outline)

- Optional osv-scanner adapter: used when the binary is present, mapped into the same domain objects, never required.
- Import heuristics for JavaScript and Go, labelled as heuristics in the report.

## Open questions: recommendations

| Question (PROPOSAL.md) | Recommendation | Decide by |
|---|---|---|
| EPSS batch size and rate limits | Check FIRST docs before coding; keep the batch size a constant | Start of stage 4 |
| How EPSS affects ordering | Risk level → KEV → EPSS percentile → CVSS; risk level unchanged | Stage 4 |
| Publish on PyPI | Not in v0.1. Revisit after v0.2, when the CLI is useful beyond Python projects | After v0.1 |
| Single target version clearing every advisory | Not in v0.1. In the meantime, the report should state that the suggested version is the maximum of the minimum fixes and was not itself checked against other advisories | v0.2 |
| (new) pt-BR report and dynamic messages | Keep dynamic messages in English in both languages for v0.1 | Stage 2b |
| (new) EPSS failure: degraded or not | Not degraded; listed as unavailable | Stage 4 |

## Risks

- **Stage 2b touches strings that tests assert on.** Many small test edits; do them in the same commit so the suite never goes red between commits.
- **EPSS API terms or limits differ from expectations.** Mitigation: read the docs first, record a response, keep the adapter optional.
- **Fixture licensing.** If a recorded response cannot be redistributed, replace it with a minimal hand-trimmed version that keeps the real structure, and say so in the fixtures README.
- **Comparator refactor in v0.2** can break Python evaluation subtly. Mitigation: no behaviour change in that commit, and the full Python suite must pass unchanged.
