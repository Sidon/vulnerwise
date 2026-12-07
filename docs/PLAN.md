# vulnerwise: execution plan

Status: active · Last updated: 2026-11-29 · Source: [PROPOSAL.md](PROPOSAL.md)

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
| v0.2, stages 9 to 17 (npm, Cargo, Go, CycloneDX SBOM) | Done 2026-11-29: v0.2.0 released, tag `v0.2.0` on `4db202e` |
| v0.3 plan, decisions E1 to E8 | Approved 2026-11-29, commit `64728e4` |
| Stage 18 (osv-scanner output recorded) | Done 2026-11-29, commit `dd5c40c` |
| Stage 19 (osv-scanner reader) | Done 2026-11-29, commit `8d6bef8` |
| Stage 20 (osv-scanner options, report, docs) | Done 2026-11-29 |
| Stage 21 (JavaScript import heuristic) | Done 2026-11-29 |
| Stage 22 (Go import heuristic) | Done 2026-11-30 |
| Stage 23 (release 0.3.0) | Done 2026-11-30: tag `v0.3.0` on `8867862`, GitHub release |
| Release 0.3.1 | 2026-12-07: plugin README, icon and Awesome Copilot install; listed in Awesome Copilot since 2026-12-07 (github/awesome-copilot#6676) |
| Tests | 468 pass (including doctests) |
| Remote / push | Private repo github.com/Sidon/vulnerwise created and pushed on 2026-11-25 at the user's request. Public since 2026-11-28 (stage 6) |

Stages are numbered in the order they were added, not run. Stages 7 and 8 were added on 2026-11-26 and run before stage 6. Order from here:

1. ~~Stage 8b~~ ✅ universal install for other agents.
2. ~~Stage 6~~ ✅ first public release, v0.1.0 on 2026-11-28.
3. ~~Stage 8c~~ ✅ native packages: Copilot and Antigravity via Agent Plugins 1.0.
4. ~~Pending~~ ✅ SonarLint complexity refactor.
5. ~~v0.2~~ ✅ more ecosystems, stages 9 to 17, released 0.2.0 on 2026-11-29.
6. ~~v0.3~~ ✅ osv-scanner and import heuristics, stages 18 to 23, released 0.3.0 on 2026-11-30.
7. ~~0.3.1~~ ✅ docs-only release (plugin README, icon), 2026-12-07.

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

## v0.2: more ecosystems

Detailed on 2026-11-28. Goal: audit npm, Cargo and Go projects, and CycloneDX SBOMs, with the same evidence rules as Python. Stages are numbered in the order they run. Every stage keeps the v0.1 gate, plus one more check for the refactor stages: the JSON report of `examples/vulnerable-project` (offline, same cache) is identical before and after, as in the SonarLint refactor.

### Where Python is assumed today

| Place | Assumption |
|---|---|
| `domain/package.py` | names normalised with `canonicalize_name` (PEP 503); `Version` parses and classifies with PEP 440 (`packaging`) |
| `domain/vulnerability.py`, `domain/evaluation.py`, `domain/report.py` | ranges, fixes and floors compared as PEP 440 versions; specifier sets turned into intervals |
| `adapters/sources/osv.py` | queries `"ecosystem": "PyPI"`, reads only `ECOSYSTEM` ranges (npm, crates.io and Go publish `SEMVER` ranges) |
| `adapters/reports/remediation.py` | commands for pip, poetry and uv only |
| pip-audit, Bandit, usage scan | Python only by nature |

KEV, EPSS and NVD are keyed by CVE and need no change.

### Decisions (recommendations; confirm before stage 9)

| # | Question | Recommendation |
|---|---|---|
| D1 | Where version logic lives | An `EcosystemRules` port in `ports/` (the `Ecosystem` enum, added in stage 9, only names the ecosystem) (name normalisation, version parsing and ordering, specifier to interval, pinned/floating classification). Generic interval logic stays in `domain/`. Implementations in `adapters/ecosystems/` (`pypi.py` with `packaging`; `npm.py`, `cargo.py`, `go.py` by hand, since runtime dependencies stay stdlib + `packaging`). `cli.py` builds the registry. `domain/` no longer imports `packaging`, and a test enforces it |
| D2 | Range grammars (npm `\|\|`, hyphen and x-ranges; Cargo `^` by default) | Keep one interval per specifier, its convex hull, as PEP 440 does today. A hull is wider than the real set, so it can only turn "not affected" into "indeterminate", never the reverse. npm pre-release rules are ignored for the same reason |
| D3 | Go: which file gives the versions | `go.mod` only: since Go 1.17 it lists every module in the build, direct and indirect, at the selected version (pinned). `go.sum` lists versions that are not selected, so it is not a version source. `replace` directives are applied; a local-path `replace` makes the version unknown |
| D4 | npm without a lock | `package.json` alone gives floating ranges, so indeterminate, as with Python. `yarn.lock` and `pnpm-lock.yaml` stay in v0.3 (osv-scanner) |
| D5 | SBOM formats | CycloneDX JSON only, ecosystem from each component's `purl` (`pkg:pypi`, `pkg:npm`, `pkg:cargo`, `pkg:golang`). No XML, no SPDX in v0.2. No upgrade commands for an SBOM (the manager is unknown); only target versions |
| D6 | Usage scan for other ecosystems | Not run; the report says "not checked" for those findings, never "not found" |
| D7 | Examples and fixtures | One small vulnerable example per ecosystem under `examples/`, and real OSV responses recorded per ecosystem in `tests/fixtures/` |

### Stage 9: ecosystem in the model (no behaviour change) ✅

- `Package`, `Query` and `Vulnerability` gain an `ecosystem` field; only PyPI exists. Alias merging and grouping key on `(ecosystem, name)`.
- The JSON report gains an `ecosystem` field per package (additive; documented in `reference/report.md`).

Done when: tests pass with only additions, and the example report is identical apart from the new JSON field.

Result (2026-11-28): `domain/ecosystem.py` with `Ecosystem(StrEnum)`, values named as OSV names them (`PyPI` only). The field is on `Package`, `Query` and `Vulnerability`, PyPI by default; `merge` keys on `(ecosystem, package, id)`; the application groups advisories by `(ecosystem, name)`; OSV queries and filters by the package's ecosystem, and PyPI cache keys keep their v0.1 form. The suite passed unchanged; 1 test added and 1 assertion. The example JSON report (offline, same cache) is identical to 0.1.0's apart from `packages[].ecosystem`. Still to test once a second ecosystem exists (stage 12): same name in two ecosystems is never merged or matched.

### Stage 10: the `EcosystemRules` port, PyPI behind it (no behaviour change) ✅

The riskiest refactor, alone, with no new ecosystem.

- 10a Port and generic intervals: `ports/ecosystem_rules.py`; interval code from `evaluation.py` stays in `domain/` but takes versions through the port.
- 10b `adapters/ecosystems/pypi.py`: name normalisation, PEP 440 parsing, specifier to interval, classification. `Version`, `Vulnerability.affects`/`first_fix_after`, `evaluate`, `UnresolvedPackage.suggested_floor` and `remediation` receive the ecosystem instead of importing `packaging`.
- 10c Test: no module under `domain/` imports `packaging`.

Done when: the example report is identical; all existing tests pass unchanged.

Result (2026-11-28), one commit:
- `domain/versioning.py`: `VersionKey` and `VersionScheme` protocols (`grammar`, `parse`, `interval`, `matches`) and the generic `Bound`/`Interval`. The domain owns the abstraction it needs; `ports/ecosystem_rules.py` adds `ecosystem` to it as `EcosystemRules`.
- `adapters/ecosystems/pypi.py`: `PYPI` rules (PEP 440 via `packaging`), `spec_interval` and `version_from_spec`, moved unchanged from the domain. Readers call `version_from_spec`.
- `AffectedRange.contains`, `Vulnerability.affects`/`first_fix_after` and `evaluate` take the scheme. `UnresolvedPackage.suggested_floor` is now a field filled by the application with `suggest_floor`. `AuditProject` takes `rules=[...]`; a package whose ecosystem has no rules is indeterminate. The "not PEP 440" reason now comes from `scheme.grammar`.
- PEP 503 name normalisation is a stdlib one-liner in `domain/ecosystem.py` (`normalize_name`), tested against `canonicalize_name` on ten names. This departs from D1 on one point: names are normalised in the domain, not in the port, because the rule is pure and `Package` normalises on creation.
- `tests/test_architecture.py`: no domain module imports `packaging`, ports, adapters or the application.
- Tests: only call sites changed (`rules=[PYPI]`, `version_from_spec`, an `evaluate` wrapper); one assertion rewritten to an equivalent expression (`PYPI.parse(v.exact)` for the removed `Version.parsed()`). 241 pass.
- The example's JSON report is identical to 0.1.0's apart from `packages[].ecosystem`; the English and Portuguese Markdown reports are byte-identical.
- Left for stage 13: `remediation.py` still compares fixes with `packaging` directly (it only emits pip/poetry/uv commands today).

### Stage 11: SemVer, Cargo and Go version schemes (pure code, no reader) ✅

- `npm.py`: SemVer 2.0 ordering (pre-release rules), node-semver ranges (`^`, `~`, x-ranges, hyphen, `||`, comparators).
- `cargo.py`: SemVer ordering, Cargo requirements (bare `1.2` = `^1.2`, `~`, `*`, `=`, comma = AND).
- `go.py`: `v` prefix, `+incompatible`, pseudo-versions ordered by their base version.
- Table-driven tests plus doctests, with cases from each grammar's documentation; a property test that the hull always contains the real range.

Done when: each scheme passes its tests; nothing uses it yet.

Result (2026-11-28):
- `adapters/ecosystems/semver.py`: `SemVer` (semver.org section 11 precedence; build metadata ignored; display prefix for Go), `Partial` versions with wildcards, primitive `Comparator` sets with `set_interval`/`set_matches`, and `hull` for `||` unions (empty when nothing can match).
- `npm.py` (`NPM`): node-semver desugaring, checked against every example of the node-semver README; `||` becomes its hull; leading `v`/`=` accepted.
- `cargo.py` (`CARGO`): Cargo requirements per the Cargo reference (bare = caret, `~`, `*`/`1.*`, comparisons with partial versions, comma = AND); `!=` and wildcards with an operator are rejected.
- `go.py` (`GO`): `v` optional on input and shown on output (OSV omits it), `+incompatible`, pseudo-versions ordered by SemVer precedence; a Go "range" is the single selected version.
- `Ecosystem` gains `NPM`, `CRATES_IO`, `GO`. `cli.py` still passes only `PYPI`, so nothing uses the new rules yet.
- Pre-release restrictions of npm and Cargo are not applied, by design (D2): `matches` may allow more than the manager would, never less.
- `tests/test_ecosystems.py`: 126 tests, including a property test over 108 versions × 35 ranges that every allowed version lies inside the interval. A mutation of npm's `^0.0.x` upper bound was caught. 367 tests pass.

### Stage 12: OSV for npm, crates.io and Go ✅

- Query with the right OSV ecosystem name; read `SEMVER` ranges as well as `ECOSYSTEM`; Go module paths are case-sensitive.
- Record real OSV responses for one known vulnerable package per ecosystem (e.g. `lodash@4.17.15`, a vulnerable `crates.io` crate, `golang.org/x/text@v0.3.5`; final choices made when recording). Fixture licences added to `tests/fixtures/README.md`.

Done when: parsing tests pass on the recorded responses; PyPI tests unchanged.

Result (2026-11-28):
- `osv.py` reads range types per ecosystem (`_RANGE_TYPES`): PyPI keeps ECOSYSTEM only, as in v0.1; npm, crates.io and Go read SEMVER and ECOSYSTEM; GIT never. Names are normalised with the domain's `normalize_name`, so the adapter no longer needs `canonicalize_name`.
- Recorded on 2026-11-28 (all unmodified): a querybatch for `lodash@4.17.15`, `time@0.1.43` and `golang.org/x/text@0.3.5`, and the records `GHSA-p6mc-m468-83gw` (GitHub Advisory Database, CC BY 4.0), `RUSTSEC-2020-0071` (RustSec, CC0 1.0) and `GO-2021-0113` (Go vulnerability database, CC BY 4.0). Licences recorded in `tests/fixtures/README.md`.
- `tests/test_osv_ecosystems.py` (8 tests): each record evaluates end to end with its rules (affected, first fix, the fix itself not affected); the RubyGems entry of the lodash record is ignored; RustSec's eight SEMVER ranges with `-0` bounds; a querybatch over the three ecosystems; and the stage 9 promise: the same name in two ecosystems is never merged or matched. Two mutations (merge key and grouping key without the ecosystem) were caught. A package whose ecosystem has no rules is indeterminate.
- The example's reports are again identical to 0.1.0's (Markdown byte-identical, JSON apart from `ecosystem`). 375 tests pass.

### Stage 13: npm ✅

- Readers: `package-lock.json` (lockfile v1, v2 and v3; nested `node_modules` paths; dev and optional flags), `package.json` (declared ranges; workspaces read, not resolved).
- Remediation: `npm install <pkg>@<version>` for direct dependencies; for transitive ones, `npm update <pkg>` or an `overrides` entry, stated as such.
- Report: an ecosystem column and the "not checked" usage text. `examples/vulnerable-node/`. Docs: SKILL.md, reference, both READMEs.

Done when: a real run on the example gives findings matching osv.dev for those versions.

Result (2026-11-28), four commits:
- 13a `d442525`: manifests carry their ecosystem and resolve per directory and ecosystem (a `package-lock.json` never overrides Python manifests); pip-audit and the import scan look at PyPI packages only, other findings say "not checked (Python only)"; remediation compares versions with each ecosystem's rules and pip/poetry/uv commands name PyPI packages only; `cli.py` passes `ALL_RULES`.
- 13b `85100f7`: `adapters/manifests/npm.py` reads lockfile v1/v2/v3 (nested copies, dev/optional, aliases, git sources as unknown, workspace links skipped) and `package.json` (classified by `npm_version_from_spec`). Found while testing: resolution marked every copy of a declared name as direct; it now keeps the lock's answer when the lock has one (`_with_declarations`), which leaves Python unchanged.
- 13c `81b15d1`: npm commands (`npm install` with a caret range and `--save-dev`/`--save-optional`; a note for peer dependencies; `npm update` plus an `overrides` hint for transitive ones); an Ecosystem column only in multi-ecosystem reports; `ecosystem` in the JSON manifests and upgrades.
- 13d: report title "Dependency audit"; `examples/vulnerable-node` (package-lock.json generated with `npm install --package-lock-only --ignore-scripts`, 246 entries, no `node_modules`); SKILL.md description and procedure, CLI help, plugin keywords, reference (report, limitations), both READMEs, CHANGELOG.
- Real run on 2026-11-28: exit 1, Critical, 61 confirmed vulnerabilities in 15 packages (minimist CVE-2021-44906 9.8, lodash, axios, express and transitive body-parser, qs, path-to-regexp...), 239 packages (5 direct), KEV none, EPSS 61/61 scored. The one "outside affected range" is debug 2.6.9, a second copy of `debug` whose version is the fix of the advisory OSV returned for debug 3.2.6: correct.
- The Python example's reports stayed identical through 13a-13c; 13d changes only their title. 392 tests pass.

### Stage 14: Cargo ✅

- Readers: `Cargo.lock` (pinned; `tomllib`), `Cargo.toml` (declared; workspace members).
- Remediation: `cargo update -p <crate> --precise <version>`; for a direct dependency whose requirement excludes the fix, the `Cargo.toml` edit is stated.
- `examples/vulnerable-rust/`, docs.

Result (2026-11-28):
- `adapters/manifests/cargo.py`: `Cargo.lock` (crates.io sources pinned; git and other registries unknown; workspace members and path crates skipped; several versions of a crate each a package) and `Cargo.toml` (dev, build and `[target.'cfg(...)']` tables; `package =` renames; path skipped; git and unresolved `workspace = true` unknown; `[workspace.dependencies]` used for the root). `cargo_version_from_spec`: only `=x.y.z` is pinned.
- Found while testing the workspace fixture: a member's `Cargo.toml` below the root `Cargo.lock` became its own unit and repeated the root's findings. `resolve.WORKSPACE_LOCKS` (crates.io only) lets the root lock cover a member's declarations; Python is excluded on purpose (`docs/requirements.txt` below a `poetry.lock` is often installed on its own). Crates only members declare get the group `workspace`, and their upgrade is `cargo update --precise` with a note, since `cargo add` at the root would misplace them.
- Changed while testing: `target/` is not added to `SKIP_DIRS` (a Python project may have a `target/` with code); instead `skip_dir` skips any directory with a `CACHEDIR.TAG`, which is how Cargo tags `target/`. Used by discovery and the import scan.
- cargo commands: `cargo add` for direct crates (`--dev`/`--build`), `cargo update -p crate@current --precise target` for transitive ones; commands are ordered main, dev, build (npm too).
- `examples/vulnerable-rust` (`Cargo.lock` from `cargo generate-lockfile`, no build). Real run: exit 1, Critical, 5 vulnerabilities in 4 crates (smallvec CVE-2021-25900 9.8, regex CVE-2022-24713 7.5, time CVE-2020-26235, chrono RUSTSEC-2020-0159 and RUSTSEC-2026-0543 without a fix).
- The Python example's reports are unchanged apart from the stage 13 title. 400 tests pass.

### Stage 15: Go ✅

- Reader: `go.mod` (`require` blocks, `// indirect`, `replace`, `exclude`), per D3.
- Remediation: `go get <module>@v<version>` then `go mod tidy`.
- `examples/vulnerable-go/`, docs.

Result (2026-11-28):
- `adapters/manifests/gomod.py`: `go.mod` parsed as text (blocks and single lines, quoted paths, comments). Every required module is pinned; `// indirect` (also `// indirect; note`) marks transitive ones. `replace` is applied: by another module, that module and version are audited (group `replace`); by a local directory, the version is unknown; a version-specific replace applies only to that version. A version removed by `exclude` is unknown. A `go` directive before 1.17, or none, adds a warning (the file may omit indirect modules). `go.sum`, `go.work` and the standard library are not read (limitations).
- go commands: one `go get module@vX.Y.Z ...` then `go mod tidy`; a replaced module gets a note to raise its `replace` directive.
- `examples/vulnerable-go` (`go.mod` and `go.sum` from `go mod tidy`, no build). Real run: exit 1, High, 10 vulnerabilities in 4 modules (golang.org/x/text 4 advisories, gin 3, x/sys 2, jwt-go CVE-2020-26160 without a fix), 16 modules (4 direct).
- Mutation checks on indirect comments, version-specific replace and exclude are caught by the tests. 407 tests pass.

### Stage 16: CycloneDX SBOM ✅

- Reader for CycloneDX JSON (1.4 to 1.6), per D5; components without a `purl`, or with an unsupported type, are listed as not analysed.
- Docs.

Result (2026-11-29):
- `adapters/manifests/cyclonedx.py`: CycloneDX JSON (`bom.json`, `*.bom.json`, `*sbom.json`, `*.cdx.json`); `parse_purl` (qualifiers and subpath ignored; an unencoded npm scope is not a version); nested components read, a component listed twice kept once (direct if any copy is); direct components from the main component's `dependencies` entry (none: all direct, with a warning); `optional`/`excluded` scopes as the group; versions the ecosystem cannot parse are unknown.
- New `ManifestKind.SBOM`; `ManifestResult.ecosystem` is None for an SBOM. `resolve` keeps an SBOM as its own unit, never merged with the locks next to it. Discovery skips SBOMs in a directory (they would repeat the locks' findings or describe another build); an SBOM is read when given as the path.
- Added while testing the example: a `pkg:maven` log4j-core 2.14.1 (Log4Shell) would only have shown as a warning at the end. Not-analysed components are now a field (`ManifestResult.not_analysed`, `AuditReport.not_analysed`, JSON `not_analysed`), a "Not analysed" summary row in both languages, and a clean result with any exits 3.
- No commands for SBOM components (target versions stay, with a note), and no import scan for an SBOM path (the code may not be next to it: "import not found" would have no evidence behind it).
- `examples/vulnerable-sbom/bom.cdx.json` (hand-written, components of the other examples plus log4j-core). Real run: exit 1, High, 16 vulnerabilities in 4 packages (jinja2, lodash, time, golang.org/x/text), log4j-core named as not analysed.
- The Python example's JSON is identical to stage 15's apart from the new empty `not_analysed`; both Markdown reports are identical. Seven mutations caught. 421 tests pass.

### Stage 17: skill, docs and release 0.2.0 ✅

- SKILL.md `description` names the new ecosystems (it decides when agents load the skill); reference and limitations updated; `--no-usage` text; pip-audit and Bandit run only when Python packages are present.
- Version 0.2.0 in `pyproject.toml`, `__init__`, both plugin manifests; CHANGELOG; tag and release.
- Install and one real question per ecosystem in Claude Code, plus one in Copilot or Codex.

Done when: the release installs from GitHub and the four example projects audit as documented.

Result before the tag (2026-11-29):
- pip-audit reports "skipped: no Python packages" for a project without PyPI packages (checked before "not installed"). Bandit still runs whenever `--bandit` is given: it analyses Python code, not dependencies, so a Go repository with Python scripts can still ask for it (a deliberate change from the plan). Help of `--no-usage`, `--no-pip-audit` and `--bandit` says Python only.
- SKILL.md: pasted SBOMs, the lock file per ecosystem that resolves an indeterminate version, "not checked" is not "unused", exit 2 asks for a lock file or an SBOM. READMEs, PROPOSAL.md status.
- Version 0.2.0 in `pyproject.toml`, `__init__` and both plugin manifests; CHANGELOG `[0.2.0] - 2026-11-29`.
- Isolated install from the local marketplace: the five examples audit from the installed copy as documented (Python Critical 166, npm Critical 61, Rust Critical 5, Go High 10, SBOM High 16 with log4j-core not analysed). One real question per ecosystem in Claude Code (`--plugin-dir` on the installed copy), in English and Portuguese: answers match the reports; the SBOM answer names log4j-core as not checked and marks its Log4Shell remark as not from the report. One Go question in Copilot CLI: correct.
- Released 2026-11-29 with the user's approval: tag `v0.2.0` on `4db202e` (CI green), GitHub release https://github.com/Sidon/vulnerwise/releases/tag/v0.2.0. Install from GitHub in an isolated config gives 0.2.0 without `__pycache__`, and the five examples audit as documented.

## v0.3: breadth and usage

v0.3 reads more lock files through osv-scanner, when the user already has it, and adds probable-usage heuristics for JavaScript and Go. Facts below come from the osv-scanner docs (google.github.io/osv-scanner) and releases page, read on 2026-11-29; latest release v2.7.1.

### Decisions (recommendations; confirm before stage 18)

| # | Question | Recommendation |
|---|---|---|
| E1 | What osv-scanner is used for | A lock-file reader only. vulnerwise takes the package list from `osv-scanner scan source --format json --all-packages` (name, version, ecosystem, file) and ignores its vulnerability results: advisories are queried and evaluated by vulnerwise as for every other manifest, so the three statuses, citations, cache and degraded state stay the same. Cost: osv-scanner documents no packages-only mode, so it also queries osv.dev itself; the docs say so |
| E2 | Which files it reads | Only formats with no native reader, found by vulnerwise's own discovery (same skipped directories and depth) and passed one by one with `--lockfile`. Native readers always win, so no file is read twice. v0.3: `yarn.lock`, `pnpm-lock.yaml`, `bun.lock` (npm); `pdm.lock`, `pylock.toml` (PyPI); and the formats of E3. `--no-resolve` is always passed, so `pom.xml` never triggers deps.dev or Maven Central requests |
| E3 | Ecosystems with no version grammar in vulnerwise (Maven, RubyGems, Packagist, NuGet, Pub, Hex, CRAN...) | Their packages are listed as not analysed, by name (`rails@7.0.0 (RubyGems: no version rules)`), so the report says "found, not checked" and the exit code is 3. Trusting osv-scanner's own match instead would give no local evaluation, so no indeterminate status and no target version. Grammars for Maven and RubyGems can come later, one stage each |
| E4 | When it runs | Automatically when an `osv-scanner` 2.x is on `PATH` (checked with `--version`; the JSON format is stable within a major version); `--no-osv-scanner` turns it off. vulnerwise never installs or downloads it. The report's sources list names it with its version and path |
| E5 | When it is missing or fails | A discovered `yarn.lock` (or other E2 file) is listed as not analysed, `yarn.lock (needs osv-scanner)`, with a warning pointing to the official install page; exit code 3. A failure (exit 127 or 129+, timeout, invalid JSON, version 1.x) gives the same, with the error. Not degraded: osv-scanner is optional, like EPSS |
| E6 | Evidence and direct/transitive | Evidence is the file; the line is unknown unless the JSON gives one. Direct or transitive as the JSON says, if it does; otherwise all counted as direct with a warning, as for an SBOM without a graph. Decided when the real output is recorded (stage 18) |
| E7 | Fixtures | Real JSON outputs recorded from an osv-scanner the user installs (Go here is 1.22, below the 1.26.2 a source build needs, and downloaded binaries are not run unverified). Tests use a fake runner, as for pip-audit |
| E8 | Import heuristics | Regular expressions, not parsers, labelled "heuristic" in the report; never change the risk level. JavaScript and TypeScript: `import ... from`, `import()`, `require()`, `export ... from`; the package is the first path segment, or `@scope/name`; relative paths and `node:` built-ins skipped. Go: `import` lines and blocks in `.go` files; an import matches the module whose path is its longest prefix; `vendor/` skipped. Rust stays "not checked" |

### Stage 18: record osv-scanner output ✅

- The user installed osv-scanner 2.7.1 with `go install github.com/google/osv-scanner/v2/cmd/osv-scanner@latest`. A first install without `/v2` gave 1.9.2, the 1.x line: the version check of E4 is needed.
- Recorded in `tests/fixtures/osv_scanner/` (see its README): `yarn.lock`, `pnpm-lock.yaml`, `pdm.lock` and `Gemfile.lock`, the `--version` output of 2.7.1 and 1.9.2. `pylock.toml` and `bun.lock` were checked by hand too.
- E6 settled: each package has `name`, `version`, `ecosystem` and `purl`, and no line and no direct flag, so evidence is the file and every package counts as direct, with a warning.
- Exit codes seen: 0 no advisory, 1 advisories, 128 no package, 127 on errors with an empty stdout. 0 and 1 are both a successful read.
- `--offline` without a local database prints the packages but exits 127, and `--x-no-default-plugins --x-plugins lockfile` still matches advisories: osv-scanner always queries osv.dev, as E1 says.
- Found on the way: the binary lands in `~/go/bin`, which was on the user's login `PATH` but not on the agent's. Stage 19 also looks in the usual install directories (`~/go/bin`, `$GOBIN`, Homebrew) when `PATH` has none, and the warning says where it looked.

### Stage 19: the osv-scanner reader ✅

- `adapters/manifests/osv_scanner.py`: `OsvScannerReader` (a `ManifestReader`, kind LOCK), registered last in `default_readers(osv_scanner=True)`, so native readers keep their files. It reads the `LOCK_FILES` names: the E2 files plus Ruby, PHP, Gradle, NuGet, Dart, Elixir, R, Conan and Haskell locks (E3, not analysed). `pom.xml` is left out: it is a declaration, not a lock.
- The binary is found on `PATH`, then in `$GOBIN`, `$GOPATH/bin`, `~/go/bin` and the Homebrew directories; `--version` is checked once per run and must be 2.x. `--lockfile :<path>`: the leading colon keeps a path with a colon working (checked with the real binary).
- Change to E6, better than planned: when a `package.json` (npm) or `pyproject.toml` (PyPI) sits next to the lock, its packages start as transitive and the declaration marks the direct ones when the directory is resolved, as for `package-lock.json`. Only without it are all counted as direct, with a warning.
- `exact_version` moved from the SBOM reader to `_common.py`, shared by both.
- Tests: `tests/test_osv_scanner.py` (20, fake runner on the recorded output); the root `tests/conftest.py` makes the default locator find nothing, so no test can run a real osv-scanner. Mutations of the direct rule, the version check, the exit 128 case and the single probe are all caught.
- Real run with osv-scanner 2.7.1 found in `~/go/bin` (not on the agent's `PATH`): the yarn fixture is Critical, 7 vulnerabilities in 3 packages; the Ruby fixture exits 3, its three gems not analysed.

### Stage 20: options, report and docs for osv-scanner ✅

- `--no-osv-scanner`, and osv-scanner is not run with `--offline` either (it queries osv.dev). `cli.osv_scanner_reader` builds the reader; `default_readers` takes it, and `AuditProject.run` gets its `status()` as `reader_statuses`, listed first among the consulted sources: version, path and files read (OK), or why not run (SKIPPED), UNAVAILABLE or PARTIAL on failures. Never required, so never degraded.
- Report: the "Not analysed" row tells lock files not read (`yarn.lock (needs osv-scanner)`) from dependencies outside the supported ecosystems, and the overall risk reads "Nothing analysed" / "Nada analisado" when no dependency could be checked (proposed after the stage 19 run).
- Commands: yarn, pnpm and bun mirror npm (`yarn add`/`pnpm add`/`bun add` with dev and optional flags; `yarn up -R`, `pnpm update`, `bun update` for transitive packages, forced with `resolutions`, pnpm's `overrides` in `pnpm-workspace.yaml`, or `overrides`), and pdm was added for `pdm.lock` (`pdm add`, `pdm update` with `[tool.pdm.resolution.overrides]`). They appear only when their lock file is in the project; npm stays. Flags and fields checked against each tool's CLI docs on 2026-11-29.
- SKILL.md: the agent never installs, downloads or builds osv-scanner, nor offers to; on `needs osv-scanner` it says it is optional, where the CLI looked, and links the official install page. READMEs (en, pt) gain an "osv-scanner (optional)" section and a sources row, and their limitations no longer say "PyPI only" (left over from v0.1). reference/limitations.md and reference/report.md, CHANGELOG `[Unreleased]`.
- `examples/vulnerable-yarn` (hand-written `yarn.lock` v1, no integrity hashes): with osv-scanner, Critical, 37 vulnerabilities in 4 packages, follow-redirects transitive, npm and yarn commands; with `--no-osv-scanner` or `--offline`, the lock is named as not read.
- Regression: the five earlier examples give identical JSON and Markdown reports before and after (offline, from the cache). Tests: 453.

### Stage 21: JavaScript import heuristic ✅

- `adapters/infra/js_usage.py`: `JsImportScanner` (ecosystem npm), regular expressions over `.js .mjs .cjs .jsx .ts .mts .cts .tsx` for `import ... from`, `import "x"`, `export ... from`, `import()` and `require()`; comments blanked first (line numbers kept); `package_of` gives the package (`@scope/name` or the first segment) and drops relative and absolute paths, `node:`, URLs, `#` and `~` aliases, `@/` and Node built-ins. `.d.ts`, `.min.js`, `node_modules` and build output skipped; same limits as the Python scan (5000 files, 1 MB, 5 locations). The line is the statement's first line.
- `UsageScanner` gains `ecosystem`; `AuditProject(usage=...)` takes one scanner per ecosystem (a single one still works) and runs each only when its ecosystem has findings. The CLI passes the Python and the JavaScript scanners.
- Report: npm cells read "probable, heuristic (file:line)", "import not found (heuristic)", "not directly imported (heuristic)"; the scan is listed as "Code usage (JS/TS imports, heuristic)". Ecosystems without a scan read "not checked (no import scan for crates.io)" instead of "not checked (Python only)"; npm without a scan run (an SBOM, `--no-usage`) reads "not checked".
- `examples/vulnerable-node/index.js` and `examples/vulnerable-yarn/src/client.mjs` import some of their packages: real runs show express and lodash (node) and axios (yarn) as probable, the rest as not found or not directly imported.
- Tests: `tests/test_js_usage.py` on `fixtures/js_usage` (forms read and ignored, limits, report cells in en/pt/JSON, risk unchanged by usage). Mutations of comment blanking, built-ins, skipped suffixes, the line rule and the heuristic label are all caught. Other examples: reports identical except the usage wording for Rust, Go and SBOM npm components. Tests: 461.
- Docs: SKILL.md (relay "heuristic"), reference/report.md and limitations.md (what the regex misses), READMEs, CHANGELOG.

### Stage 22: Go import heuristic ✅

- `adapters/infra/go_usage.py`: `GoImportScanner` (ecosystem Go), regular expressions for `import "p"`, `import alias "p"` (also backquoted) and `import ( ... )` blocks, comments blanked. `owner` credits an import path to the module with the longest matching path among the modules of every `go.mod` in the project plus those with findings, so `cloud.google.com/go/storage/x` is not credited to `cloud.google.com/go` even when only the parent has findings. `vendor/` and `testdata/` skipped; the standard library and the project's own packages match nothing.
- `adapters/infra/_text_scan.py`: the walk, limits, comment blanking and status shared by the npm and Go scans (the npm reports are identical before and after the move).
- Report: Go cells are labelled "heuristic" like npm; "Code usage (Go imports, heuristic)" in the sources. Only crates.io is left as "not checked (no import scan for crates.io)".
- Known limit, documented: a module replaced in `go.mod` is audited under the replacement's path while the code imports the original, so it reads "import not found".
- Real run on `examples/vulnerable-go` (its `main.go` already imported the modules): jwt-go, gin and x/text probable, x/sys not directly imported. Tests: `tests/test_go_usage.py` on `fixtures/go_usage`; mutations of the longest-prefix rule, the skipped directories, comment blanking, the go.mod module list and the heuristic label all caught. Tests: 468.

### Stage 23: skill, docs and release 0.3.0 ✅

- Version 0.3.0 in `pyproject.toml` (and `uv.lock`), `__init__` and both plugin manifests (keywords yarn, pnpm, osv-scanner added); CHANGELOG `[0.3.0] - 2026-11-30`; README status lines (en, pt) and PROPOSAL.md roadmap (v0.3 ✅). SKILL.md and references were updated in stages 20 to 22.
- Isolated install from the local marketplace gives 0.3.0. From the installed copy: Python Critical 166 (10 packages), npm Critical 61 (15), Rust Critical 5 (4), Go High 10 (4), SBOM High 16 (4) with log4j-core not analysed, all as in 0.2.0; yarn Critical 37 (4) with osv-scanner, and 32 (3) with `yarn.lock (needs osv-scanner)` under `--no-osv-scanner`. Probable usage: flask, jinja2, pillow, pyyaml, requests (Python); express, lodash (npm); axios (yarn); jwt-go, gin, x/text (Go).
- Real questions in Claude Code (`--plugin-dir` on the installed copy): the yarn project in Portuguese (names osv-scanner 2.7.1, 37 confirmed, only axios imported and says the check is heuristic, Yarn 1 commands with `resolutions`) and Go usage in English (three modules imported, "matching import lines, not calls", points to govulncheck). Both match the reports.
- Released 2026-11-30 with the user's approval: pushed `8867862` (CI green), tag `v0.3.0`, GitHub release https://github.com/Sidon/vulnerwise/releases/tag/v0.3.0. Install from GitHub in an isolated config gives 0.3.0 without `__pycache__`, and every example audits as above, with and without osv-scanner.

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
