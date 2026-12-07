# Changelog

All notable changes are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.3.1] - 2026-12-07

No change to the CLI or its reports.

### Added

- A README inside the plugin, shown by plugin marketplaces, with what the skill needs and what it sends.
- The plugin icon.
- `reference/sources.md` says what leaves the machine: package names, versions and CVE IDs, never source code or file contents.
- Install from the Awesome Copilot marketplace in GitHub Copilot CLI: `copilot plugin install vulnerwise@awesome-copilot`.

## [0.3.0] - 2026-11-30

### Added

- Optional osv-scanner reader: when osv-scanner 2 is already installed (on `PATH`, or in `$GOBIN`, `$GOPATH/bin`, `~/go/bin` or the Homebrew directories), it reads `yarn.lock`, `pnpm-lock.yaml`, `bun.lock`, `pdm.lock` and `pylock.toml`, and the lock files of Ruby, PHP, Gradle, .NET, Dart, Elixir, R, Conan and Haskell. Only its package list is used; vulnerwise queries and evaluates the advisories as for any other lock file. Packages of ecosystems without version rules are named as not analysed. vulnerwise never installs osv-scanner. `examples/vulnerable-yarn` to try it.
- `--no-osv-scanner`. osv-scanner is also not run with `--offline`, since it queries osv.dev itself.
- osv-scanner in the consulted sources, with its version, path and the files it read, or why it was not run. A lock file it could not read is named as not analysed (`yarn.lock (needs osv-scanner)`), and a clean result then exits with 3.
- Probable usage for npm packages: a heuristic scan (regular expressions) of `import`, `export ... from`, `import()` and `require()` in JavaScript and TypeScript files, skipping comments, relative paths, Node built-ins, `.d.ts`, `.min.js` and `node_modules`. The report labels it "heuristic"; it never changes the risk level. `examples/vulnerable-node` and `examples/vulnerable-yarn` now have a little code that imports some of their packages.
- Probable usage for Go modules: a heuristic scan of `import` lines and blocks in `.go` files (skipping `vendor/` and `testdata/`), crediting each import path to the module with the longest matching path among the project's `go.mod` files. Labelled "heuristic". `examples/vulnerable-go` shows it.
- yarn, pnpm, bun and pdm upgrade commands when their lock file is in the project, with `resolutions` / `overrides` / `[tool.pdm.resolution.overrides]` hints for transitive packages.

### Changed

- The "Not analysed" summary row tells lock files not read from dependencies outside the supported ecosystems. The overall risk reads "Nothing analysed" ("Nada analisado") when no dependency could be checked.
- The README limitations no longer say "PyPI only".
- The usage cell of a package without an import scan reads "not checked (no import scan for crates.io)" instead of "not checked (Python only)".

## [0.2.0] - 2026-11-29

### Changed

- pip-audit reports "skipped: no Python packages" for a project without PyPI packages, instead of "not installed" or "no pinned version".
- Option help says what is Python only: `--no-usage`, `--no-pip-audit` and `--bandit`.
- The Markdown report title is "Dependency audit" ("Auditoria de dependências" in pt-BR) instead of naming Python.

### Added

- npm support: `package-lock.json` and `npm-shrinkwrap.json` (lockfile v1, v2, v3, nested copies included) and `package.json`, node-semver ranges, OSV SEMVER ranges, and npm upgrade commands (`npm install` with the right `--save-*` flag; `npm update` with an `overrides` hint for transitive packages). `examples/vulnerable-node` to try it.
- Cargo support: `Cargo.lock` (v1-v4) and `Cargo.toml` (dev, build and target tables, renamed, path, git and `workspace = true` dependencies), with workspace members covered by the root lock, Cargo requirements, and cargo commands (`cargo add` for direct crates, `cargo update -p ... --precise` for transitive and member-only ones). `examples/vulnerable-rust` to try it. Directories tagged with `CACHEDIR.TAG` (Cargo's `target/`) are skipped.
- Go support: `go.mod` (`require` blocks, `// indirect`, `replace` by another module or a local directory, `exclude`), with a warning for a `go` directive before 1.17, and go commands (`go get module@version` then `go mod tidy`; a note for replaced modules). `examples/vulnerable-go` to try it.
- CycloneDX JSON SBOM support (1.4 to 1.6), when the SBOM is given as the path: each component's ecosystem comes from its purl; components without a purl or with another purl type are named in a "Not analysed" summary row and JSON `not_analysed`, and make a clean result exit with 3. SBOM components get target versions without commands, and no import scan. `examples/vulnerable-sbom` to try it.
- Mixed projects: each directory and ecosystem is resolved on its own; tables gain an Ecosystem column when a project spans several; pip-audit and the import scan only look at PyPI packages, and other findings show "not checked (Python only)".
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

[Unreleased]: https://github.com/Sidon/vulnerwise/compare/v0.3.1...HEAD
[0.3.1]: https://github.com/Sidon/vulnerwise/compare/v0.3.0...v0.3.1
[0.3.0]: https://github.com/Sidon/vulnerwise/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/Sidon/vulnerwise/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/Sidon/vulnerwise/releases/tag/v0.1.0
