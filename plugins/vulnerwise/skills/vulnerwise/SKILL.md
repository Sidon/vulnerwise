---
name: vulnerwise
description: 'Audit known vulnerabilities (CVE, GHSA, PYSEC) in the dependencies of Python, npm (Node.js), Cargo (Rust) and Go projects, or of a CycloneDX SBOM, including fixed versions, CVSS, CISA KEV, FIRST EPSS, and remediation commands for pip, poetry, uv, pdm, npm, yarn, pnpm, bun, cargo, and go. Use when: "do my dependencies have CVEs?", audit requirements.txt, pyproject.toml, poetry.lock, uv.lock, Pipfile.lock, setup.py, pip freeze output, package-lock.json, package.json, Cargo.lock, Cargo.toml, go.mod, a CycloneDX SBOM (bom.json, *.cdx.json), or (with osv-scanner installed) yarn.lock, pnpm-lock.yaml, bun.lock, pdm.lock, pylock.toml, check whether a Python, npm, Rust or Go package is vulnerable, or find unsafe Python code patterns with Bandit.'
license: MIT
compatibility: 'Requires Python 3.11+ with the packaging library (uv recommended) and network access to OSV.dev, CISA KEV, NVD and FIRST EPSS; --offline uses the local cache only. osv-scanner 2 is optional and never installed by the skill.'
---

# Dependency vulnerability audit

Answer whether project dependencies have known vulnerabilities, how risky they are, and which remediation is supported by evidence. The analysis is defensive and deterministic: the `vulnerwise` CLI collects, evaluates, and writes the report; your role is to run it, read the result, and communicate it faithfully.

## Procedure

### 1. Define the target

Use the path the user gives (a project directory or a manifest file) or, if none, the current project directory. The CLI discovers, for Python, `requirements*.txt`, `pyproject.toml` (PEP 621, Poetry, uv), `poetry.lock`, `uv.lock`, `Pipfile.lock`, `setup.cfg`, and `setup.py` (read with `ast`, never executed); for npm, `package-lock.json`, `npm-shrinkwrap.json`, and `package.json`; for Cargo, `Cargo.lock` and `Cargo.toml`; for Go, `go.mod`. A CycloneDX JSON SBOM (`bom.json`, `*.cdx.json`) is read only when its path is given; discovery skips SBOMs in a directory. Nothing is installed, and project code is never run. A project can mix ecosystems; each is resolved on its own.

Other lock files (`yarn.lock`, `pnpm-lock.yaml`, `bun.lock`, `pdm.lock`, `pylock.toml`, and the locks of Ruby, PHP, Java/Gradle, .NET and others) are read through [osv-scanner](https://github.com/google/osv-scanner) 2, only when the user already has it installed. Never install, download or build osv-scanner yourself, and do not offer to. If the report says a lock file `needs osv-scanner`, tell the user that it is optional, that it was not found (the report says where the CLI looked), and point them to its official install page, https://google.github.io/osv-scanner/installation/; they decide whether to install it. osv-scanner queries osv.dev itself, so it is not run with `--offline`.

If the user pastes `pip freeze` output, save it to a temporary file and pass `--freeze-file <file>`. Versions from `pip freeze` take precedence over lock and declaration files. If the user pastes a CycloneDX JSON SBOM, save it to a temporary file ending in `.cdx.json` and pass that file as the path.

### 2. Run the CLI

The CLI lives in this skill's `scripts/` folder. Below, `<skill-dir>` is the folder that contains this `SKILL.md`; replace it with its absolute path. In Claude Code it is `${CLAUDE_SKILL_DIR}`.

```bash
PYTHONPATH="<skill-dir>/scripts" uv run --no-project --python ">=3.11" --with "packaging>=23" \
  python -m vulnerwise audit <path> --format md --lang en -o <temporary-report>.md
```

Without `uv`: `PYTHONPATH="<skill-dir>/scripts" python3 -m vulnerwise audit ...` (Python 3.11+ and `packaging` required).

Use options according to the request:

- `--format json`: when the user wants machine-readable output or all grouped findings;
- `--lang pt-BR`: when a Portuguese Markdown report is explicitly requested;
- `--bandit`: when unsafe code patterns are requested (eval, pickle, yaml.load, `shell=True`, secrets);
- `--offline`: for offline use or when requested; uses cache only;
- `--no-usage`: for large projects when import scanning is unnecessary (it looks for imports of Python packages, of npm packages in JavaScript and TypeScript files, and of Go modules in `.go` files);
- `--no-epss` / `--no-nvd`: when the user asks not to query those optional sources;
- `--no-osv-scanner`: when the user does not want an installed osv-scanner to be run.

The exit code is the first result:

| Code | Meaning | Next step |
|---|---|---|
| 0 | No confirmed vulnerability; complete analysis | Report with limitations |
| 1 | An affected dependency was found | Report findings and remediation |
| 2 | Path missing or no manifest found | Ask for the correct path, a lock file, an SBOM, or `pip freeze` output |
| 3 | No confirmed finding, but analysis is incomplete | Report missing evidence (floating versions, unavailable source, lock files not read, or dependencies not analysed) |

### 3. Read the report

Read the complete generated file before replying. It contains a risk summary, table ordered by severity, dependencies with indeterminate versions, remediation commands, source dates, and limitations. The meaning of each field is in [reference/report.md](reference/report.md); consult it when explaining a status, column, or JSON field.

### 4. Reply to the user

Reply in the user''s language, beginning with the question they asked. Use this structure:

1. **Summary**: overall risk, confirmed vulnerabilities and affected packages, active exploitation known to KEV, and whether the report is degraded. If the summary has a "Not analysed" row, name those lock files and dependencies: they were not checked, which is not the same as clean. "Nothing analysed" means no dependency could be checked at all.
2. **Findings**: the most severe rows (package, version, IDs, CVSS with source, KEV, EPSS, fixed version, probable usage). Report the total and where the complete list is.
3. **Indeterminate**: dependencies with floating or unknown versions and what resolves the uncertainty: pinning, a lock file (`poetry.lock`, `uv.lock`, `package-lock.json`, `Cargo.lock`; for Go, `go mod tidy` with go 1.17+; `yarn.lock`, `pnpm-lock.yaml` and `pdm.lock` with osv-scanner installed), or `pip freeze`.
4. **Remediation**: the remediation table and commands for the package manager detected in the project (pip, poetry, uv, pdm, npm, yarn, pnpm, bun, cargo, or go). For a transitive npm package, relay the note from the report on forcing its version (`overrides`, `resolutions`); for a crate of a Cargo workspace member, relay the note about that member's `Cargo.toml`; for a Go module replaced in `go.mod`, relay the note about its `replace` directive. For an SBOM, give the target versions only and relay why there are no commands.
5. **Sources and limits**: consulted sources with dates and limitations relevant to the case.

Every claim must come from the report: IDs, versions, CVSS scores, KEV presence, and fixed versions must be copied with source and query date. If data is absent, say that the source does not publish it. A result with no findings is "no confirmed vulnerability in the consulted sources", limited to the identified versions. A CVE absent from KEV is "not in the catalog". EPSS is a predicted probability of exploitation in the next 30 days, with a model date: a low EPSS is "low predicted probability", never "not exploited" or "safe", and it never changes the risk level. "Probable usage" means the package is imported, not that the flaw is exploitable; it is checked for Python packages, and for npm packages and Go modules with a heuristic (regular expressions over JavaScript, TypeScript and Go files) that the report labels as such; for Go, `govulncheck` tells whether the vulnerable symbol is actually called; say "heuristic" when you relay it. "Not checked" is not "unused". In degraded mode, name the unavailable source and limit the conclusion.

### 5. Offer remediation

Present commands and apply them only with the user''s confirmation. After upgrading, run the audit again: the target version is not checked against advisories that do not affect the current version.

## References

- [reference/report.md](reference/report.md): report sections, status, risk, and JSON fields.
- [reference/sources.md](reference/sources.md): data provenance, cache, offline mode, `NVD_API_KEY`, and unavailable sources.
- [reference/limitations.md](reference/limitations.md): reliability, false positives or negatives, and unsupported cases.
