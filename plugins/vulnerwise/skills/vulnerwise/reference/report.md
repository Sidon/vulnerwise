# The vulnerwise report

## Markdown sections

| Section | Content |
|---|---|
| Degraded mode notice | Shown at the top when a required source (OSV.dev, CISA KEV) was unavailable, partial, or only available from stale cache. |
| Risk summary | Overall risk, dependency counts (direct/transitive, pinned/floating/unknown), confirmed, indeterminate, active exploitation, probable usage, unsafe code patterns (Bandit), not analysed (lock files not read, e.g. `yarn.lock (needs osv-scanner)`, and dependencies outside the supported ecosystems, named) and manifests read. "Nothing analysed" replaces the overall risk when no dependency could be checked. |
| Vulnerabilities in pinned versions | One row per package × vulnerability pair, sorted by risk, then KEV, then EPSS percentile, then CVSS. Followed by "Details" with the source summary, evaluation reason, risk reasons, EPSS with its model date, query date and links. |
| Dependencies with no determined version | One row per dependency with a range (`>=`, `~=`, Poetry `^`) or no version: how many advisories the range allows, highest CVSS, how many are in KEV, and a suggested lower bound. |
| How to remediate | Target version per package and commands for pip, poetry, uv, npm, cargo and go, plus pdm, yarn, pnpm and bun when their lock file is in the project; marks the package manager detected in the project (`poetry.lock`, `uv.lock`, `pdm.lock`, `package-lock.json`, `yarn.lock`, `pnpm-lock.yaml`, `bun.lock`, `Cargo.lock`, `go.mod`). yarn, pnpm and bun commands mirror the npm ones; a transitive package is forced with `resolutions` (yarn), pnpm's `overrides` or `overrides` (bun). A transitive pdm package gets `pdm update` and, if needed, `[tool.pdm.resolution.overrides]`. npm commands keep dev and optional dependencies in their section; a transitive npm package gets `npm update` and, if that is not enough, an `overrides` entry. Direct crates get `cargo add` (with `--dev`/`--build`); transitive ones and crates declared only by a workspace member get `cargo update -p crate@current --precise target`. Go modules get one `go get module@vX.Y.Z ...` followed by `go mod tidy`; a module that `go.mod` replaces gets a note to raise its `replace` directive instead. When a project spans several ecosystems, the tables gain an Ecosystem column. Components read from an SBOM get a target version and no command, with a note saying why. |
| Unsafe code patterns (Bandit) | Only with `--bandit`. High and medium severity in a table; low severity only counted. Does not change the dependency risk. |
| Consulted sources | Status and query date of each source. osv-scanner, when a lock file was offered to it, is listed first with its version, path and the files it read, or why it was not run; it is optional and never makes the report degraded. |
| Limitations and warnings | Fixed limitations and manifest-reading warnings (invalid lines, `-c`, dynamic dependencies). |

`--lang pt-BR` renders the same sections in Portuguese. Only the fixed labels are translated; evaluation reasons, source details and warnings stay in English.

## Version classification

- **pinned**: `==1.2.3`, `===1.2.3`, a lock file or `pip freeze` version, a bare Poetry version (`"1.2.3"`).
- **floating**: `>=`, `~=`, `<`, `==1.*`, Poetry `^`/`~`.
- **unknown**: no version, `*`, URL, git, local path, editable install.

Precedence per directory: `pip freeze` > lock > declaration. The lock entry inherits the "direct" flag and the group (dev, optional) from the declaration.

## Finding status

- **affected**: the pinned version is inside the affected range published by the source.
- **not affected**: the version is outside the published ranges, or the floating range reaches no published affected version. Shown only as a count ("Outside affected range").
- **indeterminate**: a floating version whose range allows affected versions, an unknown version, or a source that publishes no affected range.

## Risk

Published CVSS and the risk level of this analysis are kept separate.

- Level of each affected finding: the qualitative band of the highest CVSS score among the sources (9.0+ Critical, 7.0+ High, 4.0+ Medium, below that Low). A CISA KEV listing raises it to Critical. No CVSS: Indeterminate.
- † in the CVSS column: the sources disagree on severity; the highest was used.
- Overall risk: the most severe confirmed finding. No confirmed finding but an indeterminate dependency or a degraded source: Indeterminate. Only a complete analysis gives "No confirmed vulnerability".
- KEV: "Yes" (in the catalog), "not listed" (not in the catalog, which does not prove the absence of exploitation), "?" (KEV not queried).
- EPSS: FIRST's predicted probability that the CVE is exploited in the next 30 days, shown as `score (pNN)` where `pNN` is the percentile. With several CVEs in one finding, the highest percentile is shown. "no score": FIRST publishes none; "no CVE": the finding has no CVE ID, and EPSS scores CVEs only; "?": EPSS not queried. EPSS is a prediction, not evidence: a low value never means "not exploited", and it never changes the risk level.
- Usage: "probable (file:line)" when the package is imported; "import not found"; "not directly imported" for transitive dependencies; "—" when not checked. npm packages and Go modules are checked with a heuristic scan of JavaScript, TypeScript and Go files, so their cells read "probable, heuristic (file:line)", "import not found (heuristic)" or "not directly imported (heuristic)", and "not checked" when the scan did not run (`--no-usage`, an SBOM). crates.io packages read "not checked (no import scan for crates.io)". Usage never changes the risk level.

## JSON (`--format json`, `schema_version` "1")

Machine-readable values are lowercase identifiers. Fields named `label` or `*_label` are English display text and may change wording; do not branch on them.

| Field | Content |
|---|---|
| `overall_risk` | `critical`, `high`, `medium`, `low`, `indeterminate`, `none` |
| `degraded` | `true` if a required source failed |
| `counts` | `packages`, `findings`, `affected`, `unresolved_packages`, `not_affected` |
| `manifests[]` | `source`, `kind` (`declared`/`lock`/`environment`/`sbom`), `ecosystem` (`null` for an SBOM, whose components span ecosystems), `packages` (count) |
| `packages[]` | `name`, `ecosystem` (OSV name: `PyPI`, `npm`, `crates.io` or `Go`), `spec`, `pin` (`pinned`/`floating`/`unknown`), `version`, `direct`, `group`, `evidence` |
| `findings[]` | `package`, `id`, `aliases`, `cves`, `summary`, `status` (`affected`/`indeterminate`), `reason`, `fixed_version`, `cvss[]`, `risk` (`level`, `label`, `reasons`, `cvss`), `kev` (`listed`/`not_listed`/`unknown`), `epss` (`cve`, `score`, `percentile`, `date`, or `null`), `epss_checked` (`true` when EPSS was queried for every CVE of the finding), `usage` (`probable`/`not_found`/`unknown`), `usage_evidence`, `references`, `sources[]` (`name`, `url`, `retrieved_at`, `from_cache`) |
| `unresolved[]` | `package`, `reason`, `max_cvss`, `kev_count`, `suggested_floor` and the full list of `findings` |
| `remediation` | `upgrades[]` (`package`, `ecosystem`, `current`, `target`, `direct`, `fixes`, `without_fix`) and `commands` (`pip`, `poetry`, `uv`, `pdm`, `npm`, `yarn`, `pnpm`, `bun`, `cargo`, `go`; only the tools with something to upgrade) |
| `code_issues[]` | `file`, `line`, `rule`, `title`, `severity`, `confidence`, `text`, `cwe`, `url` |
| `sources[]` | `name`, `state` (`ok`, `cached`, `stale`, `partial`, `unavailable`, `skipped`), `label`, `detail`, `url`, `retrieved_at`, `required`, `degraded` |
| `warnings`, `limitations` | Manifest-reading warnings and fixed limitations |
| `not_analysed` | What could not be audited: dependencies as `name@version (reason)` (e.g. `log4j-core@2.14.1 (pkg:maven)`, `rack@2.0.0 (RubyGems: no version rules)`), and lock files not read as `path (needs osv-scanner)` or `path (osv-scanner failed)` |
