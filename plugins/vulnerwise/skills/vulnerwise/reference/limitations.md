# Known limitations

## Coverage

- PyPI, npm, crates.io (Cargo) and Go modules, from manifests, from a CycloneDX JSON SBOM, or from the lock files osv-scanner reads (below). XML and SPDX SBOMs are not read. System dependencies, container images, bundled native extensions and packages from other indexes are not evaluated.
- Packages from git, a local path, a URL or an editable install have an unknown version: the declared number does not guarantee a match with a published release.
- Without a lock file or `pip freeze`, there are no transitive dependencies: only the declared ones are audited.
- `setup.py` is read statically; lists computed at runtime are not read (a warning says so). Neither is `pyproject.toml` with `dynamic = ["dependencies"]`.
- Constraints files (`-c constraints.txt`) are not audited: they do not install packages.
- Environment markers (`; python_version < "3.10"`, `sys_platform`) are not evaluated: the dependency is audited even if it does not apply to the current platform.
- Poetry constraints with `||` have no PEP 440 equivalent and become an unknown version.

### npm

- `package-lock.json`, `npm-shrinkwrap.json` and `package.json` are read directly. `yarn.lock`, `pnpm-lock.yaml` and `bun.lock` only through osv-scanner (below); without either lock, the `package.json` ranges are floating, so their findings are indeterminate.
- Workspaces are read, not resolved: each workspace's `package.json` is its own unit, and its ranges are not pinned by the root lock, so they can show as indeterminate even though the lock holds their versions.
- In a lockfile v1 (npm 5 and 6), every copy of a declared name counts as direct, since v1 does not record which copy the project asked for. v2 and v3 record it.
- Git, tarball, local-path and `npm:` alias dependencies in `package.json`, and dist-tags such as `latest`, have an unknown version. In the lock, an alias is read under the real package name.
- A `||` range is evaluated as the smallest interval that contains all its parts, and npm's pre-release rules are not applied. Both can only turn a "not affected" into an "indeterminate".

### Cargo

- Only crates from crates.io get a pinned version. Git crates and crates from other registries have an unknown version, since crates.io advisories may not describe them. Path crates are the project's own and are not audited.
- `Cargo.lock` does not mark dev or build dependencies; the group comes from the `Cargo.toml` next to it. A workspace member's `Cargo.toml` below the root `Cargo.lock` is covered by that lock; its dev or build groups are not shown.
- A `workspace = true` dependency in a member is read with an unknown version (the version lives in the root `Cargo.toml`); when the root lock pins the crate, the lock's version is what counts.
- Cargo's pre-release rules are not applied to requirements, which can only add indeterminate results.
- Rust's `target/` build directory is skipped because Cargo tags it with `CACHEDIR.TAG`; so is any directory tagged that way.

### Go

- `go.mod` is read on its own: since Go 1.17 it lists every module in the build at the selected version. A `go.mod` declaring an older `go` version (or none) may omit indirect modules, and the report warns about it. `go.sum` is not read, since it also lists versions that were not selected.
- `replace` directives are applied: a module replaced by another is audited as the replacement at its version; one replaced by a local directory has an unknown version, so its advisories are indeterminate. A required version removed by `exclude` is unknown too, since the go command builds a different one.
- Workspaces (`go.work`) are not read; each module's `go.mod` is audited on its own.
- The Go standard library (`stdlib` and `toolchain` advisories) is not evaluated: the `go` and `toolchain` directives give a minimum, not the toolchain that builds the binary. Use `govulncheck` for that, and for whether vulnerable symbols are actually called.

### CycloneDX SBOM

- Only JSON, spec versions 1.4 to 1.6 (others are read as 1.6, with a warning). An SBOM is read only when its path is given: in a directory it would repeat the lock files' findings or describe another build. It is never merged with the manifests next to it.
- A component's ecosystem comes from its purl. Components without a purl, or with another purl type (`pkg:maven`, `pkg:deb`, `pkg:gem`...), are named in the summary as not analysed, and a clean result then exits with 3 (incomplete).
- Versions are the ones the SBOM records; one the ecosystem's grammar cannot parse is unknown. A `pkg:golang` purl naming a package inside a module is queried as that path, which OSV may not know.
- Direct components are the ones the main component depends on in the `dependencies` graph; without that graph, all count as direct (a warning says so). `optional` and `excluded` scopes become the group.
- No upgrade commands and no import scan: the SBOM does not say which package manager built it, nor where the code is.

### Lock files read through osv-scanner

- `yarn.lock`, `pnpm-lock.yaml`, `bun.lock`, `pdm.lock`, `pylock.toml`, and the locks of Ruby (`Gemfile.lock`, `gems.locked`), PHP (`composer.lock`), Gradle, NuGet (`packages.lock.json`), Dart, Elixir, R, Conan and Haskell are read only through [osv-scanner](https://github.com/google/osv-scanner) 2, when it is already installed. vulnerwise never installs, downloads or builds it. It is looked for on `PATH`, then in `$GOBIN`, `$GOPATH/bin`, `~/go/bin` and the Homebrew directories; version 1 is not used.
- Only its package list is used: advisories are queried and evaluated by vulnerwise, as for every other manifest. osv-scanner still queries osv.dev itself, since it has no packages-only mode, so it is not run with `--offline`. `--no-resolve` is always passed, so it makes no deps.dev or Maven Central requests.
- Without osv-scanner (missing, version 1, `--no-osv-scanner`, `--offline`), or when it fails on a file, that lock file is named in the summary as not analysed and the exit code is 3. It is never counted as clean.
- osv-scanner gives no line and no direct/transitive flag. The evidence is the file; the direct ones come from the `package.json` or `pyproject.toml` next to the lock, and without it all count as direct (a warning says so).
- Packages of ecosystems vulnerwise has no version rules for (RubyGems, Packagist, Maven, NuGet...) are named as not analysed: their advisories are not evaluated.
- `pom.xml` and other declaration files are not handed to it.

## Evaluation

- No result is not proof that vulnerabilities are absent: it holds only for the sources consulted, at the stated date, and for the versions identified.
- Floating versions are never "affected" or "safe": the analysis says whether the range allows affected versions. `!=` exclusions are ignored (this widens the range, a conservative stance).
- The suggested fixed version is the lowest one outside the affected ranges of the current findings. It is not checked against advisories that do not affect the current version; re-run the audit after upgrading.
- Alias merging joins everything that shares any ID. When a source groups distinct CVEs under one ID (pip-audit does this for some PYSEC records), they become a single finding; every ID is still listed.
- EPSS is a statistical prediction for the CVE in general, not for this project. A low score is a low predicted probability, not evidence that the flaw is not exploited. It orders findings within a risk level and never changes the level. Advisories without a CVE have no EPSS score.
- The risk level does not consider exposure, authentication, configuration or the advisory's preconditions. It combines published CVSS and KEV; project context is left to whoever reads the report.
- Evaluation reasons, source details and warnings are in English in every report language.

## Probable usage and Bandit

- "Probable usage" detects imports, including `importlib.import_module` and `__import__` with a literal name. It does not detect use through plugins, entry points or strings built at runtime, nor whether the vulnerable function is called. Transitive dependencies are usually not imported by the project, which does not mean they are unused.
- The importable name comes from the project's virtual environment when there is one; otherwise from a table of known cases and the normalized name. Packages with an unusual module name may show as "import not found".
- For npm packages, the scan is a heuristic: regular expressions over `.js`, `.mjs`, `.cjs`, `.jsx`, `.ts`, `.mts`, `.cts` and `.tsx` files (not `.d.ts`, `.min.js`, `node_modules` or build output) for `import ... from`, `import "x"`, `export ... from`, `import()` and `require()` with a literal name. Comments are skipped, but an import written inside a string is counted, an import built at runtime or loaded by a bundler, framework or config file is missed, and a bundler alias that looks like a package name is taken as one. `node:` and Node built-in modules are never npm packages. Vue, Svelte and other single-file components are not read.
- For Go modules, the scan is a heuristic too: regular expressions over `.go` files (not under `vendor/` or `testdata/`) for single-line imports and `import ( ... )` blocks. An import path belongs to the module whose path is its longest prefix among every `go.mod` of the project, so a nested module is not credited to its parent. A module replaced by another in `go.mod` is audited under the replacement's path while the code imports the original one, so it reads "import not found". It says nothing about which symbols are called; `govulncheck` does.
- Rust crates are not checked ("not checked (no import scan for crates.io)").
- Bandit points out patterns, not confirmed vulnerabilities: it has false positives and false negatives. Its findings do not change the dependency risk.
