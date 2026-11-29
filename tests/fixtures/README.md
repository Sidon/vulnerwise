# Test fixtures

## Recorded source responses (`sources/`)

These are real responses recorded from each source, some trimmed to the records the tests need. They are third-party data under their sources' terms, **not** under this repository's MIT licence.

| File | Source | Recorded | Licence or terms |
|---|---|---|---|
| `osv_querybatch.json` | [OSV.dev](https://osv.dev) API, `/v1/querybatch` (IDs and modified dates only) | 2026-11-24 | Per-source licences listed in the [OSV data sources](https://google.github.io/osv.dev/data/); the records here come from the GitHub Advisory Database and the PyPA Advisory Database, both [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/) |
| `osv_vuln_GHSA-6757-jp84-gxfx.json` | OSV.dev API, `/v1/vulns/GHSA-6757-jp84-gxfx`, a [GitHub Advisory Database](https://github.com/github/advisory-database) record | 2026-11-24 | [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/), © GitHub, Inc. and contributors |
| `osv_querybatch_ecosystems.json` | OSV.dev API, `/v1/querybatch` for `lodash@4.17.15` (npm), `time@0.1.43` (crates.io) and `golang.org/x/text@0.3.5` (Go); IDs and modified dates only | 2026-11-28 | As for `osv_querybatch.json`; the IDs come from the GitHub Advisory Database, RustSec and the Go vulnerability database |
| `osv_vuln_GHSA-p6mc-m468-83gw.json` | OSV.dev API, `/v1/vulns/GHSA-p6mc-m468-83gw`, a [GitHub Advisory Database](https://github.com/github/advisory-database) record (lodash, npm) | 2026-11-28 | [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/), © GitHub, Inc. and contributors |
| `osv_vuln_RUSTSEC-2020-0071.json` | OSV.dev API, `/v1/vulns/RUSTSEC-2020-0071`, a [RustSec Advisory Database](https://github.com/rustsec/advisory-db) record (time, crates.io) | 2026-11-28 | [CC0 1.0](https://creativecommons.org/publicdomain/zero/1.0/), as the record's `database_specific.license` states |
| `osv_vuln_GO-2021-0113.json` | OSV.dev API, `/v1/vulns/GO-2021-0113`, a [Go vulnerability database](https://pkg.go.dev/vuln/) record (golang.org/x/text) | 2026-11-28 | [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/), per the [golang/vulndb](https://github.com/golang/vulndb) README: "Database entries are distributed under the terms of the CC-BY-4.0 license." |
| `pip_audit.json` | Output of [pip-audit](https://github.com/pypa/pip-audit) for `pyyaml==5.3` and `requests==2.32.3`; the advisories come from the [PyPA Advisory Database](https://github.com/pypa/advisory-database) | 2026-11-24 | Advisory content [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/), © the PyPA Advisory Database contributors |
| `kev.json` | [CISA Known Exploited Vulnerabilities](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) catalog, trimmed to two entries | 2026-11-24 | [CC0 1.0](https://www.cisa.gov/sites/default/files/licenses/kev/license.txt). Use does not imply endorsement by CISA or DHS |
| `nvd_CVE-2020-14343.json` | [NVD](https://nvd.nist.gov) CVE API 2.0 | 2026-11-24 | NVD [terms of use](https://nvd.nist.gov/developers/terms-of-use). This product uses the NVD API but is not endorsed or certified by the NVD |
| `epss.json` | [FIRST EPSS](https://www.first.org/epss/) API, three CVEs (a fourth, unknown CVE shows that the API omits it) | 2026-11-25 | EPSS scores by FIRST, used under the [FIRST Services Terms of Use](https://www.first.org/about/policies/terms) for preventative cybersecurity purposes. FIRST requests attribution when EPSS data is used |
| `bandit.json` | Output of [Bandit](https://github.com/PyCQA/bandit) run on a small, deliberately unsafe `app.py` written for the tests | 2026-11-24 | Generated from code written for this project |

When you add a source, record one real response here and add a row to this table.

## Manifests (`manifests/`)

Hand-written manifests that exercise each reader. They are part of this repository and under its MIT licence.

## osv-scanner output (`osv_scanner/`)

Real output of [osv-scanner](https://github.com/google/osv-scanner) 2.7.1 (Apache-2.0), recorded on 2026-11-29 with `osv-scanner scan source --format json --all-packages --no-resolve --lockfile <file>`. Each directory holds a hand-written lock file (MIT, like the manifests above) and the `out.json` it produced, trimmed for the tests: the absolute path of `results[].source.path` is replaced by `/project/`, and each vulnerability is reduced to its `id`. The remaining `groups` (IDs, aliases, a severity score) come from the advisory databases named in the OSV.dev rows above, under the same terms. `version-*.txt` hold `osv-scanner --version` output; the 1.9.2 one was copied by hand from a 1.x install.

| Directory | Lock file | Ecosystem | Exit code |
|---|---|---|---|
| `yarn/` | `yarn.lock` (v1) | npm | 1 |
| `pnpm/` | `pnpm-lock.yaml` (v9) | npm | 1 |
| `pdm/` | `pdm.lock` | PyPI | 1 |
| `ruby/` | `Gemfile.lock` | RubyGems | 1 |

What the recording showed, used by the reader:

- Each package has `name`, `version`, `ecosystem` and `purl`, and no line or direct/transitive flag.
- Without `--all-packages`, packages with no advisory are left out.
- Exit 1 when advisories are found, 0 when none; 128 with no package (empty lock file); 127 on errors (missing file, invalid YAML), with an empty stdout.
- `--offline` without a local database also exits 127, even though it prints the package list; it is not used.
