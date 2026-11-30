# Sources, cache and offline mode

## Sources

| Source | Role | Required | Endpoint |
|---|---|---|---|
| OSV.dev | Primary source. Aggregates the PyPA Advisory Database (PYSEC) and GitHub Security Advisories (GHSA). Batch query (`/v1/querybatch`) and details by ID (`/v1/vulns/{id}`). | yes | https://api.osv.dev/v1 |
| CISA KEV | Known active exploitation, per CVE. | yes | https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json |
| FIRST EPSS | Predicted probability of exploitation in the next 30 days, per CVE, with the model date. Queried for every relevant finding with a CVE. Used for ordering only. | no | https://api.first.org/data/v1/epss |
| NVD | CVSS score when OSV has no computable score (for example, only CVSS 4.0). Queried only for pinned-version findings without a score. | no | https://services.nvd.nist.gov/rest/json/cves/2.0 |
| pip-audit | Complement, only when it is on the PATH and only for pinned versions. | no | local executable |
| osv-scanner | Reads lock files vulnerwise has no reader for (`yarn.lock`, `pnpm-lock.yaml`, `bun.lock`, `pdm.lock`, `pylock.toml`...), only when osv-scanner 2 is already installed; only its package list is used. Never installed by vulnerwise. | no | local executable |
| Code usage | Import scan: Python with `ast`; JavaScript, TypeScript and Go with regular expressions (labelled heuristic). | no | local |
| Bandit | Unsafe patterns, only with `--bandit` and when it is on the PATH. | no | local executable |

A required source that fails makes the report degraded and rules out the conclusion "no confirmed vulnerability". An optional source that fails is listed as a limitation.

Records from different sources that share an ID (CVE, GHSA, PYSEC) are merged into one finding. The displayed ID follows the priority CVE > GHSA > PYSEC; the others become aliases. Affected ranges are combined (a conservative stance) and every CVSS score is kept.

CVSS 3.0/3.1 is computed from the vector published by OSV, following the FIRST specification. CVSS 4.0 only has a score when NVD publishes one.

## What leaves the machine

| Destination | What is sent |
|---|---|
| OSV.dev | Package names, ecosystems and versions; advisory IDs |
| NVD | CVE IDs, and `NVD_API_KEY` when set |
| FIRST EPSS | CVE IDs |
| CISA KEV | Nothing: the public catalog is downloaded whole |
| osv-scanner, pip-audit (only if installed and used) | They send package names and versions to their own sources (osv-scanner to osv.dev; pip-audit to its vulnerability service) |
| PyPI, through `uv` | The `packaging` library (and Python, if missing) is downloaded when the skill runs the CLI |

No source code, file contents, file paths or personal data are sent, and there is no telemetry. Each request carries a `vulnerwise/<version>` User-Agent. Responses are cached on the local disk (see below); reports are written only where the user or the agent asks.

## EPSS

Several CVEs go in one request: the `cve` parameter accepts up to 2000 characters, so the CLI sends at most 100 CVEs per request. The public limit is 1000 requests per minute, with no key. A CVE without a score is omitted by the API and shown as "no score". `--no-epss` turns the lookup off.

## NVD and the rate limit

Without a key, NVD accepts 5 requests every 30 s: the CLI waits 6.5 s between requests and queries at most 10 CVEs per run; the rest are reported as "not queried due to the rate limit". With `NVD_API_KEY` in the environment, the interval drops to 0.7 s and the limit rises to 100. `--no-nvd` turns the lookup off.

## Cache

Directory: `VULNERWISE_CACHE_DIR`, otherwise `$XDG_CACHE_HOME/vulnerwise`, otherwise `~/.cache/vulnerwise`. The `--cache-dir` option overrides it.

| Data | Valid for |
|---|---|
| OSV query per package/version | 6 h |
| Full OSV record | 7 days, invalidated when OSV reports a new `modified` date |
| KEV catalog | 24 h |
| NVD CVSS | 24 h |
| EPSS score per CVE | 24 h (FIRST publishes new scores daily) |

Policy for each lookup:

1. cache still valid: use it ("cached");
2. otherwise query the network and store the result ("queried");
3. network failed and a stale entry exists: use it ("stale cache (offline)", degraded mode);
4. network failed and nothing is cached: "unavailable".

The date shown for each source is the date of the original query, including when the data comes from the cache.

## Offline mode

`--offline` never touches the network: it uses the cache only, skips pip-audit, and marks anything not in the cache as unavailable. To prepare an offline audit, run the same audit once with network access.
