# Security policy

This policy covers vulnerabilities in vulnerwise itself: the CLI, the Claude Code skill and the plugin manifests.

## Supported versions

| Version | Supported |
|---|---|
| 0.1.x | yes |

## Reporting a vulnerability

Please report it privately through GitHub: open the repository's **Security** tab and choose **Report a vulnerability**. Do not open a public issue.

Include the version, the command you ran, and what you expected compared with what happened. A minimal project or manifest that reproduces the problem helps most.

You can expect a first reply within 7 days. Once a fix is released, the advisory is published with credit to the reporter, unless you prefer otherwise.

## In scope

- Code execution or file access triggered by reading a project (manifests are parsed statically; `setup.py` must never be executed).
- A report that states a dependency is safe, or not affected, when the evidence does not support it.
- Leaking data to the network beyond the documented queries (package names, versions and CVE IDs sent to OSV.dev, CISA KEV, NVD and FIRST EPSS).
- Cache poisoning or path traversal in the cache directory.

## Out of scope

Errors in the advisory data itself (a wrong affected range, a missing CVE, a wrong score) belong to the source that publishes it: OSV.dev, the GitHub Advisory Database, the PyPA Advisory Database, NVD, CISA KEV or FIRST EPSS. vulnerwise reports what those sources publish, with their dates.
