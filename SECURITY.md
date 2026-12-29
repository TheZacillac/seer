# Security policy

## Supported versions

Only the latest release of Seer gets security fixes. Upgrade before you report,
if you can: the issue may already be fixed.

## Reporting a vulnerability

Please report it privately, through GitHub's
[private vulnerability reporting](https://github.com/TheZacillac/seer/security/advisories/new),
not in a public issue or pull request.

Include what you found, the version, and how to reproduce it. Once a fix is
released, the advisory is published with credit to you, unless you'd rather
not be named.

## In scope

Weaknesses in Seer itself: the `seer` CLI, the Python package, `seer-api`
(REST and MCP), `seer-server`, the GitHub Action, and the release artifacts.
For example, a way past the SSRF guards, the API key or rate limits, remote
text that escapes into a terminal or Markdown, or a local file Seer writes
with the wrong permissions.

Findings that `seer audit` reports, or fails to report, about someone else's
domain are ordinary bugs: open an issue for those.

## Verifying a release

From v0.69.0, every release artifact on GitHub carries signed build provenance
(v0.68.0 was published to crates.io only):

```bash
gh attestation verify seer-cli-x86_64-unknown-linux-gnu.tar.xz --repo TheZacillac/seer
```
