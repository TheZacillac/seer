<div align="center">

# 🔮 Seer

**Domain intelligence at your fingertips.**

A high-performance, multi-interface domain utility suite — query WHOIS, RDAP, DNS, SSL, and more from the terminal, Python, REST API, or AI assistants.

[![CI](https://github.com/TheZacillac/seer/actions/workflows/ci.yml/badge.svg)](https://github.com/TheZacillac/seer/actions/workflows/ci.yml)
[![Crates.io](https://img.shields.io/crates/v/seer-cli.svg)](https://crates.io/crates/seer-cli)
[![Homebrew](https://img.shields.io/badge/dynamic/regex?url=https%3A%2F%2Fraw.githubusercontent.com%2FTheZacillac%2Fhomebrew-tap%2Fmain%2FFormula%2Fseer.rb&search=version%20%22(%5B%5E%22%5D%2B)%22&replace=%241&label=homebrew&logo=homebrew&logoColor=white&color=fbb040)](https://github.com/TheZacillac/homebrew-tap)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/rust-1.95%2B-orange.svg)](https://www.rust-lang.org)
[![Python](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org)

[Features](#-features) · [Quick Start](#-quick-start) · [CLI Usage](#-cli-usage) · [Python](#-python-library) · [REST API](#-rest-api) · [MCP Server](#-mcp-server)

</div>

---

## ✨ Features

<table>
<tr>
<td width="50%">

**🔍 Lookups & Discovery**
- **Smart Lookup** — concurrent RDAP + WHOIS with fallback; a WHOIS-only
  result is cross-checked against the live DNS delegation
- **WHOIS** — registrant, registrar, and expiration data
- **RDAP** — modern protocol for domains, IPs, and ASNs
- **Domain Info** — merged RDAP + WHOIS in a flat structure
- **Reverse DNS** — PTR lookups for IP addresses, or for a domain's addresses
- **TLD Info** — WHOIS server, RDAP endpoint, and registry
- **Subdomain Enumeration** — CT logs, with live/dead + takeover-risk classification and baseline diffing
- **Domain Availability** — check if a domain is registered, or blocked from
  registration by BSA GlobalBlock / GlobalBlock+

</td>
<td width="50%">

**🌐 DNS & Propagation**
- **DNS Resolution** — dig-style queries over 20 record types: status, CNAME chain, wildcard detection
- **DNS Trace** — follow the delegation down from the root servers (`+trace`)
- **Encrypted DNS** — DoT (`tls://`) and DoH (`https://`) transports
- **DNS Propagation** — 20 public resolvers across North America, Europe and Asia Pacific
- **DNS Monitoring** — track record changes over time
- **DNS Comparison** — compare records across two nameservers
- **DNSSEC Validation** — check DNSSEC configuration
- **NS Delegation Check** — parent delegation vs. zone NS, with lame-server probing

</td>
</tr>
<tr>
<td>

**🛡️ Security & Health**
- **Domain Status** — HTTPS and HTTP status, title, SSL, and expiration
- **SSL Chain Inspection** — full chain, SANs, key details, validity, legacy TLS 1.0/1.1 support
- **CAA Policy** — who may issue certs, vs. actual issuer
- **Email Posture** — SPF, DMARC, MTA-STS, TLS-RPT, BIMI, and DANE checks
- **Blocklists** — the domain, its web addresses and its mail hosts against DNS blocklists
- **Routing** — origin AS, announced prefix and RPKI validity of web, mail and nameserver addresses
- **Security Audit** — one graded A+–F assessment across email, web, TLS, DNS, takeover and registration, with a CI gate
- **Look-alike Detection** — confusable/homoglyph domains
- **Registration Drift** — diff live registration vs. a baseline
- **Domain Watchlist** — monitor expiring certs and registrations, and new audit findings, with optional webhook alerts
- **SSRF Protection** — blocks requests to private/reserved IPs

</td>
<td>

**⚡ Power Features**
- **Bulk Operations** — process domain lists with CSV export
- **Domain Diff** — side-by-side comparison of two domains
- **Field Extraction** — `--fields` (implies `--quiet`) for scriptable output
- **4 Output Formats** — human, JSON, YAML, markdown
- **Interactive REPL** — with tab completion and history
- **Environment Doctor** — one-shot config/DNS/direct-DNS/WHOIS/RDAP diagnosis
- **Semantic Exit Codes** — for CI/CD scripting
- **Shell Completions** — bash, zsh, fish, PowerShell (plus man pages)

</td>
</tr>
</table>

### 🏗️ Four Interfaces, One Core

```
┌──────────────────────────────────────────────────────────────────┐
│                        User Interfaces                           │
├─────────────┬─────────────┬──────────────┬───────────────────────┤
│  seer-cli   │   seer-py   │   seer-api   │       seer-api        │
│  Terminal   │   Python    │   REST API   │     MCP Server        │
└──────┬──────┴──────┬──────┴──────┬───────┴──────────┬────────────┘
       │             │             │                  │
       │             └─────────────┼──────────────────┘
       │                           │
       ▼                           ▼
┌──────────────────────────────────────────────────────────────────┐
│                          seer-core                               │
│                      Core Rust Library                           │
├──────────┬────────┬──────┬────────┬──────┬──────┬────────────────┤
│  WHOIS   │  RDAP  │ DNS  │ Status │ SSL  │ Bulk │   Diff/Watch   │
└──────────┴────────┴──────┴────────┴──────┴──────┴────────────────┘
```

---

## 🚀 Quick Start

### Install the CLI

**Homebrew** (macOS/Linux — prebuilt binary, no Rust toolchain required):

```bash
brew install TheZacillac/tap/seer
```

**Cargo** (builds from source):

```bash
cargo install seer-cli
```

Prebuilt binaries and shell/PowerShell installers for each release are also on
the [Releases page](https://github.com/TheZacillac/seer/releases).

### Run your first lookup

```bash
seer lookup example.com        # Smart RDAP + WHOIS lookup
seer dig example.com MX        # DNS query
seer status example.com        # HTTP, SSL, and expiration check
seer ssl example.com           # Full SSL chain inspection
seer                           # Launch interactive REPL
seer tui example.com           # Launch the full-screen TUI
```

Using Seer from Rust code instead? See [Rust Library](#-rust-library).

> **Requirements:** Rust 1.95+ · Python 3.10+ (for Python bindings/API)

---

## 📦 Packages

| Package | Type | Install | Description |
|---------|------|---------|-------------|
| **seer-core** | Rust library | `cargo add seer-core` | Core library — all business logic |
| **seer-cli** | Rust binary | `brew install TheZacillac/tap/seer` or `cargo install seer-cli` | The `seer` command-line tool |
| **seer-py** | Python extension | `pip install ./seer-py` | Python bindings via PyO3 (`import seer`); PyPI (`domain-seer`) planned |
| **seer-api** | Python package | `pip install -e .` | REST API + MCP server |
| **seer-server** | Rust binary | `cargo install --path seer-server` | HTTP server for websites (Axum) |

<details>
<summary><b>seer-cli vs seer-core — which do I need?</b></summary>

| | seer-cli | seer-core |
|---|----------|-----------|
| **What** | Executable binary | Rust library crate |
| **Install** | `brew install TheZacillac/tap/seer` or `cargo install seer-cli` | `cargo add seer-core` |
| **Use** | Run `seer` in your terminal | `use seer_core::*` in Rust code |
| **Provides** | Commands, REPL, formatted output | Structs, clients, async APIs |
| **Depends on** | seer-core internally | Nothing — it's the foundation |

</details>

---

## 💻 CLI Usage

### Interactive TUI

Launch the full-screen, keyboard-first terminal UI (Catppuccin Frappé, with a Latte light theme):

```bash
seer tui                  # start on the target prompt
seer tui example.com      # look up a domain on launch
```

The screen has four sections: **1 Domain** (the target, typed in place), **2 Function** (every capability, grouped), **3 Options** (the selected function's settings — hidden when it has none) and **4 Details** (the result). Each function pulls live data from the same `seer-core` engine as the CLI:

- **LOOKUP** — Overview · WHOIS · RDAP (Domain · IP · ASN) · Reverse DNS · Availability · TLD Info
- **DNS** — Records (type + nameserver) · DNSSEC · Compare (two resolvers) · Trace (from the root servers) · Propagation · Follow (live monitor)
- **SECURITY** — SSL / Cert · Status · Subdomains · HTTP Headers · Takeover · Audit
- **POWER** — Diff · Bulk (streaming + CSV export) · Watchlist · History

**Keys:** `Tab` / `Shift-Tab` next / previous section · `1`–`4` jump to a section · `j`/`k` move · `{` `}` previous / next group · `Space` go to any function by name · in Options `h`/`l` (or `←` `→`) change a value and `↵` edits a typed value · `r` raw output (json/yaml/markdown; `PgUp`/`PgDn` scroll) · `y` copy · `/` edit the domain · `:` command · `?` help · `:q` quit. Changing an option re-runs the function. In Details the status bar lists that function's own keys, and `?` shows them too. Audit, DNS records, HTTP Headers, Takeover and History show the selected row's full detail beneath the table there.

Subdomains, Takeover, Audit, Bulk and Follow query CT logs, probe hosts or live streams, so they run only when you press `↵` on them in Function (a failed lookup retries the same way), or use their `:` command where one exists, never just by moving onto them. Follow and Bulk take their inputs from Options (3), then start with `↵` in Function or Details. Removing a watched domain (`d`) and clearing history (`c`) ask for a second press.

**Commands (`:`):** `lookup`, `whois`, `rdap <domain|ip|AS####>`, `dig [@server] <name> [type] [+trace]`, `ssl`, `status`, `headers`, `takeover`, `audit`, `reverse <ip|domain>`, `tld <.tld>`, `compare <domain> <nsA> <nsB>`, `diff <a> <b>`, `set output <human|json|yaml|markdown>`, `theme <frappe|latte>`, `copy`, `q`.

The startup theme comes from `[tui] theme` in `~/.seer/config.toml` (`"frappe"` — the default — or `"latte"`; unknown names fall back to Frappé). Switch live with `:theme latte`.

### Command Mode

```bash
# Smart lookup (concurrent RDAP + WHOIS). When only WHOIS has the domain
# (no RDAP record), the parent zone's NS delegation is also queried and
# shown as "Nameservers (DNS)", with a note when WHOIS lags it.
seer lookup example.com

# Comprehensive domain info (merged RDAP + WHOIS)
seer info example.com

# WHOIS / RDAP
seer whois example.com
seer rdap example.com           # Domain
seer rdap 8.8.8.8               # IP address
seer rdap AS15169               # ASN

# DNS queries (dig-style: arguments in any order)
seer dig example.com             # A records (default)
seer dig example.com MX          # Specific record type
seer dig example.com A AAAA MX   # Several types, queried concurrently
seer dig example.com MX +short   # Values only, one per line (or --short)
seer dig example.com ANY         # Common types, fanned out ('*' works too)
seer dig -x 8.8.8.8              # Reverse lookup (PTR)
seer dig www.example.com +trace  # Delegation walk from the root servers (or --trace)
seer dig @8.8.8.8 example.com    # Custom nameserver (UDP), same as -s 8.8.8.8
seer dig @tls://1.1.1.1 example.com                           # DNS over TLS
seer dig example.com -s https://cloudflare-dns.com/dns-query  # DNS over HTTPS
seer dig '*.example.com'         # Wildcard record (quote it so the shell doesn't glob)

# DNS propagation & monitoring
seer prop example.com A
seer follow example.com 20 0.5       # 20 checks, 30s interval
seer follow example.com MX 10 1 --changes-only   # arguments in any order
seer follow example.com AAAA @1.1.1.1

# DNSSEC & DNS comparison
seer dnssec example.com
seer compare example.com MX @8.8.8.8 @1.1.1.1  # any order; type defaults to A
seer delegation example.com      # Parent delegation vs. zone NS + lame-server probe
                                 # (registry RDAP record when port 53 is blocked)

# Domain health & SSL
seer status example.com
seer ssl example.com
seer caa example.com              # CAA policy vs. actual cert issuer
seer posture example.com          # SPF / DMARC / MTA-STS email posture
seer headers example.com          # HTTP security headers + cookie flags, graded A+-F
seer audit example.com            # Graded security assessment across every category
seer audit example.com --fail-under B   # Exit 1 below a B (CI gate)
seer audit example.com --sarif audit.sarif --junit audit.xml   # Reports for CI
seer blocklist example.com        # DNS blocklists: domain, web and mail addresses (exit 1 when listed)
seer routing example.com          # Origin AS + RPKI validity of web, mail and NS addresses

# Security intel
seer confusables example.com      # Look-alike / homoglyph domains
seer drift example.com --record   # Diff registration vs. baseline, then update it
seer takeover example.com         # Subdomain takeover scan (exit 1 on findings)
seer takeover example.com --host app.example.com   # Check known hosts, skip CT lookup

# Abuse handling and portfolio
seer abuse https://shop.example.com/login   # Who to report it to: registrar, hosting, DNS, mail
seer parked example.com           # for sale / parked / redirect / live, with the evidence
seer stack example.com            # Providers behind DNS, mail and web
seer sweep example                # The label across 40 TLDs: registered, by whom, or free
seer sweep example --tlds com,net,de,fr
seer portfolio                    # Roll up the watchlist (exit 1 when one expires within 30 days, is not registered or could not be looked up)
seer portfolio domains.txt        # ...or a file, one domain per line
seer evidence example.com -o evidence.json   # Hashed capture: registration, DNS, cert, HTTP
seer evidence evidence.json --verify         # Exit 1 when the file was changed since

# DNS operations and mail reports
seer zone db.example.com --ns ns1.new-provider.net   # Zone file vs live answers (exit 1 on a difference)
seer report *.xml.gz tls-report.json   # Summarize DMARC aggregate and SMTP TLS reports
seer svcb example.com             # HTTPS record: ALPN, HTTP/3 and ECH advertisement

# Reverse DNS
seer reverse 8.8.8.8
seer reverse example.com         # PTR of each address it resolves to

# Discovery
seer avail example.com
seer subdomains example.com
seer subdomains example.com --resolve    # Resolve each name: live/dead + takeover risk
seer subdomains example.com --record     # Store a CT-log baseline
seer subdomains example.com --diff       # Exit 1 when new names appear (cron/CI)
seer tld .com

# Domain diff
seer diff example.com google.com

# Watchlist
seer watch add example.com www.example.com   # several at once; www. is kept
seer watch list
seer --format json watch list
seer watch                        # Check all watched domains
seer watch --fail-on warning      # Exit non-zero at warning severity (default: critical)
seer watch --webhook https://hooks.example.com/seer   # Also POST the report as JSON
seer watch --audit                # Also audit each domain; report findings new since last time
seer watch --certs                # Also report certificates issued since the last run (CT logs)
seer watch remove example.com

# Lookup history
seer history example.com
seer history --clear

# Local log file (off by default; never leaves this machine)
seer logs                         # status: on/off, level, folder, files
seer logs on --level debug        # sets [logging] in ~/.seer/config.toml
seer logs export --since 7d       # one JSON report: seer-logs-<date>-<time>.json
seer logs export --redact -o report.json   # names, IPs and emails tokenized
seer logs off
seer logs clear

# Bulk operations (with CSV export) — ops: lookup, whois, rdap, dig, prop,
# status, avail, info, ssl, caa, posture, confusables, blocklist, routing, audit
seer bulk lookup domains.txt
seer bulk status domains.txt -o results.csv
seer bulk dig domains.txt MX
seer bulk ssl domains.txt
seer bulk posture domains.txt
seer bulk blocklist domains.txt          # also: routing
seer bulk audit domains.txt              # grade, gate, counts and finding ids per domain
cat domains.txt | seer bulk avail -      # Read the list from stdin

# Environment diagnosis (config, DNS, direct DNS to the root servers, WHOIS port 43, RDAP bootstrap HTTPS)
seer doctor

# Scriptable field extraction
seer --fields registrar lookup example.com        # --fields implies --quiet
seer --fields certificate.issuer status example.com
seer --fields status,answers.name dig www.example.com

# Shell completions & man pages
seer completions bash >> ~/.bashrc
seer completions zsh >> ~/.zshrc
seer mangen ./man                 # Write seer.1 + one page per subcommand
```

A domain whose TLD is in neither seer's TLD catalog nor the Public Suffix
List gets a warning on stderr before the command runs (`Warning: .comm does
not appear to be a TLD — check the spelling`); the TUI shows it as a toast.
Both lists are compiled in, so the check costs nothing and can lag a newly
delegated TLD: it is advisory, the command still runs and its exit code is
unchanged. `seer bulk` does not warn.

`seer watch --webhook` (or `webhook_url` under `[watch]` in `~/.seer/config.toml` — the flag wins) POSTs the check-all report as JSON. Delivery is best-effort: a failed POST prints a stderr warning and never changes the exit code, and the URL passes the same SSRF guard as every other outbound request.

`seer watch --audit` (or `audit = true` under `[watch]`) also runs the [security audit](#security-audit) on every watched domain and compares it with the findings that domain's last audited run recorded in `~/.seer/audit-baselines.json`. Only findings that are new since then are reported, so a regression shows up once: a new High or Critical finding makes the domain critical, a new Medium or Low one a warning, and both reach the webhook in the report (`audit` on each result: `grade`, `complete`, `had_baseline`, `new`, `resolved`). The first audited run of a domain only records. An audit makes dozens of requests per domain, so at most three run at once. The same file keeps each domain's graded runs (the last 60), so the watch line shows the trend (`grade B — 0 new, 0 resolved (trend A → A → B)`, also `audit.trend` in JSON), and a grade that fell with no new finding to explain it is reported as an issue.

`seer watch --certs` (or `certs = true` under `[watch]`) reads the Certificate Transparency logs (crt.sh) for every watched domain and compares the unexpired certificates with the ones the last run saw, kept in `~/.seer/cert-baselines.json`. A certificate that appeared since is a warning naming its issuer, date and names (`certificates` on each result: `total`, `had_baseline`, `new`); the first run only records. A log that cannot be read is reported as an issue, and the baseline is kept so nothing issued meanwhile is missed.

`seer blocklist` asks ten DNS blocklists (Spamhaus SBL/XBL and DBL, SpamCop, Barracuda, PSBL, Mailspike, UCEPROTECT level 1, DroneBL, SURBL, URIBL) about the domain, its web addresses and the addresses of its first mail hosts. Several lists refuse queries that arrive through a large public resolver; a list that refused or failed is reported under `unavailable` and never counted as clean. Spamhaus gives public resolvers no data (through some it answers nothing at all), so seer first asks each Spamhaus list for its test entry and reports the list `unavailable` when that is missing; set `SEER_SPAMHAUS_DQS_KEY` to a free Spamhaus DQS key to get Spamhaus answers through any resolver. `seer routing` shows the origin AS and announced prefix of each web, mail and nameserver address (from Team Cymru's DNS service) and whether RPKI finds that route `valid`, `invalid`, `not-found` (no ROA) or `unknown` (from RIPEstat).

`seer abuse` joins the registrar's abuse contact (RDAP, else the WHOIS text) with the abuse contact of the network holding the web address, the first nameserver and the first mail host (the RIR's RDAP answer for each address). An IP address works too, and gives its network's contact. `seer parked` reads the nameservers, where the web address leads and the page wording; the verdict is a classification with its evidence listed, not proof. `seer stack` names providers from NS, MX and CNAME host names and falls back to the announcing network's name. `seer sweep` and `seer portfolio` make one registry lookup per name, five at a time; only a high-confidence "available" counts as available.

`seer evidence` captures registration, DNS, the served certificate and the HTTP response (headers, title and a SHA-256 of the body) and seals the bundle with a SHA-256 over its JSON. `--verify` shows the file is unchanged since Seer wrote it; it is not a third-party timestamp. `seer zone` asks one nameserver for every RRset in a zone file and lists the ones that are missing or different, plus structural problems in the file; it cannot see records the server has that the file lacks, and it does not compare TTLs or the SOA. `seer report` reads DMARC aggregate reports (XML) and SMTP TLS reports (JSON), plain or gzipped — extract zip attachments first — and ranks the sources failing DMARC. `seer posture` now lists each record an SPF record includes with its own DNS-lookup cost.

### Security Audit

`seer audit` runs one non-intrusive, graded assessment of a domain and turns
the results of the individual probes into findings with a severity, the
evidence behind it and a remediation hint:

- **Email** — SPF, DMARC (including whether external report destinations
  authorize the reports), DKIM (common selectors are probed), MX hosts
  (aliases, hosts with no address), MTA-STS, TLS-RPT, DANE, BIMI, DNS
  blocklists
- **Web** — security headers, cookie flags, HTTP-to-HTTPS redirect,
  `security.txt`, the HTTPS DNS record
- **TLS** — certificate chain (completeness, Certificate Transparency
  timestamps) and expiry, deprecated protocol versions (TLS 1.0/1.1), weak
  cipher suites (RC4, 3DES, export and NULL), CAA
- **DNS** — DNSSEC (deprecated algorithms, SHA-1 DS digests, NSEC3
  iterations, expired or expiring signatures), delegation health,
  nameservers that all sit in one network, allow zone transfers, answer
  recursive queries or have no IPv6 address, and RPKI validity of the
  nameservers' routes
- **Takeover** — dangling-CNAME exposure of the apex and `www`
- **Registration** — whether the name is registered at all, expiry and registrar locks

Each category starts at 100 and loses 60 / 25 / 10 / 3 points per Critical /
High / Medium / Low finding, its Low findings at most 10 together; the
overall score is the weighted average (Email, Web and TLS 20 each, DNS and
Takeover 15, Registration 10), rounded to the nearest point, and maps to a
letter: A 90–100, B 80–89, C 70–79, D 60–69 and F below 60, each passing
letter split by its last digit into minus (0–2), plain (3–6) and plus (7–9),
with 100 an A+. There is no E. `seer headers` uses the same scale. Any Critical finding caps the
overall grade at F, any High at C and any Medium at A, so A+ means nothing
worse than Low was found. A check that could not run (timeout, unreachable
source) is reported as incomplete and is never counted as a failure, but an
incomplete audit is held at A: A+ is never given for what was not checked.
Each category shows how many of its checks ran (`Email B (6/9)`), and the
report lists the biggest wins: the fixes that would raise the overall grade
most, with the points each is worth.

```bash
seer audit example.com                    # Findings + per-category grades
seer audit example.com --fail-under B     # CI gate: exit 1 below a B
seer audit example.com --baseline audit.json --record   # Accept today's findings
seer audit example.com --baseline audit.json            # CI gate: exit 1 on a new one
seer audit example.com --sarif audit.sarif              # Also write SARIF 2.1.0 (code scanning)
seer audit example.com --junit audit.xml                # Also write JUnit XML (CI test reports)
seer audit example.com --only email,tls                 # Run only these categories or checks
seer audit example.com --skip takeover --no-third-party # Leave checks out
seer audit --list-checks                                # What each opt-in check does
seer audit example.com --with tls.ct-issuers            # Also run an opt-in check
seer audit example.com --with all                       # Every opt-in check
seer audit example.com --with web.cors,web.ports         # Active probes (CLI only)
seer audit example.com --estate                         # The domain and every live subdomain
seer --format json audit example.com      # Machine-readable report
```

`seer audit` exits `1` on any Critical finding, when nothing could be graded,
or when the overall grade is below `--fail-under`. The JSON report carries
`overall` (with `capped_by` and `capped_incomplete` when a cap lowered the
letter), `categories` (each with `checks_ran` and `checks_total`), `findings`,
`runs` (every check's outcome), `top_fixes` (the biggest wins: `points` and the
`letter` after each fix), `complete` (false if any check was incomplete) and
`passed` (the gate result).

With `--baseline FILE` the gate changes: a finding the baseline accepts no
longer fails it, whatever its severity, and any new finding above Info does
(`--fail-under` still applies when given). The report gains a `baseline`
object listing the `new` and `resolved` findings. The file is small JSON
keyed by finding id and host, meant to be committed beside the pipeline
that reads it; `--record` rewrites it after reporting. A baseline recorded by
seer 0.70 or older holds no ports, CVEs or nameservers, so it accepts new ones
too; the report says when that applies, and `--record` fixes it. Finding
ids (`<category>.<check>.<condition>`) are stable, so they are safe to match
on in scripts. The overall deadline is `timeouts.audit_secs` (see
[Timeouts](#timeouts)).

`--only` and `--skip` choose checks by the name the report's `runs` list
gives them (`tls.cipher`, `email.blocklist`) or by category (`email`,
`web`, `tls`, `dns`, `takeover`, `registration`); `--skip` wins, and a name
that matches nothing is an error that lists the known ones. A check left
out is reported as not applicable (`skipped`) and does not count against
the grade. `--no-third-party` leaves out the checks that ask outside
services about the domain's addresses (DNS blocklists, Team Cymru,
RIPEstat, the CA's OCSP responder or CRL for `tls.revocation`, and crt.sh
for `tls.ct-issuers`). All of these can be made permanent:

```toml
[audit]
skip = ["takeover"]      # checks or categories every audit leaves out
with = ["tls.ct-issuers"] # opt-in checks every audit runs ("all" for every one)
third_party = false      # never ask reputation or routing services
```

#### Opt-in checks

Six checks are off until you name them, because they are slow, ask a
service with usage terms, or send the host requests a lookup would not.
`seer audit --list-checks` lists them with what each does.

| Check | Kind | What it does |
|-------|------|--------------|
| `web.exposure` | third-party | Ports and CVEs Shodan InternetDB has on file for the host (free for non-commercial use only) |
| `tls.ct-issuers` | third-party | Certificates crt.sh logged in the last 30 days from a CA the CAA record does not allow (slow on large domains) |
| `web.cors` | active | One GET with a made-up `Origin` |
| `web.exposed-files` | active | Asks for `/.git/HEAD`, `/.env`, `/server-status` and similar |
| `web.ports` | active | TCP connects (nothing sent) to risky ports |
| `dns.guess` | active | Looks up common internal names (`dev`, `staging`, `vpn`…) |

Turn them on for one run with `--with NAME` (comma-separated or repeated)
or `--with all`, or for every run with `with = [...]` under `[audit]`. In
the REPL: `audit example.com --with all`; in the TUI: the audit lens's
"Opt-in checks" option. A report lists the ones it did not run on one
"Opt-in checks not run" line (in JSON, each is in `runs` as not applicable
with the reason `opt-in`). `--skip` still wins over `--with`, and an
estate audit never runs them on subdomains. Active checks run only from
the `seer` CLI: run them only against domains you are allowed to test.

Beyond the per-category checks, the audit also looks at what the domain
depends on and what its mail hosts answer:

- **Dangling dependencies** (`dns.ns-domains`, `email.mx-domains`): a
  nameserver or mail host under a domain that anyone can register is a
  Critical (`dns.ns.dangling-domain`) or High (`email.mx.dangling-domain`)
  finding.
- **SMTP transport** (`email.smtp-tls`): each MX host is asked for
  `STARTTLS` on port 25 and its certificate is held against the domain's
  MTA-STS policy file and the host's TLSA records
  (`email.smtp.no-starttls`, `.cert-invalid`, `.mta-sts-mx-mismatch`,
  `.dane-mismatch`). No message is ever offered. Many networks block
  outbound port 25; the check is then incomplete, never clean.
- **SPF lookup budget**: `seer posture` reports how many of SPF's ten DNS
  lookups the policy uses (`spf.dns_lookups`), and nine or more is
  `email.spf.near-lookup-limit`. It also lists each record the policy
  includes or redirects to, with the record that named it and its own
  lookup count (`spf.includes`), so the budget can be traced to a sender.
- **Zone walking** (`dns.dnssec.zone-walkable`): a random name is asked
  for with DNSSEC on, and a denial whose NSEC record links two real names
  (so every name in the zone can be listed) is Low. NSEC3 and the minimal
  NSEC of online signers (RFC 4470, compact denial) are not flagged.
- **Wildcard DNS** (`dns.wildcard`): a random name under the domain that
  resolves means a `*` record answers for every name
  (`dns.wildcard.present`, Low).
- **Registry lock** (`registration.lock.registry`, Info): registrar locks
  alone, with no `serverUpdateProhibited` from the registry.
- **TLS 1.3** (`tls.protocol.no-tls13`, Low): the handshake settled on
  TLS 1.2 though the client offered 1.3.
- **Home page content** (`web.content`): one GET of `https://<host>/`;
  `http://` resources on the page (`web.content.mixed`) and scripts or
  stylesheets from another site with no `integrity` hash
  (`web.content.no-sri`) are Low.
- **Revocation** (`tls.revocation`, third-party): whether the live
  certificate is revoked, from the OCSP response the server staples, else
  the CA's OCSP responder, else its CRL (some CAs, Let's Encrypt among
  them, publish only CRLs). An answer counts only if it verifies against
  the issuer (or a responder the issuer certified) and is current; a
  revoked certificate is Critical (`tls.cert.revoked`), and a status
  nothing could verify leaves the check incomplete, never clean.
- **Exposed services** (`web.exposure`, opt-in, third-party): the
  ports and CVEs Shodan's InternetDB has on record for the host's
  addresses, without touching the host. A remote-desktop, database or
  management port (`web.exposure.risky-port`) and banner-matched CVEs
  (`web.exposure.cves`, unverified) are Medium; any other port besides
  80 and 443 is Info. Shodan offers InternetDB free for non-commercial
  use only, which is why it is opt-in.
- **Certificates from an unlisted CA** (`tls.ct-issuers`, opt-in,
  third-party): certificates crt.sh logged in the last 30 days whose
  issuer the domain's CAA policy does not allow
  (`tls.ct.issuer-not-in-caa`, Low). crt.sh is often slower than the
  audit's deadline for a large domain, which is why it is opt-in.
- **Active probes** (opt-in, CLI only): checks that send the host
  requests a passive lookup would not. They run only from the `seer` CLI
  when `--with` names them; the Python bindings, the REST API, the MCP
  server and `seer-server` report them as not applicable (`active probe`),
  so a shared server never probes hosts for strangers. Private and
  reserved addresses stay refused.
  - `web.cors`: one GET with a made-up `Origin`. An echoed origin with
    credentials allowed is High (`web.cors.any-origin-credentials`);
    without credentials, Low (`web.cors.any-origin`).
  - `web.exposed-files`: `/.git/HEAD`, `/.git/config`, `/.env`,
    `/server-status` and `/.DS_Store`, each counted only when the body
    looks like the file (`web.exposed-files.found`, at the worst file's
    severity: High for `.git` and `.env`).
  - `web.ports`: TCP connects (nothing sent) to the same risky ports as
    `web.exposure` on up to two of the host's addresses, eight at a time,
    2 s each (`web.ports.risky-open`, Medium).
  - `dns.guess`: A lookups of 29 common internal names (`dev`, `staging`,
    `admin`, `vpn`…) under the domain; skipped when a wildcard answers
    every name (`dns.guess.found`, Info).
- **OCSP stapling and HSTS preload**: `seer ssl` reports `ocsp_stapled`
  and warns when a must-staple certificate is served without a staple
  (`tls.cert.must-staple-unstapled`); `seer headers` reports whether the
  HSTS header meets the browser preload list's requirements
  (`hsts_preload`: `requested`, `eligible`, `missing`).

`--estate` audits the whole estate: the domain in full, plus the `web`,
`tls` and `takeover` checks on every live subdomain the Certificate
Transparency logs name (at most `--estate-limit`, default 25, up to 200).
The report gives the worst grade, each host's grade and counts, and every
finding above Info with the hosts that have it; the exit code is one gate
over all of them. It cannot be combined with `--baseline`, `--sarif` or
`--junit`.

`--sarif FILE` and `--junit FILE` write the same report for CI systems, in
addition to the normal output. SARIF has one rule per finding id and one
result per finding (Critical and High are `error`, Medium `warning`, Low
and Info `note`), with the host as its location. JUnit has one suite per
category: each check is a test (skipped when it was incomplete or did not
apply) and each finding is a test that fails when it is above Info; a last
`gate` suite has one test that fails, with the reason, whenever the gate
does (a grade below `--fail-under`, an ungraded audit). With `--baseline`,
accepted findings are `unchanged` in SARIF and pass in JUnit, so both files
agree with the exit code.

#### GitHub Action

The repository is also a composite action: it installs a release, runs the
audit, writes the Markdown report to the job summary, uploads the SARIF to
code scanning and fails the job when the gate fails.

```yaml
permissions:
  contents: read
  security-events: write          # for the SARIF upload
steps:
  - uses: actions/checkout@v7     # only needed for `baseline`
  - uses: TheZacillac/seer@vX.Y.Z # a release tag
    with:
      domain: example.com
      fail-under: B               # optional; default gate is "no critical finding"
      baseline: .seer/audit.json  # optional; only new findings fail
      skip: takeover              # optional
```

Other inputs: `no-third-party`, `sarif-file`, `upload-sarif`, `version`
(the Seer release to install: a tag, or `latest`). Used at a release tag, the
action installs that same release. Used at a commit (or a branch) it installs
the release named in that commit's `Cargo.toml`, or the latest one when that
release has not been published yet. It calls the binary by its full path, and
puts it on `PATH` for later steps, on Linux, macOS and Windows runners.
Outputs: `sarif-file`, `passed`.
It needs a Seer release that has `seer audit --sarif`.

Each domain is uploaded under its own code-scanning category,
`seer-audit/<domain>`, so a matrix over several domains keeps each one's
alerts. `<domain>` is the name as Seer normalizes it (`Example.com`,
`www.example.com` and `https://example.com/` are all `example.com`); up to
Seer 0.72 it was the input as typed, so an input in another spelling moves
to a new category once. Up to Seer 0.70 every domain shared one category, `seer-audit`. After
upgrading, the alerts filed under it stay open, because no new upload replaces
them. To close them, delete that configuration: **Security → Code scanning →
Tool status → seer → `seer-audit` → Delete configuration**, or with the GitHub
CLI, list the analyses with
`gh api repos/OWNER/REPO/code-scanning/analyses --jq '.[] | select(.category == "seer-audit") | .id'`
and delete each with
`gh api -X DELETE "repos/OWNER/REPO/code-scanning/analyses/ID?confirm_delete=true"`.

### DNS Queries

`seer dig` reports a query the way dig does: the response status, the header
flags, and the answer with any CNAME chain first, every record under its real
owner name. Like dig, it sends one query per record type straight to the
nameserver (the default upstream, Google Public DNS, unless `@server`/`-s`
names one) and shows the response exactly as the server sent it, header
flags included; the servers are asked in order, IPv4 first, over UDP and
again over TCP when the reply is truncated, and one that does not respond
passes the query to the next, within two DNS timeouts.

```
$ seer dig www.github.com

DNS A Records: www.github.com
─────────────────────────────
  status: NOERROR  flags: qr rd ra  server: default  time: 23 ms

  Answer:
    www.github.com  2944  CNAME  github.com.
    github.com        60  A      140.82.114.3

Note: DNS responses are not DNSSEC-validated
```

- **NXDOMAIN vs NODATA.** "Name does not exist (NXDOMAIN)" and "No AAAA
  records (NODATA — the name exists)" are told apart, each shown with the
  zone's SOA when the server sends it. Behind a CNAME chain the chain is
  shown and the verdict is about its last target — "The CNAME target
  gone.example.net. does not exist (NXDOMAIN)" for a dangling CNAME — or,
  from a server that does not recurse, says it returned the CNAME without
  following it. SERVFAIL, REFUSED and other response codes (EDNS extended
  ones such as BADVERS included) are reported as the status, not as errors.
  A referral — an `@server` that serves only a parent zone pointing at the
  child zone's nameservers, with the `aa` flag clear — reads "No answer:
  referral to <zone>", which says nothing about whether the name exists.
- **Special-use names.** `localhost`, `127.in-addr.arpa` (`-x 127.0.0.1`),
  `invalid`, `onion` and the other RFC 6761 names are answered by seer's
  resolver itself and never sent to a server; the result says so (`server:
  none`, no flags and a note; `answered_locally: true` in JSON).
- **Wildcards.** For a name below its registrable domain (`www.example.com`,
  not `example.com`), a random sibling (`seer-probe-….example.com`) is queried
  alongside (never for a special-use name). When it resolves too, a note says
  a wildcard answers there and whether this answer matches it (likely
  wildcard-synthesized) or differs.
- **Record types.** `HTTPS` and `SVCB` (priority, target and parameters such
  as `alpn`, `ipv4hint` and `ech`) and the DNSSEC key-rollover records `CDS`
  and `CDNSKEY` are supported — see [DNS Record Types](#-dns-record-types).
  `ANY` queries A, AAAA, CNAME, MX, NS, TXT, SOA, CAA, HTTPS, DS and DNSKEY
  concurrently and merges the answers, since servers may answer a real `ANY`
  query minimally (RFC 8482).
- **`+short` / `--short`** prints only the values, one per line (CNAME targets
  first), and nothing when there is no answer. It ignores `--format` and
  can't be combined with `-q`/`--fields`. A `+trace +short` that stopped
  early prints why on stderr and exits `1`.
- **`+trace` / `--trace`** asks one server of each zone directly, from the
  root servers down, and shows one hop per delegation level: the server and
  address, the status, the referral or the answer, and any servers that
  failed. A server that fails or gives a lame (empty, non-authoritative)
  reply is passed over for the zone's next one, and each server is asked
  over IPv4 first, then over IPv6 when this host has no IPv4 route. The
  whole walk gets six DNS timeouts (30s by default) and otherwise stops with
  the hops so far and an error. It takes one record type and no nameserver,
  and reports a CNAME answer without following it (an NXDOMAIN beside a
  CNAME, which the zone's server followed itself, names the target that
  does not exist). Every server address is checked against private and
  reserved ranges before it is queried.
- **Scripting.** `--format json` / `yaml` prints the result object (`name`,
  `record_type`, `server`, `answered_locally`, `status`, `flags`, `answers`,
  `authority`, `wildcard`, `query_time_ms`, and for `ANY` `failed_types`,
  the types that got no reply), or an array of them for several
  types, and `--quiet --fields` picks values from it. When some of several
  types fail, the rest still print, each failure is reported on stderr, and
  the command exits `1`.

The REPL's `dig` takes the same arguments. `seer reverse <ip>` is unchanged:
it returns just the PTR records (a JSON list), where `seer dig -x <ip>`
returns the full result.

### Output Formats

```bash
seer --format human lookup example.com      # Colored, human-readable (default)
seer --format json lookup example.com       # JSON
seer --format yaml lookup example.com       # YAML
seer --format markdown lookup example.com   # Markdown table
```

### Exit Codes

Every command follows the same contract, so `$?` is safe to gate cron jobs and CI on:

| Code | Meaning |
|------|---------|
| `0` | Success (and, for check commands, the check passed) |
| `1` | Operational error (network, parse, invalid input) — or a check command's negative result |
| `2` | Usage error (bad flags or arguments) |

Check commands exit `1` on a negative result even when the command itself ran fine:

| Command | Exits `1` when… |
|---------|-----------------|
| `seer status` | HTTP status is missing or non-2xx, the SSL cert is invalid or expires within 30 days, or the domain expires within 30 days |
| `seer avail` | The domain is **not** available (already registered, or blocked by GlobalBlock) |
| `seer dnssec` | The zone's status is anything other than `signed` (i.e. `unsigned`, `partial`, or `misconfigured`) |
| `seer compare` | The two nameservers give different answers (response code, CNAME chain or record set) |
| `seer delegation` | The parent's delegation NS set and the zone's own NS RRset are out of sync, or any delegated server answers lamely |
| `seer audit` | Any **Critical** finding, nothing could be graded, or the overall grade is below `--fail-under` |
| `seer blocklist` | Any blocklist lists the domain or one of its addresses (a list that refused the query does not fail the check) |
| `seer takeover` | Any host is `vulnerable` or `potential` (a host that could not be checked is `inconclusive` and does not fail the scan) |
| `seer doctor` | Any check reports **FAIL**. `WARN` (degraded but usable, e.g. a malformed config file running on defaults) still exits `0` |
| `seer drift` | Material drift is found vs. the stored baseline (a first run with no baseline exits `0`) |
| `seer subdomains --diff` | New names appeared vs. the stored baseline (removals and a missing baseline exit `0`) |
| `seer watch` | Issues at or above the `--fail-on` threshold: `critical` (default) fails only on critical issues, `warning` fails on warnings too. `add`/`remove`/`list` exit `0` on success |
| `seer bulk` | **Every** domain in the batch failed — partial failures exit `0`, since per-row status is already in the CSV/JSON output |

`seer dig` is not a check command: as with dig, any answer the server gave
exits `0` — NXDOMAIN, NODATA, SERVFAIL and REFUSED included, and a `+trace`
that stopped early reports where. It exits `1` on invalid arguments, a
timeout or other failure to get an answer, when any of several record
types failed, or when a `+trace +short` stopped early (its values alone
could not say so).

`seer reverse <domain>` is not a check command either. It looks up the PTR
records of each of the domain's addresses (the first 16) and prints every
name it found. When one of those lookups fails, it reports that address and
its error on stderr and exits `1`, as `dig` does when one of several types
fails, so a script can tell an incomplete list from a full one. When the
domain has no address, it exits `1` too. Up to 0.70 it sent one PTR query
at the domain name itself, which always came back empty and exited `0`.

All other commands exit `0` on success and `1` on error. With `--format json`, `yaml`, or `markdown`, errors are written to stderr in that format (e.g. `{"error": "..."}`) instead of colored prose.

### Interactive REPL

Launch by running `seer` with no arguments:

```
$ seer
seer> lookup example.com
seer> dig github.com MX
seer> dig @1.1.1.1 www.github.com A AAAA +short
seer> status cloudflare.com
seer> delegation example.com
seer> doctor
seer> set output json
seer> help
seer> exit
```

Features: command history (`~/.seer_history`), tab completion, loading spinners, persistent session state.

Small conveniences:

- A command typed without its domain runs on the last one: after
  `lookup example.com`, a bare `ssl` runs `ssl example.com`.
- A bare IP address runs `reverse` and then `rdap`; a bare `AS15169` runs `rdap`.
- `help <command>` shows that command's usage, aliases and tips.
- A mistyped command gets a suggestion ("Did you mean `whois`?"), and the
  command word turns green as you type a real one, red when it isn't one.
- A command that takes 2 seconds or more says how long (`Done in 4.2s`),
  and a `bulk`, `audit` or `follow` that ran 10 seconds or more rings the
  terminal bell when it ends.

The welcome screen suggests starter commands for the last domain you
queried (`example.com` on a first run), shows the watchlist count and any
non-default output format or nameserver, and adds a tip. It reads local
state only — nothing is sent at startup — and is skipped when stdout is not
a terminal. `[repl] banner` in `~/.seer/config.toml` sets its size: `"full"`
(the default), `"compact"` (one line) or `"off"`.

---

## 🐍 Python Library

```python
import seer

# Smart lookup
result = seer.lookup("example.com")

# WHOIS / RDAP
whois = seer.whois("example.com")
rdap  = seer.rdap("8.8.8.8")                     # Auto-routes IP / ASN / domain (alias: rdap_auto)
rdap  = seer.rdap_domain("example.com")
rdap  = seer.rdap_ip("8.8.8.8")
rdap  = seer.rdap_asn(15169)

# DNS
answer      = seer.dig("example.com", record_type="MX", nameserver="tls://1.1.1.1")
records     = answer["answers"]                  # Also: status, flags, authority, wildcard
trace       = seer.dns_trace("www.example.com")  # Hops from the root servers down (dig +trace)
propagation = seer.propagation("example.com", record_type="A")
delegation  = seer.delegation("example.com")     # Parent vs. zone NS + lameness
follow      = seer.dns_follow("example.com", "A", iterations=3, interval_minutes=1.0)
seer.cancel_follow()                             # Stop a running dns_follow from another thread
types       = seer.record_types()                # The 20 supported record types

# Domain health & SSL
status = seer.status("example.com")
ssl    = seer.ssl("example.com")
dnssec = seer.dnssec("example.com")
caa    = seer.caa("example.com")

# Security intel
posture     = seer.posture("example.com")        # SPF / DMARC / MTA-STS
headers     = seer.headers("example.com")        # HTTP security headers, graded A+-F
audit       = seer.audit("example.com")          # Graded security assessment (all categories)
takeover    = seer.takeover("example.com")       # Subdomain takeover scan
confusables = seer.confusables("example.com")    # Look-alike domains
blocklist   = seer.blocklist("example.com")      # DNS blocklists (domain, web, mail)
routing     = seer.routing("example.com")        # Origin AS + RPKI validity
abuse       = seer.abuse("example.com")          # Abuse contacts: registrar, hosting, DNS, mail
parked      = seer.parked("example.com")         # for-sale / parked / redirect / live
stack       = seer.stack("example.com")          # DNS, mail and web providers
service     = seer.https_service("example.com")  # HTTPS record, HTTP/3 and ECH

# Availability & info
available = seer.availability("example.com")
info      = seer.info("example.com")
tld       = seer.tld_info(".com")                # WHOIS server, RDAP endpoint, registry
tlds      = seer.all_tlds()                      # Every TLD seer knows about

# Comparison & enumeration
diff       = seer.diff("example.com", "google.com")
comparison = seer.dns_compare("example.com", "A", "8.8.8.8", "1.1.1.1")
subdomains = seer.subdomains("example.com")
classified = seer.subdomains_classify("example.com")  # live/dead + takeover risk

# Bulk operations
results = seer.bulk_lookup(["example.com", "google.com"], concurrency=10)
results = seer.bulk_status(["example.com", "google.com"])
results = seer.bulk_dig(["example.com", "google.com"], record_type="A")
results = seer.bulk_info(["example.com", "google.com"])
results = seer.bulk_ssl(["example.com", "google.com"])
results = seer.bulk_availability(["example.com", "google.com"])
results = seer.bulk_whois(["example.com", "google.com"])
results = seer.bulk_propagation(["example.com"], record_type="A", concurrency=5)

# bulk_* calls return one dict per domain:
#   {"operation": {"type": ..., "domain": ...}, "success": bool,
#    "data": ... or None, "error": str or None, "duration_ms": int}
# Every bulk_* call takes an optional keyword-only progress callback
results = seer.bulk_lookup(domains, progress=lambda done, total, domain: print(f"{done}/{total} {domain}"))

# SSRF helpers (used by seer-api before any user-supplied connect target)
seer.validate_public_host("example.com", 443)   # ValueError on reserved/private addresses
seer.nameserver_target("tls://1.1.1.1")          # ("1.1.1.1", 853); None if the spec is invalid
seer.normalize_host("https://WWW.Example.com/")  # "www.example.com"; None if it is not a valid host

# seer-core's shared contract (what seer-api enforces, read rather than copied)
seer.error_status_table()                        # [(ValueError, 400), (TimeoutError, 504), ...]
seer.contract()                                  # input limits and per-minute rate-limit classes
seer.clean_message("bad\x1b[31m text")            # control characters removed, length capped

# Errors: ValueError (invalid input), TimeoutError, ConnectionError (WHOIS
# connect), or a seer.SeerError subclass (a RuntimeError): RateLimitedError,
# WhoisServerNotFoundError, DnsError, UpstreamError, LookupFailedError,
# ParseError, TlsError, ConfigError
try:
    seer.whois("example.zz")
except seer.WhoisServerNotFoundError:
    pass
```

<details>
<summary><b>Example: Check SSL Certificate</b></summary>

```python
status = seer.status("example.com")
if cert := status.get("certificate"):
    print(f"In date:      {cert['is_valid']}")  # the dates only, not trust
    print(f"Name matches: {cert['hostname_verified']}")
    print(f"Expires:      {cert['valid_until']}")
    print(f"Days left:    {cert['days_until_expiry']}")
```

</details>

---

## 🦀 Rust Library

```toml
[dependencies]
seer-core = "0.72"
tokio = { version = "1", features = ["full"] }
```

```rust
use seer_core::{SmartLookup, DnsResolver, RecordType, StatusClient};

#[tokio::main]
async fn main() -> seer_core::Result<()> {
    // Smart lookup (RDAP and WHOIS raced; RDAP preferred)
    let lookup = SmartLookup::new();
    let result = lookup.lookup("example.com").await?;
    println!("registrar: {:?}", result.registrar());

    // DNS resolution
    let resolver = DnsResolver::new();
    let records = resolver.resolve("example.com", RecordType::MX, None).await?;
    for record in records {
        println!("{}: {}", record.record_type, record.data);
    }

    // The whole response, as dig reports it: status, flags, CNAME chain, ...
    let answer = resolver.query("www.example.com", RecordType::A, None).await?;
    println!("{} with {} answers", answer.status, answer.answers.len());

    // Domain status check: HTTPS after redirects, plain HTTP beside it
    let client = StatusClient::new();
    let status = client.check("example.com").await?;
    println!("HTTPS: {:?} at {:?}", status.http_status, status.final_url);
    println!("HTTP: {:?}", status.plain_http.map(|p| p.status));

    Ok(())
}
```

See [docs.rs/seer-core](https://docs.rs/seer-core) for the full API reference.

---

## 🌍 REST API

```bash
seer-api   # Starts on http://127.0.0.1:8000 (loopback-only by default)
```

Each lookup is a `GET` endpoint (`/lookup/{domain}`, `/dns/{domain}/{record_type}`,
`/dns/trace/{domain}`, `/ssl/{domain}`, `/audit/{domain}`, `/takeover/{domain}`, …). `lookup`,
`whois`, `dns`, `propagation`, `status`, `ssl`, `availability`, and `info`
also accept a `POST …/bulk` domain list, and all but `availability` and
`info` can stream bulk results as Server-Sent Events from `…/bulk/stream`.
The full endpoint table is in
[seer-api/README.md](seer-api/README.md#endpoints).

**Secure by default:** the server binds loopback only, refuses a non-loopback
`SEER_HOST` without `SEER_API_KEY`, serves `/docs` only when
`SEER_DOCS_ENABLED=true`, and refuses multi-worker runs on the in-memory
rate-limit store. See
[Deployment defaults](seer-api/README.md#deployment-defaults).

```bash
# Examples
curl http://localhost:8000/lookup/example.com
curl http://localhost:8000/dns/example.com/MX
curl "http://localhost:8000/dns/trace/www.example.com?record_type=AAAA"
curl -X POST http://localhost:8000/lookup/bulk \
  -H "Content-Type: application/json" \
  -d '{"domains": ["example.com", "google.com"]}'
```

API docs (when `SEER_DOCS_ENABLED=true`):
[Swagger UI](http://localhost:8000/docs) · [ReDoc](http://localhost:8000/redoc)

---

## 🌐 HTTP Server (seer-server)

A Rust server that serves the single-domain lookups as JSON, for websites.
It runs alongside `seer-api` and uses the same paths and response shapes;
bulk jobs, streaming and MCP stay in `seer-api`.

Put it behind a reverse proxy that terminates TLS (Caddy, nginx,
Cloudflare), list that proxy in `trusted_proxies`, and set
`public = true` to let browsers call it without a key.

```bash
cargo install --path seer-server
SEER_API_KEY=$KEY seer-server            # listens on 127.0.0.1:8001
curl -H "Authorization: Bearer $KEY" http://127.0.0.1:8001/lookup/example.com
```

| Route | Returns |
|-------|---------|
| `/lookup/{domain}` | Registration data (RDAP first, WHOIS fallback) |
| `/whois/{domain}` | WHOIS |
| `/rdap/domain/{domain}`, `/rdap/ip/{ip}`, `/rdap/asn/{asn}` | RDAP |
| `/availability/{domain}` | Whether the domain can be registered |
| `/tld/`, `/tld/{tld}` | Known TLDs; one TLD's WHOIS/RDAP servers |
| `/dns/{domain}/{record_type}` | A DNS query, reported as `dig` does (`?nameserver=` needs the key) |
| `/ssl/{domain}` | Certificate chain and warnings |
| `/status/{domain}` | HTTP status, title, certificate, expiry |
| `/health` | `{"status": "healthy"}`; no key needed |

With the key, the server also answers every other single-domain
operation:

| Route | Returns |
|-------|---------|
| `/info/{domain}` | Registration data merged into flat fields |
| `/dnssec/{domain}` | DNSSEC chain report |
| `/delegation/{domain}` | Parent vs child NS records, lame servers |
| `/propagation/{domain}/{record_type}` | One query across public resolvers |
| `/dns/trace/{domain}` | The walk from the root servers (`?record_type=`, default `A`) |
| `/dns/compare/{domain}` | One query on two servers (`?server_a=&server_b=`, `?record_type=`) |
| `/caa/{domain}` | CAA policy |
| `/blocklist/{domain}` | DNS blocklist check (domain, web and mail addresses) |
| `/routing/{domain}` | Origin AS and RPKI validity of web, mail and NS addresses |
| `/abuse/{domain}` | Abuse contacts: registrar, hosting, DNS and mail networks |
| `/parked/{domain}` | Parked, for sale, redirecting or live |
| `/stack/{domain}` | Providers behind DNS, mail and web |
| `/svcb/{domain}` | HTTPS record, HTTP/3 and ECH advertisement |
| `/posture/{domain}` | SPF, DMARC, MTA-STS, TLS-RPT, BIMI, DANE |
| `/headers/{domain}` | HTTP security headers |
| `/diff/{domain_a}/{domain_b}` | Two domains side by side |
| `/subdomains/{domain}` | Names from CT logs (`?resolve=true` classifies them; `?concurrency=`) |
| `/takeover/{domain}` | Subdomain takeover exposure (`?concurrency=`) |
| `/confusables/{domain}` | Registered look-alike domains (`?concurrency=`) |
| `/audit/{domain}` | The graded security audit (`only`, `skip`, `third_party=false`; `format=sarif` or `format=junit`) |

Callers are **keyed** (`Authorization: Bearer $SEER_API_KEY`) or, when
`public = true`, **anonymous**. A wrong key is always a 401. Errors are
`{"detail": "..."}`. Without `public = true` the server refuses to start
unless `SEER_API_KEY` is set, and it refuses to start on a config file
it cannot parse or that has a setting it does not know.

Every route is rate-limited per caller: anonymous callers by client
address (IPv6 by /64), keyed callers at `keyed_rate_multiplier` times
the limit. Over the limit is a 429 with `Retry-After`. Successful
answers are cached for `cache_ttl_secs` and sent with a matching
`Cache-Control`, so your proxy or CDN can reuse them too. At most
`max_in_flight` lookups run at once (anonymous callers share half, and
one anonymous client may have `max_in_flight_per_client` of them); a
request that cannot get a slot within `request_timeout_secs` is a 503,
and a lookup still running at that deadline is a 504.

Answers to keyed requests are sent `Cache-Control: private`, so a CDN in
front never stores them. The heaviest operations (audit, trace,
subdomains, takeover, confusables) also share a pool of 8 slots. The
audit runs under its own deadline, `[timeouts] audit_secs` plus 5
seconds from the moment it starts. The others use
`request_timeout_secs`. The two that read Certificate Transparency logs
(subdomains, takeover) give the logs two-thirds of it, counted from the
request's arrival. crt.sh may use all of that; once a third of it has gone
without an answer (two-thirds without `SEER_CERTSPOTTER_API_KEY`, to spare the
small keyless quota), Cert Spotter is asked alongside, and its answer is used
only when crt.sh has none in time. So a slow crt.sh no longer turns into a
504, and a late crt.sh answer is still used. Raise `request_timeout_secs` (up to 120) to give both
more time. A very large zone may still not finish; that is a 504, and
nothing is cached.

List only your reverse proxies in `trusted_proxies`. Any address inside
a trusted range can choose the address it is rate-limited as, so a
private network such as `10.0.0.0/8` draws a startup warning and
a range broader than a `/8` (IPv4) or a `/16` (IPv6) is refused.

`SEER_API_KEY` must be at least 16 characters (`openssl rand -hex 32`
makes a good one) of printable ASCII; any other key stops the server. A client that presents
ten wrong keys in a minute gets a 429 until the minute ends. Behind a
reverse proxy that is not in `trusted_proxies`, every request comes from
the proxy, so ten wrong keys from anyone lock the key out for everyone
for that minute; the server warns at startup when `trusted_proxies` is
empty. A connection
that does not send a complete request within `header_timeout_secs` is
closed, and so is one that leaves a response unread for
`write_timeout_secs`. A request head over 32 KiB gets a 431. At most `max_connections` are open at once, and
`max_connections_per_client` from one address (an IPv6 client is its /64);
connections from `trusted_proxies` and from this machine are not counted
per client. These caps make a connection flood cost more addresses, not
stop it: a listener exposed straight to the internet (above all over IPv6,
where one allocation holds many /64s) belongs behind a proxy that limits
connections.

Configure it in `~/.seer/config.toml`:

```toml
[server]
bind = "127.0.0.1:8001"                  # the proxy forwards here
public = false                           # true: anonymous callers get the first table of routes
cors_origins = ["https://example.com"]   # browser origins allowed to read responses
trusted_proxies = ["127.0.0.1"]          # whose X-Forwarded-For to believe (IPs or CIDR)
keyed_rate_multiplier = 10               # keyed callers' limit, as a multiple (1-100)
request_timeout_secs = 30                # one request's deadline (1-120)
max_in_flight = 64                       # lookups at once (2-1024)
max_in_flight_per_client = 4             # ... per anonymous client (1-64)
cache_ttl_secs = 60                      # reuse successes this long; 0 = off (0-3600)
header_timeout_secs = 10                 # close a connection that sends no full request in this time (1-60)
write_timeout_secs = 30                  # close a connection that reads none of a response for this long (1-300)
max_connections = 1024                   # connections open at once (16-65536)
max_connections_per_client = 32          # ... per client address (1-65536)
metrics = false                          # true: serve /metrics (Prometheus text) to the API key only
```

With `metrics = true` (which needs `SEER_API_KEY`), `GET /metrics` returns
`seer_requests_total{route,status}` and
`seer_request_duration_seconds_sum`/`_count{route}` in the Prometheus text
format. The route label is the route pattern, never the requested path. It
is served to the API key only, whatever `public` says:

```yaml
scrape_configs:
  - job_name: seer
    authorization: { credentials_file: /etc/prometheus/seer.key }
    static_configs: [{ targets: ["127.0.0.1:8001"] }]
```

---

## 🤖 MCP Server

Integrate Seer with AI assistants via the [Model Context Protocol](https://modelcontextprotocol.io/). Two transports expose the same tools:

```bash
# Local subprocess transport (Claude Desktop, etc.)
seer-mcp   # stdio

# Remote / web transport (mounted on the REST API)
seer-api   # exposes POST /mcp using MCP Streamable HTTP
```

The Streamable HTTP endpoint runs stateless inside the existing `seer-api`
process and inherits `SEER_API_KEY` auth, request logging, and the body-size
cap. See [seer-api/README.md](seer-api/README.md#streamable-http-transport)
for the wire format.

Generate a random bearer token for the connector:

```bash
# Capture into a shell var
KEY=$(seer generate-key)

# Or eval directly into the current shell
eval "$(seer generate-key --export)"

SEER_API_KEY=$KEY SEER_HOST=0.0.0.0 seer-api
```

**39 tools:** one per lookup (`seer_lookup`, `seer_dig`, `seer_dns_trace`,
`seer_ssl`, `seer_takeover`, …) plus bulk variants (`seer_bulk_status`, …).
The full tool list and the Claude Desktop configuration are in
[seer-api/README.md](seer-api/README.md#available-tools).

### Claude Code skill

[`.claude/skills/seer/SKILL.md`](.claude/skills/seer/SKILL.md) teaches Claude
Code to drive the `seer` CLI directly: which command answers which question,
`--format json` and `--fields` for readable output, and the exit codes
check-style commands use. Claude Code picks it up in a clone of this
repository. To use it everywhere, copy it to your own skills folder:

```bash
mkdir -p ~/.claude/skills/seer
curl -fsSL https://raw.githubusercontent.com/TheZacillac/seer/main/.claude/skills/seer/SKILL.md \
  -o ~/.claude/skills/seer/SKILL.md
```

---

## 📡 DNS Record Types

| Type | Description | | Type | Description |
|------|-------------|---|------|-------------|
| `A` | IPv4 address | | `PTR` | Pointer record |
| `AAAA` | IPv6 address | | `SRV` | Service locator |
| `MX` | Mail exchange | | `NAPTR` | Naming authority pointer |
| `TXT` | Text records | | `DNSKEY` | DNSSEC public key |
| `NS` | Nameserver | | `DS` | Delegation signer |
| `SOA` | Start of authority | | `CDS` | Child DS (DNSSEC key rollover) |
| `CNAME` | Canonical name | | `CDNSKEY` | Child DNSKEY (DNSSEC key rollover) |
| `CAA` | CA authorization | | `SSHFP` | SSH key fingerprint |
| `HTTPS` | HTTPS service binding (ALPN, address hints, ECH) | | `TLSA` | DANE TLS association |
| `SVCB` | General service binding | | `ANY` | A, AAAA, CNAME, MX, NS, TXT, SOA, CAA, HTTPS, DS and DNSKEY, queried concurrently |

---

## 🌏 Global DNS Propagation Servers

Propagation checks query **20 public resolvers** in **3 regions** (where the operator is based; most answer from the site nearest you):

| Region | Servers |
|--------|---------|
| 🇺🇸 **North America** | Google `8.8.8.8` · Cloudflare `1.1.1.1` · OpenDNS · Level3 · Hurricane Electric · UltraDNS · Control D |
| 🇪🇺 **Europe** | Quad9 `9.9.9.10` · DNS4EU · AdGuard · DNS.SB · CZ.NIC ODVR · Yandex |
| 🌏 **Asia Pacific** | 114DNS · DNSPod · Volcengine · 360 DNS · HiNet · KT · LG U+ |

---

## ⚙️ Configuration

### Environment Variables

| Variable | Description | Default |
|----------|-------------|---------|
| `RUST_LOG` | CLI logging level (`trace` / `debug` / `info` / `warn` / `error`) | — |
| `ARCANUM_LOG_LEVEL` | Logging level or filter for the CLI (where it takes precedence over `RUST_LOG`), seer-server (always JSON lines) and the API's logger. The Python bindings read no log variable: they log through Python's `logging` | — |
| `ARCANUM_LOG_FORMAT` | CLI log line format: `text` or `json` | `text` |
| `ARCANUM_LOG_FILE` | CLI only: `1` / `true` / `yes` / `on` writes the daily log file, `0` / `false` / `no` / `off` stops it, overriding `[logging] enabled` | off |
| `ARCANUM_LOG_DIR` | Directory for that log file (one that already exists keeps its permissions) | `~/.seer/logs` |
| `ARCANUM_OTEL_ENDPOINT` | OTLP endpoint for trace export (builds with the `otel` feature only) | — |
| `SEER_LOG_LEVEL` | API log level; `ARCANUM_LOG_LEVEL` takes precedence when set | `INFO` |
| `SEER_DOMAIN_ALLOWLIST` | Comma-separated allowlist restricting which domains may be queried | — |
| `SEER_HOST` | API bind host. Non-loopback requires `SEER_API_KEY` (without it, requests arriving on a non-loopback interface get a 503 however the server was started) | `127.0.0.1` |
| `SEER_PORT` | API bind port | `8000` |
| `SEER_API_KEY` | Bearer token. seer-api: required for all non-`/health` requests. seer-server: the keyed tier's key (at least 16 characters), and required to start unless `[server] public = true` | — |
| `SEER_ALLOWED_HOSTS` | Comma-separated `Host:` values (`host:*` matches any port) the API also answers without `SEER_API_KEY`. Without a key only a loopback `Host` (`localhost`, `127.0.0.0/8`, `[::1]`) is served otherwise — any other gets a 421, which stops DNS-rebinding pages. Ignored with a key; `/mcp` uses `SEER_MCP_ALLOWED_HOSTS` instead when that is set | — |
| `SEER_CERTSPOTTER_API_KEY` | Optional [Cert Spotter](https://sslmate.com/ct_search_api/) (SSLMate) API key for subdomain enumeration's fallback, sent as a Bearer token. Read by the CLI, the Python bindings, seer-api and seer-server. Without it Cert Spotter is asked anonymously, which SSLMate allows only for personal or evaluation use at a low hourly limit; a free account raises the limit and covers production use | — |
| `SEER_CORS_ORIGINS` | Comma-separated CORS origins for the REST API. Unset: no CORS headers, and without `SEER_API_KEY` a request from a non-loopback `Origin` is refused (403) | — |
| `SEER_DOCS_ENABLED` | Expose `/docs`, `/redoc`, `/openapi.json`. This and the other on/off switches below take `1`, `true`, `yes` or `on` | `false` |
| `SEER_METRICS_ENABLED` | Expose `/metrics` to non-loopback clients | `false` |
| `SEER_RATE_LIMIT` | Per-client limit for the MCP endpoint (`POST /mcp`) as `<count>/<period>`; `;`-separated limits are all enforced. REST routes keep their own fixed limits | `30/minute` |
| `SEER_RATE_LIMIT_STORAGE` | Rate-limit storage URI (e.g. `redis://host:6379`); blank counts as unset | `memory://` |
| `SEER_REQUEST_TIMEOUT` | Per-request deadline (seconds) covering the SSRF pre-check, the core call and bulk jobs (slot wait included); on expiry the client gets a 504 (a stream: an `error` event), or a 503 when it was still waiting for a bulk slot. `0` disables (a bulk job then waits for a slot as long as it takes) | `0` |
| `SEER_DISPATCH_THREADS` | Max threads in the pool running blocking core calls (REST + `/mcp`); at least `3` | `50` |
| `SEER_MAX_CONCURRENT_BULK` | Max in-flight bulk jobs per worker process, shared by every `/bulk` and `/bulk/stream` route and the MCP `seer_bulk_*` tools; clamped to `SEER_DISPATCH_THREADS` − 2 so single-domain requests always keep a thread. `SEER_MAX_CONCURRENT_STREAMS` (its old, streams-only name) is still read when this is unset | `8` |
| `SEER_MAX_CONCURRENT_STREAMS` | Former name of `SEER_MAX_CONCURRENT_BULK`; still read when that is unset | — |
| `SEER_TRUST_PROXY` | Trust `X-Forwarded-For` from `SEER_TRUSTED_PROXY_IPS`. Started other than as `seer-api`, pass `--no-proxy-headers` (uvicorn) or `--forwarded-allow-ips ''` (gunicorn), or the server rewrites the client address from the header before seer-api sees it | `false` |
| `SEER_TRUSTED_PROXY_IPS` | Comma-separated IPs allowed to set `X-Forwarded-For` (compared in canonical form: `::ffff:10.0.0.1` is `10.0.0.1`) | — |
| `SEER_MCP_ALLOWED_HOSTS` | Comma-separated `Host:` values for the MCP `/mcp` endpoint — setting this turns on DNS-rebinding protection | — |
| `SEER_MCP_ALLOWED_ORIGINS` | Comma-separated `Origin:` values for the MCP `/mcp` endpoint (browser hosts) | — |
| `SEER_MCP_DRAIN_SECONDS` | `seer-mcp` (stdio) only: after stdin closes, how long to keep answering the requests already read before the rest are cancelled; `0` cancels them at once. The default stays inside the 2 s an MCP host waits after closing stdin before it kills the server; raise it (up to `300`) for scripts that pipe slow calls such as `seer_audit` | `1` |
| `SEER_SPAMHAUS_DQS_KEY` | Optional [Spamhaus Data Query Service](https://www.spamhaus.com/data-access/free-data-query-service/) key for the blocklist check (`seer blocklist` and the audit's reputation check). Read by the CLI, the Python bindings, seer-api and seer-server. Spamhaus gives no data to queries that come through a public resolver, seer's default, so without a key both Spamhaus lists are usually `unavailable`; with one, Spamhaus SBL/XBL and DBL are asked through their DQS zones, which answer through any resolver. A key Spamhaus rejects, or a value that cannot be a key (16 to 63 letters and digits), makes both lists `unavailable` with a reason naming this variable, never clean. The key is cut from reports, errors and every log seer writes: seer-cli's and seer-server's, the Python bindings' records to `logging` (seer-api, seer-mcp), and the OTLP export, which drops hickory's DNS records while a key is set. Free for non-commercial, low-volume use | — |
| `WEB_CONCURRENCY` | Uvicorn worker count. `>1` requires a non-`memory://` store (startup refuses otherwise). A worker count passed as `--workers`/`-w` or to `uvicorn.run()` is not visible to the app and not checked: set a shared store yourself | `1` |
| `UVICORN_WORKERS` | Fallback worker count when `WEB_CONCURRENCY` is unset (same `>1` store rule) | `1` |
| `SEER_RELOAD` | Uvicorn auto-reload for the `seer-api` entry point (dev only) | `false` |

### Config File

Initialize a config file at `~/.seer/config.toml`:

```bash
seer config --init
```

Settings: default output format, nameserver (UDP, `tls://`, or `https://`;
every DNS lookup that names no server of its own uses it),
per-protocol timeouts, bulk concurrency, rate-limit delay — all clamped to
safe ranges — plus a `[watch]` table (`webhook_url` for `seer watch` report
delivery, `audit = true` to audit every watched domain, `certs = true` to
watch certificate issuance), an `[audit]` table (`skip`, `with`, `third_party`), a
`[tui]` table (`theme = "frappe"` or `"latte"`), a `[repl]` table
(`banner = "full"`, `"compact"` or `"off"`) and a `[logging]` table (below).
Applies to the CLI, REPL and TUI, except that the TUI always shows human
output (it ignores `output_format`); `[tui]` and `[repl]` apply to their own
interface.

### Logging

Seer can keep a local log of what it did, for troubleshooting or a report.
It is off by default and never sent anywhere: lines go only to files on
this machine.

```toml
[logging]
enabled = false      # `seer logs on` / `seer logs off` set this for you
level = "info"       # error | warn | info | debug | trace, or a filter
retention_days = 14  # the newest N daily files are kept (1–365)
```

When on, seer writes one file per day, `~/.seer/logs/seer.log.YYYY-MM-DD`,
as JSON lines. On Unix the folder is owner-only (0700) and the files there
at startup 0600; a file started at the day's rollover gets your umask's mode,
so an `ARCANUM_LOG_DIR` that already existed (seer leaves its permissions as
they are) may let others read it.
The file has its own level, so a `debug` file does not make the console
chatty. `ARCANUM_LOG_FILE`, `ARCANUM_LOG_LEVEL` (then `RUST_LOG`) and
`ARCANUM_LOG_DIR` override the table.

`seer logs export` gathers the files into one JSON document:

```json
{"header": {"report": "seer-logs", "format_version": 1, "seer_version": "…",
            "os": "…", "arch": "…", "exported_at": "…",
            "filters": {"since": …, "min_level": …, "redacted": false},
            "settings": {"enabled": true, "level": "info", "retention_days": 14, "dir": "…"}},
 "entries": [ {"timestamp": "…", "level": "INFO", "fields": {…}, "target": "…"}, … ],
 "summary": {"files": […], "entries": 42, "skipped_lines": 0, "unreadable_files": []}}
```

`--since` takes a span (`30m`, `12h`, `7d`, `2w`), a date or an RFC 3339
time; `--level` keeps that level and above; `-o` picks the file (`-` for
stdout). `--redact` replaces domain names, IP addresses and email
addresses with `[redacted:<hash>]` tokens (one name, one token within a
report, salted per export so tokens can't be matched across reports) and
leaves the folder path out of the header. The header never includes API
keys, webhook URLs or other config values.

The only logging that can touch the network is the optional OTLP trace
exporter, which needs a build with the `otel` feature and
`ARCANUM_OTEL_ENDPOINT`; release binaries are built without it, and the
`[logging]` switch never turns it on.

### Timeouts

| Client | Default |
|--------|---------|
| WHOIS | 15s |
| RDAP | 15s |
| DNS | 5s per send; a lookup with no answer is sent twice in all |
| HTTP / SSL | 10s |
| CT logs (subdomains) | 30s per request (`ct_secs`); each source at most 3 of them |
| Propagation | Per resolver: the DNS timeout (`dns_secs`), at most 2× that + 1s in all (11s by default) |
| Security audit (whole run) | 60s (`audit_secs`, 10–300s); unfinished checks are reported incomplete |

### Bulk Operations

- **Input:** plain text (one domain per line) or CSV (first column)
- **Comments:** lines starting with `#` are skipped
- **Concurrency:** default 10, max 50
- **API limit:** max 100 domains per request

---

## 🔮 Roadmap

- **Scheduled Monitoring Daemon** — `seer monitor --config monitors.toml` as a background service with notifications (email, Slack, PagerDuty) for expiring domains, SSL certificates, and unexpected DNS changes. The natural evolution of `watch`, `follow`, and `status` into persistent monitoring.

---

## 🛠️ Development

### Building

```bash
cargo build --release                        # All Rust packages
cd seer-py && maturin develop --release      # Python bindings
cd seer-api && pip install -e .              # REST API + MCP server
```

### Testing

```bash
cargo test                    # All Rust tests
cargo test -p seer-core       # Core library only
cd seer-api && pytest         # Python API tests
RUST_LOG=debug cargo test     # With debug logging
```

### Linting

```bash
cargo fmt --all -- --check                             # Format check
cargo clippy --workspace --all-targets -- -D warnings  # Lint
cargo deny check                                       # Supply-chain policy (advisories, licenses, sources)
```

### Project Structure

The five packages are listed under [Packages](#-packages); all business
logic lives in `seer-core`, and the other four are thin interfaces over it.
The annotated per-module map is in
[AGENTS.md → Layout](AGENTS.md#layout).

---

## 🔧 Technology Stack

| Layer | Technologies |
|-------|-------------|
| **Core** | Rust · Tokio · Reqwest (rustls) · Hickory-resolver (DNSSEC) · Serde · OpenTelemetry |
| **CLI** | Clap v4 · Rustyline · Indicatif · Colored · Crossterm |
| **Python** | PyO3 (ABI3) · FastAPI · Pydantic · MCP |
| **Data** | WHOIS servers from [WooMai/whois-servers](https://github.com/WooMai/whois-servers) · IANA RDAP bootstrap |

---

## 📄 License

MIT License — Copyright (c) 2026 Zac Roach

See [LICENSE](LICENSE) for the full text.
