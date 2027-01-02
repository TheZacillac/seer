# Changelog

All notable changes to Seer are documented here.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

> Releases are tag-driven (see `AGENTS.md` → Git and releases). When cutting a
> release, move the `[Unreleased]` entries into a new version section. cargo-dist
> reads the matching section as the GitHub Release body.

## [Unreleased]

### Security
- **The Spamhaus DQS key no longer reaches any log.** seer's own spans name
  the query with the key cut, the Python bindings (seer-api, seer-mcp, any
  seer-py user) pass every record through a redacting bridge before Python
  `logging` sees it, and the OTLP export drops hickory's records while a key
  is set.
- Log records from the Python bindings stay one line: a newline, ESC or
  bidi character in a caller's input can no longer forge a log line.
- `--format yaml` escapes bidi-override, zero-width and tag characters
  instead of printing them raw. The DNS-compare verdict line is sanitized
  like the rest of the report, and nested HTTPS record parameters on the
  MCP cards are cleaned like other text.
- `seer logs export -o` writes an owner-only file, also when it overwrites
  an existing one.
- CI: `cargo deny` bans ring, OpenSSL and native-tls, enforcing the one TLS
  stack.

### Added
- **Cert Spotter API key.** Set `SEER_CERTSPOTTER_API_KEY` to an SSLMate
  API key and subdomain enumeration sends it (as a Bearer token) on every
  request to Cert Spotter, crt.sh's fallback: a higher hourly limit, and the
  use SSLMate asks of production callers. Without it nothing changes. A
  rejected key ends that source at once with an error naming the variable.
- **Spamhaus key.** Set `SEER_SPAMHAUS_DQS_KEY` to a Spamhaus Data Query
  Service key and the blocklist check asks Spamhaus SBL/XBL and DBL through
  their DQS zones, which answer through public resolvers. A key Spamhaus
  rejects (its test lookup fails or is not listed) makes both lists
  `unavailable` with a reason naming the variable, never clean. Reports
  name the DQS zone without the key, and the key is cut from error text and
  from seer-cli's and seer-server's log lines (`dnsbl::Redacting`). Without
  it nothing changes. `Blocklist` has new `dqs_zone` and `test_entry`
  fields.

- seer-server: keyed routes `/abuse/{domain}`, `/parked/{domain}`,
  `/stack/{domain}` and `/svcb/{domain}`, which the README already listed.
- seer-api / MCP: the audit takes `with` (REST `?with=`, MCP `with`) for
  opt-in checks, as the audit report already advised.
- Audit findings `email.dkim.bad-key` (Medium, a DKIM key that cannot be
  decoded) and `email.dkim.unsupported-type` (Low, an unknown `k=`).
- seer-core: `caa::classify_issuer_for_names`, `SmtpTls::dane_ee_match`,
  `FollowIteration::failed_types`, `ConfusableReport::lookups_failed`. Code
  that builds these structs with literals needs the new fields.

### Changed
- **HSTS is graded on the requested host's own HTTPS response**, not the
  redirect target's (`seer headers`, `web.hsts.*`). An apex that redirects
  to a `www` with HSTS no longer reads as protected.
- The configured `nameserver` is used by every DNS lookup that names no
  server of its own (routing, stack, abuse, parked, evidence, dependencies),
  not just by the DNS commands.
- `SEER_SPAMHAUS_DQS_KEY` must look like a DQS key (16 to 63 letters and
  digits). Any other value is ignored and the blocklist report says so.
- seer-server: without `SEER_CERTSPOTTER_API_KEY`, Cert Spotter is asked
  only after two-thirds of the CT window (was one third), and a keyless 429
  is not retried, so the keyless hourly limit is kept for when crt.sh is
  really down. It warns at startup when `[server] trusted_proxies` is empty.
- `seer audit` refuses an IP address. `--with` (and `[audit] with`) refuses
  a check that already runs by default instead of ignoring it, and check
  names in `--only`, `--skip` and `--with` are trimmed.
- Baselines: `web.cookie.insecure` and `web.cookie.flags` name each cookie
  whose name is stable between visits (IIS's `ASPSESSIONID…` as one), so a
  new insecure session cookie is a new finding. `web.content.mixed` and
  `web.content.no-sri` name each URL
  (without its query), and `tls.ct.issuer-not-in-caa` names the issuer, so a
  new resource or CA is a new finding. Old baselines keep accepting these
  ids until recorded again; their SARIF fingerprints change once.
- GitHub Action: the code-scanning category is `seer-audit/<domain as Seer
  normalizes it>`, so an input spelled differently (`Example.com`) moves to
  a new category once. `no-third-party` accepts any case, and a domain
  starting with `-` is no longer read as a flag.
- RDAP nameservers are lowercase without a root dot, as WHOIS ones are, so
  `info`, JSON and CSV read the same whichever protocol answered.
- `seer sweep www.example.co.uk` sweeps `example`; `follow` refuses
  `--interval 0` with more than one round; the resolver's per-lookup spans
  log at debug.
- CI's Rust toolchain is pinned (1.101.0), and every job has a timeout.

### Fixed
- **Audit:** `--estate` checks CT names in DNS under the audit timeout and
  notes the names it did not reach; the site's own `www` is no longer cut
  by the host cap. An estate host with no HTTPS listener has its TLS checks
  not applicable, so the estate can be complete. `web.content` ignores
  markup in HTML comments and reads `<object data>`. `dns.guess` is
  incomplete, not clean, when a lookup failed. `web.cors` no longer
  follows redirects to another site. `web.exposed-files` fetches its paths
  at once. The opt-in hint no longer points REST and MCP callers at a CLI
  flag.
- **TLS and mail:** CAA matching knows Sectigo, AWS and Starfield
  identifiers, checks a certificate with both wildcard and plain names
  against `issue` and `issuewild`, and asks the TLD. SHA-512 TLSA records
  are checked, and a matching DANE-EE record accepts a mail host's
  certificate names and dates. OCSP responses without `nextUpdate` or with
  a future `thisUpdate` are no longer believed, and the issuer is the
  certificate the leaf verifies under. `ssl` sizes DSA and RSA-PSS keys and
  flags MD2 and OIW SHA-1 signatures.
- **Status and headers:** a closed or unresolvable port 443 reads "SSL
  inspection failed", not "Certificate validation failed"; pages served as
  `Text/HTML` get their title, with entities decoded. A CDN node id such as
  `Server: ECS (dcb/7F84)` is no longer a version banner. `takeover` notes
  hosts that are not valid host names instead of calling them inconclusive.
- **DNS:** the IPv6 fallback no longer fires after the IPv4 servers
  answered. A DS record that validators ignore no longer makes the chain
  read "signed". Propagation's nameserver enrichment sends each query once.
  `follow … ANY` names the types a round got no answer for. CAA and NAPTR
  values are escaped like TXT.
- **Registration:** the lookup spinner names a registry block and an
  unregistrable name correctly. A status-less RDAP record reads "Domain is
  registered (RDAP record found)". RDAP records are capped in entities,
  nameservers, remarks, notices, links and events. A registrant whose only
  data is a privacy-service email is shown.
- **Intelligence:** `seer drift` no longer reports `active → ok` or an
  hours-only expiry shift when the lookup flips between RDAP and WHOIS. A
  subdomain baseline recorded from Cert Spotter no longer raises false new
  names later. Cert Spotter pagination stops at the last page without
  another request. The blocklist check covers up to 16 mail hosts and
  reports any it cut, and an unkeyed Spamhaus refusal points at the key.
  `stack` keeps the web layer when only the network lookup failed.
  `confusables` counts look-alikes whose registry lookup failed.
  `dependencies` no longer lists a subdomain's own domain. Multi-member
  gzip DMARC and TLS-RPT reports are read whole. Routing, stack, abuse and
  blocklist run independent lookups side by side.
- **CLI, REPL and TUI:** `bulk` reads `<(cmd)` and named pipes, refuses a
  record type for ops that take none, and the DNS CSV names the queried
  type on an empty answer. The REPL `watch` sends `[watch] webhook_url` and
  completes `--audit` and `--certs`; `watch add/remove` echo the stored
  name; fill-in skips `compare` and `diff`; the REPL tests no longer read
  your real history. TUI log lines no longer draw over the screen,
  `:set output md|yml` works, History copies as JSON or YAML, follow setup
  errors are shown, and the audit lens's "all" option carries the
  authorization caution. `seer logs` reports the config's level when the
  environment holds an invalid filter. The portfolio spinner counts
  domains, and the JSON error fallback is valid JSON.
- **Python, REST and MCP:** `seer.audit(format="json")` is accepted, every
  public function has a docstring, `/metrics` accepts every loopback form,
  MCP `seer_subdomains` validates `concurrency` without `resolve`, and the
  delegation card says when no nameserver was probed.
- **Maintenance:** `scripts/tld_availability_audit.py` asks seer itself for
  the verdict instead of copying its rules. Stale docs and comments fixed
  across the tree.
- **Spamhaus no longer reads clean when it is not answering.** Through
  Google's resolvers, seer's default, Spamhaus answers NXDOMAIN to
  everything, so every target read as clean and both lists counted as
  checked. Each Spamhaus list is now asked for its test entry first
  (`127.0.0.2`, `dbltest.com`); one that does not return it is reported
  `unavailable` for the check, with a hint to set `SEER_SPAMHAUS_DQS_KEY`.
- **DNS lookups no longer stall on networks that drop IPv6.** Google's
  IPv4 servers are asked first, and its IPv6 servers only when IPv4 cannot
  be reached at all (an IPv6-only host). A SERVFAIL from IPv4 used to be
  sent on to the IPv6 servers, which on a network with an IPv6 route but no
  IPv6 transit cost about 10 s and came back as a timeout instead of
  SERVFAIL. Posture, CAA and the audit's DNS checks on a domain with broken
  DNSSEC were the usual victims. The same split now covers `trace`'s and
  `delegation`'s recursive lookups, the DNSSEC checker's DS and DNSKEY
  reads and the fallback used when the OS resolver fails, and the IPv6 try
  never makes a lookup longer than two DNS timeouts in all. A custom
  nameserver is still asked as one pool.
- **seer-server's `/subdomains` and `/takeover` fail over from a slow
  crt.sh.** crt.sh could use the whole request deadline, so the route
  returned 504 without asking Cert Spotter. The CT read now ends by
  two-thirds of `request_timeout_secs`, counted from the request's arrival
  so a wait for a slot comes out of it too. crt.sh may use all of that;
  once a third has gone without its answer, Cert Spotter is asked
  alongside, and its answer is used only if crt.sh has none by the end
  (`SubdomainEnumerator::enumerate_by`). The CLI keeps its per-source
  budgets.

## [0.72.0] - 2027-01-01

### Added
- **Opt-in audit checks are easier to find and turn on.**
  `seer audit --list-checks` lists the six opt-in checks with what each
  does and how to turn it on, then every other check by category (the names
  `--only` and `--skip` take; `--format json` gives the list as data).
  `--with all` (and `with = ["all"]` under `[audit]`) turns on every opt-in
  check at once; `--skip` still wins. The REPL's `audit` now takes
  `--with` and `--list-checks` too, and the TUI's audit lens has an
  "Opt-in checks" option (off / all). Nothing runs by default that did not
  before.

### Changed
- **The audit report groups the opt-in checks it did not run** on one
  "Opt-in checks not run" line with how to turn them on, instead of one
  "n/a" line each under "Not run". The JSON `runs` list is unchanged.

## [0.71.0] - 2027-01-01

### Changed
- **An audit baseline records the seer that wrote it** (`recorded_by`).
  One without it, from 0.70 or earlier, keeps passing on the two findings
  that seer could not report (a DMARC `quarantine; pct=0` policy and a
  subdomain's registration), and the report counts them (`older_rules` in
  the JSON) and says to record it again. Older seers ignore the new field.
- **Docs brought up to date.** The status docs (module overview, seer-api
  README, the `seer_status` MCP tool description) now say HTTPS and plain
  HTTP are both asked on every check; seer-core has a crate overview on
  docs.rs with a compiled example; the major files that lacked a module
  overview (lookup, WHOIS and RDAP clients, errors, domain info, bulk
  executor, the `seer` binary, the Python bindings) have one; and
  AGENTS.md lists the modules added since it was last revised.
- **`dns.dnssec.signature-expired` is Critical** (was High): validators
  fail the zone, as they do for `dns.dnssec.broken`. A baseline that
  accepted it as High, or as `dns.dnssec.broken`, still accepts it.
- **`dns.dnssec.broken` is worded by cause:** "DS matches no DNSKEY" (fix
  the DS at the registrar), "the zone serves no DNSKEY for its DS" (get
  the zone signed again) or "validating resolvers reject the zone's
  signatures" (re-sign it).
- **JUnit has a `gate` test.** A last `gate` suite holds one `grade` test
  that fails, with the reason ("grade C is below B", "ungraded"), whenever
  the gate does, so the file agrees with the exit code. Test counts go up
  by one.
- **JUnit test names carry a finding's subjects** (`email.smtp.no-starttls
  [example.com] mx1.example.net`), as SARIF fingerprints do; names of
  findings with subjects change once.
- **More audit findings carry subjects** (`web.ports.risky-open`,
  `web.exposure.cves`, `dns.delegation.out-of-sync`,
  `web.disclosure.banner`, `email.dmarc.report-unauthorized`,
  `tls.protocol.legacy`), so a baseline fails on a new open port, CVE, NS
  mismatch or TLS version. Their
  SARIF fingerprints change once. A baseline file recorded before this
  keeps passing: it accepts them all until it is recorded again, and the
  report says so (`any_subject` in the JSON). An accepted
  `dns.dnssec.broken` also accepts the other DNSSEC findings on that host,
  which a newer seer can now read. `seer watch --audit` records
  its own again on the next run.
  `dns.delegation.out-of-sync` now says which nameservers differ.
- **`https-rr` follows an AliasMode record one hop** (RFC 9460 §2.4.2):
  HTTP/3 and ECH come from the target's records, with a note naming it.
- hickory's TLS client config is built once and shared by every resolver.
- The takeover check and `subdomains --resolve` ask for a host's A record
  once, not twice.
- **`status` no longer waits on a silent port 80.** The plain-HTTP probe
  now has a fixed 3 s budget of its own (the HTTP timeout still applies to
  HTTPS), so an HTTPS-only host whose port 80 drops packets is checked in
  about half a second again instead of the full 10 s, in every surface
  (CLI, bulk, TUI, REST, seer-server, MCP). A port 80 slower than
  3 s reads as no HTTP answer.
- **`subdomains --resolve` has an overall deadline.** The resolve-and-classify
  pass (wildcard probes and names together) ends after 36 DNS timeouts
  (3 minutes at the default 5 s); a name not resolved by then is `unknown`.
- **Blocklist check: mail addresses first.** An address shared by the web
  and mail hosts is now checked as the mail host's, so a listed shared
  address raises the Medium mail finding, and the address cap (now 16,
  was 8) cuts web addresses before mail ones. A role cut by the cap is reported
  `unchecked`, and the audit's `email.blocklist` check is then incomplete,
  not clean.
- **`reverse` on a domain looks up its addresses.** `seer reverse`, the
  REPL's `reverse` and the TUI Reverse lens used to send a PTR query at the
  domain name itself and show "no PTR records". They now resolve the domain
  and look up each of its addresses (the first 16). When one of those
  lookups fails, the names found are still printed, the failure goes to
  stderr under its address and the command exits 1, as `dig` does with
  several types (README → Exit Codes). IP
  addresses and `in-addr.arpa` / `ip6.arpa` names work as before.
- **`takeover --host` and `--estate-limit` are checked.** A `--host` that
  is no host name (`''`, `not a host!`) is a usage error in the CLI and
  REPL, instead of an "inconclusive" host that exited 0. `--estate-limit 0`
  is a usage error too; a limit over 200 still audits 200 hosts, and the
  report no longer says to raise it.
- **`seer diff` lists failed DNS and TLS checks** in its Errors section
  (`<domain>: dns check failed: …`, `<domain>: ssl check failed: …`), so
  two failed sides no longer read as a match. The old `status check
  failed` line, which could not occur, is gone. Each side now runs only the
  DNS and certificate checks it shows, not the whole status check (a second
  registration lookup, two HTTP requests and the CAA walk).
- **seer-server allows 32 connections per client by default** (was 128),
  eight times `max_in_flight_per_client`, so it takes 32 addresses rather
  than 8 to hold every connection. Raise `[server]
  max_connections_per_client` for a large NAT that is not behind a proxy.
  IPv6 clients are still counted by /64; a directly exposed listener
  should sit behind a proxy for flood resistance.
- **seer-api reads the bulk concurrency default from seer-core's
  contract** (`contract().concurrency_default`) instead of retyping 10 in
  its REST models, query parameters and MCP schemas. The value is
  unchanged.
- **The GitHub Action uploads each domain under its own code-scanning
  category** (`seer-audit/<domain>`, was `seer-audit`). Two domains in one
  job made the second upload fail, and in a matrix each replaced the
  other's alerts. Alerts already open under `seer-audit` stay open until that
  configuration is deleted; the README's GitHub Action section says how.

### Fixed
- **SARIF carries what GitHub code scanning requires.** Each rule has a
  `fullDescription` and a `help` text, each location a `region` (line 1),
  and each result a `primaryLocationLineHash`, the only fingerprint code
  scanning reads. Without it, findings that differ only in their subjects
  (two open ports on one host) could be merged into one alert. Alert
  fingerprints change once.
- **DNSSEC on a broken zone.** The DNSKEY set (keys and signatures, now one
  DO+CD query) and the zone walk's SOA are read with CD, so a validating
  upstream no longer SERVFAILs them: a lapsed signature is reported as one
  (not as "DS matches no DNSKEY"), a stale DS lists the zone's keys, a zone
  whose signatures the upstream rejects stays `misconfigured` (exit 1), a host
  inside a broken zone gets a verdict, and `seer dnssec dnssec-failed.org`
  no longer times out on hosts with black-holed IPv6. One server's SERVFAIL
  is no verdict: a second must agree. A DNSKEY read no server answered is an
  error, not `misconfigured`, and a lapsed signature on a zone without a DS
  is not Critical, since nothing validates it.
- **An audit of a host below its registrable domain can be complete.** Its
  registration check looks up the registrable domain, and the RPKI check
  does not apply when the host has no nameservers of its own. A CI gate on
  a subdomain gets registration findings it missed before; a baseline
  recorded by 0.70 or earlier accepts them until it is recorded again.
- **Smaller audit fixes.** An estate audit checks each host for takeover,
  not a guessed `www.` below it too. `web.ports` is incomplete, not clean,
  when this machine has no route to the host. A silently dropped port 25
  costs 5 s, not the full 10. An incomplete audit compared with a
  baseline says that a finding listed as resolved may only be unchecked.
- `seer audit --estate` no longer runs `[audit] with` opt-in checks
  (`dns.guess`, `web.ports`, `web.exposure`, …) on every host, and a host
  without an HTTPS listener (a mail or VPN host in CT) no longer gets a
  High `web.https.unreachable` and a C.
- `web.content` counts the page it loaded (after a redirect to a brand
  domain) as first-party, not only the audited domain.
- DMARC `p=quarantine; pct=0` is graded as not enforcing
  (`email.dmarc.policy-none`), since receivers then apply `none`. A baseline
  recorded by 0.70 or earlier that accepted it as `email.dmarc.partial`
  still accepts it, until it is recorded again.
- A DKIM key published as a PKCS#1 `RSAPublicKey` has its size read, so a
  weak one is flagged.
- SARIF and JUnit drop bidi and zero-width characters from remote evidence.
- `follow … ANY` no longer reports records removed and re-added when one
  type's sub-query fails. Each type is compared with its own last answer,
  and the round fails only when every type did.
- `delegation` reports a nameserver's authoritative "no NS records" answer
  as `no-ns-records`, not as an empty answer.
- **An empty WHOIS reply is a failure, not a blank record.** A server that
  closes the connection without a byte is now a retryable connection
  failure, so it is retried, `whois` reports an error, and availability no
  longer reads it as "the registry returned no data".
- **One `null` array or malformed element no longer discards an RDAP
  record.** `status`, `events`, `entities`, `nameservers`, `links` and an
  entity's `roles` (and the other lists) are read leniently, as `remarks`
  and `notices` already were: a `null` is empty and a bad element (an
  event without `eventAction`) is dropped.
- **WHOIS values are entity-decoded before they are trimmed and checked for
  placeholders**, so `&#82;EDACTED` is filtered and `&nbsp;` at the edges is
  trimmed. A numeric entity for a control character (`&#10;`, `&#x9b;`) is
  left as written instead of putting a newline or C1 control into a value.
- **A redirect whose `Location` carries raw UTF-8 bytes is followed**
  (`/café` unencoded), instead of failing every HTTP probe with "redirect
  location is not valid text". The plain-HTTP row of `status` keeps such a
  location too.
- **Duplicated `X-Frame-Options` and `X-Content-Type-Options` values are
  graded as browsers read them.** `SAMEORIGIN, SAMEORIGIN` and
  `nosniff, nosniff` (a proxy and the app both adding the header) are
  Strict, not Weak. Conflicting X-Frame-Options values (`DENY, SAMEORIGIN`)
  block framing in browsers, so they count as present, with a note to send
  one. `X-Frame-Options` and `Referrer-Policy` sent on several lines grade
  like the same values on one line.
- **Revocation: the OCSP path no longer trusts the issuer by name.** The
  leaf must verify under the issuer certificate the server sent before a
  stapled or fetched OCSP answer counts (the CRL path already required
  this), and a SHA-256 CertID is held to the issuer hashes like a SHA-1
  one; other hashes are not read.
- **`parked` no longer calls shops and registrar pages for sale or parked.**
  The generic phrases "make an offer" and "domain parking" are gone; "make
  an offer on this domain" replaces the first, and "is available for
  purchase" counts only as "domain (name) is available for purchase".
- **A DMARC aggregate report with a blank line before `<?xml` is read**
  instead of being refused as unparseable XML.
- **Availability fallback skips a DNS probe it would ignore.** When RDAP
  already answered 404 (or a block notice settles it) and WHOIS failed,
  the smart lookup's fallback no longer waits on the DNS presence check.
- **A store that does not parse is reported.** When `~/.seer/watchlist.toml`,
  `history.json` or a baseline file fails to parse, seer still moves it to
  `.corrupt` and starts empty, but now says so on stderr (in the TUI, as a
  notice, repeated on exit), so `seer watch --fail-on` no longer goes quiet on an empty list.
- **Symlinked `~/.seer` files stay linked.** Saving a store or `seer logs
  on/off` wrote a new file over a symlink (stow, chezmoi); it now writes
  through to the link's target, also when that file does not exist yet. A
  store that does not parse is backed up beside the target.
- **`seer logs export --redact` hides the home directory** (paths now start
  with `~`), names with an underscore inside a label (`mail_server.`), and
  names with combining marks or emoji (`हिन्दी.com`).
- **`seer evidence --verify` refuses a bundle with registration entries the
  RDAP reader drops** (an extra malformed event, a list turned into text);
  such a file still verified.
- **RDAP redaction placeholders are left out of every contact field**, not
  only the name and organization, so WHOIS can fill them in `seer info`.
- **A cancelled first RDAP lookup no longer breaks the next ones.** When the
  caller went away while the IANA bootstrap was loading (a client that hung
  up, a lookup WHOIS answered first), the load was cancelled and every RDAP
  lookup failed until the retry interval had passed.
- **`seer abuse` answers for an IP address** (`8.8.8.8`,
  `https://8.8.8.8/x`) with the network's abuse contact, and says when a DNS
  lookup failed instead of "has no public address".
- **`seer logs on --level`** works when `level` is the last line of a
  `[logging]` table without `enabled`.
- **A config file that cannot be read is reported on stderr**, like a
  malformed one.
- **TUI Status lens:** the code is coloured by class (it was always green),
  a failed HTTPS shows its cause in the headline, and every other failed
  check gets a row.
- **REPL:** `bulk` takes its flags before the file too, and `--output=x`;
  `logs export -o ~/file` expands the `~`.
- **Bulk CSV output keeps an existing file's permissions** when it
  replaces it (a `chmod 600` file no longer becomes 0644).
- Docs: the config clamp ranges (bulk rate limit, server write timeout and
  per-client connections), the `markdown` output format, and which settings
  the TUI applies (all but `output_format`).
- **seer-server caps a request head at 32 KiB.** hyper's default let each
  connection buffer about 408 KiB of header, about 418 MB at the default
  connection cap; a bigger head now gets a 431.
- **The GitHub Action pins its release when pinned by commit SHA.** A SHA
  (or branch) ref installed the latest release; it now installs the
  version in that commit's `Cargo.toml`, and falls back to the latest
  release, with a notice, only when that one is not published.
- **A failing audit in the GitHub Action reaches code scanning.** The runner's
  `bash -e` ended the Audit step at seer's exit code 1, before its outputs, so
  the SARIF upload was skipped and the Gate step never spoke.
- **The GitHub Action works on Windows runners.** It wrote Git Bash's
  `/c/...` path to `GITHUB_PATH`, so the Audit step's bare `seer` was not
  found; it now runs the binary by the path the install step outputs, and
  writes a Windows path (`cygpath -w`) to `GITHUB_PATH` for later steps.
- **MCP cards say only what seer checked.** A certificate that is in date
  is "In date", not "Trusted" (a self-signed one was shown as trusted); the
  bulk table no longer shows registered, blocked or unknown names as "Not
  registered"; `seer_info` answers without an expiry keep their abuse
  contact and verdict; WHOIS fills the registrar and dates RDAP left out; a
  failed DNS or CAA lookup is no longer "Resolves: No" or "No CAA policy";
  a field of a diff whose check failed for either domain is marked `?`, not
  as a match or a difference (also in the terminal, Markdown and TUI); TXT answers show once.
- **TUI:** the Diff lens ignores record order; all six category grades fit an 80-column Audit lens; the SSL lens
  counts the certificate names it has no room for; the Blocklists and
  Routing lenses no longer say they scan CT logs.
- **The GitHub Action installs seer into its own temporary folder**, so two
  jobs on one self-hosted runner cannot run each other's version.
- The GitHub Action no longer uploads an earlier run's SARIF file when an
  audit fails before writing its own.
- **`seer-mcp` exits promptly when its client goes away mid-call.** A cancelled
  call's dispatch thread kept the process alive until the call ended,
  though its answer could no longer be delivered.
- **The MCP bulk status view no longer shows "Down" when only HTTPS
  failed.** It shows "HTTPS failed" (amber) when plain HTTP answered, as
  the status card does, and colours 3xx/4xx/5xx with the card's banding.
- **seer-api sends `Retry-After`** on the `/mcp` 429 (the exhausted
  limit's reset), on the busy-slot 503 (`1`) and on an upstream registry's
  429 (`60`), matching seer-server.
- **seer-api's README launch commands pass `--no-proxy-headers`
  (uvicorn) or `--forwarded-allow-ips ''` (gunicorn).** Started any way
  other than `seer-api`, uvicorn rewrote the client address from
  `X-Forwarded-For` for loopback peers, so a caller behind a same-host
  proxy could choose its own rate-limit identity.

## [0.70.1] - 2026-12-30

### Changed
- **`status` shows HTTPS and HTTP side by side.** Plain `http://` is now
  asked every time, not only when HTTPS fails, and the rows are labelled
  "HTTPS" and "HTTP" (JSON keeps `http_status` for HTTPS and `plain_http`
  for HTTP). When HTTPS redirected, the URL that answered is shown ("403
  (Forbidden) at https://www.adobe.com/", `final_url` in JSON), and a 4xx
  or 5xx says the server was reachable ("reachable, request refused"), so
  an edge that turns away automated clients no longer reads as a site
  that is down. The terminal, Markdown, TUI and MCP card all show this.

## [0.70.0] - 2026-12-30

### Added
- **New audit checks.** `dns.dnssec.zone-walkable` (an NSEC chain anyone
  can walk to list the zone's names, Low), `dns.wildcard` (a random name
  resolves, Low), `registration.lock.registry` (no registry lock, Info),
  `tls.protocol.no-tls13` (Low), and `web.content`: `http://` resources on
  the HTTPS home page (`web.content.mixed`) and third-party scripts or
  stylesheets with no integrity hash (`web.content.no-sri`), both Low.
- **Certificate revocation in the audit.** `tls.revocation` asks whether
  the live certificate has been revoked: the stapled OCSP response first,
  then the CA's OCSP responder, then its CRL. Only an answer signed by the
  issuer (or a responder it certified) and still current is believed. A
  revoked certificate is `tls.cert.revoked` (Critical); a status nothing
  could verify leaves the check incomplete. It is a third-party check, so
  `--no-third-party` leaves it out.
- **Opt-in audit checks.** `seer audit --with CHECK` (and `[audit] with` in
  the config file, `with_checks=` in Python) runs checks that are off by
  default; one not asked for is reported as not applicable (`opt-in`). The
  first is `tls.ct-issuers`: certificates crt.sh logged in the last 30
  days from a CA the domain's CAA policy does not allow
  (`tls.ct.issuer-not-in-caa`, Low). The second is `web.exposure`: the
  ports and CVEs Shodan's InternetDB (no key; free for non-commercial use
  only) lists for the host's addresses. An exposed remote-desktop,
  database or management port and banner-matched CVEs are Medium.
- **Active audit probes, CLI only.** Four opt-in checks that send the host
  requests a passive lookup would not: `web.cors` (an echoed `Origin`,
  High with credentials), `web.exposed-files` (`.git`, `.env`,
  `/server-status`, `.DS_Store`, content-verified), `web.ports` (TCP
  connects to the risky-port list) and `dns.guess` (29 common internal
  names). They run only from the `seer` CLI with `--with`; the Python
  bindings, REST API, MCP server and `seer-server` never run them
  (`AuditOptions::allow_active`).
- **`delegation` works on networks that block direct DNS.** When no
  parent-zone server answers on port 53, it reads the delegation from the
  registry's RDAP record over HTTPS and the zone's NS set from your
  resolver, says so (`"source": "registry-rdap"` in JSON), and probes no
  nameserver, so none is reported lame by mistake. The audit marks its
  delegation check incomplete in that case.
- **`doctor` checks direct DNS.** A new `direct-dns` check asks three root
  servers on port 53 and warns when the network blocks or answers for them,
  naming the commands that need direct DNS (`trace`, `dig @server`,
  `compare`, `follow`, propagation's nameserver lookups).
- **`status` asks plain HTTP when HTTPS fails.** A site whose HTTPS
  handshake fails (no certificate yet, a broken redirect service) used to
  show only "Check failed". The check now also requests `http://` once and
  reports its answer as a "Plain HTTP" row (`plain_http` in JSON, with the
  redirect target when it is a 3xx, not followed): "301 (Moved
  Permanently) to http://remax.com". `http_status` stays empty, since HTTPS
  did not answer.

### Changed

- **`audit --with` takes check names only.** A category name there (or in
  `[audit] with`) is now an error, and a check left out by
  `--no-third-party` says "third-party checks are off".
- **seer-server refuses a malformed `cors_origins` entry** at startup: one
  with capital letters or a default port (`:443`) would never match a
  browser's `Origin`.
- `avail` recognizes redemption and pending-delete by the same rule as
  `info`.
- **Breaking (seer-core Rust API):** `AbuseReport::emails()` and
  `logging::log_dir()` are removed (nothing used them);
  `watchlist::audit_watchlist` takes `AuditOptions`; `BulkExecutor` gains
  `with_active_probes(bool)`, off by default.
- **seer-api needs the matching bindings:** `seer.contract()` gains
  `expiring_soon_days` and `audit_checks_max_length`, and seer-api refuses
  to start with bindings that lack them, so it now requires
  `domain-seer>=0.70.0` (was `>=0.64.0`).

- REPL: the grey usage hint no longer disappears once you start typing a
  command's arguments. After each word it shows the arguments still to give
  (`follow example.com 20 ` hints `[interval_minutes] [type] [@server]
  [--changes-only]`), reading words by shape and in any order the way `dig`
  and `follow` take them. → no longer pastes a usage hint into the line; it
  still finishes a word.
- **One "expiring soon" edge.** A certificate or registration is expiring
  soon with fewer than 30 days left, everywhere. `ssl`, `info` and
  `portfolio` used to count exactly 30 days as expiring soon while
  `status`, the watchlist and the audit did not, so `portfolio` exited 1
  where `status` exited 0. Portfolio's buckets are now fewer than 30, 30–59
  and 60–89 days. The TUI watch lens colors days left as the human output
  does (red under 30, yellow under 90).
- **The audit fetches the home page once** for `web.headers` and
  `web.content`, and sends one wildcard probe for `dns.wildcard` and
  `dns.guess`.
- seer-api: `SEER_DOCS_ENABLED`, `SEER_METRICS_ENABLED`, `SEER_RELOAD` and
  `SEER_TRUST_PROXY` all take `1`, `true`, `yes` or `on`, with spaces
  ignored (`on` used to work for `SEER_TRUST_PROXY` only).

### Fixed
- **`seer logs export --redact` no longer panics in release builds.** The
  workspace's `regex` lacked the `unicode-gencat` feature, which test builds
  got from a dev-dependency. CI now runs the plain binary once. Redaction
  also hides IPv6 after a word and colon (`peer:2001:db8::1`, SPF `ip6:`).
- **Audit findings about several hosts list them** (`subjects`), so
  `--baseline` and the watch audit report a newly affected nameserver,
  file, port or address instead of accepting it, and their SARIF
  fingerprints differ (alerts for email, SMTP and DKIM findings re-key
  once).
- **`audit --estate` puts each finding under its host**, no longer
  re-scans the apex for takeover when auditing `www.` or a subdomain, runs
  the crt.sh issuer check once instead of once per host, and shows a
  spinner. Summary `findings` entries gain `host`.
- **The REPL, TUI, `watch --audit` and `bulk audit` run the active probes**
  `[audit] with` turns on, as `seer audit` does.
- **seer-server `/audit/{domain}` honors `only`, `skip`, `third_party` and
  `format`** (json, sarif, junit), as seer-api does, and a cached answer's
  `max-age` is its remaining lifetime.
- **`takeover` and `subdomains --classify` read the CNAME chain from the
  address answer**, so a host behind a provider that refuses CNAME queries
  (Exchange Online) is no longer inconclusive.
- **The MTA-STS check** reports a policy host that does not exist or
  resolves to a private address as an unusable policy, not incomplete.
- `ssl` and `status` for an IP address no longer ask for CAA records.
- **`mailreport` counts a report given twice once**; the repeat says
  `duplicate of <file>`.
- `portfolio` rounds days past expiry like `status` and `info`, and reads
  DNSSEC `true`/`false`.
- `compare` says "<server> gave no usable answer" when a server errored,
  instead of "Records differ"; `propagation` refuses an SRV name with a bad
  `_service` label as one input error; the delegation warning no longer
  calls the domain's own zone its parent.
- `tld`, `tld_info` and the "check the registry directly" hints link a
  ccTLD's IANA page instead of a guessed `nic.<cc>` site; `tld com.`
  accepts a trailing dot.
- RDAP redaction placeholders in registrant and contact fields read as
  absent, as in WHOIS.
- The TUI DNS lens names ANY types that got no reply, and the TUI warns
  when lookup history could not be saved. The REPL aliases `dnsbl`, `asn`,
  `providers` and `https-rr` work in help, usage and completion.
- Markdown output escapes `&`, the YAML output escapes U+FEFF, U+FFFE and
  U+FFFF, and more invisible characters (U+2060–2064, tag characters) are
  stripped from remote text. Markdown `abuse` gains a Network column,
  `blocklist` a Host column; `follow` prints its times as UTC.
- **MCP cards:** certificate, status, diff and bulk cards warn at 30 days
  left, like the CLI (was 14); the audit card colors grades and severities
  as the CLI does. seer-api's `/metrics` counts bulk, stream and list routes
  under their own paths.
- **Minus and plus grades keep their color.** `seer headers` and the TUI
  colored a header grade such as `A-` or `B+` red, like an F; they now use
  the letter's band, as the audit does.
- **TUI `:compare` takes the CLI grammar**, so
  `compare example.com @8.8.8.8 1.1.1.1` (one server with `@`, one without)
  works there too.
- **`delegation` says why no parent server answered.** When every parent-zone
  server failed, the error now lists each one's reason (no reply, REFUSED, a
  blocked address), so a network that blocks direct DNS is told apart from a
  timeout.

## [0.69.0] - 2026-12-29

**Coming from 0.67.0?** 0.68.0 reached crates.io only: its GitHub release
and Homebrew update never published, so Homebrew, installer and GitHub
Action users get its changes with this release. The ones to act on:

- **Audit grades change for some domains.** The letter scale is new
  (A 90–100, B 80–89, C 70–79, D 60–69, F below 60, each passing letter
  with a minus and a plus, no E), A+ now needs a clean, complete audit, and
  `--fail-under` compares the exact letter, so `--fail-under B` now fails a
  B-. Re-check any CI gate or watch-audit history that relies on a grade.
- The audit shows how much of each category it checked (`Email B (6/9)`)
  and lists its biggest fixes; a category's Low findings cost at most 10
  points together.
- The GitHub Action verifies what it installs (signed build provenance from
  this release on, the published sha256 before) instead of piping the
  installer into `sh`.

See the [0.68.0 notes](https://github.com/TheZacillac/seer/blob/main/CHANGELOG.md#0680---2026-12-29)
for everything in it.

### Added

- MCP: interactive cards in hosts that support MCP Apps (such as Claude) for more
  tools, besides the audit's report card. `seer_lookup`, `seer_info`, `seer_whois`
  and `seer_rdap_domain` show a registration card with an expiry timeline;
  `seer_posture` an email security card; `seer_ssl` a certificate card; `seer_status`
  a site status card; `seer_propagation` a grid of resolvers coloured by answer;
  `seer_dns_trace` a step-by-step ladder; `seer_delegation` a parent-versus-zone
  nameserver table; `seer_diff` a side-by-side comparison; and every `seer_bulk_*`
  tool a sortable, filterable results table. Hosts without MCP Apps show the same
  text result as before.

### Fixed

- `seer audit`: a CSRF cookie (`XSRF-TOKEN`, `csrftoken`) is no longer told to set
  HttpOnly, which would break the double-submit check that reads it from script. It is
  still held to Secure and SameSite.
- `seer audit --estate`: one slow host no longer holds up the others' audits, and the
  estate's completeness no longer depends on the wording of its notes.
- REPL: after `dig MX example.com`, a bare command runs on `example.com` instead of the
  domain before it.

### Security

- The GitHub Action accepts only a provenance signature made by the release workflow,
  not by any workflow in the repository.

## [0.68.0] - 2026-12-29

**Audit grades change for some domains.** The letter scale is new (ten-point
bands with plus and minus, no E), A+ now needs a clean, complete audit, and
`--fail-under` compares the exact letter, so `--fail-under B` now fails a
B-. Re-check any CI gate or watch-audit history that relies on a grade.

### Added
- **The audit shows how much it checked.** Each category carries
  `checks_ran` and `checks_total` (checks that ran of those that applied),
  shown beside its grade (`Email B (6/9)`), so a grade read off one check of
  nine says so.
- **The audit lists its biggest wins.** `top_fixes` holds the (at most five)
  fixes that would raise the overall grade most, each with the points it is
  worth and the letter after it; the human and Markdown reports show them.

### Changed
- **The GitHub Action checks what it installs.** It downloads the release
  archive itself and runs `gh attestation verify` on it (signed build
  provenance, from v0.68.0), or checks its published sha256 for an older
  release, instead of piping the installer into `sh`. It installs into
  `~/.seer-action/bin`. Linux, macOS and Windows x64 runners as before.
- **Releases carry signed build provenance** (`github-attestations`), and
  crates.io publishing uses Trusted Publishing (a short-lived OIDC token)
  instead of a stored API token. Every workflow action is pinned by commit.
- **`unsafe_code` is forbidden** across the workspace (there was none).
- **CI audits the Python dependencies** with `pip-audit`, beside cargo-deny.
- **`SECURITY.md`** says how to report a vulnerability privately.
- **A+ now means a clean, complete audit (behaviour change).** A Medium
  finding caps the overall grade at A, and an audit with a check that could
  not run is held at A (`overall.capped_incomplete`). Critical (F) and High
  (C) caps are unchanged. A domain that graded A+ with a Medium finding or an
  incomplete check now grades A: a `--fail-under A+` gate or the watch
  audit's grade history can move.
- **A category's Low findings cost at most 10 points together** (one
  Medium's worth), so a pile of hardening nits cannot outweigh one real
  problem.
- **New letter scale with plus and minus, and no E (behaviour change).**
  A is 90–100, B 80–89, C 70–79, D 60–69 and F below 60. Each passing
  letter splits by the last digit: 0–2 minus, 3–6 plain, 7–9 plus (100 is
  A+), so a 92 is A-, an 87 B+. F has no plus or minus. It was A+ 95, A 85,
  B 75, C 65, D 50, E 30. `seer headers` and `seer audit` share it. The
  audit's caps hold at the plain letter (a High at C, a Medium or an
  incomplete audit at A). `--fail-under` takes any of the thirteen letters
  and compares exactly (`--fail-under B` fails a B-); `--fail-under E` is
  refused. A grade history saved with an E reads it as F.
- **The overall audit score is rounded, not truncated.** 94.67 was 94 (A); it
  is now 95 (A+, if no cap applies).

### Fixed
- **An existing `ARCANUM_LOG_DIR` keeps its permissions.** Seer made any
  directory it named owner-only (0700), so `ARCANUM_LOG_DIR=/tmp` locked
  other users out of `/tmp`. Only `~/.seer/logs` and a directory Seer
  creates are tightened now; log files are still 0600.
- **Analytics cookies no longer count as session cookies in the audit.**
  `web.cookie.flags` names only cookies whose names mark them as session or
  login cookies (`SESSION_COOKIE_HINTS`); `web.cookie.insecure` is Medium
  only when such a cookie lacks `Secure`, Low otherwise. `_ga` and `GeoIP`
  were flagged before.
- **A failed MTA-STS policy fetch on the auditing side is unknown.** A local
  no-route error or a body read cut short made the policy "unusable", a
  Medium finding; only a policy host that does not resolve, refuses the
  connection, fails the TLS handshake or resolves to a non-public address is
  the domain's fault.

## [0.67.0] - 2026-12-29

### Added
- **A Claude Code skill for the CLI.** `.claude/skills/seer/SKILL.md` maps
  questions to commands, shows how to get JSON or single fields, and lists
  which commands exit 1 on a failed check. The README says how to install it
  for every project.

### Changed
- **The MCP server's tool guide names every tool.** The instructions hosts
  load on connect named 17 of the 39 tools; they now cover abuse, blocklist,
  routing, parked, stack, CAA, DNSSEC, HTTPS records, RDAP for IPs and ASNs,
  DNS compare, subdomains, status, diff and the TLD tools, and a test keeps
  every new tool in it.
- **WHOIS server list checked against IANA (2026-12-29).** `.helsinki`,
  `.juniper` and `.xihuan` left the root zone and are no longer listed. 33
  TLDs whose WHOIS host no longer exists and which IANA lists without a WHOIS
  server (among them `.info`, `.mobi`, `.pro`, `.bio`, `.red`, `.kim`,
  `.global`) now answer `seer whois` with the clean "no WHOIS server" error
  instead of a DNS failure; `seer lookup` already reaches them over RDAP.

## [0.66.0] - 2026-12-29

### Added
- **REPL conveniences.** A command typed without its domain (`ssl`, `audit`,
  `dig`, …) runs on the last domain; a bare IP runs `reverse` then `rdap`,
  and a bare `AS15169` runs `rdap`; `help <command>` shows one command's
  usage, aliases and tips; an unknown command suggests the nearest one
  ("Did you mean `whois`?"); the command word is coloured as you type it;
  slow commands report their time ("Done in 4.2s"); and a `bulk`, `audit`
  or `follow` that ran 10 seconds or more rings the terminal bell.

### Changed
- **The REPL welcome screen has a tip for every command.** It picks one of
  48 tips at random on each start (there were five, rotated by history
  length).

### Fixed
- **`seer logs export --redact` hides embedded IPv4 and non-ASCII names.**
  An address such as `::ffff:192.0.2.1` kept its last three octets, and
  Unicode domains and emails (`пример.рф`, `bob@exämple.com`) were left
  whole.
- **The MTA-STS check no longer blames the domain for a lookup that failed
  here.** A policy fetch whose name lookup failed on the auditing side is
  now incomplete; only a policy host that does not exist, or that answers
  in a way senders refuse, is the `email.smtp.mta-sts-policy-unusable`
  finding.
- **A CSP wildcard straight under a public suffix counts as any host.**
  `script-src https://*.com` or `*.co.uk` (and the same in
  `frame-ancestors`) now grades Weak, as `*` does.

### Performance
- **`audit --estate` asks for a name's CNAME only when it has no
  address.** A live host costs two DNS queries again, not three; dangling
  CNAMEs are found as before.

## [0.65.0] - 2026-12-22

### Changed
- **`seer doctor` renders through the shared formatters.** Its human and
  Markdown output now match the other reports: the Markdown heading is
  `## Doctor report` (was `# Doctor Report`) and check names and details
  are escaped like every other remote string. JSON and YAML are unchanged.

### Performance
- **`portfolio`, `sweep`, `zone` and `audit --estate` no longer stall
  behind one slow lookup.** Their fan-outs kept results in order with
  `buffered`, which starts nothing new while a slow item holds the head of
  the queue; they now run unordered and restore the order afterwards. A
  slow registry or a lost DNS packet costs one slot instead of the whole
  pipeline, and `zone` no longer spends its deadline waiting.
- **`audit --estate` checks each certificate-log name in one round trip.**
  The A, AAAA and CNAME lookups that decide whether a host is live go out
  together instead of one after another.
- **`zone` reuses one resolver per check.** Each RRset was asked through a
  resolver built for that query alone, so a DoT or DoH nameserver paid a
  new TLS handshake per RRset. A check still starts with an empty cache.

## [0.64.0] - 2026-12-21

### Added
- **Opt-in local logging with export.** A `[logging]` table in
  `~/.seer/config.toml` (`enabled`, `level`, `retention_days`) turns on a
  daily JSON-lines log file in `~/.seer/logs`. It is off by default and
  never sent anywhere. `seer logs` (also in the REPL) shows the status,
  turns it `on` / `off` without hand-editing the config, `clear`s the
  files, and `export`s them as one JSON report, filtered by `--since` and
  `--level`, with `--redact` to replace domain names, IP addresses and
  email addresses by salted tokens. The file has its own level, so a
  `debug` file leaves the console quiet. Old files are pruned on every
  start, not only when a run crosses midnight.
- **`email.smtp.mta-sts-policy-unusable` audit finding (Medium).** A domain
  with an `_mta-sts` record whose policy file senders would refuse (not
  HTTP 200, a redirect, not `text/plain`, or not an STSv1 policy) passed the
  audit with only a note; the TXT record alone protects nothing. A policy
  fetch that timed out leaves `email.smtp-tls` incomplete. `SmtpReport`
  gains `mta_sts_fault`.

### Changed
- **The audit asks for the email posture once.** The SMTP check re-ran the
  whole email-posture lookup (SPF walk, DMARC, BIMI, TLS-RPT, MX
  addresses) on its own resolver; it now reads the email check's, about 16
  fewer DNS queries per audit and per `--estate` subdomain. The MTA-STS
  policy fetch runs alongside the port-25 probes instead of before them,
  so a slow policy host no longer delays the SMTP check by up to the HTTP
  timeout.
- **seer-server sweeps the anonymous limiter at most once a second at its
  cap.** A flood of distinct addresses that held the tracking map full made
  every anonymous request walk all 100k entries (~0.4 ms each); requests
  at the cap are still refused.
- **seer-api sends binding results without FastAPI's `jsonable_encoder`
  pass**, which cost about five times the JSON encoding itself on large
  results (bulk jobs, big subdomain lists), on the event loop.
- Windows builds no longer compile a second `windows-sys` (0.52).
- **The log file moved from `~/.arcanum/logs` to `~/.seer/logs`**, and is
  always JSON lines (whatever `ARCANUM_LOG_FORMAT` says, which now applies
  to the console only). `ARCANUM_LOG_DIR` still picks another folder.
  `ARCANUM_LOG_FILE=0` now turns the file off even when the config turns
  it on. Files are created owner-only (0600) on Unix.
- `seer_core::logging` is a module directory with an `export` submodule;
  `init_logging` takes the `[logging]` settings, and
  `init_logging_with_writer` stays as the env-only form.
- **The MTA-STS policy fetch follows no redirect** (RFC 8461 §3.3), as
  senders do, and requires `text/plain`.
- **`seer portfolio` exits 1 when a domain is not registered or could not
  be looked up**, not only for expiry: a dropped domain is the worst case
  the command exists to catch.
- **seer-api caps audits, DNS traces and plain `subdomains` searches at 8 at
  once per worker**, apart from bulk jobs and across REST and MCP. Each can
  hold a dispatch thread for up to a minute, so a few callers could take
  the whole pool. Past the cap they wait, and with `SEER_REQUEST_TIMEOUT`
  set answer 503. `SEER_DISPATCH_THREADS` is now at least 3, and
  `SEER_MAX_CONCURRENT_BULK` is clamped to two below it.
- **The GitHub Action installs the release it is pinned to**: at
  `TheZacillac/seer@vX.Y.Z` it now runs that version instead of the latest.
  At a branch or a commit it still installs the latest; set `version` to
  choose.
- `seer.contract()` (Python) carries `bulk_domains_max` and `heavy_slots`,
  which the bindings, seer-api and seer-server now share. seer-api
  therefore requires `domain-seer>=0.64.0` (was `>=0.62.0`).
- CI and publish workflows pin third-party actions to commits and run with
  a read-only token.
- **seer-server limits one client to 128 open connections**
  (`[server] max_connections_per_client`); trusted proxies and loopback are
  not counted.
- **An audit baseline accepts a finding at the severity it was recorded
  at, for the hosts or selectors it named.** One that grew more severe, or
  that now names another mail host or DKIM selector, is new again.
  Baseline files from earlier versions still load and accept any severity
  until re-recorded. `Finding` and `FindingKey` gain `subjects`, and
  `FindingKey` gains `severity`.
- **`check_dependencies` takes a `DelegationChecker`** (library callers),
  so nameservers that only the parent zone lists are checked too.
- **Library:** `CertBaselines.domains` maps to `SeenCertificates` (each
  certificate with its expiry); `~/.seer/cert-baselines.json` from earlier
  versions still loads. New: `recheck_watchlist_with_config`, which checks
  only the domains it has no result for, and `output::markdown_text`.

### Fixed
- **More audit checks say "incomplete" instead of passing when they could
  not tell.** An SPF record whose `include:` could not be read, or names a
  domain with no SPF record, no longer counts as a sound policy
  (`SpfPermerror::IncludeFailed`); `dns.delegation` is incomplete when no
  delegation could be read; a registration answer with no data, and RPKI
  that was only partly read, are incomplete too.
- **`seer audit --estate` no longer skips subdomains it could not
  resolve.** A dangling CNAME, the case a takeover needs, is audited for
  takeover; a host whose lookup failed is listed and leaves the estate
  incomplete.
- **A parked domain whose SPF record authorizes senders** gets the SPF and
  DMARC findings of a domain that sends mail.
- **`seer drift` no longer counts an answer with no registration data as a
  match.**
- **`seer evidence --verify` refuses a bundle with members added to it**,
  which used to verify, and the captured body's hash is of the bytes the
  server sent, not of the text decoded from them.
- DMARC and TLS-RPT report totals saturate instead of overflowing, and
  large reports and domain lists are no longer read in quadratic time.
- **`seer zone --ns` no longer reports every delegation as missing.** An
  authoritative server refers a delegated name on instead of answering;
  the referral's nameservers are now what the file is held against, and
  glue is counted in a note instead of compared. Internationalized targets
  compare by their ASCII form.
- **`seer sweep` accepts Unicode labels and TLDs** (`münchen`, `рф`), which
  it refused as invalid.
- **Look-alikes of an internationalized brand are permutations of the name
  as it is read**, and include its plain ASCII spellings (`munchen.de`,
  `muenchen.de`); the `xn--` form used to be permuted.
- **Availability never says "available" for a name no registry accepts**
  (an underscore, `--` in the third and fourth position, an all-digit TLD):
  the verdict is unknown, method `not_registrable`.
- **`www.co.uk` and the like keep their `www.`**: stripping it left a bare
  public suffix.
- **DNSSEC: the reported DNSKEY signature is the one the chain rests on**,
  the longest-lived by a key a DS record vouches for, not whichever expires
  first. A leftover signature no longer reads as an expired zone.
- **A CAA policy found above a level that could not be read** is marked
  `lookup_failed`, its issuer comparison is indeterminate and the audit
  check incomplete.
- **`seer svcb` reads `Alt-Svc` from the host itself**, not from
  wherever it redirects to, and no longer needs the page body.
- **CSP sources such as `https://*` and `*:443` count as any origin**, for
  scripts and for `frame-ancestors`.
- **A certificate whose SAN extension is malformed or duplicated matches no
  host**; the common name used to stand in for it.
- The origin of an address is taken from the longest announced prefix, an
  SMTP probe is bounded as a whole and not per line, and the TCP follow-up
  to a truncated DNS answer is sent once per server.
- **Markdown tables escape `|` in remote text**, so a DNS or HTTP value can
  no longer add columns to a report row. `watch list`, `history` and error
  messages are escaped under `--format markdown` too.
- **`seer status` and `seer watch` say when the registration check failed**
  (an `errors` entry with check `registration`, a warning in the watch)
  instead of leaving the expiry blank as though there were none.
- **`seer watch --certs` no longer reports old certificates as new** when
  the CT log answers with only part of its list: a certificate stays in the
  baseline until it expires.
- **Input files are read up to 20 MiB**, whatever size the filesystem
  reports, so a pipe or a device can no longer fill memory.
- `seer logs` does its file work off the async runtime, and an edit in the
  TUI's Watch lens checks only what changed instead of every domain, once.
- **A failed lookup no longer reads as a clean audit check.**
  `dns.ns-domains` / `email.mx-domains` are incomplete when the NS or MX
  lookup failed (`DependencyReport` gains `unresolved`); `email.blocklist`
  is incomplete, unless something is listed, when the domain's or the mail
  hosts' addresses could not be looked up (`BlocklistReport` gains
  `unchecked`); and `email.bimi` is incomplete, not "not applicable", when
  the DMARC or MX lookup failed. The dependency check now runs its NS and
  MX lookups together.
- **The GitHub Action uploads a SARIF file written outside the workspace**
  (`${{ runner.temp }}`), which it skipped without a word, and warns when
  there is none.
- **seer-server: a client that stops reading no longer keeps its
  connection for ever.** Only requests were timed, so enough unread
  responses held every connection. One that takes none of a response for
  `[server] write_timeout_secs` (default 30) is closed.
- seer-server sends `Retry-After` when a registry's own rate limit is
  passed on as a 429, treats IPv4-mapped `trusted_proxies` entries
  (`::ffff:10.0.0.1`) as the IPv4 address they stand for, and refuses to
  start with an API key that no `Authorization` header can carry.
- **seer-server: `/metrics` shares the wrong-key throttle.** It checked the
  key itself, outside the gate, so wrong keys sent there were not counted
  and a client blocked for guessing could keep guessing there.
- **seer-api: `seer_propagation`, `seer_status` and `seer_headers` carry
  their REST routes' limit (`MODERATE_LIMIT`)** instead of only the flat
  `/mcp` rate. The REST/MCP parity test now covers moderate limits too.

## [0.63.0] - 2026-12-07

### Added
- **Interactive audit report in MCP Apps hosts.** `seer_audit` now names an
  MCP Apps view (`ui://seer/audit.html`). Hosts that support the
  `io.modelcontextprotocol/ui` extension show the audit as a report card:
  every grade on Seer's letter bands, findings filterable by category and
  severity with their evidence and fixes, an "Ask about this" button that
  puts a question in the chat, and "Run again". The MCP server now answers
  `resources/list`, `resources/templates/list` (empty) and `resources/read`.
  Other hosts still get the same text result.

### Fixed
- **`seer-mcp` answers every request a stdio client sent before closing
  stdin.** A client that writes its requests and closes stdin at once
  (`printf ... | seer-mcp`, a one-shot health check) sometimes got
  `-32000 Connection closed`, or nothing, for the last one: the MCP SDK
  cancels handlers still running when its input ends. The stdio server now
  holds that EOF until the requests already read are answered, for up to
  `SEER_MCP_DRAIN_SECONDS` (default 1, at most 300; `0` restores the old
  behaviour). The default stays inside the 2 s an MCP host waits after
  closing stdin before it kills the server, so quitting a host mid-call
  still lets the server exit by itself; scripts that pipe slow calls such as
  `seer_audit` raise it. A cancel or response is matched to its request the
  way the MCP SDK matches it (`"2"` and `2` are one id), and a reused id
  waits for every request carrying it.

### Security
- **`serde_json` 1.0.157 (RUSTSEC-2026-0649, RUSTSEC-2026-0650).** Before
  1.0.157, deserializing a `RawValue` from untrusted input could yield
  content that was not a single JSON value, or bypass the 128-level nesting
  limit and overflow the stack. seer's own code does not use `RawValue`,
  but axum turns on serde_json's `raw_value` feature in seer-server's
  build. The workspace floor is now `1.0.157`, so crates built on seer-core
  do not resolve an affected version either.

## [0.62.0] - 2026-12-04

### Added
- **`seer abuse <domain|url>`** lists who to report a domain to: the
  registrar's abuse contact and the abuse contacts of the networks behind
  its web address, first nameserver and first mail host. Also
  `seer.abuse()`, `GET /abuse/{domain}` and the `seer_abuse` MCP tool.
- **`seer parked`** classifies a domain as for sale, parked, redirecting,
  live, erroring or without a website, and lists the evidence. Also
  `seer.parked()`, `GET /parked/{domain}` and `seer_parked`.
- **`seer stack`** names the providers behind a domain's DNS, mail and web.
  Also `seer.stack()`, `GET /stack/{domain}` and `seer_stack`.
- **`seer sweep <label> [--tlds …]`** looks one label up across many TLDs
  (40 by default, 100 at most) and shows where it is registered, by whom,
  and where it is free.
- **`seer portfolio [file]`** rolls up the watchlist or a file of domains:
  expiry within 30, 60 and 90 days, registrar and DNS-provider spread,
  transfer-lock and DNSSEC coverage. Exits 1 when a domain has expired or
  expires within 30 days.
- **`seer evidence <domain> [-o file]`** captures registration, DNS, the
  served certificate and the HTTP response in one bundle sealed with a
  SHA-256 digest; `seer evidence <file> --verify` exits 1 when a saved
  bundle no longer matches its digest.
- **`seer zone <file> [--origin] [--ns]`** lints a zone file and compares
  every RRset in it with a nameserver's answer. Exits 1 on any difference.
- **`seer report <files…>`** summarizes DMARC aggregate reports (XML) and
  SMTP TLS reports (JSON), plain or gzipped, and ranks the sources failing
  DMARC. Exits 1 when a file cannot be read.
- **`seer svcb <domain>`** (alias `https-rr`) shows a host's HTTPS records
  and whether HTTP/3 and Encrypted Client Hello are advertised. Also
  `seer.https_service()`, `GET /svcb/{domain}` and `seer_https_service`.
- **SPF include tree.** `seer posture` lists each record the SPF record
  includes or redirects to, with the record that named it and its own
  DNS-lookup count (`spf.includes` in JSON).
- **`seer audit --only`, `--skip` and `--no-third-party`** choose which
  checks run, by check name (`tls.cipher`) or category (`email`). A check
  left out is reported as not applicable (`skipped`). `[audit] skip` and
  `third_party` in the config file make the choice permanent. The same
  selection, and the SARIF and JUnit exports, are available outside the
  CLI: `seer.audit(domain, only=, skip=, third_party=, format=)`,
  `GET /audit/{domain}?only=&skip=&third_party=&format=` in seer-api and
  the `seer_audit` MCP tool's new arguments.
- **`seer audit --estate`** audits the domain in full and the `web`, `tls`
  and `takeover` checks on every live subdomain the Certificate
  Transparency logs name (`--estate-limit`, default 25), and rolls them
  into one report: the worst grade, every host's grade and counts, each
  finding with the hosts that have it, and one gate for the exit code.
  `Auditor::audit_estate` in seer-core.
- **The audit flags dependencies anyone can register.** New checks
  `dns.ns-domains` and `email.mx-domains`: a nameserver under an
  unregistered domain is `dns.ns.dangling-domain` (Critical), a mail host
  under one `email.mx.dangling-domain` (High).
- **The audit probes mail hosts over SMTP.** New check `email.smtp-tls`
  connects to each MX host on port 25, asks for `STARTTLS` and holds the
  certificate against the MTA-STS policy file and the host's TLSA records:
  `email.smtp.no-starttls`, `email.smtp.cert-invalid`,
  `email.smtp.mta-sts-mx-mismatch` and `email.smtp.dane-mismatch`. Faults
  weigh more under an enforced MTA-STS policy. No message is offered. A
  network that blocks port 25 leaves the check incomplete.
  `SmtpProber` in seer-core.
- **`seer posture` counts SPF's DNS lookups.** `spf.dns_lookups` is how
  many of the ten the policy uses; nine or more adds a note and the audit
  finding `email.spf.near-lookup-limit` (Low).
- **`seer ssl` reports OCSP stapling.** `ocsp_stapled` says whether the
  server stapled a response; a must-staple certificate served without one
  is the new `must-staple-unstapled` warning and the audit finding
  `tls.cert.must-staple-unstapled` (High).
- **`seer headers` reports HSTS preload readiness.** `hsts_preload`
  (`requested`, `eligible`, `missing`) measures the header against the
  browser preload list's header requirements; asking for `preload` with a
  header the list would refuse adds a note. Whether the domain is on the
  list is not checked.
- **`seer bulk blocklist`, `routing` and `audit`.** The audit row is the
  report's summary: grade, score, gate, completeness, counts by severity
  and the finding ids.
- **TUI: Blocklists and Routing lenses.** Both ask third parties, so they
  wait for Enter like Subdomains, Audit and Takeover.
- **`seer watch --audit` shows the grade trend.** Each domain's graded
  runs are kept beside its baseline (the last 60); the watch line and
  `audit.trend` show the most recent five, and a grade that fell with no
  new finding to explain it is an issue.
- **`seer watch --certs`** (or `certs = true` under `[watch]`) reads the
  Certificate Transparency logs for every watched domain and reports the
  certificates issued since the last run, kept in
  `~/.seer/cert-baselines.json`. `SubdomainEnumerator::issuances` in
  seer-core.
- **seer-server `/metrics`.** With `[server] metrics = true`, request
  counts by route pattern and status and time spent per route, in the
  Prometheus text format, for the API key only.
- **A GitHub Action** (`action.yml`): runs `seer audit`, uploads SARIF to
  code scanning and fails on the gate.
- **`seer blocklist <domain>`** (alias `dnsbl`) checks the domain, its web
  addresses and the addresses of its first mail hosts against ten DNS
  blocklists (Spamhaus SBL/XBL and DBL, SpamCop, Barracuda, PSBL, Mailspike,
  UCEPROTECT level 1, DroneBL, SURBL, URIBL). The report lists each
  `listing` with its return codes; a list that refused the query (several
  do for large public resolvers) or failed is under `unavailable`, never
  counted as clean. Check-style: exits 1 when anything is listed. Also
  `seer.blocklist()`, `GET /blocklist/{domain}` (seer-api and seer-server)
  and the `seer_blocklist` MCP tool.
- **`seer routing <domain>`** (alias `asn`) shows who routes the domain:
  the origin AS, announced prefix, AS name and RPKI validity (`valid`,
  `invalid`, `not-found`, `unknown`) of its web, mail and nameserver
  addresses. Origins come from Team Cymru's DNS service, RPKI validity
  from RIPEstat. Also `seer.routing()`, `GET /routing/{domain}` and the
  `seer_routing` MCP tool.
- **`seer audit --sarif FILE` and `--junit FILE`** write the report as SARIF
  2.1.0 (code scanning) and JUnit XML (CI test reports), in addition to the
  normal output. With `--baseline`, accepted findings are `unchanged` in
  SARIF and pass in JUnit, so both agree with the exit code.
  `AuditReport::to_sarif` and `to_junit` are public in seer-core.
- **`seer watch --audit`** (or `audit = true` under `[watch]`) also audits
  every watched domain and reports only the findings that are new since
  that domain's last audited run, kept in `~/.seer/audit-baselines.json`.
  A new High or Critical finding makes the domain critical, a lower one a
  warning; both are in the webhook payload. Each result gains an `audit`
  object (`grade`, `complete`, `had_baseline`, `new`, `resolved`) when the
  audit ran. The first audited run of a domain only records.
- **`seer posture` verifies external DMARC report destinations** (RFC 7489
  §7.1). For each `rua`/`ruf` address outside the domain it looks up
  `<domain>._report._dmarc.<destination>`; `dmarc.external_reports` lists
  each destination with `authorized` true, false or null (lookup failed).
  Receivers do not send reports to a destination that has not authorized
  them.
- **`seer dnssec` reports signing hygiene.** New fields: `nsec3`
  (`iterations`, `salt_length`), `signature` (the DNSKEY RRSIG's
  `inception` and `expiration`) and `weaknesses` — `deprecated-algorithm`
  (RSA/MD5, DSA, RSA/SHA-1, GOST), `sha1-digest` (a DS with only SHA-1),
  `nsec3-iterations` (above zero, RFC 9276), `signature-expired` and
  `signature-expiring` (under a tenth of the validity window left).
- **`seer delegation` probes each nameserver for exposure.**
  `open_zone_transfer` lists servers that answered an AXFR for the zone,
  `open_recursion` those that answered a recursive query for a name they
  are not authoritative for. Both also appear as warnings.
- **`seer ssl` checks weak cipher suites and the chain.** `weak_cipher`
  reports whether the server accepted a TLS 1.2 handshake offering only
  RC4, 3DES, export or NULL suites, and which one. Two new warnings:
  `incomplete-chain` (the server sends no intermediate) and `no-sct` (the
  certificate embeds no Signed Certificate Timestamps).
- **`seer audit` has four new checks and eighteen new findings.** The checks
  `tls.cipher`, `web.https-record`, `email.blocklist` and `dns.rpki` appear
  in `runs`. The findings:
  - `email.dmarc.report-unauthorized` (Low) — an external DMARC report
    destination has not authorized the reports.
  - `email.blocklist.mail-listed`, `email.blocklist.domain-listed` (Medium)
    and `email.blocklist.address-listed` (Low) — a mail host address, the
    domain or a web address is on a DNS blocklist.
  - `web.https-record.missing` (Info) — no HTTPS DNS record (RFC 9460).
  - `tls.cipher.weak` (Medium), `tls.cert.incomplete-chain` (Medium) and
    `tls.cert.no-sct` (Low).
  - `dns.dnssec.weak-algorithm` (Medium), `dns.dnssec.sha1-digest` (Low),
    `dns.dnssec.nsec3-iterations` (Low), `dns.dnssec.signature-expired`
    (High) and `dns.dnssec.signature-expiring` (Medium).
  - `dns.ns.open-transfer` (Medium), `dns.ns.open-recursion` (Medium) and
    `dns.ns.no-ipv6` (Info).
  - `dns.rpki.invalid` (High) — a nameserver sits on an RPKI-invalid route
    — and `dns.rpki.unsigned` (Info) — on a route with no ROA.
- **`[repl] banner` config setting** — `"full"` (the default), `"compact"`
  (one line) or `"off"` sets how much the REPL prints when it starts. An
  unknown value is `"full"`.
- **A warning when a TLD does not appear to exist.** A domain whose TLD is
  in neither seer's TLD catalog nor the Public Suffix List (`example.comm`)
  gets `Warning: .comm does not appear to be a TLD — check the spelling` on
  stderr before the command runs, in the CLI and the REPL; the TUI shows a
  toast. `seer tld <tld>` warns the same way. The check is local and
  advisory: the command still runs and exit codes are unchanged. `seer bulk`
  does not warn. `seer_core::unknown_tld` is the check.

### Changed
- **`seer audit` sends more queries, some to third parties.** The blocklist
  check asks the DNS blocklists about the domain and its addresses, and the
  RPKI check asks Team Cymru (DNS) and RIPEstat (HTTPS) about the
  nameservers' addresses. A domain with existing baselines may show the new
  findings above as `new` on its next `--baseline` run; re-record once to
  accept them.
- `seer delegation` runs its exposure probes after the NS comparison, under
  the same overall deadline; a probe that does not finish leaves the lists
  empty rather than failing the check.
- **The REPL has a new welcome screen.** Below the logo it suggests four
  starter commands for the last domain in your history (`example.com` on a
  first run), shows the watchlist count and any non-default output format or
  nameserver, a tip, and the keys for help, completion, history and exit.
  Everything on it is local state; startup still makes no network call. What
  does not fit a narrow terminal is left out.
- **The REPL prints no welcome screen when stdout is not a terminal**, so
  piped output starts with the first result.

### Fixed

- **seer-api with opentelemetry-api 1.46.** That release made two
  `get_logger` arguments keyword-only, and FastAPI 0.165.1 still passes
  them by position, so every request failed with a `TypeError`. seer-api
  now requires `opentelemetry-api<1.46` until FastAPI is fixed.

## [0.61.0] - 2026-12-02

### Added
- **`seer posture` reads TLS-RPT** (`_smtp._tls`, RFC 8460), the record that
  tells senders where to report MTA-STS and DANE delivery failures. The
  report gains a `tls_rpt` object (`present`, `record`, `report_uris`,
  `verdict`) and a `TLS-RPT` row. Several records, or one without `rua=`,
  grade `absent`, because senders ignore them.
- **`seer posture` checks the MX hosts themselves.** `mx_issues` lists each
  of the first five MX hosts that is a CNAME alias (`alias`, forbidden by
  RFC 2181 §10.3), has no A or AAAA record (`unresolvable`), or could not be
  looked up (`lookup-failed`). Each also appears as an advisory.
- **`seer delegation` reports nameserver addresses.** `nameserver_addresses`
  lists the public addresses each probed nameserver resolved to.
- **Four new `seer audit` findings:**
  - `email.tls-rpt.missing` (Low) — MTA-STS or SMTP DANE is published with
    no usable TLS-RPT record. Not asked of a domain with neither.
  - `email.mx.unresolvable` (Medium) and `email.mx.alias` (Low).
  - `dns.ns.same-network` (Low) — every nameserver is inside one IPv4 /24
    (and one IPv6 /48), so one routing failure takes the zone offline.

  A domain that had none of these faults scores as before; one that has
  them loses 3 points per Low and 10 per Medium in its category. The audit
  now lists one more check, `email.tls-rpt`, in `runs`.
- **`seer ssl` reports whether a server still accepts TLS 1.0 or 1.1**, both
  deprecated by RFC 8996. The report gains `legacy_tls` (`tls1_0`, `tls1_1`:
  `true`, `false`, or `null` when the probe got no usable answer) and a
  `Legacy TLS` row. rustls speaks only TLS 1.2 and 1.3, so the probe sends
  one hand-built ClientHello per version beside the normal handshake and
  reads the server's first reply; it completes no handshake.
- **New `seer audit` finding `tls.protocol.legacy` (Medium)** when either
  version is accepted, under a new `tls.protocol` check. A probe with no
  answer is incomplete, never a finding.
- **`seer audit --baseline FILE` gates on new findings only.** A domain
  with long-standing findings could never pass the grade gate, so the gate
  was no use as a regression check. `--baseline FILE --record` writes the
  current findings (id and host) to a JSON file; later runs with
  `--baseline FILE` exit 1 only when a finding above Info appears that the
  file does not accept, and report `new`, `resolved` and unchanged counts
  (`baseline` in JSON, a `Baseline` row otherwise). `--fail-under` still
  applies when given. In Rust: `AuditBaseline` and
  `AuditReport::with_baseline`.
- **BSA GlobalBlock and GlobalBlock+ are recognized.** A name under one of
  these registry-level brand blocks is reported as `BLOCKED`: nobody has
  registered it, and nobody can. `seer avail` (and REST, MCP, Python, bulk)
  returns `available: false`, confidence `high` and a new `block` object,
  `{"program": "globalblock" | "globalblock-plus" |
  "globalblock-unspecified", "source": "whois" | "rdap"}`; the verdict
  string (`availability_verdict` in `seer info`, the `Verdict` row of
  `seer lookup`) gains the value `blocked`. `seer whois` says so in place
  of an empty record and carries the same `block` object in its JSON. The notice is read from the registry's WHOIS reply
  and from the `Blocked Domain` notice in its RDAP 404, so either leg
  alone is enough. Registries BSA calls "specialized" (`.de`, `.cn`)
  publish no notice and are not detected.

### Changed
- **A WHOIS failure against a registry known not to answer port 43 says
  so.** For 18 ccTLDs (`.cf .es .fj .gp .hm .iq .nc .ng .pf .pt .sy .tk
  .tl .uy .vi`, `.мон`, `.عراق`, `.سورية`) the server IANA lists took no
  connection from most networks tried, and `seer whois` reported a bare
  timeout or refusal that read like a local fault. The error now ends with
  a note that the registry's server is out of service or serves
  allowlisted addresses only, and points at the registry. The server is
  still queried, and the error's category, exit code and HTTP status are
  unchanged. REST, MCP and Python errors keep their short sanitized text.

- **`seer avail` prints the same verdict words as `seer lookup`:**
  `REGISTERED`, `LIKELY REGISTERED`, `MAY BE AVAILABLE`, `UNKNOWN`,
  `AVAILABLE`, `BLOCKED` (human, markdown and the TUI's Availability lens).
  The word `TAKEN` is gone, and an inconclusive check reads `UNKNOWN` where
  it used to read `TAKEN`. JSON and exit codes are unchanged.
- **A DNS lookup that gets no answer is sent twice in all, not three
  times.** hickory's `attempts` counts re-sends after the first send, so the
  old setting of 2 meant three. An unanswered `resolve()` now fails after
  two DNS timeouts (10 s by default). `dig`, trace, compare and propagation
  already sent each query to each server once.
- **WHOIS: `.edu` records no longer report `registrant_country: "US"`.**
  EDUCAUSE states no country field and not every holder is in the US, so
  the field is now empty for `.edu`.
- **A timed-out RDAP request or webhook delivery is a timeout error**
  (category `timeout`, HTTP 504, the Python timeout exception) instead of a
  generic upstream failure (502), including an RDAP body that stalls after
  the headers. Rust callers that matched `SeerError::ReqwestError` for a
  timeout now get `SeerError::Timeout`.
- **MTA-STS is graded `absent` when senders would ignore it:** several
  `v=STSv1` records, or a record without a valid `id=` (1–32 letters and
  digits), per RFC 8461 §3.1. It used to grade `present`. The audit raises
  `email.mta-sts.missing` with the ignored record as evidence, and no
  longer expects TLS-RPT because of such a record.

### Fixed
- **A GlobalBlock-blocked name was reported as available with high
  confidence.** A block has no registry object, so RDAP answers 404, which
  read as "no such domain". Seen live on `microsoft.work`.
- **A registered name could read as available when its registry's WHOIS
  said "no match".** `whois.nic.dz` answers "No match" for every
  `.الجزائر` name, registered or not, and the TLD has no RDAP. A WHOIS "no
  match" that no RDAP 404 backs is now checked against DNS: a name with NS
  records in its parent zone is reported `likely_registered` (confidence
  `medium`, method `dns_present`). Without a delegation the verdict is
  unchanged, and so is any name whose RDAP also answers 404.
- **WHOIS: `.tm` domains had no expiration date.** TMNIC labels it with a
  bare `Expiry` (`Expiry : 2027-01-30`), which no pattern read.
- **WHOIS: Nominet (`.uk`) nameservers kept a trailing dot** when the reply
  listed them fully qualified with glue addresses
  (`dns1.nic.uk.  213.248.216.1`), so they never matched the same host from
  RDAP or DNS. They now go through the shared nameserver cleaner.
- **WHOIS: `.mo` domains had no nameservers.** MONIC lists them under a
  `Domain name servers:` heading with a rule of dashes before the first
  host; the heading was not known and the rule ended the block.
- **WHOIS: `.مصر` (`xn--wgbh1c`) lookups no longer wait on a dead
  server.** `whois.dotmasr.eg` refuses port 43 and IANA lists no WHOIS
  server for the TLD, so it joins the TLDs that answer "no WHOIS server"
  at once.

- **A name under a GlobalBlock-blocked domain read as registered.**
  `seer avail mail.<blocked name>` now reports verdict `blocked` and carries
  the parent's `block`, where it said `registered` beside details that said
  "blocked".
- **`compare`, `follow` and `propagation` refused an absolute single-label
  name** (`com.`, `localhost.`) with "Invalid domain name: com", though
  `dig` and `trace` accept it. The name was normalized twice.
- **The audit's `dns.ns.same-network` finding fired on nameservers that
  only seemed to share a network** because they use different address
  families: one IPv4-only and one IPv6-only server, or a dual-stack server
  beside a single-stack one.
- **`seer audit --baseline FILE --record` overwrote a baseline that
  belonged to another domain** before reporting the mismatch. The domain is
  now checked first and the file is left untouched.
- **`seer status` shows why a sub-check failed** (`Check failed: Operation
  timed out`) instead of dropping the HTTP row or guessing "HTTPS may not
  be configured".
- **`seer audit --baseline` states the gate verdict in words** in both
  formats (`Gate: no new finding above info — passed`). Markdown had no
  verdict and the human report carried it by colour alone.
- **Watch issues and the webhook payload said "expires in -5 days" and
  "1 days".** They now read `expired 5 days ago` and `expires in 1 day`.
- **The TLS 1.0/1.1 probe read a warning-level alert as a refusal.** A
  server that warns (`unrecognized_name`) and then sends its ServerHello is
  reported as accepting the version; a malformed alert leaves the answer
  unknown.
- **security.txt: a leading UTF-8 byte-order mark made a valid file read as
  missing `Contact`**, or a PGP-signed one as unsigned.
- **HTTP probes connect IPv4 first** (`status`, `headers`, `takeover`, CT
  fetches, RDAP, webhooks), as the TCP probes already did.
- **RDAP: an invalid domain or IP is refused before the IANA bootstrap is
  loaded**, so it is always an invalid-input error, never a bootstrap one.
- **WHOIS: `.мкд` (`xn--d1alf`) replies go through the `.mk` parser**, so a
  contact's creation date is no longer taken as the domain's.
- **TUI:** `:` command usage messages name Options (3) only for lenses that
  have options; the Bulk detail panel no longer goes blank when a new
  result arrives while it is scrolled.
- **seer-api: a blank `SEER_RATE_LIMIT_STORAGE` is the default `memory://`
  everywhere.** It slipped past the multi-worker startup check and made
  every `/mcp` request a 500.
- **seer-api: rate limits count IPv6 clients by /64** and treat an
  IPv4-mapped address (`::ffff:10.0.0.1`) as its IPv4 address, for the
  client key and for `SEER_TRUSTED_PROXY_IPS`. An `X-Forwarded-For` entry
  that is not an IP address is no longer used as the client identity. This
  matches seer-server.
- **seer-api: a malformed `Host` or `Origin` header** (`[`, `http://[`) is
  refused with 421 / 403 instead of a 500.
- **Docs:** the README's propagation timeout, log-variable scope and DNS
  retry count, AGENTS.md's retry boundary, and seer-api's Errors section
  (422 and the guard statuses) now match the code.

## [0.60.0] - 2026-11-30

### Changed
- **Breaking (seer-core embedders): dates are `jiff::Timestamp`, not
  `chrono::DateTime<Utc>`.** `chrono` was declared unmaintained
  (RUSTSEC-2026-0543), so seer-core, the CLI and the server now use `jiff`.
  Every public date field and accessor changes type: `WhoisResponse`,
  `DomainInfo`, `LookupResult`, the RDAP date accessors, `CertDetail`,
  `StatusResponse`'s certificate and expiry dates, `SecurityTxtReport`,
  the `follow` results, history, watchlist and subdomain baselines. Rust
  callers swap `chrono` for `jiff`; nothing else about the fields moves.
- **JSON, the Python package, REST and MCP are unaffected in shape.** Dates
  are still RFC 3339 strings in UTC with a `Z` suffix, and `~/.seer` files
  written by earlier versions load unchanged. Two spellings differ:
  - Fractional seconds no longer carry trailing zeros
    (`…:05.989470Z` is now `…:05.98947Z`).
  - `seer drift` prints a changed `expiration_date` as
    `2025-06-01T00:00:00Z`, where it printed `…T00:00:00+00:00`.
- **WHOIS/RDAP date parsing keeps its formats, with three edge
  differences**, found by running the old and new readers side by side over
  6.7 million spellings:
  - A date on or after 9999-12-31 is dropped; `jiff` stops at
    9999-12-30T22:00:00Z.
  - More than nine fractional-second digits are refused, not truncated.
  - A leap second (`23:59:60`) reads as `23:59:59`, not the next second.

  Some spellings the old reader refused now parse, notably a date-time
  without seconds beside an offset (`2024-01-15 10:30+00:00`) and a named
  or slash-separated date followed by `UTC`.

- **Dependencies:** `hickory-resolver` 0.26.4, `pyo3` 0.30.1, `tower-http`
  0.7.1, `hyper` 1.13.0, `clap` 4.6.10 and `psl` 2.1.268, with the usual
  patch bumps. The truncated-answer race the TCP fallback covers is still
  present in hickory 0.26.4, so the fallback stays.

### Security
- **`url` 2.5.9 (RUSTSEC-2026-0592).** 2.5.8 could overflow the stack in
  `Url::origin()` on a deeply nested `blob:` URL. seer does not call
  `origin()` itself; the crate comes in through hickory and reqwest.
- **`chrono` is gone (RUSTSEC-2026-0543, unmaintained).** `cargo-deny`'s
  advisory list has no exceptions.

## [0.59.0] - 2026-11-12

### Changed
- **TUI.** The four sections share one frame: boxes that touch share a
  single border line with junctions instead of doubling it, and content has
  a column of padding. Focus shows as an inverted title rather than a
  brighter border. The Function list spaces its groups when there is room,
  highlights the selection across the row, and marks a clipped list with
  `↑ n more` / `↓ n more`. Groups of rows inside Details sit under a
  `── title ──` rule instead of a nested box. Details titles always lead
  with the function's name (`Records · A · example.com`, `Status`,
  `SSL / Cert · valid · 44d left`). The status bar ends with the output
  format and theme, and `?` help groups its keys under Navigate / Act /
  View.
- **seer-server** refuses to start on a config file it cannot read or
  parse, or that names a setting it does not know (it used to fall back to
  defaults with a warning).
- **seer-api.** The TLD token rule now comes from seer-core
  (`contract::is_tld_token`) and is ASCII-only, as its error message says;
  two non-ASCII letters Python's case-insensitive match used to let through
  are now a 400.
- **Shared contract.** Error classification, HTTP status codes, input limits
  and rate-limit classes now live in seer-core (`ErrorCategory`, the
  `contract` module) and are read by the Python bindings and seer-api
  instead of being defined again there. Behaviour is unchanged. New
  bindings: `seer.error_status_table()`, `seer.contract()`,
  `seer.clean_message()`. seer-api needs bindings from this release or
  later; with older ones it refuses to start and says to rebuild them.
- `-q` / `--fields` with `bulk` or `follow` is a usage error (they were
  silently ignored); use `--format json`.
- TUI: a `:` command with extra arguments (`:prop example.com MX`,
  `:compare … MX`) is refused instead of dropping them; `:compare` accepts
  `@server` spellings.
- An unknown key or section in `~/.seer/config.toml` prints a warning, and
  `seer doctor` reports it; the file still loads.
- **seer-api (breaking for clients reading the body):** the API's own 429
  is `{"detail": "Rate limit exceeded: …"}` with a `Retry-After` header,
  matching every other error (it was `{"error": …}`).

### Fixed
- **seer-core.** A lookup or status check no longer needs a very large
  stack. Their futures were 45 KB and 65 KB, and on a 2 MiB Tokio worker
  thread a debug build overflowed the stack and aborted the process. The
  stages are boxed; both are now under 4 KB.
- **Availability.** A WHOIS record whose status affirms the registration
  (DENIC `Status: connect`, `ok`, an EPP code) but carries no registrar,
  dates or nameservers is registered — it used to fall to the DNS tie-break
  and could read "likely available". "unavailable / not currently available
  / no longer available for registration" no longer match the positive
  "available for registration" pattern.
- **RDAP.** A 200 body that is an RDAP error object (`errorCode`) or carries
  no object class and no record data is a failed lookup, not an empty
  "registered" record.
- **Takeover.** A failed CNAME lookup makes the host inconclusive (and the
  audit's takeover check incomplete) instead of clean. The S3 `.s3-website`
  fragment only matches names under `amazonaws.com` / `amazonaws.com.cn`.
- **Status / watch / diff.** When nothing resolves and a DNS lookup failed,
  the status check reports a `dns` error instead of "does not resolve".
  `diff` keeps a leading `www.`, so a host can be compared with its apex.
- **DNSSEC.** A check whose DS read failed, or whose DNSKEY read timed out,
  returns an error instead of a `partial` / `misconfigured` verdict (an
  answered DNSKEY failure with DS present is still `misconfigured`).
- **Email posture.** The DMARC walk always ends at the Organizational
  Domain, so a deeply nested name inherits its policy.
- **Follow.** `follow` (and every uncached lookup) without a nameserver asks
  the default upstream each time instead of replaying a cached answer until
  its TTL expired.
- **REPL.** Tab after a non-ASCII space (NBSP, U+3000) no longer panics.
- **Bulk.** An unwritable CSV path is refused before the run; a write that
  fails afterwards is reported after the summary and failure list.
- **CLI errors** are sanitized like every other remote text (human and
  Markdown).
- **seer-api.** Without `SEER_API_KEY`, a browser request with no `Origin`
  but `Sec-Fetch-Site: cross-site` gets 403. A request body that fails
  validation returns 422 without echoing the input (NaN, Infinity or a lone
  surrogate used to produce a 500).
- **Availability.** A throttle notice on a short `%`/`#` comment line
  (DENIC's "access control limit exceeded") is a refusal, so the verdict is
  inconclusive instead of guessed from DNS.
- **WHOIS parsing.** Nominet's "No name servers listed." is no longer a
  nameserver named `no`. Dates with a `CLT`/`CLST` zone (.cl) parse; a
  two-digit-year date is refused instead of read as the year 25.
- **RDAP.** URLs carrying credentials are refused, and a redirect may only
  target port 443.
- **Lookup errors.** IPv6 literals that start or end with `::` are redacted
  from public error text.
- **Email posture.** An SPF `redirect=` containing a macro is unknown, not a
  permerror. A DKIM selector record with a `v=` other than `DKIM1` is not a
  key.
- **Audit.** A site that upgrades to HTTPS on its own domain and then
  redirects elsewhere no longer gets `web.upgrade.missing`.
- **DNS.** A TXT record's `text` is decoded across its character-strings,
  so a character split between two of them survives.
- **seer-api.** The multi-worker check recognizes every spelling of the
  in-memory rate-limit store, and a blank `SEER_RATE_LIMIT` means the
  default. Control characters are stripped from logged error text and
  request paths. A scoped IPv6 address (`fe80::1%eth0`) is no longer
  resolved by the SSRF pre-check.
- **Special-use names.** `dig +trace` and the DNSSEC check refuse a name
  that is never sent to DNS servers (`.onion`, `.invalid`) instead of
  sending it to a root server or the upstream (RFC 7686).
- **CAA.** The tree climb has one overall deadline (three resolver
  timeouts); a silent resolver used to cost a full timeout per label, which
  stalled `ssl` and `status` on deep names.
- **Audit.** The DANE check is judged on the SMTP scope alone: a failed
  `_25._tcp` lookup is incomplete even when an HTTPS TLSA record exists, and
  a failed HTTPS lookup no longer hides a clean SMTP answer.
- **Subdomains.** CT log fetches go through the SSRF guard and connect to
  the vetted addresses, like every other outbound request.
- **RDAP.** A reply nested more than 64 levels deep is refused (it could
  pass core and then fail a whole Python bulk call).
- **TUI.** An ad-hoc `:diff` / `:compare` re-runs when its options change
  with no session domain; a Follow run that cannot start says why; PgDn in
  the Bulk detail stops at the last line; the Compare page no longer
  advertises the removed `a` / `b` keys.
- **seer-api.** Fan-out scans (takeover, confusables, subdomain
  classification, REST and MCP) take a slot from the bulk cap, so they can
  no longer pin every dispatch thread. A REST bulk body with a blank domain
  or a boolean `concurrency` is a 422, as MCP already refused.
- **seer-py.** An over-deep result raises `UpstreamError`, not `ValueError`.
- **Follow.** The banner shows the interval the run actually uses (rounded
  to the second, at least 1s when looping), not the typed minutes.
- **seer-py.** An integer argument too large for 64 bits raises
  `ValueError` like any other out-of-range value, not `OverflowError`.
- **seer-api.** The SSRF pre-check recognizes a reserved IP literal in any
  spelling core reduces to one (`127.0.0.1.`, `127.0.0.1:443`,
  `https://127.0.0.1/`), so they get the documented 400.

### Added
- **seer-server (new).** A Rust HTTP server (Axum) that serves the
  single-domain lookups as JSON with seer-api's paths and response shapes:
  lookup, WHOIS, RDAP, availability, TLD info, DNS, SSL and status. Callers
  are keyed (`SEER_API_KEY`) or, with `[server] public = true`, anonymous.
  Not shipped in the release archives; install with
  `cargo install --path seer-server`.
- **seer-server protection.** Per-route rate limits (seer-api's numbers;
  anonymous callers by client address, keyed callers at a multiple), a
  response cache with matching `Cache-Control`, a cap on lookups in flight
  with half reserved from anonymous callers, and a per-request deadline.
  Client addresses come from `X-Forwarded-For` only behind a listed
  `trusted_proxies` entry. New `[server]` keys: `trusted_proxies`,
  `keyed_rate_multiplier`, `request_timeout_secs`, `max_in_flight`,
  `max_in_flight_per_client`, `cache_ttl_secs`. One anonymous client may
  run only a few lookups at once, cached bodies are capped in size, and a
  `trusted_proxies` entry that trusts every address is refused.
- **seer-server keyed routes.** With the key, the server now answers
  every single-domain operation: info, subdomains, DNSSEC, delegation,
  diff, CAA, posture, headers, audit, takeover, confusables, propagation,
  DNS trace and DNS compare, on seer-api's paths. The heaviest share a
  pool of 8 slots, the audit runs under the audit timeout plus 5 seconds,
  and answers to keyed requests are `Cache-Control: private`.
- **seer-server hardening.** `SEER_API_KEY` must be at least 16
  characters; a client that presents ten wrong keys in a minute is refused
  with a 429 until the minute ends; a `trusted_proxies` range broader than
  `/8` (IPv4) or `/16` (IPv6) is refused; a connection that sends no
  complete request within `header_timeout_secs` (default 10) is closed; at
  most `max_connections` (default 1024) are open at once; and shutdown no
  longer waits indefinitely on a stalled connection.
- `seer.contract()` (Python) carries `concurrency_default` and
  `concurrency_max`; the fan-out ceiling of 50 is now defined once, in
  seer-core.
- `SeerConfig::load_strict()` (Rust): a config load that fails on an
  unreadable or malformed file or an unknown setting. seer-server uses it.
- `[server]` section in `~/.seer/config.toml`: `bind`, `public`,
  `cors_origins`.
- `seer.normalize_host(host)` (Python): seer-core's probe-target
  normalization, or `None` for invalid input.
- **seer-core.** `SeerError::category()` and `SeerError::root_cause()`,
  `ErrorCategory` with `http_status()`, and the `contract` module
  (`CostClass`, length limits, `clean_message`).

## [0.58.0] - 2026-11-02

### Changed
- `rustyline` 18 → 19. The REPL's file-history API is unchanged, but
  rustyline 19 uses the `cfg_select!` macro, which raises the workspace MSRV
  from **Rust 1.89 to 1.95** (the release that stabilized `cfg_select!`). The
  `msrv` CI job and the README / AGENTS.md references move to 1.95 to match.
- `seer-py`: when the compiled extension (`seer._seer`) is out of date or
  incompatible with the Python layer — a missing binding, or a library that
  won't load — the import now fails with an actionable "rebuild with
  `maturin develop`" message instead of a bare `ImportError`. This is the
  stale-build failure that had repeatedly crash-looped the MCP server
  (`bulk_ssl`, `subdomains_classify`, `ConfigError`).
- **TUI layout (breaking keys).** The TUI is now four sections — Domain,
  Function, Options and Details — replacing the top bar and the two nav
  strips. Each function's settings sit in a visible Options box: Records'
  type and nameserver, Compare's two resolvers, Trace's type, Follow's
  interval and count, Diff's second domain, Bulk's op, source (domains or
  file) and the domains or file it takes, and RDAP's Domain / IP / ASN query
  (formerly sub-tabs). Changing an option re-runs the function; Audit,
  Subdomains, Takeover, Bulk and Follow still wait for `↵` in Function
  (which also retries a failed lookup, and never restarts a run in
  progress — `x` in Details stops one). `Tab` /
  `Shift-Tab` move between sections and `1`–`4` jump to one; frames under 70
  columns stack the sections, with Function as a popup; the old
  single-key option shortcuts (`s`, `a`/`b`, `i`/`n`, `o`/`d`/`f`/`r` in
  Bulk, `e` in Diff, `f` in TLD), `[`/`]` sub-tabs and `1`–`9` lens jumps are
  gone. Records and Trace no longer share one record type.

## [0.57.0] - 2026-10-28

### Changed
- The crates now declare their MSRV (Rust 1.89) in their own manifests;
  `seer-core` on crates.io previously listed none. The workspace also moves
  to Cargo's MSRV-aware resolver (`resolver = "3"`), so `cargo update` no
  longer picks dependency versions that need a newer Rust.
- Releases are built with cargo-dist 0.33.1 (was 0.32.0). For flat
  installs, the shell installer now keeps its `env` PATH helper in
  `~/.config/seer` beside the install receipt, and moves an existing one
  there on upgrade.
- Dependencies refreshed to their latest semver-compatible versions.

### Fixed
- `dnssec`: a name that is a CNAME to a deleted target (a dangling `www`)
  was reported as nonexistent and graded unsigned; it is now evaluated at
  its enclosing zone.
- `dnssec`: a CNAME whose target lies in a parent zone made the check
  evaluate that parent zone instead of the name's own delegated zone.
- `dnssec`: a DNSKEY set too big for UDP (e.g. RSA keys mid-rollover)
  could fail to load and grade a healthy signed zone "misconfigured"; it is
  now asked over TCP, as `dns` lookups already were.
- RDAP: a notice or remark whose `description` is a bare string, or a
  numeric `publicIds` identifier, no longer fails the whole response (and
  with it the registration dates, status and the "RDAP proves the domain
  exists" check). The string is kept as one line and the number as text.
- WHOIS/RDAP dates with fractional seconds and a `T` separator
  (`2024-01-15T10:30:00.000+0000`) now parse; they were silently dropped,
  hiding creation and expiry dates.
- `avail`/`lookup` of a subdomain whose registrable parent could not be
  checked against the registry is now cached for 30 seconds, not 5 minutes.

### Performance
- HTTP clients (status, headers, takeover, audit web checks, RDAP, CT logs,
  webhooks) share one TLS configuration instead of rebuilding it for every
  client — on Linux each build re-read the system certificate store, about
  1.7 ms of blocking work per fetch and per redirect hop (now ~27 µs).
- A custom nameserver (`--nameserver`, `@ns`, `nameserver` in
  `config.toml`) now reuses its resolver for up to a minute, so posture,
  CAA and bulk runs through it answer repeated names from cache instead of
  re-asking the server (and DoT/DoH no longer reconnect per lookup).
  `follow`, `doctor` and propagation's per-vantage nameserver lookups
  still ask the server every time.
- `posture` fetches an SPF record's `include:` targets concurrently, one
  level at a time: four includes went from five round trips to two.

## [0.56.0] - 2026-10-23

### Added
- TUI: with a pane focused, Audit, DNS records, HTTP Headers, Takeover and
  History show the selected row's full detail beneath the table — including
  each audit finding's evidence and remediation, a record's untruncated
  data and a header's raw value. HTTP Headers rows are now selectable.
- TUI: a two-row strip across the top (groups, then the active group's
  lenses) replaces the sidebar, giving the lens the full width; `1`–`9`
  pick a lens within the current group and `{` / `}` move between groups.
- TUI: `Space` opens a switcher — type part of a lens's name or `:` command
  and press `↵` to go there.
- TUI: DNSSEC, Compare and Trace are lenses of their own in the DNS group
  (they were sub-tabs of DNS Records); `:dnssec`, `:compare` and `:trace`
  open them.
- TUI: the status bar and `?` list the focused lens's own keys.

### Changed
- TUI key/value rows align to a shared gutter and wrap long values instead
  of clipping them at the pane edge.
- TUI: every lens is drawn through one layout template, so a lens can no
  longer overflow a hand-sized area: when space is short, blank rows go
  first, then table rows (keeping the header and three rows), then a row's
  detail, then scrolling text and key/value rows; verdicts and notes are
  never cut, and a table cut short says how many rows it left out. Visible
  changes: the Overview header sits inside its border; Watchlist and
  Propagation are one panel each; HTTP Headers lists its verdicts as a
  HEADER / VERDICT table.

### Fixed
- TUI `?` help no longer clips its `:` row.

## [0.55.0] - 2026-10-23

### Added
- `DmarcPolicy.effective_policy` in posture results: the `sp=`/`p=` value
  that actually applies to the domain (`None` when no single record
  applies). Rust code that builds `DmarcPolicy` with a struct literal must
  add the field.
- `seer audit` findings `web.frame.weak` and `web.nosniff.weak` for
  framing protection that does not protect (CSP `frame-ancestors *`,
  `ALLOW-FROM`, an invalid X-Frame-Options) and an invalid
  X-Content-Type-Options value.
- seer-api: `SEER_ALLOWED_HOSTS` (extra `Host` names accepted without an
  API key) and `SEER_MAX_CONCURRENT_BULK` (see Security).

### Changed
- The HTTP timeout for headers, status, takeover, security.txt and the
  HTTPS-upgrade check is now one deadline for the whole redirect chain and
  body read, not a fresh timeout per hop.
- `dnssec` runs its zone-apex walk and DS/DNSKEY reads under one deadline
  of six DNS timeouts; a walk that cannot find the zone in time reports a
  timeout instead of a verdict for a guessed zone.
- seer-api: REST `/subdomains` is limited to `5/minute` (`HEAVY_LIMIT`, was
  `20/minute`), matching the MCP `seer_subdomains` tool; a test now enforces
  contract-limit parity across every REST/MCP twin.
- seer-api: a `/bulk/stream` request that times out waiting for a job slot
  gets 503 (was 504). `SEER_MAX_CONCURRENT_STREAMS` is still read when
  `SEER_MAX_CONCURRENT_BULK` is unset.

### Fixed
- `seer audit` grades DMARC on the policy that applies: an inherited
  organizational `sp=` is honored (`p=none; sp=reject` is no longer
  "monitoring only", an inherited `sp=none` is no longer missed), and
  several published DMARC records, which receivers ignore, are reported as
  `email.dmarc.missing`.
- A redirect target that refuses the connection no longer makes `seer audit`
  report the original host as unreachable over HTTPS
  (`web.https.unreachable`) or without an HTTPS listener; those checks are
  now incomplete.
- `normalize_domain` drops a leading `www.` however it is spelled:
  full-width `ｗｗｗ.example.com` normalized to `www.example.com`, splitting
  history and watchlist keys.
- `seer doctor`'s WHOIS probe connects IPv4 first like the WHOIS client, so
  a host with a dead IPv6 route no longer reports a false port-43 failure.
- `propagation … NS` enriches at most 13 nameserver hostnames (the
  most-reported first) under one deadline that includes waiting for a
  lookup slot; a zone listing many nameservers can no longer hold a check
  for minutes. Lookups the deadline cuts off are reported as no data; the
  NS answers are kept.
- `delegation` and the WHOIS nameserver cross-check: a lame parent server
  (an empty reply without the zone's SOA, or a referral elsewhere) no longer
  counts as one of the two parent answers, so two lame parents no longer
  yield an empty delegation.
- `dnssec` fails (an incomplete check in `seer audit`) when both the DS and
  DNSKEY queries fail, instead of reporting the zone "unsigned": a signed
  zone behind a flaky upstream got a false `dns.dnssec.unsigned` finding.
- `dig @hostname` / `--nameserver hostname`: resolving the nameserver's
  name is held to one DNS timeout and counts against `dig`'s two-timeout
  budget instead of adding to it.

### Security
- WHOIS/RDAP date parsing no longer recurses once per trailing UTC offset:
  a hostile ~100 KB date of chained offsets (under the response caps)
  overflowed a worker stack and aborted the process, taking seer-api or the
  MCP server down with it. One offset is split off at most, and date values
  over 128 bytes are refused before parsing.
- `-q --fields`, `seer history` and `seer bulk` (per-item lines, the
  Failures list, the progress bar) sanitize remote text: a hostile
  WHOIS/RDAP value, server error or input line can no longer inject
  terminal escapes or forge extra output lines.
- seer-api: every bulk job (sync `/bulk`, `/bulk/stream`, MCP
  `seer_bulk_*`) takes a slot from one per-process cap,
  `SEER_MAX_CONCURRENT_BULK` (default 8, clamped below
  `SEER_DISPATCH_THREADS`), so batches can no longer pin every dispatch
  thread and stall the API. With no slot free before `SEER_REQUEST_TIMEOUT`
  the request gets 503 (MCP: a retryable "server busy").
- seer-api: without `SEER_API_KEY`, a request whose `Host` is not loopback
  gets 421, which blocks DNS-rebinding pages (including `/metrics`). A
  keyless deployment behind a proxy that rewrites `Host` must list the name
  in `SEER_ALLOWED_HOSTS`.
- seer-api: the ssl/status/nameserver SSRF pre-check refuses only reserved
  IP literals (still 400); a hostname that resolves to a reserved address
  is answered exactly like one that does not resolve, so the API no longer
  reveals which internal names exist.
- seer-api docs: the multi-worker `memory://` startup guard sees only
  `WEB_CONCURRENCY`/`UVICORN_WORKERS`; deployments that set workers with
  `--workers`, `-w` or `uvicorn.run(workers=…)` must set
  `SEER_RATE_LIMIT_STORAGE` themselves.

## [0.54.0] - 2026-10-22

### Added
- **`seer audit`: a graded security assessment.** One run covers email
  (SPF, DMARC, DKIM, MTA-STS, DANE, BIMI), web (headers, cookies,
  HTTP-to-HTTPS, `security.txt`), TLS (certificate, CAA), DNS (DNSSEC,
  delegation), takeover and registration, and returns findings with
  severity, evidence and remediation plus an A+-F grade per category and
  overall. Any Critical finding caps the overall grade at F, any High at C;
  checks that could not run are reported incomplete, never as failures.
  Available as `seer audit <domain> [--fail-under GRADE]` (exits 1 on a
  Critical finding, when nothing could be graded, or below the gate), the
  REPL `audit` command, a TUI Audit lens, `seer.audit(domain)`,
  `GET /audit/{domain}` and the `seer_audit` MCP tool (both `5/minute`).
  Finding ids (`<category>.<check>.<condition>`) are a stable contract from
  this release.
- **New probes in seer-core:** `dkim` (selector probing), `security_txt`
  and `https_upgrade` (HTTP-to-HTTPS redirect), plus the shared
  `grade::Letter` scale.
- **`timeouts.audit_secs`** in `~/.seer/config.toml`: the overall deadline
  for one audit (default 60s, clamped 10-300s).
- **MCP tool annotations.** Every tool in `tools/list` now declares itself
  read-only, non-destructive and idempotent, so hosts can tell lookups from
  actions; all are open-world except `seer_tld_list` (embedded data).
- **MCP server instructions.** The handshake now carries `instructions`
  (results are untrusted third-party data; which tool fits which question),
  plus a server `title`, `description` and `websiteUrl`.

### Changed
- **Additive serialized fields** (existing consumers are unaffected):
  `CertWarning.kind`, `CaaPolicy.lookup_failed`, `SpfPolicy.permerror`,
  `EmailPosture.mx` and `LameNs.kind` (a `LameKind`: `nxdomain`,
  `no-ns-records`, `not-authoritative`, `referral`, `empty-answer`,
  `error-rcode`, `unresponsive`).
- **`seer audit` grades a nameserver that never answered apart from one that
  answered wrongly.** A server that refuses, answers without authority or
  refers elsewhere stays `dns.delegation.lame` (High); one that gave no
  usable response is now `dns.delegation.unresponsive` (Medium), so a lost
  probe can no longer cap the grade at C. `seer delegation` and its exit code
  are unchanged.
- **seer-api requires `domain-seer>=0.54.0`** (was `>=0.52.0`): the new
  `/audit` route and `seer_audit` MCP tool call `seer.audit`.

### Fixed
- **Records too big for UDP no longer fail to resolve.** `posture` read SPF
  as "unknown (lookup failed)" for domains with a large apex TXT set, such
  as cloudflare.com and github.com, and any other lookup of an answer that
  needs TCP could fail the same way. hickory-resolver 0.26.3 queries two
  servers in parallel and, when both UDP replies come back truncated, gives
  up without asking over TCP. Seer now asks such a lookup once more over TCP
  of the same servers. This works around the hickory race and can be
  removed once hickory ships a fix (a test flags when it does).

### Security
- **seer-api requires `mcp>=2.3.0`** (was `>=2.0`). The old floor still
  resolved 2.0.0–2.1.1, affected by CVE-2026-59951 (GHSA-84m7-p3x7-pcfv:
  Streamable HTTP servers in stateful mode never reclaimed session state).
  seer-api's `/mcp` runs stateless and was not exposed; the floor now matches
  the SDK release the suite runs against.
- **Distrusted emSign roots removed from the TLS trust path**: `rustls-webpki`
  0.103.16, `webpki-roots` 1.0.10 and `webpki-root-certs` 1.0.10
  (RUSTSEC-2026-0381, RUSTSEC-2026-0382, RUSTSEC-2026-0383). They affect the
  validating TLS used by RDAP, HTTP probes and DoH/DoT; `seer ssl`'s
  inspection-only handshake reports trust rather than enforcing it.

## [0.53.1] - 2026-10-14

A security and polish release: rustls picks up four advisory fixes, and
the new WHOIS-vs-DNS nameserver cross-check no longer warns when a
registry's WHOIS simply publishes no nameservers.

### Security
- **rustls 0.23.46.** Fixes RUSTSEC-2026-0346 (TLS secrets in client
  session `Debug` output), RUSTSEC-2026-0347 (buffered data sent after an
  ECH rejection), RUSTSEC-2026-0348 (up to 1 GiB allocated decompressing a
  Brotli certificate before authentication) and RUSTSEC-2026-0349
  (ServerHello downgrade of later connections to classical key exchange).

### Fixed
- **No false "differs from WHOIS" when WHOIS lists no nameservers.** Many
  registries' WHOIS omits nameservers entirely, and the DNS cross-check
  reported every delegated host as missing, styled as a warning. It now
  says `WHOIS lists no nameservers` and still shows the delegated set; a
  partial or wrong WHOIS list is still flagged.

## [0.53.0] - 2026-10-13

A WHOIS/RDAP accuracy release. A probe of every ccTLD compared each parsed
field against the registry's raw reply and its RDAP record: values that
were present but wrong are fixed for about 20 ccTLDs, data that was in the
reply but unread is now extracted for about 60 more, `.tw` RDAP works, and
WHOIS-only lookups are cross-checked against the live DNS delegation.

### Added
- **WHOIS-only lookups are cross-checked against DNS.** When a domain's
  record comes from WHOIS with no RDAP record beside it, `lookup` and
  `info` also read the parent zone's NS delegation and show it as
  `Nameservers (DNS)`, with a `DNS Delegation` line saying whether WHOIS
  matches or which hosts each side is missing. Some registries' WHOIS lags
  their own zone (`.tg` listed 2 of the 4 delegated nameservers). JSON
  (CLI, Python, REST, MCP) gains a `dns_nameservers` object. A DNS failure
  leaves it off; the query is capped at two DNS timeouts. Results that
  RDAP answered are unchanged.

### Fixed
- **`.jp` WHOIS no longer invents a registrar or registrant country.** The
  JPRS parser reported `JPRS` (the registry) as every domain's registrar
  and `JP` as every registrant's country; JPRS publishes neither, and a
  `.jp` registrant need not be in Japan (`google.jp`'s is in the US). Both
  are now empty unless the reply states them. Lookup and availability
  results are unchanged.
- **RDAP for `.tw` works.** TWNIC serves RDAP over HTTP/2 only and answers
  HTTP/1.1 with `426 Upgrade Required`; seer's HTTP client was built
  without HTTP/2. It now negotiates HTTP/2 over ALPN when the server
  offers it (no new dependency — `h2` was already in the tree). Status
  and header probes report the same results.
- `whois_sweep` now probes `.im` and `.vg` with real registrations:
  `nic.vg` is delegated but absent from the registry, and `nic.im` is the
  registry's own record without the usual registration details.
- **WHOIS domain status for 7 more ccTLDs.** New status labels `Statut`
  (`.ga`, `.sn`), `Domain state` (`.md`) and `domaintype` (`.lu`); `.kg`'s
  `Domain NIC.KG (ACTIVE)` line; and `.kr` / `.한국` EPP statuses (`Domain
  Status`, or `등록정보 보호` in a Korean-only reply), which the KISA parser
  didn't read. HTML entities in WHOIS values are decoded (`.tg` showed
  `Activ&eacute;`).
- **WHOIS registrar, registrant and organization for 19 more ccTLDs.**
  - Registrant sections whose name sits under a heading are now read:
    colon-less (`Holder`, `Registrant`, `Owner Contact`), starred
    (`** Registrant:`) and bracketed (`[HOLDER]`) headings, a blank line
    after the heading, and `Name` / `Organization Name` / `Nom` sub-fields
    (`.fi .ax .kz .tn .bn .sm .sn .gf .tw .tr`).
  - New labels: `Registrant Contact Name` / `Organisation` (`.ae`),
    `registrant-name` / `-organization` (`.st`), `owner` (`.br`),
    `Domain Holder Organization` (`.th`), `Org` (`.by`), `Company English
    Name` (`.hk`), `Registration Service Provider` (`.tw`).
  - `.sk`: registrar and registrant names instead of their handles (new
    SK-NIC parser); `.il`: the holder on the newer `registrant:` line;
    `.ir`: the holder's organization.
  - `NO OBJECT FOUND!` (`.gf`/`.mq`) is a placeholder, not a name.
- **WHOIS nameservers for 8 more ccTLDs.** They were in the reply but unread:
  heading blocks for `.be` (`Nameservers:`), `.aw` (`Domain nameservers:`),
  `.tw` (`Domain servers in listed order:`), `.tr` (`** Domain Servers:`)
  and `.tn` (`Name: host` entries under `DNS servers`); numbered
  `NS 1 :` labels (`.tm`) and `Name Server (DB):` (`.tg`); and `.rs` /
  `.срб` `DNS: host - glue` lines, read by a new RNIDS parser (a generic
  `DNS:` label is unsafe — Punktum `.dk` prints the domain itself there).
- **WHOIS registration, expiry and updated dates for 19 more ccTLDs.**
  These were in the registry's reply but unread:
  - new labels: `Valid Until` (`.sk`), `Registered On` (`.ug`, `.md`),
    `Exp date` (`.th`), `Activation` / `Expiration` (`.tg`), `expire`
    (`.si`), `Modified Date` (`.bn`), `Update Date` (`.by`),
    `Last updated` (`.no`), `Modification date` (`.rs`),
    `Information Last Updated` (`.ug`), the domain's `changed:` (`.at`,
    `.br`, `.gf`, `.mq`), and `.tw`'s colon-less `Record created on …` /
    `Record expires on …`;
  - new date formats: `23 Jun 2026` (`.th`), `Jul 26 2005 12:00AM`
    (`.jo`), `2001-Aug-23.` (`.tr`), `20000825 20:16:35` (`.at`),
    `14-07-2009 00:00:00` (`.tn`);
  - local times with a trailing offset — `+03` (`.ua`), `GMT+1` (`.tn`),
    `(UTC+8)` (`.tw`) — are converted to UTC.

  `.tr`'s `Last Update Time:` (the WHOIS server's clock) and `.ug`'s
  `Renewed On` are deliberately not read as the updated date.
- **AFNIC ccTLDs (`.fr`, `.pm`, `.re`, `.tf`, `.wf`, `.yt`) now report the
  updated date, EPP statuses, DNSSEC and contacts.** A new AFNIC parser
  reads `last-update:` and the domain's `eppstatus:` lines, and resolves
  the `holder-c` / `admin-c` / `tech-c` handles to their contact objects.
  Contacts AFNIC publishes as `anonymous: YES` are not read. DNSSEC shows
  `signedDelegation` when the reply carries a DS key.
- **WHOIS values that were present but wrong for ~20 ccTLDs.** An accuracy
  pass over every ccTLD (raw reply vs. parse, plus an RDAP cross-check)
  found fields filled from the wrong line.
  - **FRED-format registries** (`.cz`, `.cr`, `.ls`, `.mk`, `.mw`, `.tz`,
    `.ve`, and `.ar`, which uses the same layout): the creation date came
    from a contact object's `created:` instead of the domain's
    `registered:`, and expiry/updated (`expire:`, `changed:`) were missing.
    A new parser reads dates and status from the domain object only and
    resolves the registrant handle to its contact's name.
  - **`.pl`:** expiry came from `option expiration date` (a registration
    option, not the domain); it is now `renewal date`. All nameservers on
    the multi-line `nameservers:` field are read.
  - **Status:** multi-word statuses are kept whole (`registrar locked`,
    `Sponsoring registrar change forbidden`) instead of their first word,
    and contact sections no longer leak address `State:` or contact
    `status:` lines into the domain status (`.mx`, `.kz`, `.ua`).
  - **Nameservers** drop the trailing root dot (`.ru`, `.su`, `.uz`, `.ws`)
    and the `not.defined` placeholder (`.uz`, WHOIS and RDAP).
  - **Contacts:** `Registrar Admin Email` is no longer read as the
    domain's admin email (`.ps`, `.bf`); `.ee` organization is the
    registrant's name, not its business-register code; `.th`'s
    `Personal Information` placeholder is dropped.
  - **`.uk`:** "No registrar listed…" / "No registration status listed."
    are no longer shown as values. **`.lv`:** the reply's generation time
    is no longer reported as the updated date. **`.de`:** DNSSEC shows
    `signedDelegation` instead of the raw DNSKEY. **`.tg`:** dot leaders
    after the colon are stripped.
- `whois_sweep` (maintainer example) now checks accuracy, not just
  presence: parsed values missing from the raw reply land in `unsourced`,
  and `--rdap` compares WHOIS against the registry's RDAP record.

## [0.52.3] - 2026-10-13

A WHOIS parsing patch: `.cn` lookups now show registration and expiry dates.

### Fixed
- **`.cn` WHOIS now reports registration and expiry dates.** CNNIC labels
  them `Registration Time` / `Expiration Time`, which the generic parser
  didn't recognize. A new CNNIC parser (also used for `.中国` / `.中國`) reads
  them as China Standard Time (UTC+8) and converts to UTC. CNNIC's
  `Registrant Contact Email` label is now read as the registrant email.

## [0.52.2] - 2026-10-01

A WHOIS parsing release: a live sweep of every ccTLD found 16 registries
whose replies seer read as empty or partial, and they now parse.

### Fixed
- **WHOIS parsing for 16 ccTLDs whose replies came back empty or partial.**
  These were found by a live sweep of every ccTLD (the new `whois_sweep`
  example).
  - **Padded labels:** `created.......: x` (`.fi`, `.ax`, `.kz`) and
    `Expires on   : x` (`.mc`) are now read like `Label: x`.
  - **Nameservers listed under a heading:** `.am`, `.bg`, `.hk`, `.kg`,
    `.mx`, `.gg`, `.je`.
  - **New date formats:** `31-03-2027` (`.hk`), `September  5 2000`
    (`.is`), `Tue Jan 16 10:31:46 2001` (`.kg`), `19970711 #46903` (`.br`)
    and a `(GMT+0:00)` suffix (`.kz`).
  - **New labels:** `registrar-name` (`.lu`), the Spanish
    `Fecha de registro` / `Fecha de vencimiento` (`.bo`) and
    `registration status` (`.bg`).
  - **`.gg` / `.je`** (Island Networks) now go through the Nominet parser,
    which reads their `Registered on 24th April 1997` dates and strips the
    registrar's URL.
  - **`.gq`:** Freenom's "This TLD has no whois server" reply now counts as
    "no WHOIS service" instead of an unreadable record.

### Added
- **`whois_sweep` example** (`cargo run -p seer-core --example whois_sweep`):
  a live maintainer tool that sorts every ccTLD's WHOIS result into buckets
  (ok, partial, unparsed, unreachable, …) and saves the raw replies as parser
  fixtures.

## [0.52.1] - 2026-10-01

A WHOIS maintenance release: the server map is synced with upstream, and
`whois` on a TLD without a WHOIS server now says where to look instead.

### Changed
- **WHOIS server map synced with upstream** (WooMai/whois-servers, 2026-09-30).
  `.jo` now has WHOIS at `whois.nic.net.jo`, where it used to fail fast as a
  TLD with no WHOIS server (IANA record changed 2026-08-17). `.bh` moved to
  `whois.bhregistry.bh`, and the Bahraini IDN `.البحرين`/`xn--mgbcpq6gpa1a`
  gained WHOIS on the same server (IANA changed 2026-09-28). Every change was
  verified with a live port-43 query. The 12 WHOIS-retired TLDs were
  re-checked against IANA and still publish no server, so none were re-added.
- **`whois` on a TLD without WHOIS says where to look instead.** When the TLD
  publishes RDAP (`.apple`, `.dev`, `.cymru`, …), the error names the
  `rdap <domain>` and `lookup <domain>` commands. When it publishes neither
  (`.mt`, `.lk`), the error links the registry's page. Previously the error
  told users to "use RDAP" even for TLDs that have none. This covers the CLI,
  the REPL and the TUI.

## [0.52.0] - 2026-09-30

A hardening release from a full adversarial review of every crate: SSRF and
output-injection gaps closed, several misleading verdicts corrected, the
CLI, REPL and TUI brought onto one grammar and pipeline each, and the Python
bindings and API given typed errors. Some output, exit-code and JSON shapes
change — see **Changed** and **Removed**.

### Security
- **HTTP legs ignore `HTTP(S)_PROXY`/`ALL_PROXY`.** A configured proxy
  re-resolved the target itself, defeating the DNS-rebinding pin on status,
  headers, takeover, webhook and RDAP requests.
- **The SSRF guard also refuses** 192.88.99.0/24, 100::/64, 2001:2::/48,
  3fff::/20 and 5f00::/16.
- **Remote text can no longer forge output.** Human output folds newlines
  and tabs in every remote value (a WHOIS or TXT value could print a fake
  `Expires:` row); Markdown escapes backslashes (`\[x\](url)` rendered as a
  live link) and code spans get their own escaper; bidi-override and
  zero-width characters are stripped everywhere, including every TUI lens.
- **Webhook errors never include the URL**, which may carry a token.
- **seer-api:** without `SEER_API_KEY`, requests arriving on a non-loopback
  interface get 503 even when launched as `uvicorn … --host 0.0.0.0` (the
  startup check only read `SEER_HOST`); CORS is off unless
  `SEER_CORS_ORIGINS` is set (was `*`), and the browser Origin guard `/mcp`
  had now covers the REST routes too; an over-cap chunked body no longer runs
  the handler before the 413; MCP per-tool limits are per client, not per
  process; status sub-check errors are sanitized.

### Fixed
- **`dig`:** an `ANY` answer with a type that got no reply lists it
  (`failed_types`) and exits 1, and propagation keeps such a server out of
  the consensus; a positive answer no longer waits up to two DNS timeouts
  for an unanswered wildcard probe; TXT records print each character-string
  quoted and escaped, dig-style, so differently split records no longer
  compare equal; an absolute single label (`dig com. NS`) is a valid name.
- **`dig +trace` no longer stops at one lame server** that refers upward or
  sideways; the zone's next server is asked.
- **`delegation`** tries each nameserver address in turn (IPv6-only hosts
  work), bounds its address lookups and runs under one overall deadline.
- **`dnssec`** reports `signed` when one DS authenticates a DNSKEY
  (double-DS key rollover); unmatched DS records are listed as issues.
- **`propagation`** tells NXDOMAIN from NODATA, and a failed or slow
  nameserver address lookup no longer produces false inconsistencies or
  discards every nameserver detail.
- **`avail` and `lookup` share one availability ladder**; a thin WHOIS reply
  with RDAP down and a failed DNS probe is now `unknown`, not a confident
  "registered".
- **WHOIS** for RDAP-only, retired or server-less TLDs (`.dev`, `.app`, …)
  fails fast instead of querying whois.iana.org on every lookup (IANA's
  definitive answer is cached for 1h); connects are IPv4 first with a
  per-address budget, so a dead IPv6 route no longer eats the timeout; a
  registrar referral hop is a single attempt.
- **RDAP:** an expired bootstrap is refreshed in the background instead of
  stalling a lookup; a registry that keeps answering 429 is reported as rate
  limited; timeouts keep their type across several candidate URLs.
- **TLS (`ssl`, `status`)** connects IPv4 first with per-address failover,
  and hostname matching follows RFC 6125: an IP host matches only an IP SAN,
  and wildcards over a public suffix (`*.com`) match nothing.
- **`headers`** grades `*`, `http:`, `https:` and `data:` script sources and
  an any-origin `frame-ancestors` as Weak (they scored Strict), reads a huge
  HSTS `max-age` correctly, and no longer fails when the body stalls.
- **`status`** reports registration expiry for subdomains and keeps the HTTP
  status when the body cannot be read.
- **CAA** applies `issuewild` only to wildcard certificates (RFC 8659), and
  `seer caa www.example.com` asks `www` first instead of the apex.
- **`posture`** reports a failed DNS lookup as `unknown` instead of "no
  record — trivially spoofable", counts SPF DNS lookups against the RFC 7208
  limit of 10, stops the DMARC walk at the organizational domain, and honors
  the configured nameserver.
- **`confusables`** scans a subdomain at its registrable domain (it reported
  almost nothing), emits only valid DNS labels, and bulk runs share one
  concurrency budget instead of multiplying it.
- **`drift`** no longer flags a registrar, organization or registrant that
  only one snapshot has (an RDAP/WHOIS switch).
- **`subdomains`:** enumeration has an overall time budget; a baseline
  recorded from a truncated run no longer makes later names "new" (exit 1);
  wildcards below the apex and CDN wildcards with rotating addresses are
  detected; a provider anywhere in a CNAME chain is flagged.
- **`watch`** warning and critical counts no longer overlap.
- **`~/.seer` stores** are no longer moved aside on a permission or I/O
  error, saves are fsynced, and concurrent edits in one process no longer
  lose each other's changes.
- **Markdown** expiry reads "expired N days ago" (it printed "(-3 days)"),
  RDAP/lookup no longer print the registrant twice, and the DNSSEC note is
  correct; YAML output has no blank first line or trailing spaces.
- **CLI:** `follow` can be stopped when stdin is not a terminal; the last log
  lines are no longer lost on a non-zero exit; `bulk --progress
  verbose|failures` prints lines as results arrive; `drift --record` fails
  when the baseline cannot be saved; `history <domain> --clear` is rejected
  instead of clearing everything; the bulk CSV is written through an
  exclusively created temp file.
- **REPL:** Ctrl-C cancels the running command instead of exiting, history
  is appended after each command (and no longer clobbers other sessions),
  `copy` no longer copies an older result, and extra arguments or unknown
  flags are rejected.
- **TUI:** Subdomains and Takeover no longer start scans when you navigate
  onto them (press ↵); in-flight lookups are cancelled when the target, tab
  or request changes; `g`/`G` and history/watch replays no longer re-run a
  lookup; the TLD filter selects its first match; bulk lists are no longer
  cut to 50 and export the CLI's per-operation CSV without overwriting; no
  100% CPU spin if terminal input closes; invalid targets are refused.
- **Python:** `dns_follow` stops on Ctrl-C; out-of-range integers raise
  `ValueError` instead of `OverflowError`; `seer.caa` no longer drops `www.`.
- **seer-api:** an unresolvable host on `/status` and `/ssl` reaches core
  instead of returning 500, and one bad domain no longer fails a whole bulk
  status/ssl batch; `SEER_REQUEST_TIMEOUT` also covers the SSRF check and
  SSE streams; `/bulk` and `/bulk/stream` share one rate limit; the bearer
  scheme is case-insensitive; `GET /` is rate-limited.

### Changed
- **`takeover`** follows CNAME chains, requires the provider's claim-page
  status where known, uses the configured HTTP timeout, and reports a host it
  could not check as `inconclusive` (listed and counted, not a finding, exit
  0) instead of `potential`.
- **`compare`** compares response codes (NXDOMAIN ≠ NODATA, SERVFAIL) and
  CNAME chains as well as records; `server_a`/`server_b` gain `status` and
  `cname_chain`.
- **`compare` and `follow` take arguments in any order** with one grammar in
  the CLI and REPL (`@server` accepted by the CLI; the old positional forms
  still work); extra numbers, types, servers or domains are errors.
- **`--format` with an unknown value is a usage error** (exit 2); an invalid
  `output_format` in the config file warns and falls back to human.
- **`--fields` implies `--quiet`.**
- **`history`, `watch add|remove|list` and `config`** honor `--format
  json|yaml` and `-q`/`--fields`; `watch add`/`remove` take several domains
  and keep `www.`.
- **Config timeouts are honored everywhere**: `dnssec`, `propagation`,
  `compare`, `diff`, `subdomains`, `takeover` and `tld` use the config file's
  timeouts in the CLI, REPL and TUI. New setting `timeouts.ct_secs`
  (default 30, 1–120) for Certificate Transparency requests.
- **`diff`** reports checks that failed (`errors`; `resolves` may be null)
  instead of defaulting them.
- **History** keeps 20 entries per domain and 500 domains, without RDAP
  notices or remarks.
- **TUI:** deleting a watched domain (`d`) and clearing history (`c`) ask for
  a second press; the raw view and bulk detail scroll; the screen redraws
  only on change; the TUI always opens on the rendered view.
- **Human/Markdown parity:** both formats now carry the same sections
  (header redirects, subdomain summary and CNAME, dig verdict order, lookup
  source wording, a Markdown diff Match column).
- **Python:** failures other than invalid input, timeouts and WHOIS connect
  failures raise `seer.SeerError` subclasses — `RateLimitedError`,
  `WhoisServerNotFoundError`, `DnsError`, `UpstreamError`,
  `LookupFailedError`, `ParseError`, `TlsError`, `ConfigError` — all still
  `RuntimeError`s. Wheels are abi3-py310.
- **seer-api** maps errors by type: 429 for a rate-limited upstream, 404 for
  an unsupported TLD, 502 for upstream/DNS/TLS failures (these were 500).
  MCP retry advice is chosen by error type, error text is sanitized and
  capped, and string arguments are length-capped. `seer_subdomains` is
  limited to 5/minute. seer-api now requires `domain-seer>=0.52.0`.
- **Rust API:** `lookup_email_posture(.., nameserver)`,
  `lookup_caa(.., nameserver) -> Result`, `scan_takeover(.., timeout)`;
  the `~/.seer` stores' `load()` returns `Result`;
  `SubdomainBaselines::record(&SubdomainResult)`; `SubdomainEnumerator` and
  `DomainDiffer`, `DnssecChecker`, `PropagationChecker` and `DnsComparator`
  gain `from_config`; `retry::is_retryable` replaces `RetryClassifier`;
  `lookup_tld_with`, `LookupResult::protocol` and `dns::FailedType` are new.

### Added
- MCP tool `seer_tld_list` (the full TLD catalog).

### Removed
- The unused opt-in RRSIG tier (`DnssecChecker::with_rrsig_validation`,
  `RrsigInfo`, `DnssecReport.rrsig_records`, `AuthenticationTier::RrsigChecked`).
- `RecordData::Unknown` and `SeerError::BulkOperationError` (never produced).
- The unreachable `whois_error` availability method.
- 16 unused `CatppuccinExt` palette methods.

## [0.51.0] - 2026-09-29

`seer prop` is reliable and readable again: it asks 20 public resolvers that
answer anyone, finishes in well under a second instead of ~11s, measures
agreement among the servers that answered, and says why any server did not.
`propagation_percentage` changes meaning on every surface — see **Changed**.

### Fixed
- **`seer prop` gave misleading verdicts and waited on dead servers.** About
  a third of the 30 built-in resolvers were ISP recursors that refuse or
  ignore outside queries (and one was mislabeled), so every check spent ~11s
  on timeouts, and because `propagation_percentage` counted those servers as
  not propagated, a domain every responding server agreed on read as
  "✗ Not propagated". The list is now 20 advertised public resolvers that
  answer anyone (unfiltered addresses where offered, e.g. Quad9 `9.9.9.10`,
  so blocklists don't read as inconsistencies), across North America, Europe
  and Asia Pacific; a typical check now finishes in well under a second.
- **Propagation reports why a server gave no answer.** Each server is asked
  once, directly (as `seer dig` does), so a row now says `timed out`,
  `REFUSED`, `SERVFAIL` or `referral only (not a recursive resolver)` instead
  of the catch-all "DNS resolution failed", and an empty answer says whether
  it is `NXDOMAIN` or `NODATA` (it always said NXDOMAIN).

### Changed
- **`propagation_percentage` is the agreeing share of the servers that
  answered**, no longer of every server asked; a server that gave no answer
  is a missing data point, still listed in `unreachable_servers`. Each
  per-server result gains a `status` field (the response code; absent when
  the server sent no response). Applies to the CLI, Python, REST and MCP
  surfaces.
- **Readable propagation output.** The human view leads with one verdict line
  (`◐ Mostly propagated — 19 of 20 responding servers agree`), the consensus
  and a no-answer count, then one aligned row per server marked ✓ (matches),
  ≠ (the differing answer, or what it lacks and adds against a large
  consensus set) or ✗ (the reason), in list order by region; the duplicate
  unreachable/inconsistency lists are gone. A note flags address answers that
  vary by resolver location (GeoDNS/CDN) rather than a propagation delay. The
  Markdown table and the TUI Propagation lens (whose gauge now shows
  agreement instead of the responding share, with every value rather than
  the first) follow the same reading.

## [0.50.0] - 2026-09-29

`seer dig` now works like dig: dig-style arguments with several record types
per call, the response status and flags, CNAME chains under their real owner
names, NXDOMAIN told apart from NODATA, wildcard detection, the HTTPS, SVCB,
CDS and CDNSKEY record types, `+short`, and `+trace` from the root servers.
The dig result shape changes on the CLI, Python, REST and MCP surfaces — see
**Changed**.

### Changed
- **Breaking: `dig` returns the whole DNS response instead of a list of
  records.** `seer dig` JSON/YAML output (`--format`, `-q`), Python
  `seer.dig()`, `GET /dns/{domain}/{record_type}` and the `seer_dig` MCP tool
  now return one result object: `name`, `record_type`, `server`,
  `answered_locally`, `status`, `flags`, `answers`, `authority`, `wildcard`
  and `query_time_ms`. The records are in `answers`, which starts with any
  CNAME chain and lists each record under its real owner name: an A record
  reached through a CNAME is owned by the CNAME's target, no longer by the
  name that was asked for. Every name in the result — owners and the names in
  record data such as a CNAME target alike — is spelled in A-labels
  (`xn--…`), like `name`, so a chain can be followed name for name; the list
  output decoded record-data names to Unicode. SERVFAIL and REFUSED are now
  results with that `status` instead of errors, so `seer dig` exits 0 for
  them, Python returns the result instead of raising, and the REST route
  answers 200.
  With several record types, `seer dig` returns an array of these objects.
  `seer reverse`, bulk `dig` (the CSV, `seer.bulk_dig`, `/dns/bulk` and
  `seer_bulk_dig`) and the other DNS commands keep their output shape;
  where they accept `ANY`, it now returns more record types (see the next
  entry).

  Before:
  ```json
  [{"name": "www.example.com", "record_type": "A", "ttl": 300,
    "data": {"record_type": "A", "value": {"address": "192.0.2.7"}}}]
  ```

  After:
  ```json
  {"name": "www.example.com", "record_type": "A", "server": null,
   "answered_locally": false, "status": "NOERROR", "flags": ["qr", "rd", "ra"],
   "answers": [
     {"name": "www.example.com", "record_type": "CNAME", "ttl": 3600,
      "data": {"record_type": "CNAME", "value": {"target": "edge.example.net."}}},
     {"name": "edge.example.net", "record_type": "A", "ttl": 300,
      "data": {"record_type": "A", "value": {"address": "192.0.2.7"}}}],
   "authority": [],
   "wildcard": {"probe_name": "seer-probe-3f9a1c2e7b.example.com",
                "present": false, "matches_answer": false},
   "query_time_ms": 12}
  ```
- **Breaking: `ANY` covers more record types.** Wherever `ANY` is accepted,
  it now also queries CNAME, HTTPS, DS and DNSKEY (11 types, queried
  concurrently), and a record that more than one of those queries returns,
  such as a CNAME, is listed once. So an existing `ANY` query can return
  records of those four types, not only in `seer dig`: bulk `dig` (the CSV's
  `records` column, `seer.bulk_dig`, `/dns/bulk` and `seer_bulk_dig`),
  propagation (`seer prop`, bulk `prop`, `seer.propagation`,
  `seer.bulk_propagation`, `/propagation` and the MCP tools), `seer follow`
  and `seer.dns_follow`, and seer-core's `DnsResolver::resolve(…,
  RecordType::ANY, …)`. `seer compare` (with `seer.dns_compare`,
  `/dns/compare` and `seer_dns_compare`) compares those record sets too, so
  two servers that agreed on the old seven types can now differ, making
  `seer compare … ANY` exit 1 where it exited 0. In `seer dig`, an `ANY`
  answer with records has no authority section: the SOAs the types without
  records came back with (the parent zone's among them, for DS) describe
  none of the answer.
- **`--quiet --fields` on a list result** (such as `seer reverse`, or a `seer
  dig` over several types) prints each element's values together, element
  by element, instead of each field across all elements in turn. A path that
  starts with an index (`1.status`) still selects elements itself.
- **seer-core:** `RecordType` and `RecordData` have new `HTTPS`, `SVCB`,
  `CDS` and `CDNSKEY` variants, so an exhaustive `match` on either needs new
  arms.

### Added
- **dig-style arguments** for `seer dig` and the REPL `dig`: arguments in any
  order, `@server` anywhere (the same as `-s`), several record types in one
  call (`seer dig example.com A AAAA MX`, queried concurrently and printed in
  the order given; `*` means ANY), `-x <ip>` for a reverse (PTR) lookup, and
  `+short`/`+trace` as well as `--short`/`--trace`. An unknown `+option`, a
  second name or nameserver, or a mistyped record type is reported as an
  error (exit 1). Existing command lines such as `seer dig example.com MX -s
  8.8.8.8` work as before. If some of several types fail, the others are
  still printed, each failure is reported on stderr, and the command exits 1.
- **The whole answer in `seer dig`:** the response status (NOERROR,
  NXDOMAIN, SERVFAIL, REFUSED, …), the header flags, the server and the
  query time, then the CNAME chain before the records, each record under its
  real owner name. Like dig, `seer dig` sends one query per record type
  straight to the nameserver (or the default upstream) and reports the
  response exactly as the server sent it — the header flags on every
  response, negative and error answers included, and the status with any
  EDNS extended response code (BADVERS, …). Its servers are asked in order,
  IPv4 first, over UDP and again over TCP when the reply is truncated (a
  plain `@server` included); one that does not respond passes the query to
  the next, all within two DNS timeouts. `dig` is not a check command:
  every answer the server gave exits 0.
- **NXDOMAIN vs NODATA:** `seer dig` says "Name does not exist (NXDOMAIN)" or
  "No AAAA records (NODATA — the name exists)" instead of showing an empty
  result, with the zone's SOA from the authority section when the server
  sends it. Behind a CNAME chain, the chain is shown and the verdict names
  its last target: "The CNAME target gone.example.net. does not exist
  (NXDOMAIN)" for a dangling CNAME, "The CNAME target … has no AAAA records
  (NODATA)", or, from a server that does not recurse, that it returned the
  CNAME without following it. A referral from an `@server` that serves only
  a parent zone (no answer, the `aa` flag clear, the child zone's NS records
  in the authority section) is neither: it reads "No answer: referral to
  <zone>", with those NS records.
- **Special-use names are marked as answered locally:** `localhost`,
  `127.in-addr.arpa` (`seer dig -x 127.0.0.1`), `invalid`, `onion` and the
  other RFC 6761 names seer's resolver answers itself are reported with
  `answered_locally: true`, no server and no flags, and a note saying no
  server was asked — not as if the server had answered.
- **Wildcard detection:** for a name below its registrable domain
  (`www.example.com`, not `example.com`, and not a special-use name),
  `dig` also queries a random
  sibling name (`seer-probe-<hex>.example.com`) at the same time. When the
  sibling resolves, a note says the zone has a wildcard there and whether
  this answer matches it (likely wildcard-synthesized) or differs; JSON has
  it as `wildcard.present` and `wildcard.matches_answer`.
- **HTTPS, SVCB, CDS and CDNSKEY record types**, wherever a record type is
  accepted (dig, prop, follow, compare, bulk dig, the REPL and TUI, Python,
  REST and MCP). HTTPS and SVCB records print as dig prints them
  (`1 . alpn="h3,h2" ipv4hint=…`) and serialize as `priority`, `target` and
  `params`, a list of `{"key": …, "value": …}` objects; CDS and CDNSKEY print
  like DS and DNSKEY.
- **`+short` / `--short`:** only the values, one per line with CNAME targets
  first, and nothing when there is no answer, as dig prints them. It ignores
  `--format` and can't be combined with `-q`/`--fields`. A `+trace +short`
  that stopped early prints why on stderr and exits 1.
- **`+trace` / `--trace`:** `seer dig www.example.com +trace` walks the
  delegation from the root servers down to the zone that answers, asking one
  server of each zone directly (recursion off, up to 3 servers per zone). A
  server that doesn't answer, returns an error, or gives an empty reply
  without authority (a lame server) is passed over for the zone's next one,
  and each server is asked over IPv4 first and over IPv6 when this host has
  no IPv4 route. An address this host cannot send to at all (no route, or
  IPv6 disabled in the kernel) is noted without counting toward the 3. Each
  hop shows the zone, the server and its address, the time, the status and
  AA flag, and the referral's nameservers or the answer, plus any servers
  that failed. The walk stops at the answer (a CNAME is reported, not
  followed; an NXDOMAIN beside a CNAME, which the zone's server followed
  itself, names the target that does not exist), at NXDOMAIN or NODATA, or
  with an error saying why it stopped early, such as a referral that leads
  upward or sideways. The whole walk gets six DNS timeouts (30s by default);
  one that runs out of time stops with the hops so far and an error saying
  so. It takes one record type and no nameserver, and ignores the config
  file's nameserver. Every server address — root hint, glue or looked up —
  is checked against private and reserved ranges before it is queried.
- **TUI:** the DNS lens shows the status line, the CNAME chain, the
  NXDOMAIN/NODATA verdict, the authority SOA and the wildcard note, and has a
  new **Trace** tab with a selectable hop table. `:dig` takes the CLI's
  syntax for one record type: `:dig @9.9.9.9 example.com AAAA` selects that
  nameserver (one that isn't in the list joins the `s` cycle), and `+trace`
  opens the Trace tab.
- **REPL:** when a partly typed argument has exactly one completion, the rest
  of it is shown as a hint (typing `+sh` hints `ort`), for every command. The
  `dig` completion offers `+short`/`+trace` and, after the name, the record
  types.
- **Python:** `seer.dns_trace(domain, record_type="A")` returns the trace as a
  dict. It raises `ValueError` for invalid input or `ANY`, and
  `RuntimeError` when no root server responds.
- **REST:** `GET /dns/trace/{domain}?record_type=A`, limited to 5 requests
  a minute per client like the other heavy endpoints, since one trace can
  take up to six DNS timeouts.
- **MCP:** the `seer_dns_trace` tool, under the same limit, for 31 tools in
  all.
- **seer-core:** `DnsResolver::query` returning `DnsQueryResult` (with
  `DnsStatus` and `WildcardProbe`); `DnsTracer` returning `DnsTrace` and
  `TraceHop`s; `SvcParam`; `OutputFormatter::{format_dig,
  format_dns_trace}`; and `output::{dig_short, dig_trace_short,
  sanitize_line}` with the `output::dig` module, which holds the dig outcome
  wording.

### Fixed
- **DNS: wildcard names can be queried.** `seer dig '*.example.com'` (and
  `prop`, `follow`, `compare`, bulk `dig`, the REPL, Python, REST and MCP)
  failed with "Invalid domain name" because `*` was rejected as a character.
  A `*` that is the whole leftmost label is now accepted, so a wildcard's
  own records can be looked up; a `*` anywhere else is still rejected, and
  per-host checks such as `ssl` and `status` still refuse it.
- **TUI: a `www.` host is looked up as typed.** The TUI dropped a leading
  `www.` from every target, so `:dig www.github.com` showed `github.com`'s
  records, without the CNAME chain or the wildcard note, and the DNS, SSL,
  Status, Headers, Propagation and Follow lenses could not look at a `www.`
  host at all. The target now keeps it, as the CLI does; WHOIS, RDAP,
  availability and the other registration lookups still ask about the
  registered domain.

## [0.49.1] - 2026-09-25

A patch release fixing WHOIS status parsing for `.ru`, `.su` and `.рф`.

### Fixed
- **WHOIS: every comma-separated status is kept.** TCI's `.ru`/`.su`/`.рф`
  responses list all states on one line (`state: REGISTERED, DELEGATED,
  VERIFIED`); only the first was reported, with a trailing comma
  (`REGISTERED,`). Each status is now its own entry.

## [0.49.0] - 2026-09-23

A footprint and maintainability release. The `seer` binary and the Python
extension are about 40% smaller and no longer depend on OpenSSL, roughly
6,000 lines of Rust were removed by consolidating duplicated code, and every
duplicated table that had drifted (takeover providers, the API's nameserver
parser, hostname matching) now has a single source. Several bugs found along
the way are fixed. Sizes below are measured on Linux (aarch64) against 0.48.0.

### Changed
- **Smaller binaries.** The `seer` release binary went from 16.7 MB to
  10.3 MB (−38%), the prebuilt release artifact (as cargo-dist builds it) from
  21.1 MB to 12.7 MB (−40%), and the seer-py extension from 13.1 MB to 7.8 MB
  (−40%). The release profile is size-optimized (`opt-level = "s"`, fat LTO),
  prebuilt CLI artifacts abort on panic (a panic hook still restores the
  terminal; the Python extension keeps unwinding), unused dependencies and
  features were trimmed (the CLI's dependency tree went from 257 to 237
  crates), and TLS and crypto use one stack: rustls on aws-lc-rs.
- **No OpenSSL.** `seer ssl` and the `status` certificate check use rustls
  instead of OpenSSL/native-tls. Building no longer needs `libssl-dev` or
  `pkg-config`, and on Linux the binary and the Python extension no longer
  link `libssl.so` or `libcrypto.so`. TLS error messages in `ssl`/`status` are
  worded by seer rather than taken from OpenSSL.
- **Certificate inspection trade-off.** Servers that offer only protocol
  versions older than TLS 1.2, or no ECDHE+AEAD cipher suite (for example
  CBC-only, static-RSA or DHE-only servers, which includes DSA certificates),
  can no longer be inspected by `seer ssl` or the `status` certificate check.
  They fail fast with an error that says so. Everything OpenSSL could inspect
  otherwise still works — X.509 v1 certificates, certificates with unknown
  critical extensions, RSA keys under 2048 bits (the weak-key warning still
  fires) — and servers that sign only with Ed448 or SHA-1 are inspected too.
- **WHOIS and RDAP dates:** naive ISO timestamps such as
  `2023-01-15T10:30:00` (no UTC offset) now parse as UTC, so RDAP events in
  that form now show creation/expiry dates in `lookup`, `rdap`, `info`,
  `status`, `watch` and `diff`. The `.edu`, `.it`, `.nl` and `.de` parsers use
  the shared date parser, so some unusual date formats that used to come back
  empty now parse.
- **MCP** tool results are compact JSON (about 40% fewer characters).
- **REPL:** completion is case-insensitive and includes `propagation`; `help`
  lists every command (including `lookup` and `help`) and all 16 record types;
  typing hints match the help usage; `copy` after `subdomains --diff` copies
  the diff that was shown; `bulk -h` lists operations from the same catalog as
  `seer bulk --help`. Bulk operation lists now appear in one order everywhere,
  with aliases noted in the descriptions. REPL error and usage text now
  matches the CLI: no `Info failed:` prefix, `set` shows
  `Usage: set output <human|json|yaml|markdown>`, watchlist/history save
  errors and output-file errors name the path; an empty `history` suggests
  running `lookup`; watch/history confirmations color the domain; REPL bulk
  runs use the CLI's progress bar; and `bulk -h` points to `seer bulk --help`
  for the CSV columns.
- **CLI:** `watch`/`history` save failures are reported through the normal
  error path (structured under `--format json`, still exit 1).
- **Python:** `seer.rdap` is now the same function as `seer.rdap_auto`, and
  the Rust log bridge is installed when the module is imported.
- **seer-api dependencies:** `orjson` and the `uvicorn[standard]` extras
  (`python-dotenv`, `pyyaml`, `watchfiles`, `websockets`) are dropped; `uvloop`
  and `httptools` are declared directly. seer-api now requires
  `domain-seer>=0.49.0` (for `seer.nameserver_target`); if older bindings are
  present anyway, nameserver requests return 503 and log why. OpenAPI request models are now named
  `BulkRequest`, `BulkRecordRequest` and `BulkPropagationRequest`.
- **Packaging and docs:** crates.io now shows the root README for `seer-core`
  and `seer-cli` (the stale per-package READMEs are gone), the `seer-core`
  crate no longer ships its snapshot test suite, and in-source module READMEs
  are replaced by rustdoc module docs. CI folds the `check` job into `clippy`
  (still covering the `otel` feature) and relies on cargo-deny as the single
  advisory gate.
- **seer-core `cli` feature (on by default):** the formatters, colors,
  history/watchlist/drift, doctor, webhook and logging setup now sit behind a
  default `cli` feature. Depending on seer-core with default features is
  unchanged; `default-features = false` gives a slimmer library without
  `tracing-subscriber`, `tracing-appender` or `colored`. The Python extension
  is built this way.
- The `dirs` dependency is replaced by `std::env::home_dir()`, and rustyline
  is built with file history only (7 fewer crates together).
- **`seer doctor`:** the RDAP-bootstrap check now fetches exactly like the real
  bootstrap load — it no longer follows redirects (a 3xx now reports FAIL) and
  caps the response at 10 MB.

### Added
- `seer.nameserver_target(spec)` in the Python bindings: the `(host, port)` a
  nameserver spec connects to, parsed by seer-core.
- seer-core: `BulkExecutor::execute_each`, `DnsFollower::from_config`,
  `LookupResult::{creation_date, expiration_date}`, `PostureVerdict::as_str`,
  and `Default` for `WhoisResponse`.

### Fixed
- **`seer ssl` showed one certificate and no protocol version.** The chain now
  lists every certificate the server presented (leaf first), and
  `protocol_version` reports the negotiated `TLSv1.3`/`TLSv1.2`. This applies
  to human, markdown and JSON output, the API and MCP, and the bulk CSV
  `chain_length`/`protocol_version` columns.
- **`seer ssl` and `seer status` disagreed on hostname matching.** Both now
  follow one RFC 6125 rule: a certificate with only IP-address SANs falls back
  to its CN in both, and `status` matches an IP-address host against IP SANs.
- **`seer subdomains --classify` missed takeover-prone CNAMEs** that
  `seer takeover` knows about, because it kept its own outdated provider list.
  It now uses takeover's table, which adds `herokussl.com`, S3 website
  endpoints, `cloudapp.azure.com`, `azureedge.net`, Tumblr, Webflow (two
  forms), Intercom, UserVoice, Wufoo and FeedPress. `.cloudapp.net` is labeled
  "Azure App Service" in both commands.
- **Custom nameservers given as a hostname timed out** (`-s dns.google`,
  `tls://one.one.one.one`, `https://cloudflare-dns.com/dns-query`) on hosts
  with an IPv6 default route but no working IPv6 connectivity: every query
  failed after 15 seconds. Their resolved addresses are now tried IPv4 first.
  This affects `dig`, `compare`, `follow`, the config-file nameserver, the
  REPL, and the Python/REST/MCP interfaces.
- **`seer lookup` contact output:** a WHOIS-fallback admin or tech contact
  that has only an organization is no longer dropped; in human output, an RDAP
  registrant with only a name or organization no longer prints an empty
  "Registrant Contact" heading, and the WHOIS registrant details now fill in
  for it; human output
  now shows the RDAP admin/tech address and country, as `seer rdap` and
  markdown already did.
- **TUI Follow lens** now honors the configured DNS timeout and nameserver,
  like the CLI and REPL `follow`.
- **TUI list selection** no longer points past the end after a refresh
  returns fewer rows (for example after removing the last watchlist entry),
  which left nothing highlighted and row actions unusable.
- **`seer watch add`** could save an empty watchlist over the real one when
  the background load task failed unexpectedly (it fell back to an empty
  list). That failure is now reported as an error instead.
- **seer-api nameserver SSRF check** used a hand-copied parser that accepted
  specs the core rejects (DoH to an IPv6 literal, scoped IPv6 such as
  `fe80::1%eth0`). It now uses seer-core's parser; those specs get the core's
  "Invalid input" error.
- **seer-api** now declares `limits` and `starlette`, which it imports directly
  but previously received only through other packages.

### Removed
Unused public items were removed from **seer-core** (breaking only for code
that depends on the crate directly; the CLI, Python bindings, REST API and MCP
server are unaffected):
- `whois::parsers` is now private (`DenicParser` … `SidnParser`,
  `GenericParser`, `RegistryParser`, `ParserRegistry`, `PARSER_REGISTRY`).
- `cache::SingleValueCache` and `TtlCache::{get_stale, needs_refresh, cleanup}`.
- `validation::is_private_or_reserved_ip` (use `net::is_reserved_ip`).
- `watchlist::check_watchlist` (use `check_watchlist_with_config`) and
  `drift::drift_from_history`.
- `SmartLookup::{prefer_rdap, include_fallback, clear_cache}`.
- `RetryExecutor::execute_once`.
- `logging::init_logging` (use `init_logging_with_writer`).
- `JsonFormatter::compact()`; `JsonFormatter` is now a unit struct.
- `BulkExecutor::execute_{whois, rdap, dns, propagation, lookup, status,
  avail, info, ssl, posture, confusables, caa}` (use `execute_each`).
- `DnsResolver::resolve_srv` (resolve `_service._proto.name` with
  `RecordType::SRV`), `DnsFollower::follow_simple`,
  `FollowResult::{successful_iterations, failed_iterations}`,
  `PropagationResult::{is_fully_propagated, has_unreachable_servers,
  has_nameserver_inconsistencies}`, `PropagationChecker::add_server` and
  `DnsRecord::format_full`.
- `headers::HeaderVerdict` is now an alias of `posture::PostureVerdict` (same
  name and JSON form).

Also removed: the private Python function `seer._seer.init_rust_logging`,
`seer_api.ssrf.nameserver_target` (use `seer.nameserver_target`), the stale
`seer-py/uv.lock`, the `pytest-asyncio` dev dependency, and 24 completed
planning documents under `docs/superpowers/`.

## [0.48.0] - 2026-09-22

A correctness and security release from a full code-review sweep across every
surface — core, CLI, REPL, TUI, Python bindings, REST, and MCP. Every item
below was verified against the code and carries a regression test. Highlights:
`seer dnssec` no longer fails every signed zone, `seer watch` flags domains
that are down or no longer resolve, per-host commands check `www.` hosts
instead of silently checking the apex, REST rate limits can no longer be
dodged by varying the URL, a hostile CAA record can no longer crash
`ssl`/`status`, and RDAP DNSSEC data, `.de` WHOIS data, and multi-label
suffixes (`.co.uk`) are finally handled. Dependencies pick up the rustls
RUSTSEC-2026-0285 fix and hickory's 0.26.2 DNSSEC/DoS security release. (A
`0.47.1` version number existed in-tree but was never tagged or released; its
changes — `.il` WHOIS dates and a hardened CI audit job — are folded in here.)

### Changed
- **Per-host commands keep `www.`.** `ssl`, `status`, `headers`, `takeover`,
  subdomain classification, and the DNS record tools (`dig`, propagation,
  follow, compare) now act on the exact host given; registration lookups
  (WHOIS, RDAP, availability, drift/history) still reduce `www.example.com`
  to `example.com`. New `seer_core::validation::normalize_host`.
- **`seer watch`** treats a domain that stops resolving as critical and an
  unreachable web/TLS endpoint as a warning (previously both were silently
  green).
- **`subdomains --record`** merges into the stored baseline instead of
  replacing it.
- **Subdomain classification** has a new `unknown` status for a name whose
  lookup failed (it was reported `dead`).
- **DNS resolution failures** are reported as a DNS error ("DNS resolution
  failed") rather than "Invalid input"; in the Python bindings that is a
  `RuntimeError`, not a `ValueError`.
- **`SEER_RATE_LIMIT`** governs `POST /mcp`; every REST route has its own
  limit (it never applied to REST), and multi-limit strings are fully enforced.
- **Registrant country is no longer invented** for `.de`, `.kr`, `.it`,
  `.uk`, and `.nl` WHOIS responses.
- **Dependency updates:** `reqwest` 0.13.5 (fixes wrong proxy credentials when
  several proxies match), `hickory-resolver` 0.26.3, `clap` 4.6.7 /
  `clap_complete` 4.6.11, `futures` 0.3.34, `toml` 1.1.6, and `dirs` 7.0.0 (its
  only change is Windows `preference_dir`, which Seer does not use). New
  dependency `psl` (MIT/Apache-2.0) for registrable-domain handling.

### Fixed
- **`seer dnssec` exited 1 for every correctly signed zone.** It compared the
  status against `"secure"`, a word core deliberately never produces
  (`signed | unsigned | partial | misconfigured`). It now exits 1 unless the
  zone is `signed`.
- **`seer watch` reported down or unresolvable domains as healthy.** Status
  checks record sub-check failures instead of failing, and the watchlist never
  read them, so a dead domain showed green and `--fail-on` exited 0. A domain
  that stops resolving (or whose DNS check fails) is now critical, and an
  unreachable web/TLS endpoint is a warning. `watch` also honors the config
  file's timeouts and `bulk.concurrency` in the CLI, REPL, and TUI.
- **`www.` hosts were silently resolved as the apex.** `dig www.example.com
  CNAME`, propagation/follow/compare, takeover scans, subdomain
  classification, `ssl`, `status`, and `headers` all stripped `www.` and
  queried the apex instead. Per-name operations now keep it; registration
  lookups still reduce `www.example.com` to `example.com`. `www.com`,
  `www.net`, and similar real domains were rejected outright and now work.
- **DNS tools:** `seer delegation` no longer reports every IDN domain
  (`münchen.de`) as undelegated; `seer dnssec` evaluates the enclosing zone
  of a non-apex name (it reported `api.cloudflare.com` as unsigned), reports a
  stale DS whose DNSKEY query fails as `misconfigured` instead of the mild
  `partial`, uses one DNSKEY answer for both display and digest checks, and
  flags algorithms 7 and 12 as deprecated; `seer follow` no longer reports a
  fake "all added" change after a failed first check and rounds the interval
  instead of truncating it; IPv6 PTR lookups work in compare/propagation/
  follow; record comparison folds case only for domain-name data (TXT and
  DNSKEY differences are real changes, NS-case variants are not); CAA flags
  keep their reserved bits; a DoH nameserver given as an IPv6 literal is
  rejected up front instead of failing every query; the delegation and DNSSEC
  resolvers share the standard resolver options (IPv4-first server order).
- **Email posture:** SMTP DANE is read at `_25._tcp.<MX host>` (RFC 7672)
  rather than at the domain; two SPF records are a permerror and two DMARC
  records disable DMARC instead of grading the first; `v=spf10` is not SPF; a
  subdomain inherits its organizational domain's DMARC policy (`sp=`, else
  `p=`); SPF `redirect=` is followed instead of being graded "spoofable"; and
  DMARC `pct` below 100 lowers the verdict one band.
- **CAA issuer matching** no longer treats `entrust.net` as permitting an
  IdenTrust certificate (alias matches are whole-word).
- **Takeover detection** now resolves AAAA as well as A, reports a failed
  lookup as such rather than "does not resolve", falls back to plain HTTP when
  HTTPS fails (an unclaimed custom domain is served under the provider's own
  certificate, and S3 website endpoints are HTTP-only), and ignores a
  claim-page marker reached through a cross-host redirect. Subdomain
  classification gains an `unknown` status for lookups that failed instead of
  calling them dead (and a takeover risk).
- **Header grading:** CSP is graded across every delivered policy (all header
  lines and comma-separated lists), `'unsafe-inline'` is ignored when a nonce,
  hash, or `'strict-dynamic'` neutralizes it and when it only reaches styles;
  CSP `frame-ancestors` supersedes an invalid `X-Frame-Options`;
  COOP/COEP/CORP parameters (`require-corp; report-to=…`) no longer read as
  unrecognized; Referrer-Policy fallback lists are graded on the token the
  browser actually applies; a quoted HSTS `max-age` is accepted and HSTS served
  over plain HTTP is ignored; a cookie *named* `secure` no longer counts as
  the Secure flag.
- **SSL/status:** a certificate that expired hours ago is reported expired, not
  "expires in 0 days"/"not yet valid"; MD5 and ECDSA/DSA-with-SHA-1 signatures
  are flagged; `status` ignores the CN when the certificate has dNSName SANs
  (RFC 6125), matching `seer ssl`. Expiry day counts everywhere share one rule.
- **Drift false alarms:** an RDAP→WHOIS fallback between runs (different
  spellings of the same status/DNSSEC state) is no longer drift; a throttled
  lookup with no registration data is reported as `inconclusive` instead of
  every field "removed"; a lapsed registration is reported as such; and the
  baseline is the most recent snapshot that actually carries data.
- **Subdomains:** wildcard CT names (`*.dev.example.com`) now yield
  `dev.example.com` instead of being dropped, and `--record` merges into the
  stored baseline so one truncated CT run can't resurface old names as "new".
- **RDAP:** DNSSEC data is now read (`secureDNS` was deserialized from the
  wrong key, so it was always empty); `.pl` responses with array-shaped glue
  parse; RIR redirects (ARIN → RIPE, LACNIC → registro.br) are followed with
  the SSRF guard re-applied per hop; "Updated" uses the domain's last-changed
  event, not the database timestamp; redacted empty vCard values fall back to
  WHOIS; `tel:` prefixes, nested street lines, and RFC 8605 country codes are
  handled; `.sn` (406 on a strict `Accept`) works; a partial IANA bootstrap
  load no longer caches empty data for 24 hours; a failed cold load no longer
  stalls later callers for 15 seconds.
- **Lookup/availability:** registered `.de` domains (DENIC returns nameservers
  but no registrar/dates) are no longer treated as "WHOIS returned no data",
  so `info`, bulk CSV, drift, and confusables see their data; a subdomain such
  as `mail.google.com` is no longer reported AVAILABLE; degraded verdicts are
  cached for 30 seconds instead of 5 minutes; in-flight lookup coalescing no
  longer duplicates work or stalls a waiter.
- **Confusables** permute the brand label under multi-label suffixes
  (`example.co.uk` previously varied `co`), keep every technique under the
  candidate cap (long names lost all homoglyphs), keep registered look-alikes
  whose verdict is only "likely registered"/inconclusive, and sort undated
  entries last.
- **WHOIS:** an empty field no longer swallows the next line
  (`Name Server:` → `"dnssec:"`, missing expiry dates); `.uk` no longer lists
  a trailing "WHOIS lookup made at…" line or glue IPs as nameservers; `.jp`
  attribute domains (`co.jp`, …) get creation/update dates and DNSSEC; IDN
  TLDs served by KISA and EURid use their registries' parsers; refusal words
  inside an echoed domain name (`quotations.pl`) no longer turn "available"
  into "inconclusive"; a throttled registrar referral no longer replaces good
  registry data; dotted/slashed dates with a time and DNS Belgium dates parse;
  registrant country is no longer invented for `.de/.kr/.it/.uk/.nl`; ICANN
  "please query the RDDS" boilerplate is not taken as an email; Latin-1
  responses keep their accented characters; IDN ccTLDs are classified as
  country-code.
- **Output:** DNS record values in `seer follow` and RDAP/WHOIS error strings in
  `lookup` are sanitized for terminal escapes; YAML quotes strings a parser
  would read as numbers/dates/specials (`+1.555…` phone numbers, IDs, `=`, `<<`)
  and escapes U+2028/U+2029/U+0085; markdown shows a certificate hostname
  mismatch, puts contact sections after the domain fields, and includes follow
  changes, takeover notes, and the availability verdict; `MdSafe` neutralizes
  link, image, and HTML syntax; human `watch` shows the critical count; newlines
  can't forge rows in the `diff` table.
- **CLI:** `--format json|yaml` errors are structured on the bulk, watch, and
  config paths and follow's banner goes to stderr; bulk `-o` writes the CSV
  even under a structured format; the bulk `prop` CSV reports core's consensus
  percentage (it reported the response rate); the follow key listener no
  longer blocks a runtime worker or spins at 100% CPU without a TTY; `bulk -`
  caps stdin; `--quiet --fields` works on list results; hidden progress bars
  (non-TTY stderr) no longer swallow `--progress` lines and logs; `follow` and
  `reverse` honor the configured DNS timeout/nameserver.
- **REPL:** a mistyped `follow` record type or flag errors instead of silently
  watching A records; unknown flags are rejected and `subdomains --resolve` /
  `takeover --host` work; `copy` never returns a stale result; a leading-space
  line stays out of history; Windows paths keep their backslashes;
  `seer --format X` with no subcommand starts the REPL in that format.
- **TUI:** Ctrl/Alt chords no longer trigger pane actions (Ctrl+C in History
  wiped all history); a lens never shows data fetched for another tab or
  target; follow/bulk/watch edit fields are drawn; `:watch add x` edits the
  watchlist instead of changing the session domain; explicit fetches show a
  loading state; `:diff`/`:compare` keep their own domains; `:dig` takes a
  record type; AltGr characters can be typed on Windows; the data layer honors
  `~/.seer/config.toml`; bulk file loads share the CLI's guards and 1000-domain
  cap instead of silently truncating at 50.
- **Bulk input** strips a UTF-8 BOM and CSV quotes; bulk DNS honors the
  configured nameserver.
- **Stores:** a history/watchlist/baseline file that can't be read (e.g.
  invalid UTF-8) is backed up instead of overwritten on the next save, and a
  second corruption no longer destroys the first backup.
- **Logging:** an unwritable log directory disables file logging with a warning
  instead of panicking every invocation (even `--help`).
- **REST/MCP:** DoT (`tls://`), DoH (`https://`), and `host:port` nameserver
  specs are accepted (the SSRF check applies to the host they connect to);
  `SEER_MCP_ALLOWED_ORIGINS` alone no longer makes every `/mcp` request 421;
  `SEER_LOG_LEVEL` is honored; an invalid `UVICORN_WORKERS` no longer aborts
  startup when `WEB_CONCURRENCY` is set; `::ffff:127.0.0.1` counts as loopback
  on Python 3.12.0–3.12.3; a non-ASCII `Authorization` header is a 401, not a
  500.
- **`.il` domains (`.co.il`, `.org.il`, `.ac.il`, …, `.ישראל`) now report
  registration and expiration dates.** `.il` has no RDAP service, so
  `whois.isoc.org.il` is the only registration source — and ISOC-IL labels the
  expiry `validity:` in `DD-MM-YYYY` form and buries the creation date in a
  `changed: … YYYYMMDD (Assigned)` audit line, neither of which the generic
  parser recognised, so `lookup`/`whois`/`info` showed no dates at all. A
  dedicated ISOC-IL parser now extracts creation, expiration (`N/A` on legacy
  names correctly yields none), and last-changed dates, the full
  `Transfer Locked`/`Transfer Allowed` status (previously truncated to
  `Transfer`), holder/admin/tech contacts (with the registry's `user AT host`
  e-mail obfuscation undone), DNSSEC state, and glue-stripped nameservers.
  ISOC-IL's `No data was found to match the request criteria.` reply is also
  recognised as "available" — the interposed *was* had defeated the generic
  `no data found` pattern.

### Security
- **Bumped `hickory-resolver` to 0.26.3**, picking up hickory's 0.26.2
  security release (DNSSEC validation bypasses and nonexistence-proof
  forgeries, resolver DoS and resource-exhaustion issues, and parser panics)
  plus its 0.26.3 regression fixes. Seer uses hickory for all DNS and DNSSEC
  work.
- **REST rate limits were per URL, not per route**, so changing the domain in
  the path (even its case) got a fresh budget. Limits are now keyed per route.
  `X-Forwarded-For` is read across all header lines (a second line could spoof
  the client key), uvicorn's own proxy-header rewriting is disabled so
  `SEER_TRUST_PROXY`/`SEER_TRUSTED_PROXY_IPS` is the only trust path, and the
  `/mcp` guards and `/health` auth exemption hold under a `root_path`.
  `SEER_RATE_LIMIT` governs `/mcp` (every REST route has its own limit), and
  multi-limit strings are fully enforced.
- **A hostile CAA record could crash `seer ssl`/`seer status`** (a byte-index
  slice in issuer matching panicked on non-ASCII input).
- **Bumped `rustls` to 0.23.45** for RUSTSEC-2026-0285 (TLS 1.3 handshake
  messages accepted across encryption-level boundaries), with `rustls-webpki`
  0.103.15 / `aws-lc-rs` 1.18.1, and moved off the yanked `chacha20` 0.10.1.
- **`SEER_DOMAIN_ALLOWLIST` is enforced on PTR lookups by IP literal** (the
  reverse name is now checked; an IP bypassed the allowlist).
- **SSRF:** Teredo (`2001::/32`) and SIIT IPv4-translated addresses are treated
  as reserved, alongside the existing 6to4/NAT64 handling. DNS resolution
  failures are now `DnsError` rather than "Invalid input", so an upstream
  server's hostname and raw resolver text no longer reach API/MCP/bulk output.
- The Python test hook `_json_to_python_nested_for_test` caps its depth (a huge
  value overflowed the stack and aborted the interpreter).

### Internal
- New `validation::normalize_host` (www-preserving) beside `normalize_domain`.
- New `watchlist::check_watchlist_with_config` / `check_watchlist_with`,
  `DriftReport::inconclusive` / `DriftReport::empty`, `drift::is_comparable` /
  `drift::baseline_snapshot`, and a `status::StatusError` re-export.
- Tests that could never fail were fixed: the bulk rate-limiter timing test
  (now on tokio's paused clock), the HTTP loopback-refusal test, the webhook
  hostless-URL test, the TUI headers verdict test, the WHOIS registry-selection
  tests, and the API endpoint-index test.
- Removed a literal NUL byte from a doc comment in `status/client.rs` that made
  git and grep treat the file as binary.
- **CI: the Security Audit job installs a prebuilt `cargo-audit`** instead of
  compiling it from source on every run. The previous action resolved
  cargo-audit's dependencies unlocked, so a broken upstream release (tinyvec
  1.13.0) turned the job red on `main` with no change on Seer's side.

## [0.47.0] - 2026-08-27

Adds two security/pen-test features. `seer headers` grades what an origin
serves over HTTP — the one security layer seer did not yet inspect, having
already covered transport (`ssl`, `caa`), DNS/email (`posture`, `dnssec`,
`delegation`), and registration (`whois`, `rdap`, `drift`). `seer takeover`
completes an existing signal: `subdomains --resolve` only caught a dangling
CNAME that stopped resolving, missing the commoner case where the provider
still answers for a deprovisioned resource and only the response body says
otherwise.

Both are available across every surface — CLI, REPL, Python, REST, MCP
(30 tools), and the TUI (18 lenses) — and share a new SSRF-guarded HTTP
fetch path. This release also clears two RUSTSEC advisories and drops an
unused dependency.

### Added
- **`seer headers` — HTTP security-header audit.** Seer already inspected a
  domain's transport (`ssl`, `caa`), DNS/email (`posture`, `dnssec`,
  `delegation`), and registration (`whois`, `rdap`, `drift`) layers; this
  covers the remaining one. A single non-intrusive GET is graded across the
  security headers (HSTS, CSP, X-Frame-Options, X-Content-Type-Options,
  Referrer-Policy, Permissions-Policy, COOP/COEP/CORP), every `Set-Cookie`'s
  `Secure`/`HttpOnly`/`SameSite` flags, and version-disclosing banners,
  producing a weighted 0–100 score and an A+–F grade. Each finding carries an
  advisory explaining the verdict. Verdicts use the same
  Absent/Weak/Moderate/Strict/Present scale as `posture`, and CSP
  `frame-ancestors` is honored as superseding `X-Frame-Options`. Available as
  `seer headers <domain>`, the REPL `headers` command, `seer.headers()`,
  `GET /headers/{domain}`, and the `seer_headers` MCP tool.
- **`seer takeover` — subdomain-takeover detection with HTTP confirmation.**
  `subdomains --resolve` already reported the DNS half of this signal (a
  dangling CNAME to a known provider). That misses the common case: most
  providers still answer for a deprovisioned resource, so DNS looks healthy
  and only the response body says otherwise. `takeover` adds the HTTP half —
  27 provider fingerprints matched against the response body. `Vulnerable` is
  reserved for a confirmed body match and always records the matched
  fingerprint as evidence; an unconfirmable dangling CNAME is reported as
  `potential`. Hosts whose CNAME matches no provider are never fetched, so the
  HTTP fan-out stays proportional to real candidates. Check-style: exits 1 when
  anything is found. `--host` skips CT enumeration to re-check known hosts.
  Available as `seer takeover <domain>`, the REPL `takeover` command,
  `seer.takeover()`, `GET /takeover/{domain}`, and the `seer_takeover` MCP
  tool (rate-limited to 5/minute like `confusables`).
- **TUI lenses for both features** (18 lenses, was 16). `HTTP Headers` renders
  the grade as a gauge with per-header verdicts colored by severity — a column
  of same-colored words would bury the absent headers among the strict ones —
  plus a cookie summary and the advisory list. `Takeover` is a selectable
  findings table (host / verdict / provider / evidence) whose border tracks the
  worst finding, listing only actionable hosts while the title carries how many
  were checked; it supports `/`-filtering like the other table lenses, with the
  headline counts recomputed for the visible subset. Both are reachable from
  the nav, by `:headers` / `:takeover`, and through `r` raw output and `y` copy.

### Changed
- **MCP server now exposes 30 tools** (was 28), adding `seer_headers` and
  `seer_takeover`.
- **Dependency bumps** picked up from the open Dependabot PRs: `async-trait`
  0.1.92, `base64` 0.23.1, `clap` 4.6.6 (with `clap_builder`, `clap_complete`
  4.6.9, `clap_mangen` 0.3.3), `log` 0.4.34, `pyo3` 0.29.2 (with its four
  companion crates), and `thiserror` 2.0.20.

### Security
- **Bumped `h2` to 0.4.19** for RUSTSEC-2026-0258 (unbounded empty DATA frames:
  undrained streams could grow memory without limit, or panic on length
  overflow). Reached transitively via `hickory-net` and `hyper`.
- **Bumped `lru` to 0.18.2** for RUSTSEC-2026-0253 (use-after-free: a panicking
  key `Drop` during `LruCache::pop()` left dangling pointers in the internal
  list). Reported by `cargo audit` as `unsound` rather than a vulnerability, so
  it was not failing CI.

### Removed
- **Dropped the `comfy-table` dependency.** `seer-cli` declared it but no
  source file ever referenced it — every table in the tree is `ratatui`'s, in
  the TUI lenses. Removing it retires the dependency (and the Dependabot 7 → 8
  major-bump PR that came with it) rather than carrying an unused crate
  forward.

### Internal
- New `seer-core::http` module: an SSRF-guarded HTTP GET shared by `headers`
  and `takeover`. Redirects are followed manually with the guard re-applied at
  every hop (reqwest's own redirect policy would skip it — the classic
  redirect-SSRF bypass), validated addresses are pinned per hop against DNS
  rebinding, and the body is streamed under an incremental cap.
- The URL-shape guard moved from `status/client.rs` to `net.rs` as
  `validate_http_url`, so the scheme, credential, port, and reserved-range
  rules have a single implementation across all three HTTP fetch paths instead
  of two copies. `status` keeps its named wrapper and its tests unchanged.

## [0.46.0] - 2026-08-07

Syncs the WHOIS server map with upstream, completes the TLD catalog (Google
RDAP-only TLDs and all delegated TLDs without a WHOIS server), and makes IDN
TLD lookups accept either the Unicode or punycode form everywhere. (A
`0.45.1` version number briefly existed in-tree but was never tagged or
released; its changes are folded in here.)

### Changed
- **WHOIS server map synced with upstream** (WooMai/whois-servers, 2026-08-07).
  CONAC's two gTLDs moved off the shared `whois.conac.cn` host to per-TLD
  servers: `.公益`/`xn--55qw42g` → `whois.nic.xn--55qw42g` and
  `.政务`/`xn--zfr164b` → `whois.nic.xn--zfr164b` (IANA records changed
  2026-07-21; hostnames verified in DNS). The 13 WHOIS-retired TLDs were
  re-checked against IANA the same day — all still publish no `whois:` server,
  so none were re-added. The TLD catalog gained 11 previously missing Google
  Registry TLDs (`dclk`, `gbiz`, `guge`, `map`, `prod`, and `みんな`/`グーグル`/
  `谷歌` in both Unicode and punycode forms) as RDAP-only entries, and the
  Unicode forms `ලංකා`/`இலங்கை` of the retired `.lk` IDN TLDs are now listed
  alongside their punycode forms.
- **TLD catalog now lists the 159 delegated TLDs with no WHOIS server.** A new
  `NO_WHOIS_TLDS` const covers the TLDs for which IANA publishes no `whois:`
  server at all — dot-brand gTLDs (`.netflix`, `.hsbc`, `.web`) and a number
  of ccTLDs and IDN ccTLDs (`.al`, `.aq`, `.eg`, `.gb`, `.za`, `ελ`, `世界`, …;
  IDN entries in both Unicode and punycode forms). Previously these were
  absent from `all_tlds()`, so the TUI TLD browser and `/tld/` API catalog
  couldn't surface them. They remain unmapped for WHOIS (there is no server);
  `lookup_tld` supplies RDAP endpoints where the registry runs RDAP, plus
  registry-URL guidance, and `.za`'s SLD registry zones (`co.za`, …) still
  resolve via the SLD WHOIS map.

### Fixed
- **IDN TLD lookups now accept either form everywhere.** `get_whois_server`,
  `get_whois_server_for_domain`, and `get_registry_url` convert Unicode
  (U-label) input to punycode (A-label) instead of relying solely on the
  hand-maintained Unicode alias entries, so `рф` and `xn--p1ai` (or
  `пример.рф` and `xn--e1afmkfd.xn--p1ai`) can never resolve differently.
  Registry URLs for IDN TLDs now use the canonical A-label (IANA root-db
  pages and `nic.<tld>` hosts are punycode-keyed). A new map-consistency test
  locks every Unicode alias to its punycode entry, and a mock-server test
  pins the WHOIS wire query for an IDN domain to its A-label form.
- **MCP `serverInfo.version` is no longer empty.** The low-level `Server` was
  constructed without a `version=`, so the SDK's `""` default was reported in
  the `initialize` response and hosts displayed a blank server version. It now
  reports the installed `seer-api` version over both transports (stdio and
  `POST /mcp`, which share the same `Server` instance).
- **`release.yml` now checks out with `actions/checkout@v7`,** matching
  `ci.yml` and `publish.yml`. dist 0.32.0 still defaults to `v6`, so Dependabot
  kept reopening a github-actions PR that hand-edited the generated workflow —
  which then failed the `plan` job. The ref is now pinned through the supported
  `[dist.github-action-commits]` table in `dist-workspace.toml` and applied with
  `dist generate`.

## [0.45.0] - 2026-08-01

Consolidates everything since v0.44.2. (A `0.44.3` version number briefly
existed in-tree but was never tagged or released; its changes are folded in
here.)

### Changed
- **BREAKING (embedders): `seer-api` now requires MCP SDK 2.0** (`mcp>=2.0`).
  2.0 removed the `@server.list_tools()` / `@server.call_tool()` decorators the
  server was built on; handlers are now registered by protocol method name and
  receive `(request_context, params)`. The tool registry and dispatcher keep
  their original signatures — thin adapters do the protocol marshalling the
  decorators used to do implicitly — so all 28 tools, the per-tool rate limits,
  and the `is_error` contract that distinguishes genuine tool failures from
  data are unchanged. `StreamableHTTPSessionManager` and `Server.run` kept
  their signatures, so `/mcp` and the stdio transport needed no wiring changes.
  Verified end-to-end over real JSON-RPC on stdio (initialize + tools/list
  returning all 28).
- **Rust dependencies refreshed**, including reqwest 0.12 → 0.13. Its TLS
  feature was renamed `rustls-tls` → `rustls` and now selects aws-lc-rs where
  0.12 used ring, so both providers sit in the tree; each configures its own
  explicitly, verified over plain DNS, DoT, DoH, and RDAP-over-HTTPS.

### Added
- `seer.record_types()` in the Python bindings — the canonical DNS record type
  list, rendered from core. Purely embedded data, no network access.

### Fixed
- **Intermittent 5-second DNS stalls, and spurious `seer doctor` DNS failures,
  on hosts with advertised-but-dead IPv6.** The default upstream group (Google
  DNS) carries two IPv4 and two IPv6 addresses, and hickory queries two servers
  in parallel. Its default `QueryStatistics` ordering ranks servers by observed
  performance — sound for a long-lived process, but a short-lived CLI run has
  collected no statistics, leaving the effective order arbitrary. Roughly one
  run in six drew both IPv6 servers; on a network that advertises an IPv6
  default route without real transit (common on consumer connections) those
  queries black-hole and burn the full 5s per-query budget. `seer dig`
  recovered after the stall by failing over to IPv4; `seer doctor` reported an
  outright DNS failure and exited 1, because its probe deadline equals that
  same 5s and left no budget to fail over. The server order is now pinned so
  the parallel pair is deterministically the IPv4 servers. IPv6 entries remain
  for IPv6-only hosts, where the IPv4 sends fail immediately with ENETUNREACH
  instead of timing out. Measured on an affected host: 3/20 stalls and 4/15
  failures before, 0/20 and 0/15 after.
- **All 16 DNS record types are now discoverable everywhere.** The record-type
  list was hand-mirrored into three surfaces and two had drifted: the REPL's
  tab-completion and the MCP tool schemas both advertised only 13 types, so
  `NAPTR`, `TLSA`, and `SSHFP` were fully queryable but invisible — MCP clients
  reading the schema had no way to know they could ask for them.
  `RecordType::ALL` / `ALL_NAMES` in seer-core is now the single source of
  truth, rendered into the CLI error text, the REPL completer, and every MCP
  tool schema. Drift guards in both the Rust and Python suites fail if a fourth
  surface re-types the list.
- **Dependency floors no longer resolve to versions missing the symbols that
  depend on them.** `seer-api` was pinned at `domain-seer>=0.32` while the
  routers call `seer.delegation` and `seer.all_tlds` (both v0.44.0) — a
  resolver picking an older release installed cleanly and then failed with
  `AttributeError` at request time on `/delegation/{domain}` and `/tld/`.
  `seer-cli` and `seer-py` had the same gap against `seer-core`, which only
  bites on a crates.io build where cargo drops the `path` and resolves the
  version for real.
- **REPL: `copy` after `doctor` copied the wrong result.** `doctor` rendered
  its report without recording it, so a following `copy` silently copied
  whatever command ran *before* it — wrong output, no error. Doctor reports are
  now a first-class copy payload in every format `copy` offers.
- **The API no longer refuses to start on IPv6 loopback.** The public-bind
  guard compared `SEER_HOST` literally against `"127.0.0.1"`, so
  `SEER_HOST=::1` — a bind exactly as private as the default — failed startup
  with a "public bind without auth" error that misdescribed it. The check now
  recognizes every loopback form (all of 127.0.0.0/8, `::1`, the IPv4-mapped
  form, and `localhost`) and still fails closed on anything else, including the
  wildcard binds `0.0.0.0` / `::`.
- **`GET /` now advertises the whole API.** The endpoint index was a
  hand-written literal listing 10 entries against 20 mounted routers, so
  availability, info, subdomains, dnssec, delegation, diff, caa, posture,
  confusables, tld, and every bulk/stream route were missing from the index
  whose only job is to advertise them. It is now generated from the route table
  of the app actually serving the request (37 entries), and `docs` reports
  `null` when `SEER_DOCS_ENABLED` is off rather than pointing at a 404.
- **`/metrics` no longer merges distinct endpoints into one bucket.** As of
  FastAPI 0.141 a route mounted via `include_router(prefix=...)` reports its
  template *without* the prefix, so `/info/{domain}`, `/availability/{domain}`,
  `/posture/{domain}` and every other `/{domain}` route collapsed into a single
  `/{domain}` label — per-endpoint metrics were wrong, not merely coarse. The
  label now reconstructs the prefix from the request, a no-op on older FastAPI.
- `SEER_PORT` is parsed with the same validated `env_int` helper as the other
  integer tunables, so a non-numeric value gives a readable error instead of an
  opaque `ValueError` traceback out of the entry point.

## [0.44.2] - 2026-07-23

### Fixed
- **DNS propagation checks no longer report a spurious timeout when a fast
  domain resolves fine.** The whole 30-server fan-out was wrapped in one 15s
  aggregate deadline; a single slow or unreachable regional-ISP resolver
  exhausting its per-query retries could push past that deadline and fail the
  ENTIRE check — discarding every server that had already answered. Each
  vantage point is now bounded by its own budget and slow/dead servers are
  reported as unreachable, so the servers that answered are always preserved
  (visible in `seer propagation`, the TUI Propagation lens, and the API/MCP
  propagation tools).

### Maintenance
- Dependency and CI housekeeping (no functional changes):
  - `clap_mangen` 0.2.33 → 0.3.0.
  - Grouped cargo minor/patch bump covering six workspace dependencies.
  - Dev/test tooling: `pytest` 8.4.2 → 9.1.1 and `pytest-asyncio`
    1.2.0 → 1.4.0 (seer-py).
  - CI: `actions/setup-python` v6 → v7.

## [0.44.1] - 2026-07-21

### Fixed
- **`seer doctor`'s WHOIS probe now resolves the target the same way
  production WHOIS connects** (vetted resolution with the hickory fallback).
  Previously it used the OS resolver alone, so environments with a broken
  system resolver — where `seer whois` still works via the fallback —
  reported a false `whois: FAIL` (exit 1) with a misleading "port 43 may be
  blocked" detail. Resolution failures are now reported distinctly from
  connect/exchange failures, so the timeout message only fires once
  resolution has succeeded.
- **`seer delegation` no longer flags IPv6-only nameservers as lame on
  IPv4-only hosts.** A "network unreachable" from the local kernel means the
  probe packet never left the machine, so the server's authority was never
  tested: it is now skipped with a warning (like unresolvable glue) instead
  of counting as lameness and failing the check with exit 1.
- **TUI: gauge track and label colors now follow the active theme.** They
  were the TUI's only hardcoded Frappé colors, which left the Propagation,
  Bulk, and Follow gauge labels effectively unreadable under Latte.
- **TUI: the whole frame is painted with the theme's base background.**
  Latte in a dark terminal no longer renders as light bars floating on the
  terminal's own background with near-invisible text.
- **Subdomain baseline saves now use per-call-unique temp files.** The
  atomic-save envelope is factored into one shared helper (`fsutil`) used by
  history, watchlist, and subdomain baselines, closing the same-process
  concurrent-save race in the one copy the v0.44.0 fix missed.

### Documentation
- seer-api README: fixed the `SEER_RATE_LIMIT` example — the value must be
  `"60/minute"` (`<count>/<period>`), not a bare number, which the limits
  parser rejects at request time; refreshed the endpoint table, the MCP tool
  table (all 28 tools), and the project structure to match v0.44.0.
- Root README: added the six missing API environment variables
  (`SEER_LOG_LEVEL`, `SEER_REQUEST_TIMEOUT`, `SEER_DISPATCH_THREADS`,
  `SEER_MAX_CONCURRENT_STREAMS`, `SEER_RELOAD`, `UVICORN_WORKERS`) and
  BIMI/DANE to the email-posture feature line.
- `config.rs` module doc no longer claims environment-variable overrides
  that never existed; CLAUDE.md propagation concurrency corrected to 30.

## [0.44.0] - 2026-07-17

### Added
- **`seer doctor` — environment self-diagnosis** — runs four concurrent
  probes (config file parse, DNS resolution, WHOIS port-43 reachability,
  RDAP bootstrap HTTPS), each with its own 5-second deadline, and reports
  PASS/WARN/FAIL per check in all four output formats. Exits 1 only when a
  check FAILs; a malformed config file is a WARN (seer still runs on built-in
  defaults) and exits 0. Also available as `doctor` in the REPL.
- **`seer delegation <domain>` — NS delegation health check** — compares the
  parent zone's delegation NS set against the zone's own authoritative NS
  RRset (missing/extra entries, in-sync verdict) and probes each delegated
  nameserver for lameness (refused, timeout, non-authoritative, empty).
  Check-style exit codes: 1 when the sets are out of sync or any server
  answers lamely, 0 when healthy. Available on every surface: CLI, REPL,
  Python (`seer.delegation`), REST (`GET /delegation/{domain}`), and MCP
  (`seer_delegation`).
- **Watchlist webhook notifications** — `seer watch --webhook <URL>` (or
  `webhook_url` under `[watch]` in `~/.seer/config.toml`; the flag wins)
  POSTs the check-all report as JSON. Delivery is best-effort — a failed POST
  warns on stderr and never changes the exit code — and the URL goes through
  the same SSRF guard as every other outbound request (resolved-address
  pinning, redirects refused).
- **Catppuccin Latte light theme for the TUI** — set `theme = "latte"` under
  `[tui]` in `~/.seer/config.toml` for startup, or switch live with
  `:theme latte` / `:theme frappe`; unknown names fall back to Frappé.
- **TLD info on the Python/REST/MCP surfaces** — `seer.tld_info(".com")` and
  `seer.all_tlds()` in Python, `GET /tld/{tld}` and the full-catalog
  `GET /tld/` in the REST API, and a `seer_tld_info` MCP tool (the CLI
  already had `seer tld`).
- **`seer_bulk_availability` MCP tool** — availability checks for a whole
  list of candidate names in one call, matching the existing Python/REST
  bulk-availability surface. With `seer_tld_info` and `seer_delegation`, the
  MCP registry now exposes 28 tools.
- **Man pages** — the hidden `seer mangen <dir>` command writes `seer.1` plus
  one page per subcommand (via clap_mangen), ready for distro packaging.
- **cargo-deny supply-chain gate** — a new `deny.toml` policy (RUSTSEC
  advisories, explicit license allow-list, wildcard-version ban,
  crates.io-only sources) enforced by a new CI job; run locally with
  `cargo deny check`.

### Changed
- Smart lookup no longer cuts the WHOIS query off 5 seconds after an RDAP
  *failure* (and vice versa). The grace-period truncation now applies only
  when the first protocol to finish actually returned usable data; a winner
  that failed — e.g. the instant "no RDAP server" bootstrap miss on RDAP-less
  TLDs such as `.ru` — lets the other protocol run to its own full timeout.
  Slow-but-working WHOIS servers on those TLDs now return their full record
  instead of degrading to an availability heuristic, and failed lookups no
  longer pay for the same WHOIS query twice.
- When both RDAP and WHOIS fail with transport errors but the domain's apex
  is delegated in DNS (NS records present), availability now reports
  `likely_registered` (method `dns_present`, medium confidence) instead of a
  blank `unknown` — delegation in the TLD zone is strong evidence of
  registration, and this direction can never mislabel a taken domain as free.

### Fixed
- **TUI overview availability inversion** — the overview lens rendered every
  availability-path result as bold green AVAILABLE, including registered
  domains proven by DNS delegation and inconclusive results. It now renders
  the graded verdict exactly like the CLI formatter: AVAILABLE, MAY BE
  AVAILABLE, REGISTERED, LIKELY REGISTERED, or UNKNOWN.
- Lookup history is keyed by the normalized domain on both read and write,
  so `seer lookup www.example.com` followed by `seer drift example.com`
  finds the baseline instead of reporting a false "no baseline".
- Concurrent saves from one process (reachable via the TUI's background
  writes) can no longer corrupt the history or watchlist files — atomic-save
  temp names are now unique per call, not per process.
- More TUI staleness fixes: switching domains drops in-flight results for
  every lens (not just the current one); Enter in a `/`-filtered history
  list pivots to the row actually selected; the RDAP IP/ASN tab no longer
  renders the previous tab's late result; and the SSL lens now shows
  certificate warnings and hostname verification.
- The markdown formatter now renders SSL certificate warnings (previously
  human-output-only, so `--format markdown` silently dropped them).
- An invalid DNS record type now errors with the list of valid types instead
  of silently querying A records (bulk dig/propagation on the CLI; dig,
  propagation, compare, and bulk in the REPL).
- A malformed `~/.seer/config.toml` now warns visibly on stderr (once) while
  still falling back to defaults — `seer config` previously displayed the
  defaults as though they had come from the file.
- MCP tool failures now set `isError` and carry the untrusted-content
  preamble; retried WHOIS timeouts surface as `TimeoutError` through the
  Python bindings again, restoring the REST API's 504/502 error mapping.
- Python packaging floor corrected to `requires-python >=3.10` (the mcp SDK
  already requires 3.10, so an advertised 3.9 install failed at pip
  resolution).
- Grace-period error messages no longer say the other protocol "won" when it
  merely finished first: truncation only happens behind a data-bearing
  answer, and the message now reads "… after RDAP answered" / "… after WHOIS
  answered".

## [0.43.1] - 2026-07-12

A maintenance release: raises the minimum supported Rust version and
refreshes dependencies (rustyline 18, regex 1.13, rand 0.10.2,
getrandom 0.4).

### Changed
- MSRV raised from Rust 1.88 to 1.89: rustyline 18 (REPL line editor,
  dependabot bump) uses `std::fs::File::lock`, stabilized in 1.89.

## [0.43.0] - 2026-07-12

Adds a REPL `copy` command for grabbing results straight to the clipboard. ([#112])

### Added
- REPL `copy [markdown|json|yaml]` command — copies the last shown result
  (lookup/whois/rdap/dig/ssl/…) to the clipboard via OSC52, defaulting to
  Markdown. The payload/serialize/clipboard stack is now shared between the
  REPL and the TUI (which already had `y`).

## [0.42.0] - 2026-07-12

A defect-sweep release: 15 fixes from a full-codebase multi-agent review
(2026-07-11), spanning availability-verdict consistency, output completeness,
CLI/REPL parity, TUI lifecycle, and API rate-limit parity. ([#111])

### Fixed
- **Registrar detail + lifecycle fields now rendered** — the seven 0.38.0
  fields (registrar abuse email/phone, IANA ID, URL; days-until-expiration,
  domain age, expiry status, decoded status codes) were computed and
  serialized but never shown by the human/markdown formatters or the bulk
  `info` CSV; they were JSON/YAML-only. `seer info` now shows a
  "Registrar Detail" block, lifecycle lines, and decoded status codes in
  every format, and the info CSV gained the seven matching columns.
- **WHOIS-retired TLDs restored to the catalog** — the 0.40.1/0.41.0
  dead-server cleanups removed 12 TLDs (`apple`, `brussels`, `cymru`,
  `wales`, `vlaanderen`, `pharmacy`, `na`, `рус`, `lk` + IDN aliases, `mt`)
  from `WHOIS_SERVERS` without listing them as WHOIS-less, so they vanished
  from `all_tlds()` and the TUI's `:tld` command rejected them. A new
  `WHOIS_RETIRED_TLDS` constant keeps them discoverable.
- **Availability ladders agree on RDAP-404 confidence** — for a thin WHOIS
  response plus an authoritative registry RDAP 404, `seer lookup` reported
  `likely_available` (medium/whois_thin_response) while `seer check`
  reported `available` (high/rdap) for the same domain. Both now classify as
  high-confidence via RDAP.
- **"All rights reserved." no longer reads as a registry refusal** — the
  bare `reserved` substring in the refusal patterns matched the near-universal
  copyright footer, short-circuiting genuinely-unregistered domains to
  "inconclusive" before the DNS tie-breaker. Replaced with anchored
  reserved-status phrasings.
- **`seer bulk` exits non-zero on total failure** — a run where every domain
  failed (network down, malformed list) previously exited 0, giving scripted
  callers a false green. Zero successes over a non-empty batch now exits 1;
  partial failures still exit 0 (per-row status is in the output).
- **First retry now jittered** — `RetryPolicy::delay_for_attempt(0)` returned
  the fixed initial delay before the jitter branch, so concurrent callers
  hit by the same 429/outage all retried in lockstep (thundering herd on
  exactly the attempt where it matters most).
- **TLD-swap look-alikes survive the candidate cap** — confusable candidates
  were truncated after concatenation with tld-swaps generated last, so
  labels of ~16+ characters (`wellsfargobanking.com`) silently lost every
  TLD-swap candidate. Swaps now have a reserved budget.
- **REPL `follow` honors the configured nameserver** — unlike `dig` and the
  CLI's `seer follow`, the REPL's follow ignored `nameserver` from
  `~/.seer/config.toml` and always used the default resolver.
- **REPL errors honor `set output json|yaml|markdown`** — errors now render
  the same `{"error": ...}` / `**Error:**` shapes as the CLI instead of
  always printing ANSI-colored prose.
- **TUI: switching domains cancels a live Follow run** — the background DNS
  monitor for the old domain previously kept polling (invisibly, up to its
  full iteration budget) after a domain switch; only its UI updates were
  dropped. The switch now emits `StopFollow`.
- **TUI: Follow/Bulk spinners animate** — both lenses rendered a frozen
  first-frame glyph instead of the shared spinner animation.
- **`resolve_srv` normalizes its domain input** — the one public resolver
  entry point that skipped `normalize_domain`, so URL-form/garbage input
  produced a misclassified DNS error instead of an input-validation error.
- **MCP per-tool rate limits match REST** — `seer_bulk_ssl`/`seer_bulk_status`/
  `seer_bulk_propagation`/`seer_confusables` are now limited to 5/minute and
  the other bulk tools to 10/minute (mirroring the REST routers' per-route
  limits) on both MCP transports, instead of only the flat `SEER_RATE_LIMIT`.

### Added
- **Quote-aware REPL tokenization** — arguments may now be quoted
  shell-style, so `bulk lookup "Domain Lists/prod.txt"` works; unbalanced
  quotes produce a clear error instead of garbage tokens.

## [0.41.0] - 2026-07-05

A ccTLD coverage release: second-level registry zones (`.co.za` and friends)
now resolve, and live probing recovered two working registries IANA doesn't
advertise (`.ga`, relocated `.ps`).

### Added
- **Second-level registry zone support** — some ccTLDs have no top-level
  port-43 WHOIS while registrations live under SLD zones with a working
  registry server. WHOIS lookups now resolve the most specific zone first,
  starting with ZACR's `co.za`/`net.za`/`org.za`/`web.za`
  (`whois.registry.net.za`) — `seer whois google.co.za` previously failed
  with "no WHOIS server for .za" and now returns the full record. ([#108])

- **`.ga` (Gabon) WHOIS support** — ANINF (post-Freenom) runs a port-43
  server at `whois.nic.ga` that IANA does not advertise; found by live
  hostname probing. The generic parser also learned ANINF's French field
  labels (`Date de création`, `Date d'expiration`, `Dernière modification`,
  `Serveur de noms`), which benefits other francophone registries. ([#108])

### Fixed
- **`.ps` (Palestine) WHOIS restored** — PNINA relocated its registry server
  from the dead `whois.pnina.ps` (still listed by IANA) to
  `whois.registry.ps`, found by live hostname probing; the map and the
  Arabic IDN alias now point at the working server. ([#108])
- **Removed 4 dead WHOIS mappings** found by the same ccTLD follow-up audit:
  `lk` (+ its Sinhala/Tamil IDN variants) and `mt` — servers answer nothing
  and IANA no longer publishes a `whois:` field for them. These TLDs now get
  the clean "check whois via <registry URL>" guidance. A probe of all 248
  IANA ccTLDs (516 candidate hostnames) confirmed no other ccTLD has a
  reachable port-43 server seer is missing — the remaining unmapped ones,
  `.gr` included, are web-only registries. ([#108])

## [0.40.1] - 2026-07-04

A WHOIS reliability release: every one of the 1,246 mapped TLDs was exercised
live against its registry (registered + unregistered probes), and everything
that surfaced was fixed.

### Fixed
- **Availability detection across ~30 registries** — a full sweep of all 1,246
  mapped TLDs (registered + unregistered probe per TLD) found and fixed several
  gaps in WHOIS availability detection ([#107]):
  - Verdicts printed on `%`/`#` comment lines (AFNIC `%% NOT FOUND`, NIC.br
    `% No match for`, CZ.NIC `%ERROR:101: no entries found`, NORID, NIC.AT,
    ISNIC, RNIDS, RESTENA, NIC.SN, and others) are now detected — comment
    markers are stripped rather than the line skipped, with the existing
    word-count gate and refusal veto still applied.
  - Sentence-form verdicts longer than the status-line word gate (KISA `.kr`,
    EDUCAUSE `.edu`, NASK `.pl`) match anchored at line start.
  - New phrasings: RESTENA `.lu` "No such domain", NIC Mexico's
    `Object_Not_Found` token, NIC Argentina's Spanish response, and
    suffix-anchored "<domain> is free" (SIDN `.nl`, SETAR `.aw`).
  - The JPRS (`.jp`) and EDUCAUSE (`.edu`) parsers stamped a synthesized
    registrar onto *not-found* responses (EDUCAUSE's current format echoes the
    queried `Domain Name:`, defeating its old guard), which made unregistered
    domains impossible to report as available.
- **WHOIS-retirement notices** (ICANN RDAP transition) — registries that
  retired port-43 WHOIS (e.g. GMO Registry's 35 brand TLDs, May 2026) answer
  every query with a retirement notice; it is now classified as "no usable
  WHOIS service" so the smart-lookup ladder routes to RDAP instead of treating
  the notice as a thin record. ([#107])
- **Removed 8 dead WHOIS server mappings** (`apple`, `brussels`, `cymru`,
  `wales`, `vlaanderen`, `pharmacy`, `na`, `xn--p1acf`/`рус`) whose hostnames
  no longer resolve and whose IANA records no longer publish a `whois:` field
  (RDAP-only transitions). `seer whois` on these TLDs now returns the clean
  "check whois via <registry URL>" guidance instead of a DNS failure. ([#107])
- **WHOIS registry-format refresh** — a live audit against real registries fixed
  four gaps ([#106]):
  - `.de`: DENIC is now queried with `-T dn,ace`, restoring nameservers, DNSKEY,
    and change date (a bare query returns only `Status: connect`).
  - `.jp`: the JPRS parser understands the current bracket-label format
    (`[Name Server]`, `[Registrant]`, Japanese and `/e` English variants) and
    extracts the expiration date JPRS now publishes; the client sends the `/e`
    suffix for English responses.
  - `.lv`: the `Nserver: -` no-delegation placeholder is no longer reported as a
    literal nameserver.
  - `.dk`: Punktum's `Hostname:` nameserver lines and `Registered:` creation
    date now parse.

## [0.40.0] - 2026-07-04

### Added
- **Homebrew distribution** — Seer is now installable via a Homebrew tap:
  `brew install TheZacillac/tap/seer` (macOS/Linux, prebuilt binary, no Rust
  toolchain required). The formula is generated and pushed to
  [`TheZacillac/homebrew-tap`](https://github.com/TheZacillac/homebrew-tap)
  automatically by cargo-dist on each tagged release. ([#103])

## [0.39.0] - 2026-07-03

A feature release adding encrypted DNS transports, subdomain-change monitoring,
and broader bulk coverage, on top of internal core hardening ([#102]).

### Added
- **DoT / DoH nameservers** — every surface that accepts a custom nameserver
  (`seer dig --server`, `seer dns compare`, the REPL `@server` selector, and the
  `~/.seer/config.toml` `nameserver` setting) now understands `tls://host[:port]`
  (DNS over TLS) and `https://host/dns-query` (DNS over HTTPS), plus `host:port`
  and bracketed-IPv6 (`[2001:db8::1]:5353`) forms. Bare IPs/hostnames keep their
  existing UDP behavior byte-for-byte.
- **Subdomain baseline monitoring** — `seer subdomains <domain> --record` stores
  a CT-log enumeration snapshot under `~/.seer/subdomain_baselines.json`, and
  `--diff` compares a fresh enumeration against it, exiting 1 when NEW names have
  appeared (a classic phishing / zone-compromise signal) for cron/CI use. A
  first run with no baseline exits 0; removals are reported but not treated as
  material, since CT logs are append-mostly. Mirrors the `seer drift` model.
- **`seer watch --fail-on <warning|critical>`** — controls the severity
  threshold at which the check-all form exits non-zero (default `critical`).
- **More bulk operations** — `seer bulk` now supports `info`, `ssl`, `posture`,
  `confusables`, and `caa` in addition to the existing lookup/whois/rdap/dig/
  prop/status/avail operations.

### Changed
- Core hardening: unified the SSRF validation path, reused a single RDAP client
  across lookups, collapsed DNS resolver construction, and decoupled error
  classification from transport internals — no user-facing behavior change.
- The CLI and REPL now share a single subdomain-baseline / drift pipeline so the
  two surfaces cannot diverge.

## [0.38.0] - 2026-07-01

A feature release adding a suite of domain-intelligence capabilities and wiring
them through every interface — CLI, REPL, TUI, Python library, REST, and MCP
([#101]).

### Added
- **Domain drift** (`seer drift <domain>`) — diffs a fresh lookup against the
  last stored history snapshot (nameservers, registrar, expiry, DNSSEC,
  registrant) and exits non-zero on material change, for cron/CI monitoring.
- **Email/DNS security posture** (`seer posture <domain>`) — reports SPF, DMARC,
  MTA-STS, BIMI, and DANE (TLSA) with per-mechanism verdicts and advisories.
- **CAA policy** (`seer caa <domain>`) — surfaces the iodef incident-reporting
  contact and flags when the wildcard (`issuewild`) issuance policy is broader
  than the base (`issue`) policy.
- **Typosquat / look-alike scan** (`seer confusables <domain>`) — generates
  homoglyph and typo variants and reports which are registered, freshly
  registered first.
- **Subdomain classification** (`seer subdomains --resolve`) — resolves each
  discovered name, marks it live/dead/wildcard, and flags dangling CNAMEs that
  point at takeover-prone providers.
- **Richer lookups** — merged domain info now includes derived lifecycle fields
  (days-to-expiry, age, expiry band, plain-English status decoding) and the
  registrar abuse contact / IANA ID / URL. SSL reports include security-posture
  warnings (weak key, deprecated signature, self-signed, expiry, hostname
  mismatch); DNSSEC reports include a verification-depth tier and an opt-in
  RRSIG expiry check.
- **REST + MCP parity** — new single-domain endpoints and tools for ssl,
  availability, subdomains, dnssec, dns/compare, diff, info, caa, posture, and
  confusables, plus an optional `SEER_REQUEST_TIMEOUT` request deadline.
- **Python bindings** for `caa`, `posture`, `confusables`, and
  `subdomains_classify`.
- **Bulk over stdin** — `seer bulk <op> -` reads the domain list from stdin,
  and `--format json`/`yaml` streams a structured result array to stdout.
- **TUI** — full cursor-aware line editing in every input field (Home/End,
  Ctrl-W, mid-string edits) and an in-lens `/` find-filter for the subdomains,
  history, and propagation lenses.

### Changed
- The REPL and TUI now honor `~/.seer/config.toml` (per-protocol timeouts,
  nameserver, bulk concurrency; output format), matching the CLI subcommands.
- `seer bulk` writes its progress/summary lines to stderr so stdout is reserved
  for structured (`--format json/yaml`) output.

## [0.37.1] - 2026-06-30

A bug-fix and hardening release resolving 13 defects surfaced by a full-codebase
audit ([#98]).

### Security
- **RDAP error sanitization gap.** When a lookup fell back to WHOIS, the RDAP
  error string was returned unsanitized, so an SSRF-guard rejection could leak
  an internal/reserved IP address. It is now redacted like every other path.
- **Status redirect SSRF oracle.** A blocked redirect target echoed the
  resolved internal IP in the error message, acting as an internal-DNS oracle.
  The detail is now logged at debug and a generic message is returned.
- **SSL hostname verification.** The certificate Common Name was consulted even
  when Subject Alternative Names were present, contrary to RFC 6125, which could
  report a certificate as matching the host when it did not. The CN is now used
  only when no SANs exist.

### Fixed
- **RDAP contact redaction.** Contacts whose only populated fields were redacted
  ("REDACTED FOR PRIVACY") were still displayed; the redaction filter now works.
- **RDAP response timeout.** A configured RDAP timeout above 15s was ignored
  while reading the response body; the configured value is now honored end to
  end.
- **DNS follow change counts.** A transient resolver error mid-run was counted
  as every record being removed and then re-added, inflating the change count.
  Errored iterations no longer produce phantom changes.
- **DNSSEC unsupported digest types.** A DS record using a digest type Seer
  cannot compute (e.g. GOST) marked an otherwise-valid signed zone as
  "misconfigured"; such records are now treated as "not evaluated".
- **Domain diff creation date.** The creation date now falls back to WHOIS when
  RDAP omits it, matching the expiration date's behavior.
- **Registry URL for brand TLDs.** TLDs that share a WHOIS host (e.g. `.datsun`)
  no longer derive an unrelated registry URL; they fall back to the IANA page.
- **WHOIS organization parsing.** A bare `Organization:` field could capture the
  admin or tech contact's organization and mislabel it as the registrant's; the
  patterns are now line-anchored.
- **Subdomain enumeration.** Underscore service labels (e.g. `_acme-challenge`,
  `_dmarc`) present in Certificate Transparency logs were silently dropped and
  are now kept.
- **WHOIS connect retries.** Transient connect failures such as "network
  unreachable" / "no route to host" were not retried; they now use the
  retryable error path so the configured retry policy applies.
- **TUI Follow lens.** Failed DNS checks were rendered as healthy; they now show
  as an error row.

## [0.37.0] - 2026-06-30

### Added
- **`seer_core::MAX_FOLLOW_INTERVAL_SECS` / `MAX_FOLLOW_ITERATIONS`** are now
  public, so front-ends can clamp follow interval/count to the same range
  `FollowConfig::new` enforces.

### Fixed
- **`.edu` availability inversion.** The EDUCAUSE WHOIS parser stamped every
  response with `registrar = "EDUCAUSE"`, including "No match" (unregistered)
  bodies — which made `is_available()` short-circuit to "registered" and also
  bypassed the thin-response availability fallback. The registrar is now set
  only when a real record is present, so unregistered `.edu` domains report as
  available again.
- **RDAP multi-candidate 404 loss.** When an earlier candidate URL returned a
  definitive 404 but a later one failed differently (timeout/5xx), the
  authoritative not-found signal was discarded, misreporting an available
  domain as inconclusive. The 404 is now preserved across candidates.
- **DNS propagation: `SRV` against a bare domain** deterministically failed on
  every server and was rendered as a network-wide outage. It is now rejected up
  front with a clear input error.
- **Watchlist file I/O** ran synchronously on the async runtime in the CLI,
  REPL, and TUI; it now runs on a blocking thread, matching the history paths.
- **TUI Follow lens** clamped interval/count only on the low end, so an
  over-range value silently no-op'd the run. Both are now clamped to the valid
  range.
- **DNS resolver timeout.** The primary system-resolver lookup had no timeout;
  a black-holed host could hang a worker thread. It is now bounded, falling
  through to the (already bounded) fallback resolver.
- **`.jp` WHOIS** could capture a bracket label into a nameserver value in the
  English-format fallback; it now extracts only the hostname.
- **`.de` WHOIS** mislabeled `Status: failed` (a nameserver-delegation failure)
  as the unrelated EPP `redemptionPeriod`; it now reads
  `failed (nameserver check failed)`.
- **Markdown diff** rendered multi-item lists with mangled separators (backticks
  turned into apostrophes); each item is now sanitized individually.
- **`--format json|yaml` on bad record types.** `dig`/`prop`/`follow`/`compare`
  printed a raw error instead of the structured `{"error": ...}` payload; they
  now honor the requested format.
- **`compare` argument order.** The defaulted `record_type` positional preceded
  the required nameservers, which panicked clap in debug builds and parsed
  ambiguously. Usage is now
  `seer compare <domain> <server_a> <server_b> [record_type]`.
- **TUI terminal restore.** If terminal setup failed after entering raw mode,
  the shell was left wedged in raw mode; setup now restores terminal state on
  error.

## [0.36.0] - 2026-06-27

### Added
- **TUI Bulk lens: live streaming results.** A new `execute_streaming` path in
  `seer-core` streams each `BulkResult` to the UI the moment it completes, so the
  progress gauge and results table fill in row-by-row during a run instead of
  snapping from 0% to 100% only when the whole batch finished.
- **TUI Bulk lens: inspect individual results.** Move the selection with `j`/`k`
  (or the arrow keys) and press `↵`/`v` to open a detail panel showing the
  selected row's status, duration, error, and a pretty-printed dump of the
  returned data.
- **TUI Bulk lens: cancel a run.** Press `x` to abort an in-flight batch,
  mirroring the Follow lens's stop control.
- **TUI Bulk lens: ok/failed summary** in the status line, plus four more op
  presets — `whois`, `rdap`, `ssl`, and `prop`.
- **TUI TLD lens: full catalog browser.** The TLD lens previously cycled a
  hardcoded list of 7 TLDs with `h`/`l`. It is now a live-filterable, scrollable
  browser over the entire ~1,400-entry TLD catalog: `/` (or `f`) edits a
  substring filter that narrows the list as you type, `j`/`k`/arrows move,
  `g`/`G` jump to top/bottom, and `↵`/`l` loads the selected TLD's registry
  detail (WHOIS server, RDAP URL, registry URL, type). New
  `seer_core::all_tlds()` exposes the catalog (WHOIS server map ∪ RDAP-only
  TLDs).

## [0.35.6] - 2026-06-26

### Fixed
- **TUI: selectable list lenses now scroll.** Propagation, Subdomains, History,
  Watchlist, and DNS-records rendered plain non-scrolling tables, so a selection
  moved past the viewport edge became invisible with no way to bring it back
  (worst on Propagation's ~30 resolvers and Subdomains' often-hundreds of rows).
  They now render statefully and keep the selected row in view; the Bulk results
  table pins to the newest row as results stream in. ([#94])
- **TUI: pane-driven lenses render in raw mode.** Toggling `r` (raw output) on
  the Follow, Diff, or Bulk lens no longer drops them to the generic
  "press / to look up a domain" idle hint — they have no raw serialization, so
  they now render their normal pane in every output format. ([#94])
- **TUI: RDAP IP tab** no longer fires an RDAP-IP lookup against a domain string
  when no address has been resolved yet; it shows the idle hint instead. ([#94])

## [0.35.5] - 2026-06-24

### Changed
- **MSRV is now Rust 1.88**, pinned in `Cargo.toml` and enforced by a CI job. The
  previous "1.70" claim was untested and incorrect (the floor comes from
  `x509-parser → time → time-macros`).
- Dependency updates, several major: ratatui 0.30, rustyline 17, rand 0.10,
  colored 3, toml 1.1, crossterm 0.29, dirs 6, x509-parser 0.18, and the
  OpenTelemetry stack (opentelemetry 0.32 / tracing-opentelemetry 0.33).
- CLI API-key generation (`seer generate-key`) now draws OS entropy via
  `getrandom` directly (the correct CSPRNG primitive); `seer-cli` no longer
  depends on `rand`.

### Internal
- CI now compiles the optional `otel` feature (`cargo check --features otel`),
  which was previously never built, and Dependabot groups the OpenTelemetry
  crates and leaves the MSRV toolchain pin alone.

## [0.35.4] - 2026-06-24

### Added
- `CHANGELOG.md` — backfilled release history in Keep a Changelog format, wired
  into the release process so future releases stay documented.
- Dependabot configuration covering the cargo (workspace), github-actions, pip
  (`seer-api`), and uv (`seer-py`) ecosystems, grouping minor/patch updates per
  ecosystem to reduce PR noise.
- CI `Coverage` job (cargo-llvm-cov) that prints a coverage summary and uploads
  an HTML report artifact. Informational — it does not gate merges.

## [0.35.3] - 2026-06-24

### Fixed
- Resolved whole-codebase code-review findings (1 High, 5 Medium, ~20 Low). The
  High unified the availability-fallback ladder across the smart-lookup hot path
  and the `avail` path, so a registry refusal or rate-limit can no longer be
  misclassified as "available" or "registered". ([#63])

## [0.35.2] - 2026-06-23

### Fixed
- Resolved all 17 open adversarial-review issues (#45–#61), including a critical
  availability inversion where RDAP-failure paths could report a domain as
  *available, high confidence*. Also hardened WHOIS/RDAP date-order inference,
  control-character sanitization, YAML quoting, and MCP-over-HTTP dispatch and
  rate-limiting. ([#62])
- Subdomain enumeration now falls back from crt.sh to certspotter and paginates
  certspotter results instead of truncating to the first page. ([#43])

### Security
- Upgraded PyO3 to 0.29 and removed the RUSTSEC audit ignores. ([#44])

## [0.35.1] - 2026-06-22

### Changed
- Deferred Homebrew and PyPI publishing; releases publish to crates.io only for
  now. Dependency updates.

## [0.35.0] - 2026-06-18

### Fixed
- MCP: de-duplicated the `Invalid input:` error prefix and corrected the
  `bulk_ssl` TLS-version claim.

## [0.34.0] - 2026-06-17

### Fixed
- DNS: repaired five `dig` edge-case bugs.
- Resolved issues found in an oppositional code review.

### Documentation
- Corrected the release flow — `publish.yml` requires a manual dispatch.

## [0.33.0] - 2026-06-12

### Added
- CLI: `seer generate-key` mints a random 256-bit URL-safe API key for
  `SEER_API_KEY`.
- API: MCP exposed over Streamable HTTP at `POST /mcp` (same tool registry as the
  stdio transport).
- Packaging: prebuilt CLI binaries and shell/PowerShell installers via cargo-dist;
  Python bindings published to PyPI as `domain-seer` (import name stays `seer`);
  seer-py wheels attached to GitHub releases.

### Changed
- CI now builds seer-py and runs both the seer-py and seer-api pytest suites.
  Added deterministic mock-server tests (WHOIS `TcpListener`, RDAP `wiremock`) and
  `insta` formatter snapshots.

### Fixed
- Release: disabled LTO in the dist profile to avoid a Windows Defender false
  positive.

## [0.32.0] - 2026-06-04

### Added
- TUI: Bulk lens accepts typed/pasted domains; always-visible domain-B field on
  the Diff lens; bracketed-paste support in text fields.

### Fixed
- TUI: the Follow pane now renders (was unreachable); lookups are recorded to
  history; Enter re-runs the Diff comparison when domain B is set.

## [0.31.0] - 2026-06-04

### Added
- Full-screen `seer tui` ratatui interface. All 16 lenses are wired with live
  data and full in-pane inputs, including the streaming Follow (live monitor) and
  Bulk (concurrent + CSV export) lenses, OSC52 clipboard copy, live TLD switching,
  and a Catppuccin Frappé theme. A per-lens/per-stream generation guard drops
  stale async results. Additive — the REPL and all subcommands are unchanged.

### Fixed
- CI: granted the audit job `checks: write` so the Security Audit passes on push
  to `main`.

## [0.30.0] - 2026-06-03

### Security
- Unified the reserved-IP/SSRF blocklist on `net::is_reserved_ip` across every
  outbound leg (RDAP, WHOIS, status, DNS).
- Disabled RDAP redirect-following and connect WHOIS only to validated IPs,
  closing the resolve-then-connect (DNS-rebinding) window.
- Create history/watchlist files owner-only (mode 0600) on Unix.
- Prevented a remote panic from Unicode lowercasing during WHOIS status parsing.

### Changed
- **Breaking:** renamed the DNSSEC verdict vocabulary (signed/unsigned) and
  stopped implying cryptographic *validation* — the report attests
  digest-consistency, not authentication.
- **Breaking:** stripped transport detail from sanitized error messages.

### Fixed
- Availability: never report a domain that carries registration data as
  available; report REGISTERED for RDAP-only TLDs when RDAP is unavailable.
- Output: escape table-cell pipes and MdSafe-wrap propagation fields; honor
  `--format` on error paths.

## [0.29.2] - 2026-06-02

### Fixed
- Availability: detect unregistered domains across many more registries via an
  authoritative RDAP-404 signal, a DNS-NXDOMAIN cross-check, and additional
  registry "not found" wordings.
- RDAP: bound 429 retries and honor `Retry-After` so a sticky rate limit falls
  through to WHOIS/DNS quickly instead of hanging.
- DNS: made propagation consensus tie-breaking deterministic.

## [0.29.0] - 2026-05-28

### Changed
- **Breaking:** consolidated NS-specific propagation data into a single
  `NameserverDetails` structure.

## Earlier releases (0.1.0 – 0.28.0, 2026-01 – 2026-05)

The project's foundational period, summarized — see the
[git tags](https://github.com/TheZacillac/seer/tags) for per-version detail:

- **Core engines:** WHOIS (TCP client with referral following), RDAP (IANA
  bootstrap, multi-candidate fallback), DNS (16 record types, propagation across
  ~30 servers, DNSSEC, compare/follow), and domain status/health (HTTP, SSL, CAA,
  expiry, subdomain enumeration via CT logs).
- **Interfaces:** the `seer` CLI with an interactive REPL, PyO3 Python bindings,
  the FastAPI REST API, and the MCP server (stdio + HTTP) — all thin layers over
  `seer-core`.
- **Features:** smart lookup (concurrent RDAP + WHOIS), merged domain info, bulk
  concurrent operations, watchlist, history, diff, a user config file
  (`~/.seer/config.toml`), and human/JSON/YAML/Markdown output formatters.

Two notable breaking changes landed in this period:

- **2026-04-20 — secure-by-default API deployment.** The default bind moved
  from `0.0.0.0` to `127.0.0.1`, and the lifespan hook now hard-fails startup
  (it previously only logged a warning) in two cases: `SEER_HOST` is not
  loopback and `SEER_API_KEY` is unset, or `WEB_CONCURRENCY > 1` runs on the
  `memory://` rate-limit store (per-worker limiters would be bypassable, so
  multi-worker deployments must configure a shared store such as Redis).
  `/docs`, `/redoc` and `/openapi.json` are disabled by default; set
  `SEER_DOCS_ENABLED=true` to re-enable them.
- **2026-05-27 — typed propagation results.** `PropagationResult.consensus_values`
  and `PropagationResult.inconsistencies` on `/propagation/*` (and the
  equivalent MCP tool) changed shape:
  - `consensus_values` was `Vec<String>` (e.g. `["1.2.3.4"]`). It is now
    `Vec<ConsensusValue>`, each entry `{"type": "A", "value": "1.2.3.4"}`, so
    consumers no longer have to cross-reference `record_type`.
  - `inconsistencies` was `Vec<String>` of pre-formatted lines
    (`"Quad9 (9.9.9.9): 5.6.7.8 vs consensus: 1.2.3.4"`). It is now
    `Vec<Inconsistency>`, each entry `{"type": "A", "server_name": "Quad9",
    "server_ip": "9.9.9.9", "values": ["5.6.7.8"], "consensus": ["1.2.3.4"]}`.
    The `Display` impl reproduces the old line (now `[A]`-tagged) for logs.

  The human and markdown formatters group both fields by record type and
  omit the per-type subheader when only one type is present.

[Unreleased]: https://github.com/TheZacillac/seer/compare/v0.72.0...HEAD
[0.72.0]: https://github.com/TheZacillac/seer/compare/v0.71.0...v0.72.0
[0.71.0]: https://github.com/TheZacillac/seer/compare/v0.70.1...v0.71.0
[0.70.1]: https://github.com/TheZacillac/seer/compare/v0.70.0...v0.70.1
[0.70.0]: https://github.com/TheZacillac/seer/compare/v0.69.0...v0.70.0
[0.69.0]: https://github.com/TheZacillac/seer/compare/v0.68.0...v0.69.0
[0.68.0]: https://github.com/TheZacillac/seer/compare/v0.67.0...v0.68.0
[0.67.0]: https://github.com/TheZacillac/seer/compare/v0.66.0...v0.67.0
[0.66.0]: https://github.com/TheZacillac/seer/compare/v0.65.0...v0.66.0
[0.65.0]: https://github.com/TheZacillac/seer/compare/v0.64.0...v0.65.0
[0.64.0]: https://github.com/TheZacillac/seer/compare/v0.63.0...v0.64.0
[0.63.0]: https://github.com/TheZacillac/seer/compare/v0.62.0...v0.63.0
[0.62.0]: https://github.com/TheZacillac/seer/compare/v0.61.0...v0.62.0
[0.61.0]: https://github.com/TheZacillac/seer/compare/v0.60.0...v0.61.0
[0.60.0]: https://github.com/TheZacillac/seer/compare/v0.59.0...v0.60.0
[0.59.0]: https://github.com/TheZacillac/seer/compare/v0.58.0...v0.59.0
[0.58.0]: https://github.com/TheZacillac/seer/compare/v0.57.0...v0.58.0
[0.57.0]: https://github.com/TheZacillac/seer/compare/v0.56.0...v0.57.0
[0.56.0]: https://github.com/TheZacillac/seer/compare/v0.55.0...v0.56.0
[0.55.0]: https://github.com/TheZacillac/seer/compare/v0.54.0...v0.55.0
[0.54.0]: https://github.com/TheZacillac/seer/compare/v0.53.1...v0.54.0
[0.53.1]: https://github.com/TheZacillac/seer/compare/v0.53.0...v0.53.1
[0.53.0]: https://github.com/TheZacillac/seer/compare/v0.52.3...v0.53.0
[0.52.3]: https://github.com/TheZacillac/seer/compare/v0.52.2...v0.52.3
[0.52.2]: https://github.com/TheZacillac/seer/compare/v0.52.1...v0.52.2
[0.52.1]: https://github.com/TheZacillac/seer/compare/v0.52.0...v0.52.1
[0.52.0]: https://github.com/TheZacillac/seer/compare/v0.51.0...v0.52.0
[0.51.0]: https://github.com/TheZacillac/seer/compare/v0.50.0...v0.51.0
[0.50.0]: https://github.com/TheZacillac/seer/compare/v0.49.1...v0.50.0
[0.49.1]: https://github.com/TheZacillac/seer/compare/v0.49.0...v0.49.1
[0.49.0]: https://github.com/TheZacillac/seer/compare/v0.48.0...v0.49.0
[0.48.0]: https://github.com/TheZacillac/seer/compare/v0.47.0...v0.48.0
[0.47.0]: https://github.com/TheZacillac/seer/compare/v0.46.0...v0.47.0
[0.46.0]: https://github.com/TheZacillac/seer/compare/v0.45.0...v0.46.0
[0.45.0]: https://github.com/TheZacillac/seer/compare/v0.44.2...v0.45.0
[0.44.2]: https://github.com/TheZacillac/seer/compare/v0.44.1...v0.44.2
[0.44.1]: https://github.com/TheZacillac/seer/compare/v0.44.0...v0.44.1
[0.44.0]: https://github.com/TheZacillac/seer/compare/v0.43.1...v0.44.0
[0.43.1]: https://github.com/TheZacillac/seer/compare/v0.43.0...v0.43.1
[0.43.0]: https://github.com/TheZacillac/seer/compare/v0.42.0...v0.43.0
[0.42.0]: https://github.com/TheZacillac/seer/compare/v0.41.0...v0.42.0
[0.41.0]: https://github.com/TheZacillac/seer/compare/v0.40.1...v0.41.0
[0.40.1]: https://github.com/TheZacillac/seer/compare/v0.40.0...v0.40.1
[0.40.0]: https://github.com/TheZacillac/seer/compare/v0.39.0...v0.40.0
[0.39.0]: https://github.com/TheZacillac/seer/compare/v0.38.0...v0.39.0
[0.38.0]: https://github.com/TheZacillac/seer/compare/v0.37.1...v0.38.0
[0.37.1]: https://github.com/TheZacillac/seer/compare/v0.37.0...v0.37.1
[0.37.0]: https://github.com/TheZacillac/seer/compare/v0.36.0...v0.37.0
[0.36.0]: https://github.com/TheZacillac/seer/compare/v0.35.6...v0.36.0
[0.35.6]: https://github.com/TheZacillac/seer/compare/v0.35.5...v0.35.6
[0.35.5]: https://github.com/TheZacillac/seer/compare/v0.35.4...v0.35.5
[0.35.4]: https://github.com/TheZacillac/seer/compare/v0.35.3...v0.35.4
[0.35.3]: https://github.com/TheZacillac/seer/compare/v0.35.2...v0.35.3
[0.35.2]: https://github.com/TheZacillac/seer/compare/v0.35.1...v0.35.2
[0.35.1]: https://github.com/TheZacillac/seer/compare/v0.35.0...v0.35.1
[0.35.0]: https://github.com/TheZacillac/seer/compare/v0.34.0...v0.35.0
[0.34.0]: https://github.com/TheZacillac/seer/compare/v0.33.0...v0.34.0
[0.33.0]: https://github.com/TheZacillac/seer/compare/v0.32.0...v0.33.0
[0.32.0]: https://github.com/TheZacillac/seer/compare/v0.31.0...v0.32.0
[0.31.0]: https://github.com/TheZacillac/seer/compare/v0.30.0...v0.31.0
[0.30.0]: https://github.com/TheZacillac/seer/compare/v0.29.2...v0.30.0
[0.29.2]: https://github.com/TheZacillac/seer/compare/v0.29.0...v0.29.2
[0.29.0]: https://github.com/TheZacillac/seer/compare/v0.28.0...v0.29.0
[#43]: https://github.com/TheZacillac/seer/pull/43
[#44]: https://github.com/TheZacillac/seer/pull/44
[#62]: https://github.com/TheZacillac/seer/pull/62
[#63]: https://github.com/TheZacillac/seer/pull/63
[#94]: https://github.com/TheZacillac/seer/pull/94
[#98]: https://github.com/TheZacillac/seer/pull/98
[#101]: https://github.com/TheZacillac/seer/pull/101
[#102]: https://github.com/TheZacillac/seer/pull/102
[#103]: https://github.com/TheZacillac/seer/pull/103
[#106]: https://github.com/TheZacillac/seer/pull/106
[#107]: https://github.com/TheZacillac/seer/pull/107
[#108]: https://github.com/TheZacillac/seer/pull/108
[#111]: https://github.com/TheZacillac/seer/pull/111
[#112]: https://github.com/TheZacillac/seer/pull/112
