# AGENTS.md — Seer

Seer is a domain-name utility in Rust with Python bindings: WHOIS, RDAP, DNS
(dig, trace, propagation, DNSSEC, delegation), SSL, HTTP status/headers,
email posture, subdomain takeover, a graded security audit (`seer audit`)
and more, exposed as a CLI (commands, REPL, TUI), a Python library, a
FastAPI REST API, an MCP server and a Rust HTTP server (`seer-server`).

This file holds the rules and the non-obvious parts. **How a module works
lives in its `//!` overview** (every `mod.rs` and major file has one) — read
that before changing a module, and keep it current when you do.

---

## Layout

```
seer/
├── seer-core/   # ALL business logic (Rust library)
├── seer-cli/    # `seer` binary: clap commands, REPL, ratatui TUI
├── seer-py/     # PyO3 bindings → Python package `seer` (dist name domain-seer)
├── seer-api/    # FastAPI REST + MCP server (Python), built on seer-py
└── seer-server/ # Axum HTTP server for websites (Rust), built on seer-core
```

```
seer-cli ─────┐
seer-py ──────┼──> seer-core
seer-server ──┘
seer-api ──> seer-py ──> seer-core
```

**Keep core pure.** Normalization, validation, network I/O and parsing live
in `seer-core`. The other four parse input, call core and present results.

### seer-core/src — where things are

| Area | Files |
|------|-------|
| Registration | `lookup.rs` (RDAP and WHOIS raced, availability fallback), `block.rs` (BSA GlobalBlock notices in WHOIS and RDAP 404s), `whois/` (client, `parsers/` table, `servers.rs` TLD map), `rdap/` (client, IANA bootstrap), `availability.rs`, `domain_info.rs`, `tld/` |
| DNS | `dns/` — `resolver.rs` (`resolve()`, the record-list API everything else uses), `names.rs` (query-name preparation), `rdata.rs` (wire RData → `RecordData`), `query.rs` + `transport.rs` (`query()`, dig's raw view), `trace.rs`, `propagation/`, `compare`, `follow`, DNSSEC, `delegation.rs` |
| Probes | `ssl.rs` + `tls.rs` (inspection-only rustls) + `legacy_tls.rs` (TLS 1.0/1.1 ClientHello probe), `revocation.rs` (OCSP, then CRL), `status/` (HTTPS and plain HTTP side by side), `headers.rs`, `http.rs` (SSRF-guarded GET), `posture.rs` (SPF/DMARC/MTA-STS/TLS-RPT/BIMI/DANE), `caa.rs`, `takeover.rs`, `subdomains/` (CT logs), `confusables.rs`, `dnsbl.rs` (DNS blocklists), `routing.rs` (origin AS via Team Cymru DNS, RPKI via RIPEstat), `smtp.rs` (STARTTLS probe of the MX hosts, MTA-STS policy file, TLSA match), `dependencies.rs` (registrable nameserver and mail-host domains), `subdomains/issuance.rs` (certificates in the CT logs) |
| Intelligence | `abuse.rs` (registrar and network abuse contacts), `parked.rs` (parked / for sale / live), `stack.rs` (DNS, mail and web providers), `sweep.rs` (one label across TLDs), `portfolio.rs` (roll-up of a domain list), `evidence.rs` (hashed capture), `zone.rs` (zone file against live DNS), `mailreport.rs` (DMARC aggregate and TLS-RPT readers), `svcb.rs` (HTTPS records, HTTP/3, ECH), `diff.rs` (two domains side by side) |
| Assessment | `audit/` (finding model, scorer, `CHECKS` adapters and their `Selection`, `export.rs` for SARIF and JUnit, `estate.rs` for the domain-plus-subdomains roll-up), `grade.rs` (letter scale), `dkim.rs`, `security_txt.rs`, `https_upgrade.rs` |
| Safety | `net.rs` (SSRF guards, `ipv4_first`, `connect_any`, `client_builder`), `validation.rs` (normalization), `psl.rs` |
| Infra | `dates.rs` (UTC calendar helpers, the tolerant registry date parser), `error.rs` (`SeerError`, `ErrorCategory`), `contract.rs` (shared limits and cost classes), `config.rs`, `retry.rs`, `cache.rs`, `bulk/`, `logging/` (console + opt-in local file, `seer logs` pieces, `export.rs` JSON report), `fsutil.rs` (`~/.seer` stores), `doctor.rs`, `webhook.rs` |
| CLI-only | `output/` (formatters), `colors.rs`, `history.rs`, `watchlist.rs` (also the watch audit with its grade history in `~/.seer/audit-baselines.json`, and the certificate watch in `~/.seer/cert-baselines.json`), `drift.rs` |

### seer-cli/src

- `main.rs` — clap commands, `exit_code(&Payload)` (all check-style exit codes).
- `query.rs` — `Query` enum + `query::run()`: the **one** single-shot pipeline
  for the CLI, REPL and TUI. `payload.rs` is the serializable result enum.
- `dig_args.rs` / `dns_args.rs` — the one dig and compare/follow grammars.
- `bulk.rs`, `manage.rs` (watch/history/config/logs), `ops.rs` (shared pieces,
  `BULK_OPS`, `STORE_LOCK`), `bulk_csv.rs` (each op's CSV layout),
  `clipboard.rs` (OSC52 copy), `utils.rs`.
- `repl/` — `catalog.rs` is the command table driving completion, hints,
  help and usage errors (plus the welcome screen's `STARTERS` and `TIPS`);
  `banner.rs` lays the welcome screen out (`[repl] banner`).
- `tui/` — `app.rs` is pure state + `update()` (no I/O, no ratatui), with its
  key maps in `app/keys.rs` and `:` commands in `app/commands.rs`;
  `mod.rs` owns the event loop and I/O; `lenses/` holds the `LENSES`
  registry + renderers; `options.rs` the per-lens option specs and values
  (`App::default_req` turns them into requests); `layout.rs` the four
  sections; `panes/` the lenses' runtime state.

### seer-py and seer-api

- `seer-py/src/lib.rs` — one process-wide Tokio runtime (`OnceLock`), clients
  as `LazyLock` statics, `call_fn!`/`bulk_fn!` row macros. Every new binding
  also goes in the `#[pymodule_export]` list and in
  `python/seer/__init__.py` + `__all__`.
- `seer-api/seer_api/` — `main.py` (app wiring, middleware order, startup checks),
  `guards.py` (auth and the loopback, Host, Origin and /mcp-rate guards),
  `_run.py` (`run_seer` dispatch + deadline, the bulk-job and heavy-call caps), `_core.py` (seer-core's contract, loaded once),
  `errors.py` (exception → status), `ssrf.py`, `limiting.py` (rate-limit
  keys and store), `middleware.py` (request log, body cap), `streaming.py`
  (the SSE bulk endpoints), `_env.py` (validated env integers), `routers/`,
  `mcp/server.py` (the `_TOOLS` registry; `_UI_RESOURCES`, the MCP Apps
  views, with their HTML in `mcp/ui/` and the shared pieces in
  `mcp/ui/_common.*`), `mcp/_drain.py` (stdio: answer every request sent
  before EOF).

### seer-server/src

- `main.rs` — logging, config, startup checks; returns `ExitCode`.
- `lib.rs` — `serve` / `serve_on`, and `run`, the accept loop on hyper
  (header timeout, connection cap, bounded graceful shutdown);
  `connection.rs` has the write timeout and the per-client cap.
- `settings.rs` — `Settings::new` validates `[server]` + `SEER_API_KEY`
  (16 or more printable ASCII characters); a `StartupError` stops the server before it
  binds.
- `routes/` — `routes()` is the **one** route table (path, tier, cost
  class, deadline, handler): eleven public rows and twenty keyed ones;
  handlers are edge checks → one core call handed to `Call::respond`.
- `app.rs` — builds the router: the gate (tier, then rate limit, both
  read from the table), panic capture, `nosniff`, CORS, request log.
- `core.rs` — the `Core` trait: one method per seer-core call the routes
  make. `Clients` is the production implementation; the tests' `RecordingCore`
  records each call instead of running it.
- `call.rs` — `Call::respond`: cache lookup → permit → core call, the
  last two under the row's deadline (the audit's is the audit timeout plus
  5 s). `respond_fresh` skips the cache.
- `limit.rs` (GCRA limits per route and caller; wrong keys counted per
  client), `client_ip.rs` (the
  trusted-proxy rule), `cache.rs` (response bodies in a `TtlCache`, capped per body),
  `state.rs` (the shared core clients, `Permits` — total, anonymous half,
  heavy pool of 8 — `PerClient`, `AppState::new`).
- `metrics.rs` — request counters by route pattern and status, rendered
  as Prometheus text for `/metrics` (`[server] metrics`, API key only).
- `tier.rs` (anonymous vs keyed), `edge.rs` (edge checks, JSON-rejecting
  extractors), `error.rs` (`ApiError`: status from
  `ErrorCategory::http_status()`, `Retry-After` on 429/503).

---

## Commands

```bash
cargo build --release                      # whole workspace
cargo install --path seer-cli              # `seer` onto PATH
cd seer-py && maturin develop --release    # Python bindings
cd seer-api && pip install -e '.[dev]'     # API + test deps

./target/release/seer lookup example.com   # one-shot; bare `seer` = REPL
./target/release/seer tui example.com
seer-api                                   # REST on 127.0.0.1:8000
seer-mcp                                   # MCP over stdio
cargo run -p seer-server                   # HTTP on 127.0.0.1:8001 (needs SEER_API_KEY or [server] public = true)
```

Building needs only a Rust toolchain and a C compiler (aws-lc-sys). There is
no OpenSSL anywhere — no `libssl-dev`/`pkg-config`.

### Before committing (mirrors CI)

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo clippy -p seer-core --no-default-features --all-targets -- -D warnings
cargo clippy -p seer-server --all-targets -- -D warnings                              # alone: no `cli` feature
cargo test --workspace
RUSTDOCFLAGS="-D warnings" cargo doc -p seer-core --no-deps                          # docs changed
RUSTDOCFLAGS="-D warnings" cargo doc -p seer-core --no-deps --document-private-items
cargo deny check                                                                      # deps changed
ruff check seer-py/python seer-py/tests seer-api                                      # Python changed
cd seer-py && maturin develop && pytest                                               # bindings changed
cd seer-api && pytest                                                                 # API changed
```

CI also runs clippy with `--features otel`, the rustdoc gate with
`--no-default-features`, tests on Linux/macOS/Windows, an MSRV
`cargo check --locked` (Rust 1.95, set by rustyline 19's `cfg_select!`) and
informational coverage. Python test failures block merges like Rust ones.
CI's Rust is pinned (`toolchain: "1.101.0"` in `ci.yml`, all jobs but
MSRV): run the commands above with that toolchain, and bump it by hand.
`ci-runner-retry.yml` re-runs a CI run (twice at most) only when every
non-passing job never got a hosted runner; a real failure stays red.

---

## Testing

- Unit tests sit beside the code in `#[cfg(test)] mod tests`. **Every bug
  fix comes with a hermetic regression test.**
- Default runs are hermetic. Live-network tests are `#[ignore]` (Rust),
  `@pytest.mark.live` (seer-py) or skipped without `SEER_LIVE_TESTS`
  (seer-api): `cargo test --workspace -- --ignored`, `SEER_LIVE_TESTS=1 pytest`.
  They can fail transiently and are not in CI.
- Mock servers that do run in CI:
  - WHOIS: local `TcpListener` fixture (`whois/client.rs` tests).
  - RDAP: `wiremock` against `query_rdap_with_retry` (bypasses the global
    bootstrap cache).
  - DNS: `dns/test_support.rs` — `spawn_mock_dns_fn` scripted with
    `MockReply` (+ `_with_tcp` for truncation; `spawn_mock_dns_split` for a
    separate UDP and TCP handler, e.g. an answer too big for UDP),
    `mock_dns_resolver[_default]`.
    A `query()` below the registrable domain also sends the wildcard probe
    (`seer-probe-<hex>.<parent>`), so handlers see one extra query.
  - TLS: `tls::test_support` loopback rustls servers and legacy leaves.
- **SSRF seams.** Guards refuse loopback, so clients expose
  `#[cfg(test)]`-only seams (`allowing_private_hosts`, `with_port`,
  `with_root_hints`, `with_unroutable`, …). Thread a test flag through one of
  these — never weaken the production path to reach a fixture.
  `http`'s `allowing_private_hosts` lets through loopback IP
  literals only; every other reserved address is still refused.
- **Snapshots — regenerate after an intentional change:**
  - Formatters: `seer-core/tests/format_snapshots.rs` (`insta`, one
    `snapshot_tests!` row per snapshot). Run, inspect the `.snap.new`
    files, then `cargo insta review`.
  - Bulk CSV: `csv_golden` in `seer-cli/src/bulk_csv.rs` (byte-exact).
  - MCP `tools/list`: `cd seer-api && python -m tests.test_mcp_tool_snapshot`.
  - CLI exit codes: the table test beside `exit_code` (a scripting contract).
  - seer-server route table: `the_whole_table_is_snapshotted` in
    `seer-server/src/routes/mod.rs` (`insta`). Re-run with
    `INSTA_UPDATE=always`, then read the `.snap`.
- seer-api tests run against a `seer` stub when the extension isn't built
  (`tests/conftest.py`). pytest ≥ 9.1.1 with **no pytest-asyncio**: an async
  test without a plugin fails rather than skips.

---

## Rules

### Security (never weaken)

- **SSRF.** Every outbound host goes through `net::resolve_public_host` or
  `net::validate_http_url` (the one URL policy: http/https, no credentials,
  ports 80/443, reserved ranges refused). Reqwest clients start from
  `net::client_builder` (redirects and proxies off). Redirects are followed
  manually with validation at every hop, and vetted addresses are **pinned**
  against DNS rebinding. Nameserver addresses learned from DNS data pass
  `dns::transport::partition_reserved`; a user's nameserver spec is vetted once
  in `DnsResolver::custom_upstream_config`. `dns::transport` never resolves
  a name.
- **Remote text is hostile.** Human output goes through `sanitize_line` (or
  the `Rows` writer), Markdown through `MdSafe`/`MdCode` (or `Bullets`), TUI
  widgets sanitize too. No remote value may span rows.
- **External errors** (REST, MCP, Python exceptions) use
  `SeerError::sanitized_message()`; log the full `Display` instead.

### Behavior

- **Retry boundary.** WHOIS and RDAP retry via `retry.rs`. `dns/`,
  `status/`, `ssl.rs`/`tls.rs`, `http.rs` add no retry of their own, on
  purpose — health probes must not retry-mask flakiness. Failing over to
  the next address/server is allowed; re-sending the same query is not.
  Two deliberate exceptions. `resolve()` goes through hickory-resolver,
  which sends a lookup that ended without an answer (timeout, I/O error,
  SERVFAIL — never NXDOMAIN/NODATA) once more: two sends in all, each under
  a full DNS timeout. That is `resolver::RESOLVER_ATTEMPTS = 1` — hickory's
  `attempts` counts re-sends, not sends — and a test pins the count;
  `query()`/dig, trace, compare and propagation send each query to each
  server once. And `resolver::lookup_with_tcp_fallback` asks once
  more over TCP when a lookup ends truncated (RFC 7766 §5), because
  hickory-resolver 0.26.3–0.26.4 can abandon a truncated answer without doing so.
  It is a protocol step, not a retry — keep it to that single TCP query,
  route every hickory-resolver lookup that may draw a large answer through
  it (`resolve()`, the DNSSEC checker), and remove it when
  `hickory_still_abandons_truncated_parallel_udp_replies` starts failing
  (hickory fixed upstream).
- **Timeouts on every network operation**, bounded by one overall deadline
  where a walk could chain them (trace, delegation, `query()`). Defaults:
  WHOIS/RDAP 15s, DNS 5s, HTTP/SSL 10s, CT 30s.
- **Bounded resources.** WHOIS 1 MB, RDAP 10 MB, HTTP bodies via
  `http::read_body_capped`; bulk concurrency 10 (max 50).
- **IPv4 first** for every multi-address connect (`net::ipv4_first`) —
  hickory returns AAAA first, which timed out on hosts with an IPv6 route but
  no IPv6 transit.
- **New tunables go through `SeerConfig`** (`~/.seer/config.toml`, values
  clamped), not a new env var or hardcoded const. Secrets are the
  exception (`SEER_API_KEY`, `SEER_SPAMHAUS_DQS_KEY`,
  `SEER_CERTSPOTTER_API_KEY`): env only, never the config file.

### Normalization (always in core)

- `validation::normalize_domain` — registration-level ops (WHOIS, RDAP,
  availability, history/watchlist keys). Drops a leading `www.`.
- `validation::normalize_host` — per-host probes (ssl, status, headers,
  takeover, subdomain classification). Keeps `www.`.
- `dns::resolver::prepare_query` → `normalize_query_name` — DNS queries;
  the only path that accepts a leading `*.` wildcard label.

### One copy of every table

Extend the table; never fork a copy (hand-synced copies are how
`subdomains --classify` and the API's nameserver SSRF check drifted out of
step). The tables:

| What | Where |
|------|-------|
| Audit adapters | `audit::checks::CHECKS` |
| Audit finding ids | each adapter's `IDS` (test-enforced unique) |
| DKIM selectors | `dkim::DKIM_SELECTORS` (sorted, test-enforced) |
| Session-cookie name hints (audit) | `audit::checks::web::SESSION_COOKIE_HINTS` (sorted, test-enforced) |
| Letter-grade scale | `grade::Letter` |
| DNS blocklists | `dnsbl::BLOCKLISTS` |
| Ports flagged as risky when exposed (audit, InternetDB) | `audit::checks::exposure::RISKY_PORTS` (sorted, test-enforced) |
| Active-probe files and guessed names (audit) | `audit::checks::probes::EXPOSED_FILES`, `GUESS_LABELS` (sorted, test-enforced) |
| Weak TLS cipher suites probed | `legacy_tls::WEAK_SUITES` |
| Takeover provider fingerprints | `takeover::PROVIDERS` (also used by `subdomains/classify.rs`, and first by `stack.rs` for a web CNAME) |
| DNS, mail, web and network providers | `stack::DNS_PROVIDERS`, `MAIL_PROVIDERS`, `WEB_PROVIDERS`, `NETWORK_PROVIDERS` (sorted, test-enforced) |
| Parking nameservers, marketplaces, lander wording | `parked::PARKING_NAMESERVERS`, `MARKETPLACES`, `FOR_SALE_PHRASES`, `PARKED_PHRASES` |
| Default sweep TLDs | `sweep::DEFAULT_TLDS` |
| Formatter methods | `with_report_methods!` in `output/mod.rs` |
| Shared report / dig wording | `output/mod.rs`, `output::dig`, `output/diff_table.rs` |
| Contact rendering | `output/contact.rs` |
| Availability ladder | `availability::classify_fallback` |
| Record types / ANY fan-out | `RecordType::ALL`, `ANY_TYPES` |
| Root hints | `trace::ROOT_SERVERS` |
| WHOIS servers / parsers | `whois/servers.rs` (sorted, test-enforced), `whois/parsers/mod.rs` |
| WHOIS servers known not to answer port 43 | `servers::UNRESPONSIVE_WHOIS_TLDS` (sorted, test-enforced; adds a hint, never removes a server) |
| Nameserver-spec parser | `NameserverSpec::parse` (exposed to Python for seer-api's SSRF check) |
| Bulk ops (name, alias, core op, CSV layout) | `ops::BULK_OPS` |
| REPL commands | `repl/catalog.rs` |
| dig / compare / follow grammar | `dig_args.rs`, `dns_args.rs` |
| TUI lenses | `LENSES` |
| TUI lens options | `options.rs` consts on each `LENSES` row |
| MCP tools | `_TOOLS` in `seer-api/seer_api/mcp/server.py` |
| MCP Apps views | `_UI_RESOURCES` in `seer-api/seer_api/mcp/server.py` (bound with `_Tool.ui`) |
| seer-server routes | `routes::routes()` in `seer-server/src/routes/mod.rs` |
| Error categories / HTTP statuses | `error::ErrorCategory` (Python: `seer.error_status_table()`) |
| Input limits / rate-limit classes / fan-out concurrency ceiling / bulk domain cap / heavy slots | `seer_core::contract` (Python: `seer.contract()`, via `seer-api/seer_api/_core.py`) |
| Bulk rate limit | `seer-api/seer_api/_contract.py` |

### Code

- `seer_core::Result<T>` with a `SeerError` variant carrying context.
- **No `unwrap()` in library code** (workspace lint; allowed in tests).
  `expect("…")` only for true invariants such as regex literals.
- Process-wide state is `LazyLock` (`OnceLock` if the call site supplies
  the initializer); regexes are declared through `static_regex!`.
- **Async hygiene:** never block in async code (`spawn_blocking` for file
  I/O); seer-py shares one Tokio runtime — never build one per call.
- **Own types in public APIs:** convert hickory/reqwest/x509 types into
  seer-core structs before returning.
- Document public items with `///`. An intra-doc link must resolve in a
  non-test build — name `#[cfg(test)]` or other modules' private items in
  plain backticks instead.
- `seer-cli`'s `main` returns `ExitCode`; nothing calls `process::exit`.
- No hacks or workarounds: fix the root cause, or stop and raise it.

---

## Gotchas

- **`cli` feature.** seer-core's default `cli` feature gates the CLI-only
  modules (`output`, `colors`, `doctor`, `drift`, `fsutil`, `history`,
  `logging`, `watchlist`, `webhook`, `subdomains::baseline`). seer-py builds
  without it. An ungated module must never use a gated one — CI clippy with
  `--no-default-features` catches it. seer-server builds without it too;
  CI lints it alone (`-p seer-server`), because the workspace build
  turns `cli` on for every crate.
- **One TLS stack:** rustls on aws-lc-rs, provider named explicitly in every
  config. Don't add a dependency that pulls in ring, native-tls or OpenSSL.
- **`tls::InspectOnly` accepts any chain and skips the handshake-signature
  check deliberately** — `ssl` reports trust, it doesn't enforce it, and
  verification would refuse the v1 / RSA<2048 certs `ssl` exists to flag.
  Not a bug; see `tls.rs`.
- **`panic = "abort"` lives only in `[profile.dist]`.** `[profile.release]`
  must keep unwinding: PyO3 relies on `catch_unwind`. Because dist skips
  `Drop`, `main()` installs `utils::install_raw_mode_panic_hook()` first.
  `[profile.dist]` also turns LTO off (it tripped Windows Defender).
- **`dig` vs `resolve()`.** `DnsResolver::query()` (dig) bypasses hickory's
  resolver so NXDOMAIN/NODATA/referrals keep their header and CNAME chain;
  everything else uses `resolve()`. NXDOMAIN/NODATA are `Ok` results there,
  and a referral is `referral_zone()`, never `is_nodata()`.
- **`resolve()` caches a custom nameserver's answers** (its resolver is
  memoized for a minute). Anything that watches a server over time or
  probes its health (`follow`, `doctor`) calls `resolve_uncached`;
  propagation asks each vantage directly (`query_server`), so nothing is
  cached there.
- **Exit codes are a contract.** Check-style commands (status, avail,
  dnssec, compare, drift, takeover, blocklist, audit (and `audit --estate`), `subdomains --diff`, doctor, delegation, portfolio, `evidence --verify`, zone, report)
  exit 1 on failure; dig, headers and posture don't. All of it lives in
  `exit_code` + its table test.
- **`--format` goes before the subcommand**; `--fields` implies `-q`;
  `+short` is a usage error with `-q`/`--fields`.
- **TUI:** every lens change goes through `App::goto_lens`; focus is a
  `Section` (Domain is a live field: an unchanged value only moves focus, an
  invalid one keeps its editor open); option changes re-run through
  `fetch_current`, cycled ones after a 300 ms debounce; async results are
  dropped by a per-lens generation guard; `~/.seer` store edits hold
  `ops::STORE_LOCK`.
- **seer-api is secure by default:** binds loopback, hard-fails on a
  non-loopback `SEER_HOST` without `SEER_API_KEY` or on multiple workers with
  the `memory://` rate-limit store. Every REST route declares its own rate
  limit. `test_declared_dependencies.py` fails on any undeclared import.
- **seer-py errors** map to typed `seer.SeerError` subclasses; seer-api maps
  statuses from those classes — never by matching message text. The class
  comes from `SeerError::category()` through the `category_exceptions!`
  table in `seer-py/src/lib.rs`.
- **seer-server is not shipped by cargo-dist** (`dist = false`,
  `publish = false`): `[profile.dist]`'s `panic = "abort"` would let one
  panicking request end the process, where `[profile.release]` lets
  `CatchPanicLayer` turn it into a 500. Install with
  `cargo install --path seer-server`.
- **seer-server loads its config strictly** (`SeerConfig::load_strict`):
  an unreadable, malformed or misspelled `~/.seer/config.toml` stops it.
  The CLI keeps the tolerant `load()`.
- **seer-server's rate-limit identity** is the socket peer unless that
  peer is in `[server] trusted_proxies`; only then is `X-Forwarded-For`
  read, right to left. IPv6 callers are counted by /64, and every
  address is compared in canonical form (`::ffff:a.b.c.d` is `a.b.c.d`).
  Any address inside a trusted range can choose its own identity, so
  `trusted_proxies` lists proxies, never client networks. A handler must
  go through `Call::respond` / `respond_fresh` — returning `Json`
  directly skips the cache, the permits and the deadline.
- **seer-server handlers call core through `call.state.core`** (the `Core`
  trait), never a client directly. A new route adds a `Core` method, its
  `Clients` and `RecordingCore` implementations, and a row in the `CALLS`
  table in `routes/mod.rs` (a test fails without one).
- **seer-server does not use `axum::serve`.** It sets no header timeout
  and no connection limit, so `lib.rs` runs its own accept loop on
  hyper. Keep `header_read_timeout`, `connection::WriteTimeout` (hyper
  has no timer for a client that stops reading), the connection semaphore
  and `connection::PeerSlots` if you touch it.
- **seer-server marks keyed answers `private`.** The in-process cache
  serves both tiers (the gate runs first, so an anonymous caller never
  reaches a keyed route's entry), but a CDN in front must not store what
  only keyed callers may have. Don't add a response path that sends a
  keyed success with a bare `max-age`.
- **seer-server's fan-out routes share the default deadline.** Only the
  audit has its own. The CT read of `/subdomains` and `/takeover` ends by
  `Call::ct_deadline` (two-thirds of `request_timeout_secs` from the
  request's arrival, slot wait included) through `enumerate_by`: crt.sh
  runs to that end, and Cert Spotter is asked alongside once a third of
  it has gone (two-thirds without a key), its answer used only if crt.sh has none. `/confusables` can
  still hit the deadline when registries are slow (one lookup per
  candidate); that is a 504 with every slot returned, not a bug.
- **seer-server mirrors seer-api's paths and JSON, not its edge:**
  validation failures are 400 (FastAPI: 422), and there is no server-side
  Origin/Host refusal — the tier gate and CORS are the controls. A wrong
  key is 401 and never falls back to anonymous.
- **The SMTP probe never sends mail and never reports a blocked port as a
  verdict.** `smtp.rs` stops after `STARTTLS`; a host it could not reach is
  `unreachable`, and the audit check is then incomplete. Keep both.
- **`/metrics` sits outside the route table**, like `/health`: it makes no
  core call. It is key-only whatever `public` says, and its route label is
  the matched pattern, never the raw path.
- **MCP Apps views render remote text.** A view under `seer_api/mcp/ui/` is
  served as one self-contained HTML file (the server pastes `_common.css` and
  `_common.js`, the safe-text helpers and host connection every view shares,
  in place of each view's two markers): no outside scripts, styles, fonts or
  connections (the host's default CSP allows none), report strings set as
  `textContent` only, and nothing from a report in a `ui/message` (it
  reaches the model as the user's own words). `tests/test_mcp_apps.py`
  checks the HTML for all three. The view reads the tool's text result, so
  `UNTRUSTED_PREAMBLE` stays one line.
- **`action.yml` is the GitHub Action** (repo root, composite). Inputs
  reach its scripts as environment variables only — never interpolate
  `${{ inputs.* }}` into a `run:` block.
- Env vars are documented in one place: README → Configuration →
  Environment Variables. Add new ones there.

---

## Adding a capability end to end

1. **seer-core:** logic + `Serialize` result type, re-exported from
   `lib.rs` (`from_config` constructor if it's a client); a
   `with_report_methods!` row + human and markdown methods + `snapshot_tests!`
   rows.
2. **seer-cli:** `Query` variant + `query::run` arm + `Payload` variant, clap
   subcommand (and an `exit_code` row if check-style), REPL `parse_query` arm
   + `catalog.rs` row, a TUI lens where it fits.
3. **seer-py:** binding (a `call_fn!` row if it's one core call), the
   `#[pymodule_export]` list, `__init__.py` + `__all__`.
4. **seer-api:** router endpoint via `run_seer` + `errors.as_http` with a
   rate limit; a `_TOOLS` entry; regenerate the MCP snapshot; raise the
   `domain-seer>=` floor.
5. **Docs:** README (CLI usage, Python list), seer-api/README (endpoint and
   tool tables), CHANGELOG `[Unreleased]`.

---

## Git and releases

- Branch from `main` (`feature/…` or `claude/…`), open a PR. Conventional
  commits (`feat:`, `fix:`, `docs:`, `refactor:`, `test:`, `perf:`,
  `build:`, `ci:`, `chore:`).
- **Release** (tag-driven):
  1. Bump `[workspace.package] version`, the `seer-core` version in
     `[workspace.dependencies]`, and `seer-api/pyproject.toml`
     (seer-py reads the workspace version). Raise seer-api's `domain-seer>=`
     floor if it needs a new binding.
  2. Sync the README's `seer-core = "x.y"` snippet.
  3. Move CHANGELOG `[Unreleased]` into a version section + compare link —
     cargo-dist uses that section verbatim as the GitHub Release body.
  4. Commit, `git tag vX.Y.Z && git push --tags`.
  5. **Then run `gh workflow run publish.yml` by hand** (crates.io). It never
     fires on its own: the release is created with `GITHUB_TOKEN`, and GitHub
     suppresses the follow-on event.
- `release.yml` (cargo-dist) builds 5 targets + installers and pushes the
  Homebrew formula to `TheZacillac/homebrew-tap` (`HOMEBREW_TAP_TOKEN`, a
  fine-grained PAT — a 403 there means it expired). Never hand-edit
  `release.yml`: edit `dist-workspace.toml`, then `dist generate`.
- **PyPI publishing is disabled** (jobs removed from `publish.yml`; restore
  from git history). When re-enabled it publishes `domain-seer` via Trusted
  Publishing; the import name stays `seer`.
- Past breaking changes are recorded in CHANGELOG.md.
