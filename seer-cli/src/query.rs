//! Single-shot commands shared by the CLI subcommands and the REPL.
//!
//! Each surface parses its own syntax into a [`Query`]; [`run`] performs it
//! and hands back a [`Payload`] plus any advisory notes (and, for a `dig`
//! over several record types, the types that failed; for a `+short` trace,
//! why the walk stopped). Each surface then renders every command the same
//! way — the CLI through `--quiet`/`--format` and its check-style exit
//! codes, the REPL by printing and keeping the result for `copy`; a
//! `+short` dig prints its bare values in both — so the two cannot drift
//! apart command by command.

use std::sync::Arc;

use seer_core::colors::CatppuccinExt;
use seer_core::dns::RecordData;
use seer_core::output::OutputFormat;
use seer_core::{DnsQueryResult, RecordType, SeerConfig};

use crate::display::Spinner;
use crate::payload::Payload;

/// A parsed single-shot command.
pub enum Query {
    Lookup(String),
    Info(String),
    Whois(String),
    /// A domain, IP address, or ASN.
    Rdap(String),
    /// One query per record type, run concurrently (see
    /// [`crate::dig_args`] for the syntax both surfaces parse into this).
    Dig {
        name: String,
        /// Never empty; one type yields [`Payload::Dig`], several
        /// [`Payload::DigMany`].
        types: Vec<RecordType>,
        /// Falls back to the config file's nameserver.
        server: Option<String>,
        /// Present the result as its `+short` lines.
        short: bool,
    },
    /// `dig +trace`: the delegation walk from the root servers. It asks
    /// each zone's servers directly, so no nameserver (not even the config
    /// file's) applies.
    Trace {
        name: String,
        record_type: RecordType,
        /// Present the result as its `+short` lines.
        short: bool,
    },
    Prop {
        domain: String,
        record_type: RecordType,
    },
    Status(String),
    Reverse(String),
    Avail(String),
    Dnssec(String),
    Ssl(String),
    Tld(String),
    Compare {
        domain: String,
        record_type: RecordType,
        server_a: String,
        server_b: String,
    },
    /// `resolve` classifies the names; `diff`/`record` compare against or
    /// store the baseline (the parsers reject `resolve` with either).
    Subdomains {
        domain: String,
        resolve: bool,
        diff: bool,
        record: bool,
    },
    Diff(String, String),
    Drift {
        domain: String,
        record: bool,
    },
    Caa(String),
    Blocklist(String),
    Routing(String),
    /// A domain, host or URL.
    Abuse(String),
    Parked(String),
    Stack(String),
    /// Empty `tlds` sweeps core's default list.
    Sweep {
        label: String,
        tlds: Vec<String>,
    },
    /// A file of domains, or the watchlist when `None`.
    Portfolio(Option<std::path::PathBuf>),
    /// `verify` reads `target` as a saved bundle instead of capturing.
    Evidence {
        target: String,
        output: Option<std::path::PathBuf>,
        verify: bool,
    },
    Zone {
        file: std::path::PathBuf,
        origin: Option<String>,
        nameserver: Option<String>,
    },
    MailReports(Vec<std::path::PathBuf>),
    Service(String),
    /// `audit --estate`: the domain and its live subdomains.
    Estate {
        domain: String,
        options: seer_core::AuditOptions,
        limit: usize,
    },
    Posture(String),
    Headers(String),
    Audit {
        domain: String,
        /// The gate threshold and which checks run.
        options: seer_core::AuditOptions,
        /// A baseline file to compare against (see `seer_core::audit::baseline`).
        baseline: Option<std::path::PathBuf>,
        /// Write the fresh findings to `baseline` after reporting.
        record: bool,
        /// Also write the report as SARIF to this file.
        sarif: Option<std::path::PathBuf>,
        /// Also write the report as JUnit XML to this file.
        junit: Option<std::path::PathBuf>,
    },
    /// Non-empty `hosts` skips CT enumeration.
    Takeover {
        domain: String,
        hosts: Vec<String>,
    },
    Confusables(String),
    Doctor,
    Delegation(String),
}

impl Query {
    /// The domain names the query is about. Empty for the ones about
    /// something else (an IP address, the environment).
    fn names(&self) -> Vec<&str> {
        match self {
            Query::Lookup(name)
            | Query::Info(name)
            | Query::Whois(name)
            | Query::Rdap(name)
            | Query::Status(name)
            | Query::Avail(name)
            | Query::Dnssec(name)
            | Query::Ssl(name)
            | Query::Tld(name)
            | Query::Caa(name)
            | Query::Posture(name)
            | Query::Headers(name)
            | Query::Confusables(name)
            | Query::Delegation(name)
            | Query::Blocklist(name)
            | Query::Routing(name)
            | Query::Parked(name)
            | Query::Stack(name)
            | Query::Service(name)
            | Query::Estate { domain: name, .. }
            | Query::Dig { name, .. }
            | Query::Trace { name, .. }
            | Query::Prop { domain: name, .. }
            | Query::Compare { domain: name, .. }
            | Query::Subdomains { domain: name, .. }
            | Query::Drift { domain: name, .. }
            | Query::Audit { domain: name, .. }
            | Query::Takeover { domain: name, .. } => vec![name],
            Query::Diff(a, b) => vec![a, b],
            // These two also take a URL, and evidence a saved bundle: only
            // a bare name has a last label that is its TLD.
            Query::Abuse(target)
            | Query::Evidence {
                target,
                verify: false,
                ..
            } if !target.contains('/') => vec![target],
            // Sweep reports each TLD itself; the rest name files, an IP
            // address or the environment.
            Query::Abuse(_)
            | Query::Evidence { .. }
            | Query::Sweep { .. }
            | Query::Portfolio(_)
            | Query::Zone { .. }
            | Query::MailReports(_)
            | Query::Reverse(_)
            | Query::Doctor => Vec::new(),
        }
    }

    /// A warning for each name whose TLD does not appear to exist (see
    /// [`seer_core::unknown_tld`]): a typo otherwise surfaces as a slow
    /// failure, or as "available". Advisory — the query still runs.
    pub fn tld_warnings(&self) -> Vec<String> {
        let bare_tld = matches!(self, Query::Tld(_));
        let mut tlds: Vec<String> = self
            .names()
            .into_iter()
            .filter_map(|name| seer_core::unknown_tld(name, bare_tld))
            .collect();
        tlds.dedup();
        tlds.iter().map(|tld| unknown_tld_message(tld)).collect()
    }

    /// Prints [`tld_warnings`](Self::tld_warnings) to stderr. The CLI and
    /// the REPL call it before [`run`], so the warning is up before the
    /// lookup starts and whether or not it fails.
    pub fn warn_unknown_tld(&self) {
        for warning in self.tld_warnings() {
            eprintln!("{} {}", "Warning:".ctp_yellow(), warning);
        }
    }
}

/// Whether `reverse` can look `target` up: an IP literal, or a name already
/// in the reverse tree. A PTR query at any other name asks about the name,
/// not an address, and its empty answer reads as "this IP has no PTR".
pub fn is_reverse_target(target: &str) -> bool {
    let target = target.trim();
    let name = target.trim_end_matches('.').to_ascii_lowercase();
    target.parse::<std::net::IpAddr>().is_ok()
        || name.ends_with(".in-addr.arpa")
        || name.ends_with(".ip6.arpa")
}

/// Most addresses `reverse` looks up for one name: its owner picks how many.
const MAX_REVERSE_ADDRESSES: usize = 16;

/// The PTR records for `target`: of the address itself, or of every address
/// a domain name resolves to. A lookup that fails beside others that
/// answered is reported in [`Outcome::errors`].
async fn reverse(
    dns: &seer_core::DnsResolver,
    target: &str,
    nameserver: Option<&str>,
) -> seer_core::Result<Outcome> {
    if is_reverse_target(target) {
        let records = dns.resolve(target, RecordType::PTR, nameserver).await?;
        return Ok(Outcome::new(Payload::Reverse(records)));
    }
    let (v4, v6) = tokio::join!(
        dns.resolve(target, RecordType::A, nameserver),
        dns.resolve(target, RecordType::AAAA, nameserver)
    );
    let (found, mut errors) = merge_answers(vec![v4, v6])?;
    let mut addresses: Vec<String> = found
        .into_iter()
        .filter_map(|record| match record.data {
            RecordData::A { address } | RecordData::AAAA { address } => Some(address),
            _ => None,
        })
        .collect();
    if addresses.is_empty() {
        return Err(seer_core::SeerError::InvalidInput(format!(
            "{target} has no address to look up"
        )));
    }
    let total = addresses.len();
    addresses.truncate(MAX_REVERSE_ADDRESSES);
    let lookups = addresses
        .iter()
        .map(|address| dns.resolve(address, RecordType::PTR, nameserver));
    let results = futures::future::join_all(lookups).await;
    // Name the address each failure is about, as `dig` names the type.
    errors.extend(
        addresses
            .iter()
            .zip(&results)
            .filter_map(|(address, r)| r.as_ref().err().map(|e| format!("{address}: {e}"))),
    );
    let (records, _) = merge_answers(results)?;
    let mut outcome = Outcome::new(Payload::Reverse(records));
    outcome.errors = errors;
    if total > MAX_REVERSE_ADDRESSES {
        outcome.footnote = Some(format!(
            "looked up the first {MAX_REVERSE_ADDRESSES} of {total} addresses"
        ));
    }
    Ok(outcome)
}

/// The records of the lookups that answered and the failures of the rest.
/// The first failure is the result when there are no records at all: an
/// empty answer beside a failed one does not say the data is absent.
fn merge_answers(
    results: Vec<seer_core::Result<Vec<seer_core::DnsRecord>>>,
) -> seer_core::Result<(Vec<seer_core::DnsRecord>, Vec<String>)> {
    let (mut records, mut errors, mut first_error) = (Vec::new(), Vec::new(), None);
    for result in results {
        match result {
            Ok(found) => records.extend(found),
            Err(e) => {
                errors.push(e.to_string());
                first_error.get_or_insert(e);
            }
        }
    }
    match first_error {
        Some(e) if records.is_empty() => Err(e),
        _ => Ok((records, errors)),
    }
}

/// The unknown-TLD warning for `tld`, shared with the TUI's toast.
pub fn unknown_tld_message(tld: &str) -> String {
    format!(".{tld} does not appear to be a TLD — check the spelling")
}

/// What a [`Query`] produced: its result plus advisory notes for stderr.
pub struct Outcome {
    pub payload: Payload,
    /// Shown before the result (e.g. drift's "no previous snapshot").
    note: Option<String>,
    /// Shown after the result (`subdomains --record`'s confirmation); the
    /// TUI toasts it.
    pub(crate) footnote: Option<String>,
    /// The parts of a partial result that failed (one record type of a
    /// multi-type `dig`, or a `+short` trace's stopped walk: see
    /// [`trace_outcome`]), shown on stderr after it. Any failure fails the
    /// command: see [`Outcome::failed`].
    errors: Vec<String>,
    /// `+short`: print the payload's bare values ([`Payload::short`])
    /// instead of formatting it.
    short: bool,
}

impl Outcome {
    fn new(payload: Payload) -> Self {
        Self {
            payload,
            note: None,
            footnote: None,
            errors: Vec::new(),
            short: false,
        }
    }

    /// Whether part of the query failed, although the rest produced a
    /// result. The CLI exits 1 for it.
    pub fn failed(&self) -> bool {
        !self.errors.is_empty()
    }

    /// The `+short` lines printed in place of the formatted result, when
    /// the query asked for them.
    fn short_text(&self) -> Option<String> {
        self.payload.short().filter(|_| self.short)
    }

    /// Prints the notes to stderr around `show`, which prints the result,
    /// then the failed parts to stderr in `format`'s error form (as a failed
    /// command's error). A `+short` result prints its bare values instead,
    /// whatever the format — and nothing at all when it has none, like dig.
    pub fn present(&self, format: OutputFormat, show: impl FnOnce(&Payload)) {
        let print = |note: &Option<String>| {
            if let Some(note) = note {
                eprintln!("{} {}", "note:".ctp_yellow(), note);
            }
        };
        print(&self.note);
        match self.short_text() {
            Some(lines) if lines.is_empty() => {}
            Some(lines) => println!("{lines}"),
            None => show(&self.payload),
        }
        print(&self.footnote);
        for error in &self.errors {
            match crate::utils::machine_error(format, error) {
                Some(structured) => eprintln!("{structured}"),
                None => eprintln!(
                    "{} {}",
                    "Error:".ctp_red(),
                    crate::utils::sanitize_error(error)
                ),
            }
        }
    }
}

/// Clients built from the user config. The REPL keeps one set for the whole
/// session, so resolver caches stay warm between commands; the CLI builds
/// one per invocation. Cheap to build: no I/O happens until a query runs.
pub struct Clients {
    whois: seer_core::WhoisClient,
    rdap: seer_core::RdapClient,
    dns: seer_core::DnsResolver,
    // Propagation and DNSSEC keep their own tuned timeouts by design.
    propagation: seer_core::dns::PropagationChecker,
    dnssec: seer_core::DnssecChecker,
    status: seer_core::StatusClient,
    avail: seer_core::AvailabilityChecker,
    ssl: seer_core::SslChecker,
    routing: seer_core::RoutingChecker,
}

impl Clients {
    pub fn from_config(config: &SeerConfig) -> Self {
        Self {
            whois: seer_core::WhoisClient::from_config(config),
            rdap: seer_core::RdapClient::from_config(config),
            dns: seer_core::DnsResolver::from_config(config),
            propagation: seer_core::dns::PropagationChecker::from_config(config),
            dnssec: seer_core::DnssecChecker::from_config(config),
            status: seer_core::StatusClient::from_config(config),
            avail: seer_core::AvailabilityChecker::from_config(config),
            ssl: seer_core::SslChecker::from_config(config),
            routing: seer_core::RoutingChecker::from_config(config),
        }
    }
}

/// Runs blocking baseline-file I/O off the async executor.
async fn baseline_io<T, F>(io: F) -> seer_core::Result<T>
where
    T: Send + 'static,
    F: FnOnce() -> seer_core::Result<T> + Send + 'static,
{
    tokio::task::spawn_blocking(io).await.map_err(|e| {
        seer_core::SeerError::ConfigError(format!("audit baseline task failed: {e}"))
    })?
}

/// Writes an audit export (`--sarif`, `--junit`) off the async runtime. A
/// file that cannot be written fails the command: CI would otherwise upload
/// a stale or missing report.
async fn write_export(path: std::path::PathBuf, text: String) -> seer_core::Result<()> {
    baseline_io(move || {
        std::fs::write(&path, text).map_err(|e| {
            seer_core::SeerError::InvalidInput(format!("audit export {}: {e}", path.display()))
        })
    })
    .await
}

/// Reads a text file the user named (a domain list, a zone file, a saved
/// bundle) off the async runtime.
async fn read_text(path: std::path::PathBuf) -> seer_core::Result<String> {
    baseline_io(move || {
        let invalid =
            |e: String| seer_core::SeerError::InvalidInput(format!("{}: {e}", path.display()));
        let bytes = crate::utils::read_capped(&path, crate::utils::MAX_INPUT_FILE_SIZE)
            .map_err(|e| invalid(e.to_string()))?;
        String::from_utf8(bytes).map_err(|e| invalid(e.to_string()))
    })
    .await
}

/// Compares `report` with the baseline file at `path` and, with `record`,
/// then replaces the file with the report's findings. The file is written
/// only after the comparison succeeded: a baseline that cannot be read, or
/// that belongs to another domain, is an error that leaves it untouched.
async fn apply_baseline(
    report: seer_core::AuditReport,
    path: std::path::PathBuf,
    record: bool,
) -> seer_core::Result<seer_core::AuditReport> {
    let fresh = seer_core::AuditBaseline::of(&report);
    let previous = {
        let path = path.clone();
        baseline_io(move || {
            // The first `--record` run has no file to compare with.
            let compare = !record || path.exists();
            compare
                .then(|| seer_core::AuditBaseline::load(&path))
                .transpose()
        })
        .await?
    };
    let report = match previous {
        Some(previous) => report.with_baseline(&previous)?,
        None => report,
    };
    if record {
        baseline_io(move || fresh.save(&path)).await?;
    }
    Ok(report)
}

/// Runs `query`, showing a stderr progress spinner when `spin` is set. The
/// spinner is always cleared before this returns, so callers can print the
/// outcome straight away.
pub async fn run(
    query: Query,
    clients: &Clients,
    config: &SeerConfig,
    spin: bool,
) -> seer_core::Result<Outcome> {
    // One arm per command makes the pipeline's state machine tens of KB;
    // boxing it keeps every caller's future (REPL dispatch, TUI fetch task)
    // pointer-sized instead of nesting that inline on the stack.
    Box::pin(run_query(query, clients, config, spin)).await
}

async fn run_query(
    query: Query,
    clients: &Clients,
    config: &SeerConfig,
    spin: bool,
) -> seer_core::Result<Outcome> {
    let spinner = |message: String| Spinner::maybe(spin, &message);
    let payload = match query {
        Query::Lookup(domain) => {
            let spinner = Arc::new(spinner(format!(
                "Smart lookup for {} (trying RDAP first)",
                domain
            )));
            let progress_spinner = spinner.clone();
            let progress: seer_core::LookupProgressCallback =
                Arc::new(move |message| progress_spinner.set_message(message));
            let result = seer_core::SmartLookup::from_config(config)
                .lookup_with_progress(&domain, Some(progress))
                .await;
            // The progress callback holds a clone, so clear it explicitly.
            spinner.finish();
            let result = result?;
            let saved = crate::ops::record_lookup_history(&domain, result.clone()).await;
            return Ok(Outcome {
                footnote: history_warning(saved),
                ..Outcome::new(Payload::Overview(Box::new(result)))
            });
        }
        Query::Info(domain) => {
            let _spinner = spinner(format!("Getting comprehensive info for {}", domain));
            let result = seer_core::SmartLookup::from_config(config)
                .lookup(&domain)
                .await?;
            Payload::Info(Box::new(seer_core::DomainInfo::from_lookup_result(&result)))
        }
        Query::Whois(domain) => {
            let _spinner = spinner(format!("Looking up WHOIS for {}", domain));
            match clients.whois.lookup(&domain).await {
                Ok(response) => Payload::Whois(Box::new(response)),
                Err(seer_core::SeerError::WhoisServerNotFound(msg)) => {
                    return Err(no_whois_server_error(&domain, msg, clients).await)
                }
                Err(e) => return Err(e),
            }
        }
        Query::Rdap(query) => {
            let _spinner = spinner(format!("Looking up RDAP for {}", query));
            // auto_lookup only routes `AS<digits>` to ASN when the query has
            // no `.`, so `as1234.io` / `asana.com` stay domain lookups.
            let response = seer_core::rdap::auto_lookup(&clients.rdap, &query).await?;
            Payload::Rdap(Box::new(response))
        }
        Query::Dig {
            name,
            types,
            server,
            short,
        } => {
            let type_names: Vec<String> = types.iter().map(ToString::to_string).collect();
            let _spinner = spinner(format!(
                "Querying {} {} records",
                name,
                type_names.join(" ")
            ));
            let nameserver = server.as_deref().or(config.nameserver.as_deref());
            let results = futures::future::join_all(
                types
                    .iter()
                    .map(|&record_type| clients.dns.query(&name, record_type, nameserver)),
            )
            .await;
            let mut outcome = dig_outcome(types.into_iter().zip(results).collect())?;
            outcome.short = short;
            return Ok(outcome);
        }
        Query::Trace {
            name,
            record_type,
            short,
        } => {
            let _spinner = spinner(format!(
                "Tracing {} {} from the root servers",
                name, record_type
            ));
            let trace = seer_core::DnsTracer::from_config(config)
                .trace(&name, record_type)
                .await?;
            return Ok(trace_outcome(trace, short));
        }
        Query::Prop {
            domain,
            record_type,
        } => {
            let _spinner = spinner(format!(
                "Checking {} {} propagation across DNS servers",
                domain, record_type
            ));
            let result = clients.propagation.check(&domain, record_type).await?;
            Payload::Prop(Box::new(result))
        }
        Query::Status(domain) => {
            let _spinner = spinner(format!("Checking status for {}", domain));
            Payload::Status(Box::new(clients.status.check(&domain).await?))
        }
        Query::Reverse(ip) => {
            let _spinner = spinner(format!("Looking up PTR for {}", ip));
            // Honor the configured nameserver, like `dig`.
            let nameserver = config.nameserver.as_deref();
            return reverse(&clients.dns, &ip, nameserver).await;
        }
        Query::Avail(domain) => {
            let _spinner = spinner(format!("Checking availability of {}", domain));
            Payload::Avail(Box::new(clients.avail.check(&domain).await?))
        }
        Query::Dnssec(domain) => {
            let _spinner = spinner(format!("Checking DNSSEC for {}", domain));
            Payload::Dnssec(Box::new(clients.dnssec.check(&domain).await?))
        }
        Query::Ssl(domain) => {
            let _spinner = spinner(format!("Checking SSL for {}", domain));
            Payload::Ssl(Box::new(clients.ssl.check(&domain).await?))
        }
        Query::Tld(tld) => Payload::Tld(Box::new(
            seer_core::lookup_tld_with(&tld, &clients.rdap).await,
        )),
        Query::Compare {
            domain,
            record_type,
            server_a,
            server_b,
        } => {
            let _spinner = spinner(format!(
                "Comparing {} records from {} and {}",
                domain, server_a, server_b
            ));
            let comparison = seer_core::dns::DnsComparator::from_config(config)
                .compare(&domain, record_type, &server_a, &server_b)
                .await?;
            Payload::Compare(Box::new(comparison))
        }
        Query::Subdomains {
            domain,
            resolve,
            diff,
            record,
        } => {
            let spinner = spinner(format!("Enumerating subdomains for {}", domain));
            if diff || record {
                return subdomain_baseline(&domain, diff, record, config).await;
            }
            let result = seer_core::SubdomainEnumerator::from_config(config)
                .enumerate(&domain)
                .await?;
            if resolve {
                spinner.set_message("Resolving and classifying discovered names");
                let classification = seer_core::classify_subdomains(
                    &clients.dns,
                    &result.domain,
                    result.subdomains,
                    config.bulk.concurrency,
                )
                .await;
                Payload::SubdomainClassification(Box::new(classification))
            } else {
                Payload::Subdomains(Box::new(result))
            }
        }
        Query::Diff(domain_a, domain_b) => {
            let _spinner = spinner(format!("Comparing {} vs {}", domain_a, domain_b));
            let diff = seer_core::DomainDiffer::from_config(config)
                .diff(&domain_a, &domain_b)
                .await?;
            Payload::Diff(Box::new(diff))
        }
        Query::Drift { domain, record } => {
            let _spinner = spinner(format!("Looking up {}", domain));
            let lookup = seer_core::SmartLookup::from_config(config);
            let outcome = crate::ops::drift_check(&lookup, &domain, record).await?;
            let report = Payload::Drift(Box::new(outcome.report));
            return Ok(Outcome {
                note: (!outcome.had_previous)
                    .then(|| crate::ops::no_baseline_note(&domain, record)),
                ..Outcome::new(report)
            });
        }
        Query::Blocklist(domain) => {
            let _spinner = spinner(format!("Checking blocklists for {}", domain));
            Payload::Blocklist(Box::new(
                seer_core::dnsbl::check_blocklists(
                    &clients.dns,
                    &domain,
                    config.nameserver.as_deref(),
                )
                .await?,
            ))
        }
        Query::Routing(domain) => {
            let _spinner = spinner(format!("Looking up routing for {}", domain));
            Payload::Routing(Box::new(clients.routing.check(&domain).await?))
        }
        Query::Abuse(target) => {
            let _spinner = spinner(format!("Finding abuse contacts for {}", target));
            Payload::Abuse(Box::new(
                seer_core::AbuseLookup::from_config(config)
                    .lookup(&target)
                    .await?,
            ))
        }
        Query::Parked(domain) => {
            let _spinner = spinner(format!("Classifying {}", domain));
            Payload::Parked(Box::new(
                seer_core::ParkingChecker::from_config(config)
                    .check(&domain)
                    .await?,
            ))
        }
        Query::Stack(domain) => {
            let _spinner = spinner(format!("Identifying providers for {}", domain));
            Payload::Stack(Box::new(
                seer_core::StackChecker::from_config(config)
                    .check(&domain)
                    .await?,
            ))
        }
        Query::Sweep { label, tlds } => {
            let _spinner = spinner(format!("Sweeping {} across TLDs", label));
            let lookup = seer_core::SmartLookup::from_config(config);
            Payload::Sweep(Box::new(seer_core::sweep(&lookup, &label, &tlds).await?))
        }
        Query::Portfolio(file) => {
            let domains = match file {
                Some(path) => read_text(path).await?.lines().map(str::to_string).collect(),
                None => baseline_io(seer_core::Watchlist::load).await?.domains,
            };
            // The count core will look up: no blanks, comments or repeats.
            let count = seer_core::portfolio_domains(&domains).0.len();
            let _spinner = spinner(format!("Looking up {count} domains"));
            let lookup = seer_core::SmartLookup::from_config(config);
            Payload::Portfolio(Box::new(seer_core::portfolio(&lookup, &domains).await?))
        }
        Query::Evidence {
            target,
            output,
            verify,
        } => {
            let bundle: seer_core::EvidenceBundle = if verify {
                let text = read_text(std::path::PathBuf::from(&target)).await?;
                seer_core::EvidenceBundle::from_json(&text)?
            } else {
                let _spinner = spinner(format!("Capturing {}", target));
                seer_core::EvidenceCollector::from_config(config)
                    .collect(&target)
                    .await?
            };
            if let Some(path) = output {
                // Pretty-printed for reading; the digest is over the compact
                // form, so re-indenting the file never breaks `--verify`.
                write_export(path, serde_json::to_string_pretty(&bundle)?).await?;
            }
            Payload::Evidence(Box::new(bundle))
        }
        Query::Zone {
            file,
            origin,
            nameserver,
        } => {
            let text = read_text(file).await?;
            let _spinner = spinner("Comparing the zone file with live DNS".to_string());
            Payload::ZoneCheck(Box::new(
                seer_core::ZoneChecker::from_config(config)
                    .check(&text, origin.as_deref(), nameserver.as_deref())
                    .await?,
            ))
        }
        Query::MailReports(files) => {
            let parsed = baseline_io(move || {
                Ok(files
                    .into_iter()
                    .map(|path| {
                        let file = path
                            .file_name()
                            .map(|n| n.to_string_lossy().into_owned())
                            .unwrap_or_else(|| path.display().to_string());
                        let report =
                            crate::utils::read_capped(&path, crate::utils::MAX_INPUT_FILE_SIZE)
                                .map_err(|e| e.to_string())
                                .and_then(|bytes| {
                                    seer_core::parse_mail_report(&bytes)
                                        .map_err(|e| e.sanitized_message())
                                });
                        match report {
                            Ok(report) => seer_core::MailReportFile {
                                file,
                                report: Some(report),
                                error: None,
                            },
                            Err(error) => seer_core::MailReportFile {
                                file,
                                report: None,
                                error: Some(error),
                            },
                        }
                    })
                    .collect::<Vec<_>>())
            })
            .await?;
            Payload::MailReports(Box::new(seer_core::mailreport::summarize(parsed)))
        }
        Query::Service(domain) => {
            let _spinner = spinner(format!("Reading the HTTPS record of {}", domain));
            Payload::Service(Box::new(
                seer_core::ServiceChecker::from_config(config)
                    .check(&domain)
                    .await?,
            ))
        }
        Query::Caa(domain) => {
            let _spinner = spinner(format!("Looking up CAA policy for {}", domain));
            Payload::Caa(Box::new(
                seer_core::caa::lookup_caa(&clients.dns, &domain, config.nameserver.as_deref())
                    .await?,
            ))
        }
        Query::Posture(domain) => {
            let _spinner = spinner(format!("Inspecting email posture for {}", domain));
            let posture = seer_core::lookup_email_posture(
                &clients.dns,
                &domain,
                config.nameserver.as_deref(),
            )
            .await?;
            Payload::Posture(Box::new(posture))
        }
        Query::Headers(domain) => {
            let _spinner = spinner(format!("Auditing HTTP security headers for {}", domain));
            let report = seer_core::audit_headers(&domain, config.http_timeout()).await?;
            Payload::Headers(Box::new(report))
        }
        Query::Audit {
            domain,
            options,
            baseline,
            record,
            sarif,
            junit,
        } => {
            let _spinner = spinner(format!("Auditing security posture of {}", domain));
            let mut report = seer_core::Auditor::from_config(config)
                .audit(&domain, options)
                .await?;
            if let Some(path) = baseline {
                report = apply_baseline(report, path, record).await?;
            }
            // After the baseline, so both files agree with the gate.
            if let Some(path) = sarif {
                let mut text = format!("{:#}", report.to_sarif());
                text.push('\n');
                write_export(path, text).await?;
            }
            if let Some(path) = junit {
                write_export(path, report.to_junit()).await?;
            }
            Payload::Audit(Box::new(report))
        }
        Query::Estate {
            domain,
            options,
            limit,
        } => {
            let _spinner = spinner(format!("Auditing {} and its live subdomains", domain));
            let report = seer_core::Auditor::from_config(config)
                .audit_estate(
                    &seer_core::SubdomainEnumerator::from_config(config),
                    &domain,
                    seer_core::EstateOptions {
                        limit,
                        // Each audit already runs its checks side by side.
                        concurrency: config.bulk.concurrency.min(4),
                        audit: options,
                    },
                )
                .await?;
            Payload::Estate(Box::new(report))
        }
        Query::Takeover { domain, hosts } => {
            let spinner = spinner(format!("Scanning {} for takeover exposure", domain));
            // --host skips CT enumeration entirely, which keeps a targeted
            // re-check of known hosts fast and independent of CT logs.
            let hosts = if hosts.is_empty() {
                spinner.set_message("Enumerating subdomains via CT logs");
                seer_core::SubdomainEnumerator::from_config(config)
                    .enumerate(&domain)
                    .await?
                    .subdomains
            } else {
                hosts
            };
            spinner.set_message(&format!("Checking {} host(s) for takeover", hosts.len()));
            let report = seer_core::scan_takeover(
                &clients.dns,
                &domain,
                hosts,
                config.bulk.concurrency,
                config.http_timeout(),
            )
            .await?;
            Payload::Takeover(Box::new(report))
        }
        Query::Confusables(domain) => {
            let _spinner = spinner(format!("Scanning look-alikes for {}", domain));
            let lookup = seer_core::SmartLookup::from_config(config);
            let report =
                seer_core::find_confusables(&lookup, &domain, config.bulk.concurrency).await?;
            Payload::Confusables(Box::new(report))
        }
        Query::Doctor => {
            let _spinner = spinner("Running environment diagnostics".to_string());
            // Infallible by design: probe failures become Fail checks.
            let report = seer_core::doctor::Doctor::from_config(config).run().await;
            Payload::Doctor(Box::new(report))
        }
        Query::Delegation(domain) => {
            let _spinner = spinner(format!("Checking NS delegation for {}", domain));
            let report = seer_core::dns::DelegationChecker::from_config(config)
                .check(&domain)
                .await?;
            Payload::Delegation(Box::new(report))
        }
    };
    Ok(Outcome::new(payload))
}

/// A lookup's history is best-effort — a failed save must not fail the
/// lookup — but it is no longer silent: the failure becomes a footnote.
fn history_warning(saved: seer_core::Result<()>) -> Option<String> {
    saved
        .err()
        .map(|e| format!("lookup history not saved: {e}"))
}

/// Assembles a `dig` outcome from its per-type results, in the requested
/// order. One type is its result or its error. Several are a
/// [`Payload::DigMany`] of the types that answered, with each failed type
/// reported (and failing the command) — unless every type failed, which is
/// the first type's error, as for the core's `ANY` fan-out. An `ANY` answer
/// with sub-queries that got no reply reports and fails the same way.
pub fn dig_outcome(
    results: Vec<(RecordType, seer_core::Result<DnsQueryResult>)>,
) -> seer_core::Result<Outcome> {
    let requested = results.len();
    let mut answered = Vec::with_capacity(requested);
    let mut errors = Vec::new();
    let mut first_error = None;
    for (record_type, result) in results {
        match result {
            Ok(result) => {
                // An ANY answer missing a type is incomplete: say which, and
                // fail the command like a multi-type dig's failed type.
                errors.extend(result.failed_types.iter().map(|f| {
                    format!(
                        "{record_type}: no reply for {}: {}",
                        f.record_type,
                        seer_core::output::sanitize_line(&f.error)
                    )
                }));
                answered.push(result);
            }
            Err(e) => {
                errors.push(format!("{record_type}: {e}"));
                first_error.get_or_insert(e);
            }
        }
    }
    if answered.is_empty() {
        if let Some(e) = first_error {
            return Err(e);
        }
    }
    let payload = match answered.len() {
        1 if requested == 1 => Payload::Dig(Box::new(answered.remove(0))),
        _ => Payload::DigMany(answered),
    };
    let mut outcome = Outcome::new(payload);
    outcome.errors = errors;
    Ok(outcome)
}

/// A finished `+trace`. A walk that stopped early is still a result — the
/// formatted trace shows where it stopped, under its error — except with
/// `short`: the bare values leave the error out, so it is reported on
/// stderr instead and fails the command, the only way a `+short` script can
/// tell a failed walk from a name with no records.
pub fn trace_outcome(trace: seer_core::DnsTrace, short: bool) -> Outcome {
    let stopped = trace
        .error
        .as_deref()
        .filter(|_| short)
        .map(|error| format!("trace stopped: {}", seer_core::output::sanitize_line(error)));
    let mut outcome = Outcome::new(Payload::Trace(Box::new(trace)));
    outcome.errors.extend(stopped);
    outcome.short = short;
    outcome
}

/// `subdomains --diff/--record`: the fresh enumeration against the stored
/// baseline (see [`crate::ops::subdomain_baseline_check`]). With `diff` the
/// result is the diff; `--record` alone shows the listing and confirms the
/// write afterwards.
async fn subdomain_baseline(
    domain: &str,
    diff: bool,
    record: bool,
    config: &SeerConfig,
) -> seer_core::Result<Outcome> {
    let outcome = crate::ops::subdomain_baseline_check(domain, record, config).await?;
    let name = outcome.result.domain.clone();
    Ok(if diff {
        Outcome {
            note: outcome
                .report
                .baseline_missing
                .then(|| crate::ops::no_subdomain_baseline_note(&name, record)),
            ..Outcome::new(Payload::SubdomainBaselineDiff(Box::new(outcome.report)))
        }
    } else {
        Outcome {
            footnote: Some(format!(
                "recorded subdomain baseline for {} ({} names)",
                name, outcome.result.count
            )),
            ..Outcome::new(Payload::Subdomains(Box::new(outcome.result)))
        }
    })
}

/// Extends a `whois` "no server" error with where to look instead. Only
/// reached on that error, so the RDAP bootstrap load (cached) costs nothing
/// on a normal lookup.
async fn no_whois_server_error(
    domain: &str,
    msg: String,
    clients: &Clients,
) -> seer_core::SeerError {
    let hint = match seer_core::normalize_domain(domain) {
        Ok(name) => {
            let tld =
                seer_core::lookup_tld_with(seer_core::whois::get_tld(&name), &clients.rdap).await;
            no_whois_hint(&name, &tld)
        }
        Err(_) => None,
    };
    seer_core::SeerError::WhoisServerNotFound(match hint {
        Some(hint) => format!("{msg}; {hint}"),
        None => msg,
    })
}

/// The alternative to WHOIS for a TLD without it: its RDAP service when the
/// IANA bootstrap lists one (commands named bare, so the text reads right in
/// the CLI and the REPL), else the registry's page.
fn no_whois_hint(domain: &str, tld: &seer_core::TldInfo) -> Option<String> {
    if tld.rdap_url.is_some() {
        Some(format!(
            "it publishes RDAP instead — try `rdap {domain}` or `lookup {domain}`"
        ))
    } else {
        tld.registry_url
            .as_ref()
            .map(|url| format!("check the registry directly: {url}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::payload::fixtures;
    use seer_core::{DnsStatus, SeerError};

    fn audit_report(domain: &str) -> seer_core::AuditReport {
        seer_core::AuditReport {
            domain: domain.into(),
            host: domain.into(),
            overall: None,
            categories: vec![],
            findings: vec![],
            runs: vec![],
            top_fixes: vec![],
            complete: true,
            fail_under: None,
            passed: true,
            baseline: None,
        }
    }

    /// A fresh directory for one test's baseline file.
    fn baseline_dir(test: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("seer-audit-{test}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("create tempdir");
        dir
    }

    /// Regression: `--record` saved the fresh baseline before the domain
    /// check, so auditing the wrong domain replaced the file and then
    /// failed with an error about a baseline that no longer existed.
    #[tokio::test]
    async fn recording_over_another_domains_baseline_leaves_the_file_alone() {
        let dir = baseline_dir("mismatch");
        let path = dir.join("audit.json");
        seer_core::AuditBaseline::of(&audit_report("a.com"))
            .save(&path)
            .expect("write the a.com baseline");
        let before = std::fs::read(&path).expect("read baseline");

        let err = apply_baseline(audit_report("b.com"), path.clone(), true)
            .await
            .expect_err("a baseline for another domain is refused");
        assert!(err.to_string().contains("is for a.com, not b.com"), "{err}");
        assert_eq!(std::fs::read(&path).expect("read baseline"), before);
        std::fs::remove_dir_all(&dir).ok();
    }

    /// `--record` creates the file on its first run, compares and rewrites
    /// it afterwards; without `--record` the file is only read.
    #[tokio::test]
    async fn record_writes_the_baseline_after_comparing() {
        let dir = baseline_dir("record");
        let path = dir.join("audit.json");

        let first = apply_baseline(audit_report("a.com"), path.clone(), true)
            .await
            .expect("the first --record run has nothing to compare with");
        assert!(first.baseline.is_none());
        let saved = seer_core::AuditBaseline::load(&path).expect("baseline written");
        assert_eq!(saved.domain, "a.com");

        let second = apply_baseline(audit_report("a.com"), path.clone(), true)
            .await
            .expect("same domain");
        assert!(second.baseline.is_some(), "compared with the first run");

        let before = std::fs::read(&path).expect("read baseline");
        let compared = apply_baseline(audit_report("a.com"), path.clone(), false)
            .await
            .expect("same domain");
        assert!(compared.baseline.is_some());
        assert_eq!(std::fs::read(&path).expect("read baseline"), before);

        // Without --record a missing file is an error, not an empty baseline.
        let missing = dir.join("missing.json");
        assert!(
            apply_baseline(audit_report("a.com"), missing.clone(), false)
                .await
                .is_err()
        );
        assert!(!missing.exists());
        std::fs::remove_dir_all(&dir).ok();
    }

    fn timeout(record_type: RecordType) -> seer_core::Result<DnsQueryResult> {
        Err(SeerError::DnsError(format!(
            "{record_type} lookup failed: timed out"
        )))
    }

    fn answered(record_type: RecordType) -> seer_core::Result<DnsQueryResult> {
        Ok(fixtures::dig_status(record_type, DnsStatus::NoError))
    }

    fn tld_info(rdap_url: Option<&str>, registry_url: Option<&str>) -> seer_core::TldInfo {
        seer_core::TldInfo {
            tld: "x".to_string(),
            whois_server: None,
            rdap_url: rdap_url.map(str::to_string),
            registry_url: registry_url.map(str::to_string),
            tld_type: "generic".to_string(),
        }
    }

    /// An RDAP-only TLD (.apple) points at the commands that read RDAP.
    #[test]
    fn no_whois_hint_offers_rdap_when_published() {
        let info = tld_info(Some("https://rdap.nic.apple/"), Some("https://nic.apple"));
        let hint = no_whois_hint("nic.apple", &info).unwrap();
        assert!(hint.contains("`rdap nic.apple`"), "{hint}");
        assert!(hint.contains("`lookup nic.apple`"), "{hint}");
    }

    /// With neither WHOIS nor RDAP (.mt, .lk) the hint must not suggest
    /// RDAP — only the registry's own page.
    #[test]
    fn no_whois_hint_falls_back_to_registry_without_rdap() {
        let info = tld_info(None, Some("https://www.nic.org.mt/"));
        let hint = no_whois_hint("nic.mt", &info).unwrap();
        assert_eq!(hint, "check the registry directly: https://www.nic.org.mt/");
        assert_eq!(no_whois_hint("nic.mt", &tld_info(None, None)), None);
    }

    #[test]
    fn one_type_is_its_result_or_its_error() {
        let outcome = dig_outcome(vec![(RecordType::MX, answered(RecordType::MX))]).expect("ok");
        assert!(matches!(outcome.payload, Payload::Dig(ref r) if r.record_type == RecordType::MX));
        assert!(!outcome.failed());

        let err = dig_outcome(vec![(RecordType::MX, timeout(RecordType::MX))])
            .err()
            .expect("the query's error");
        assert!(err.to_string().contains("MX lookup failed"), "{err}");
    }

    #[test]
    fn several_types_keep_the_requested_order() {
        let types = [RecordType::TXT, RecordType::A, RecordType::MX];
        let outcome = dig_outcome(types.iter().map(|&t| (t, answered(t))).collect()).expect("ok");
        let Payload::DigMany(results) = &outcome.payload else {
            panic!("several types are a DigMany");
        };
        let got: Vec<RecordType> = results.iter().map(|r| r.record_type).collect();
        assert_eq!(got, types);
        assert!(!outcome.failed());
    }

    /// Regression: an ANY whose TXT sub-query got no reply looked complete
    /// and exited 0; the missing type is now reported and fails the command.
    #[test]
    fn an_incomplete_any_answer_is_reported() {
        let mut any = fixtures::dig_status(RecordType::ANY, DnsStatus::NoError);
        any.failed_types = vec![seer_core::FailedType {
            record_type: RecordType::TXT,
            error: "8.8.8.8: timed out".to_string(),
        }];
        let outcome = dig_outcome(vec![(RecordType::ANY, Ok(any))]).expect("ok");
        assert!(matches!(outcome.payload, Payload::Dig(_)));
        assert!(outcome.failed());
        assert_eq!(
            outcome.errors,
            ["ANY: no reply for TXT: 8.8.8.8: timed out"]
        );
    }

    /// The types that answered are still shown; each failed one is reported
    /// under its type and fails the command. The shape stays an array even
    /// when only one type is left, so a script sees what it asked for.
    #[test]
    fn a_failed_type_is_reported_beside_the_others() {
        let outcome = dig_outcome(vec![
            (RecordType::A, answered(RecordType::A)),
            (RecordType::AAAA, timeout(RecordType::AAAA)),
        ])
        .expect("A answered");
        let Payload::DigMany(results) = &outcome.payload else {
            panic!("several types are a DigMany");
        };
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].record_type, RecordType::A);
        assert!(outcome.failed());
        assert_eq!(outcome.errors.len(), 1);
        assert!(
            outcome.errors[0].starts_with("AAAA: ") && outcome.errors[0].contains("timed out"),
            "{:?}",
            outcome.errors
        );
    }

    #[test]
    fn a_reverse_target_is_an_address_or_a_reverse_name() {
        for ok in [
            "192.0.2.1",
            "2001:db8::1",
            " 192.0.2.1 ",
            "1.2.0.192.in-addr.arpa",
            "1.0.0.0.IP6.ARPA.",
        ] {
            assert!(is_reverse_target(ok), "{ok}");
        }
        for bad in ["example.com", "in-addr.arpa.example.com", "192.0.2.1.", ""] {
            assert!(!is_reverse_target(bad), "{bad}");
        }
    }

    /// Regression: `reverse example.com` sent a PTR query at the name and
    /// showed "no PTR records" as if an address had been looked up. It now
    /// looks up the domain's addresses, and one failure hides no answer.
    #[test]
    fn reverse_keeps_what_answered_and_fails_only_when_nothing_did() {
        let record = fixtures::a("example.com", "192.0.2.1");
        let (merged, errors) =
            merge_answers(vec![timeout_records(), Ok(vec![record.clone()])]).unwrap();
        assert_eq!((merged.len(), errors.len()), (1, 1));
        assert!(merge_answers(vec![timeout_records(), Ok(vec![])]).is_err());
        assert!(merge_answers(vec![Ok(vec![]), Ok(vec![])])
            .unwrap()
            .0
            .is_empty());
        assert!(merge_answers(vec![timeout_records(), timeout_records()]).is_err());
    }

    fn timeout_records() -> seer_core::Result<Vec<seer_core::DnsRecord>> {
        Err(SeerError::Timeout("PTR".into()))
    }

    /// Every type failing is the first failure, like the core's ANY rule.
    #[test]
    fn every_type_failing_is_the_first_error() {
        let err = dig_outcome(vec![
            (
                RecordType::SRV,
                Err(SeerError::InvalidInput(
                    "SRV needs _service._proto.name".into(),
                )),
            ),
            (RecordType::MX, timeout(RecordType::MX)),
        ])
        .err()
        .expect("nothing answered");
        assert!(matches!(err, SeerError::InvalidInput(_)), "{err:?}");
    }

    /// `+short` replaces the formatted result with its bare values — an
    /// empty string for a negative answer, which prints nothing.
    #[test]
    fn short_mode_prints_bare_values_in_place_of_the_result() {
        let chained = fixtures::dig(
            RecordType::A,
            vec![
                fixtures::cname("www.seer.test", "edge.cdn.test."),
                fixtures::a("edge.cdn.test", "192.0.2.7"),
            ],
        );
        let mut outcome = dig_outcome(vec![(RecordType::A, Ok(chained))]).expect("ok");
        assert_eq!(outcome.short_text(), None, "formatted unless asked");
        outcome.short = true;
        assert_eq!(
            outcome.short_text().as_deref(),
            Some("edge.cdn.test.\n192.0.2.7")
        );

        let mut outcome = dig_outcome(vec![(
            RecordType::A,
            Ok(fixtures::dig_status(RecordType::A, DnsStatus::NxDomain)),
        )])
        .expect("ok");
        outcome.short = true;
        assert_eq!(outcome.short_text().as_deref(), Some(""));

        // No other payload has a short form, so it formats as usual.
        let mut outcome = Outcome::new(Payload::Reverse(vec![]));
        outcome.short = true;
        assert_eq!(outcome.short_text(), None);
    }

    /// A stopped trace's bare values are empty, like a name with no
    /// records, so `+short` reports why the walk stopped on stderr and
    /// fails; the formatted trace carries the error itself.
    #[test]
    fn a_stopped_trace_reports_its_error_when_short() {
        let stopped = || fixtures::trace(vec![], Some("every server of com. timed out\x1b[2J"));
        let outcome = trace_outcome(stopped(), true);
        assert_eq!(outcome.short_text().as_deref(), Some(""));
        assert!(outcome.failed());
        assert_eq!(
            outcome.errors,
            vec!["trace stopped: every server of com. timed out".to_string()],
            "the error is sanitized for the terminal"
        );

        let outcome = trace_outcome(stopped(), false);
        assert_eq!(outcome.short_text(), None);
        assert!(!outcome.failed(), "the formatted trace shows the error");

        let answered = fixtures::trace(vec![fixtures::a("www.seer.test", "192.0.2.7")], None);
        let outcome = trace_outcome(answered, true);
        assert_eq!(outcome.short_text().as_deref(), Some("192.0.2.7"));
        assert!(!outcome.failed());
    }

    /// A failed history save after a lookup was swallowed without a word.
    #[test]
    fn an_unknown_tld_is_warned_about_once_per_tld() {
        let warnings = |query: Query| query.tld_warnings();
        assert_eq!(
            warnings(Query::Lookup("example.comm".into())),
            [".comm does not appear to be a TLD — check the spelling"]
        );
        assert_eq!(warnings(Query::Tld("notatld".into())).len(), 1);
        assert_eq!(
            warnings(Query::Diff("a.notatld".into(), "b.notatld".into())).len(),
            1
        );
        assert_eq!(
            warnings(Query::Diff("a.notatld".into(), "b.alsonot".into())).len(),
            2
        );
        for query in [
            Query::Stack("example.comm".into()),
            Query::Abuse("example.comm".into()),
            Query::Evidence {
                target: "example.comm".into(),
                output: None,
                verify: false,
            },
        ] {
            assert_eq!(query.tld_warnings().len(), 1);
        }
        // Real TLDs, a bare TLD queried as a DNS name, and non-domains.
        for query in [
            // A URL's last label is a file extension, a bundle's its own.
            Query::Abuse("https://example.com/login.html".into()),
            Query::Evidence {
                target: "capture.json".into(),
                output: None,
                verify: true,
            },
            Query::Sweep {
                label: "example".into(),
                tlds: vec!["comm".into()],
            },
            Query::Lookup("example.com".into()),
            Query::Tld(".com".into()),
            Query::Rdap("192.0.2.1".into()),
            Query::Rdap("AS15169".into()),
            Query::Whois("localhost".into()),
            Query::Reverse("192.0.2.1".into()),
            Query::Doctor,
        ] {
            assert!(query.tld_warnings().is_empty());
        }
    }

    #[test]
    fn a_failed_history_save_is_a_footnote_not_a_failure() {
        assert_eq!(history_warning(Ok(())), None);
        let warning =
            history_warning(Err(SeerError::ConfigError("disk full".into()))).expect("a warning");
        assert!(
            warning.starts_with("lookup history not saved") && warning.contains("disk full"),
            "{warning}"
        );
    }

    /// Only a trace is slow enough for one-shot mode's spinner; a dig,
    /// even for several types, runs its queries concurrently.
    #[test]
    fn trace_spins_in_one_shot_mode() {
        let trace = Query::Trace {
            name: "example.com".into(),
            record_type: RecordType::A,
            short: false,
        };
        assert!(crate::cli_spinner(&trace));
        let dig = Query::Dig {
            name: "example.com".into(),
            types: vec![RecordType::A, RecordType::MX],
            server: None,
            short: false,
        };
        assert!(!crate::cli_spinner(&dig));
    }
}
