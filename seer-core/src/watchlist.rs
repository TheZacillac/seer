//! Domain watchlist for monitoring expiration and health.
//!
//! Loads a list of domains from `~/.seer/watchlist.toml` and checks their
//! SSL certificates, domain expiration, and HTTP status.
//!
//! [`audit_watchlist`] adds the security audit to a report: each domain is
//! audited and compared with the findings its last audited run recorded in
//! `~/.seer/audit-baselines.json` ([`AuditBaselines`]). Only findings that
//! are new since then become issues, so a watch reports a regression once,
//! not a long-standing finding on every run. The first audited run of a
//! domain records its findings and reports none. The same store keeps each
//! domain's graded runs ([`GradePoint`]), so a watch line shows the trend
//! and a grade that fell is an issue.
//!
//! [`watch_certificates`] adds the Certificate Transparency check: the
//! unexpired certificates the logs hold for each domain, compared with the
//! ones the last run saw (`~/.seer/cert-baselines.json`,
//! [`CertBaselines`]). A certificate that appeared since is an issue.

use std::collections::{BTreeMap, BTreeSet};

use jiff::Timestamp;
use serde::{Deserialize, Serialize};

use crate::audit::{AuditBaseline, AuditReport, Auditor, Severity};
use crate::error::Result;
use crate::grade::Letter;
use crate::output::expiry_phrase;
use crate::status::StatusClient;
use crate::subdomains::{Issuance, IssuanceReport};

/// Persistent list of domains to monitor.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Watchlist {
    #[serde(default)]
    pub domains: Vec<String>,
}

/// Status result for a single watched domain.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WatchResult {
    pub domain: String,
    pub ssl_days_remaining: Option<i64>,
    pub domain_days_remaining: Option<i64>,
    pub registrar: Option<String>,
    pub http_status: Option<u16>,
    pub issues: Vec<String>,
    /// The security audit, when the watch ran one ([`audit_watchlist`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub audit: Option<WatchAudit>,
    /// The certificate-log check, when the watch ran one
    /// ([`watch_certificates`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub certificates: Option<WatchCertificates>,
}

/// One watched domain's certificates in the CT logs, compared with the last
/// run that looked.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WatchCertificates {
    /// Unexpired certificates the logs have for the domain.
    pub total: usize,
    /// False on the first run: the certificates were recorded and none is
    /// reported as new.
    pub had_baseline: bool,
    /// Certificates the last run did not see, newest first.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub new: Vec<Issuance>,
}

impl WatchCertificates {
    /// One line for reports.
    pub fn summary(&self) -> String {
        if !self.had_baseline {
            return format!("{} unexpired — first run, recorded", self.total);
        }
        format!("{} unexpired — {} new", self.total, self.new.len())
    }
}

/// The certificates certificate-log runs have seen for each watched domain
/// (`~/.seer/cert-baselines.json`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CertBaselines {
    #[serde(default)]
    pub domains: BTreeMap<String, SeenCertificates>,
}

/// One domain's certificates seen so far: [`Issuance::key`] to when the
/// certificate expires. An entry outlives a run that did not list it (a log
/// search can answer with less than it has) until that time, so the set
/// stays as small as the unexpired certificates.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(from = "SeenFile")]
pub struct SeenCertificates(pub BTreeMap<String, Option<Timestamp>>);

/// The shapes the file has had: versions before the expiry was kept wrote
/// the keys alone.
#[derive(Deserialize)]
#[serde(untagged)]
enum SeenFile {
    Dated(BTreeMap<String, Option<Timestamp>>),
    Keys(BTreeSet<String>),
}

impl From<SeenFile> for SeenCertificates {
    fn from(file: SeenFile) -> Self {
        Self(match file {
            SeenFile::Dated(seen) => seen,
            SeenFile::Keys(keys) => keys.into_iter().map(|key| (key, None)).collect(),
        })
    }
}

/// How long a certificate with no known expiry is remembered: the longest
/// a publicly trusted one may be valid (CA/Browser Forum, 398 days).
const ASSUMED_VALIDITY: jiff::SignedDuration = jiff::SignedDuration::from_hours(398 * 24);

impl SeenCertificates {
    /// Adds `certificates` and drops the entries expired at `now`.
    fn update(&mut self, certificates: &[Issuance], now: Timestamp) {
        for cert in certificates {
            self.0.insert(cert.key(), cert.not_after);
        }
        for expires in self.0.values_mut() {
            if expires.is_none() {
                *expires = now.checked_add(ASSUMED_VALIDITY).ok();
            }
        }
        self.0.retain(|_, expires| expires.is_none_or(|t| t >= now));
    }
}

crate::fsutil::persisted_store!(
    CertBaselines,
    "cert-baselines.json",
    json,
    "certificate baselines"
);

/// One watched domain's audit, compared with its last audited run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WatchAudit {
    /// Overall grade; `None` when nothing could be graded.
    pub grade: Option<Letter>,
    /// False when a check could not finish.
    pub complete: bool,
    /// False on the first audited run: its findings were recorded and none
    /// is reported as new.
    pub had_baseline: bool,
    /// Findings above Info that the last audited run did not have.
    pub new: Vec<WatchFinding>,
    /// Findings the last audited run had and this one does not.
    pub resolved: usize,
    /// The grades of the most recent graded runs, oldest first, this one
    /// last (at most [`TREND_SHOWN`]).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub trend: Vec<Letter>,
}

/// One graded audit of a watched domain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GradePoint {
    pub at: Timestamp,
    pub grade: Letter,
    pub score: u32,
    /// False when a check could not finish: the grade may be flattering.
    #[serde(default = "yes")]
    pub complete: bool,
}

fn yes() -> bool {
    true
}

/// Graded runs kept per domain in the baselines store.
pub const GRADE_HISTORY_LIMIT: usize = 60;
/// Grades shown in a watch line's trend.
pub const TREND_SHOWN: usize = 5;

impl WatchAudit {
    /// One line for reports: the grade and what changed since the last
    /// audited run.
    pub fn summary(&self) -> String {
        let grade = self
            .grade
            .map_or_else(|| "not graded".to_string(), |g| format!("grade {g}"));
        let partial = if self.complete { "" } else { ", incomplete" };
        if !self.had_baseline {
            return format!("{grade}{partial} — first audited run, findings recorded");
        }
        // A trend of one says nothing the grade does not.
        let trend = if self.trend.len() > 1 {
            let letters: Vec<String> = self.trend.iter().map(|l| l.to_string()).collect();
            format!(" (trend {})", letters.join(" → "))
        } else {
            String::new()
        };
        format!(
            "{grade}{partial} — {} new, {} resolved{trend}",
            self.new.len(),
            self.resolved
        )
    }
}

/// A finding that is new since the last audited run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WatchFinding {
    pub id: String,
    pub severity: Severity,
    pub host: String,
    /// Seer's own wording.
    pub title: String,
}

/// The findings each watched domain's last audited run had, keyed by the
/// watchlist entry (`~/.seer/audit-baselines.json`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AuditBaselines {
    #[serde(default)]
    pub domains: BTreeMap<String, AuditBaseline>,
    /// Each domain's graded runs, oldest first, at most
    /// [`GRADE_HISTORY_LIMIT`].
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub grades: BTreeMap<String, Vec<GradePoint>>,
}

crate::fsutil::persisted_store!(
    AuditBaselines,
    "audit-baselines.json",
    json,
    "audit baselines"
);

/// Aggregated report from checking all watched domains.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WatchReport {
    pub checked_at: Timestamp,
    pub results: Vec<WatchResult>,
    pub total: usize,
    /// Results with issues that are not critical.
    pub warnings: usize,
    /// Critical results (expiry under 30 days, invalid certificate, failed
    /// check); never also counted in `warnings`.
    pub critical: usize,
}

crate::fsutil::persisted_store!(Watchlist, "watchlist.toml", toml, "watchlist");

impl Watchlist {
    /// Adds a domain to the watchlist. Returns `Ok(true)` if the domain was newly added.
    ///
    /// Entries are keyed by [`normalize_host`](crate::validation::normalize_host),
    /// which keeps `www.`: a watch runs per-host probes (TLS certificate, HTTP)
    /// and `www` routinely serves a different site and certificate than the
    /// apex. Entries saved by older versions (always without `www.`) load and
    /// match unchanged.
    pub fn add(&mut self, domain: &str) -> Result<bool> {
        let domain = crate::validation::normalize_host(domain)?;
        if self.domains.contains(&domain) {
            return Ok(false);
        }
        self.domains.push(domain);
        self.domains.sort();
        Ok(true)
    }

    /// The entry `domain` is stored (or looked for) as: its
    /// [`normalize_host`](crate::validation::normalize_host) form, or, for a
    /// name that does not normalize (an entry an older version saved), its
    /// lowercase, so [`remove`](Self::remove) can still drop it.
    pub fn key(domain: &str) -> String {
        crate::validation::normalize_host(domain).unwrap_or_else(|_| domain.to_lowercase())
    }

    /// Removes a domain from the watchlist. Returns `true` if the domain was present.
    pub fn remove(&mut self, domain: &str) -> bool {
        let domain = Self::key(domain);
        let len_before = self.domains.len();
        self.domains.retain(|d| d != &domain);
        self.domains.len() < len_before
    }
}

/// SSL or domain-registration expiry within this many days is *critical*:
/// the shared expiring-soon edge.
const EXPIRY_CRITICAL_DAYS: i64 = crate::contract::EXPIRING_SOON_DAYS;
/// Domain-registration expiry within this many days surfaces an informational
/// (warning-band) issue even before it becomes critical. SSL uses only the
/// critical band. Defined as named constants so the issue-push thresholds and
/// the critical tally are a single source of truth (issue #57).
const DOMAIN_EXPIRY_WARN_DAYS: i64 = 90;
/// Exact issue strings this module emits, so the critical predicate can match
/// them structurally rather than scanning free text for "invalid"/"failed".
const SSL_INVALID_ISSUE: &str = "SSL certificate invalid";
const CHECK_FAILED_PREFIX: &str = "Check failed:";

/// Returns true if a checked result is *critical* (vs merely a warning): an SSL
/// or registration expiry within [`EXPIRY_CRITICAL_DAYS`], an invalid SSL
/// certificate, or a failed check. Uses the numeric day fields and the exact
/// issue markers this module emits — not a locale/text-fragile substring scan
/// for "invalid"/"failed" (issue #57).
fn result_is_critical(r: &WatchResult) -> bool {
    let bad_ssl = r
        .ssl_days_remaining
        .is_some_and(|d| d < EXPIRY_CRITICAL_DAYS);
    let bad_domain = r
        .domain_days_remaining
        .is_some_and(|d| d < EXPIRY_CRITICAL_DAYS);
    // Match the exact markers this module emits, not arbitrary free text, so a
    // benign issue line that happens to contain "failed"/"invalid" can't be
    // miscounted as critical.
    let bad_issue = r
        .issues
        .iter()
        .any(|i| i == SSL_INVALID_ISSUE || i.starts_with(CHECK_FAILED_PREFIX));
    // A new High or Critical audit finding is a regression worth paging on;
    // lower ones are warnings.
    let bad_audit = r
        .audit
        .as_ref()
        .is_some_and(|a| a.new.iter().any(|f| f.severity >= Severity::High));
    bad_ssl || bad_domain || bad_issue || bad_audit
}

/// Turns one domain's status check into a [`WatchResult`]. Pure, so every
/// issue rule is unit-testable without the network.
///
/// `StatusClient::check` only returns `Err` for an invalid domain: a site that
/// is down or no longer resolves comes back `Ok` with its failures recorded in
/// `StatusResponse::errors`. Those must surface here, or a dead domain reads
/// as healthy and `watch --fail-on` exits 0.
fn assess(domain: String, outcome: Result<crate::status::StatusResponse>) -> WatchResult {
    let mut watch_result = WatchResult {
        domain,
        ssl_days_remaining: None,
        domain_days_remaining: None,
        registrar: None,
        http_status: None,
        issues: vec![],
        audit: None,
        certificates: None,
    };

    let status = match outcome {
        Ok(status) => status,
        Err(e) => {
            watch_result
                .issues
                .push(format!("{} {}", CHECK_FAILED_PREFIX, e));
            return watch_result;
        }
    };

    watch_result.http_status = status.http_status;

    // A domain that no longer resolves (lapsed delegation, hijack, deleted
    // records) is the most severe thing a watch can see.
    if status.dns_resolution.as_ref().is_some_and(|d| !d.resolves) {
        watch_result.issues.push(format!(
            "{} dns: domain does not resolve",
            CHECK_FAILED_PREFIX
        ));
    }
    for err in &status.errors {
        match err.check.as_str() {
            "dns" => watch_result
                .issues
                .push(format!("{} dns: {}", CHECK_FAILED_PREFIX, err.message)),
            // Unreachable web/TLS endpoints are reported, but as warnings:
            // a watched domain may legitimately serve no website (mail-only).
            "http" => watch_result
                .issues
                .push(format!("HTTP check failed: {}", err.message)),
            "ssl" => watch_result
                .issues
                .push(format!("SSL check failed: {}", err.message)),
            // The expiry this watch exists to catch is unknown: a warning,
            // since a registry outage says nothing about the domain.
            "registration" => watch_result
                .issues
                .push(format!("Registration check failed: {}", err.message)),
            _ => {}
        }
    }

    if let Some(ref cert) = status.certificate {
        watch_result.ssl_days_remaining = Some(cert.days_until_expiry);
        if cert.days_until_expiry < EXPIRY_CRITICAL_DAYS {
            watch_result
                .issues
                .push(format!("SSL {}", expiry_phrase(cert.days_until_expiry)));
        }
        if !cert.is_valid {
            watch_result.issues.push(SSL_INVALID_ISSUE.to_string());
        }
    }

    if let Some(ref exp) = status.domain_expiration {
        watch_result.domain_days_remaining = Some(exp.days_until_expiry);
        watch_result.registrar = exp.registrar.clone();
        if exp.days_until_expiry < DOMAIN_EXPIRY_WARN_DAYS {
            watch_result
                .issues
                .push(format!("Domain {}", expiry_phrase(exp.days_until_expiry)));
        }
    }

    if let Some(status_code) = status.http_status {
        if !(200..300).contains(&status_code) {
            watch_result
                .issues
                .push(format!("HTTP status {}", status_code));
        }
    }

    watch_result
}

/// Counts `(warnings, critical)` results in exclusive bands: a critical
/// result (see [`result_is_critical`] and the `EXPIRY_*` constants) is not
/// also a warning, so `total` ≥ `warnings + critical` and the tally lines up
/// with the issue lines — a registration expiry in the 30..90-day band is a
/// warning, under 30 days critical.
fn tally(results: &[WatchResult]) -> (usize, usize) {
    let critical = results.iter().filter(|r| result_is_critical(r)).count();
    let warnings = results
        .iter()
        .filter(|r| !r.issues.is_empty() && !result_is_critical(r))
        .count();
    (warnings, critical)
}

/// Checks all given domains concurrently and produces a [`WatchReport`],
/// honoring the config file's per-protocol timeouts (via
/// [`StatusClient::from_config`]) and `bulk.concurrency`.
pub async fn check_watchlist_with_config(
    domains: &[String],
    config: &crate::config::SeerConfig,
) -> WatchReport {
    check_watchlist_with(
        domains,
        StatusClient::from_config(config),
        config.bulk.concurrency,
    )
    .await
}

/// [`check_watchlist_with_config`] for a list that was just edited: a
/// domain with a result in `known` keeps it, and only the others are
/// checked. Results for domains no longer listed are dropped.
pub async fn recheck_watchlist_with_config(
    domains: &[String],
    known: Vec<WatchResult>,
    config: &crate::config::SeerConfig,
) -> WatchReport {
    recheck_watchlist_with(
        domains,
        known,
        StatusClient::from_config(config),
        config.bulk.concurrency,
    )
    .await
}

/// Checks all given domains with `client`, at most `concurrency` at a time.
pub async fn check_watchlist_with(
    domains: &[String],
    client: StatusClient,
    concurrency: usize,
) -> WatchReport {
    recheck_watchlist_with(domains, Vec::new(), client, concurrency).await
}

async fn recheck_watchlist_with(
    domains: &[String],
    mut known: Vec<WatchResult>,
    client: StatusClient,
    concurrency: usize,
) -> WatchReport {
    use futures::stream::{self, StreamExt};

    // Each per-domain future owns its `client` (via `Arc`) and `domain`
    // (owned `String`) so the `buffer_unordered` futures are `Send + 'static`
    // and the whole `check_watchlist_with` future can be used from `tokio::spawn`
    // (e.g. the TUI). Borrowing `&client`/`&String` here makes the closure fail
    // the higher-ranked `FnOnce` bound `tokio::spawn` requires.
    let client = std::sync::Arc::new(client);

    known.retain(|r| domains.contains(&r.domain));
    let unchecked: Vec<String> = domains
        .iter()
        .filter(|d| !known.iter().any(|r| r.domain == **d))
        .cloned()
        .collect();
    let checked: Vec<WatchResult> = stream::iter(unchecked)
        .map(|domain| {
            let client = client.clone();
            async move {
                let outcome = client.check(&domain).await;
                assess(domain, outcome)
            }
        })
        .buffer_unordered(concurrency.max(1))
        .collect()
        .await;

    let mut results = known;
    results.extend(checked);
    let total = results.len();
    let (warnings, critical) = tally(&results);

    WatchReport {
        checked_at: Timestamp::now(),
        results,
        total,
        warnings,
        critical,
    }
}

/// Audits every domain in `report`, at most `concurrency` at a time, and
/// folds what is new since each domain's entry in `baselines` into its
/// result (see [`WatchAudit`]); `baselines` is updated to this run and the
/// report's tallies are re-counted. The caller loads and saves `baselines`
/// and chooses `options` (the CLI lets active probes run).
///
/// A new finding above Info is an issue; a new High or Critical one makes
/// the result critical. An audit that could not run is an issue too, never
/// a silent pass.
pub async fn audit_watchlist(
    report: &mut WatchReport,
    auditor: &Auditor,
    baselines: &mut AuditBaselines,
    options: crate::audit::AuditOptions,
    concurrency: usize,
) {
    use futures::stream::{self, StreamExt};

    let options = &options;
    let domains: Vec<String> = report.results.iter().map(|r| r.domain.clone()).collect();
    let audits: Vec<(usize, Result<AuditReport>)> = stream::iter(domains.into_iter().enumerate())
        .map(
            |(index, domain)| async move { (index, auditor.audit(&domain, options.clone()).await) },
        )
        .buffer_unordered(concurrency.max(1))
        .collect()
        .await;
    for (index, outcome) in audits {
        if let Some(result) = report.results.get_mut(index) {
            apply_audit(result, outcome, baselines);
        }
    }
    (report.warnings, report.critical) = tally(&report.results);
}

/// Folds one domain's audit into its watch result and updates its
/// baseline. Pure apart from the clock in the recorded baseline.
fn apply_audit(
    result: &mut WatchResult,
    outcome: Result<AuditReport>,
    baselines: &mut AuditBaselines,
) {
    let report = match outcome {
        Ok(report) => report,
        Err(e) => {
            result
                .issues
                .push(format!("Audit failed: {}", e.sanitized_message()));
            return;
        }
    };
    let mut fresh = AuditBaseline::of(&report);
    // A baseline for another name (the entry was re-pointed) is not a
    // baseline for this one: start again.
    let previous = baselines
        .domains
        .get(&result.domain)
        .filter(|b| b.domain == report.domain)
        .cloned();
    let grade = report.overall.as_ref().map(|o| o.letter);
    let complete = report.complete;
    let mut audit = WatchAudit {
        grade,
        complete,
        had_baseline: previous.is_some(),
        new: Vec::new(),
        resolved: 0,
        trend: Vec::new(),
    };
    let mut fell: Option<(Letter, Letter)> = None;
    // A re-pointed entry starts its history again, like its baseline.
    if previous.is_none() {
        baselines.grades.remove(&result.domain);
    }
    if let Some(overall) = &report.overall {
        let history = baselines.grades.entry(result.domain.clone()).or_default();
        // A partial run's grade leaves findings out, so a fall is measured
        // from the last finished one.
        let before = history.iter().rev().find(|p| p.complete).map(|p| p.grade);
        history.push(GradePoint {
            at: Timestamp::now(),
            grade: overall.letter,
            score: overall.score,
            complete,
        });
        let excess = history.len().saturating_sub(GRADE_HISTORY_LIMIT);
        history.drain(..excess);
        audit.trend = history
            .iter()
            .rev()
            .take(TREND_SHOWN)
            .rev()
            .map(|p| p.grade)
            .collect();
        // Only a finished audit can say the grade really fell.
        fell = before
            .filter(|b| complete && overall.letter < *b)
            .map(|b| (b, overall.letter));
    }
    if let Some(previous) = previous {
        // A check that did not finish cannot re-report its findings: keep
        // the ones the baseline had, so they are not "new" again next run.
        // An entry without subjects (recorded by an older seer) accepts any
        // port or CVE, so it gives way to the fresh one that names them.
        // An accepted broken chain accepts every DNSSEC finding, so it goes
        // once that check ran again.
        if !complete {
            let dnssec_ran = report.runs.iter().any(|run| {
                run.check == "dns.dnssec" && run.status == crate::audit::CheckStatus::Ran
            });
            let kept: Vec<_> = previous
                .findings
                .iter()
                .filter(|old| !(dnssec_ran && old.id.starts_with("dns.dnssec.")))
                .filter(|old| {
                    !old.subjects.is_empty()
                        || !fresh
                            .findings
                            .iter()
                            .any(|f| f.id == old.id && f.host == old.host && !f.subjects.is_empty())
                })
                .cloned()
                .collect();
            fresh.findings.extend(kept);
        }
        if let Ok(compared) = report.with_baseline(&previous) {
            if let Some(diff) = &compared.baseline {
                audit.resolved = if complete { diff.resolved.len() } else { 0 };
                audit.new = compared
                    .findings
                    .iter()
                    .filter(|f| f.severity > Severity::Info && diff.is_new(f))
                    .map(|f| WatchFinding {
                        id: f.id.to_string(),
                        severity: f.severity,
                        host: f.host.clone(),
                        title: f.title.clone(),
                    })
                    .collect();
            }
        }
    }
    // New findings already say why a grade fell; a fall with none (a
    // category that stopped grading) would otherwise pass unremarked.
    if let Some((before, now)) = fell.filter(|_| audit.new.is_empty()) {
        result
            .issues
            .push(format!("Audit grade fell from {before} to {now}"));
    }
    for f in &audit.new {
        result.issues.push(format!(
            "New audit finding ({}): {} [{}]",
            f.severity.as_str(),
            f.title,
            f.id
        ));
    }
    baselines.domains.insert(result.domain.clone(), fresh);
    result.audit = Some(audit);
}

/// Reads every watched domain's certificates from the CT logs, at most
/// `concurrency` at a time, and folds the ones `baselines` has not seen
/// into its result (see [`WatchCertificates`]); `baselines` is updated to
/// this run and the report's tallies are re-counted. The caller loads and
/// saves `baselines`.
///
/// A certificate that is new since the last run is an issue. So is a log
/// that could not be read: the watch then knows nothing, which is not the
/// same as nothing new.
pub async fn watch_certificates(
    report: &mut WatchReport,
    enumerator: &crate::subdomains::SubdomainEnumerator,
    baselines: &mut CertBaselines,
    concurrency: usize,
) {
    use futures::stream::{self, StreamExt};

    let domains: Vec<String> = report.results.iter().map(|r| r.domain.clone()).collect();
    let fetched: Vec<(usize, Result<IssuanceReport>)> =
        stream::iter(domains.into_iter().enumerate())
            .map(|(index, domain)| async move { (index, enumerator.issuances(&domain).await) })
            .buffer_unordered(concurrency.max(1))
            .collect()
            .await;
    for (index, outcome) in fetched {
        if let Some(result) = report.results.get_mut(index) {
            apply_certificates(result, outcome, baselines);
        }
    }
    (report.warnings, report.critical) = tally(&report.results);
}

/// Folds one domain's logged certificates into its watch result and
/// updates its baseline. Pure.
fn apply_certificates(
    result: &mut WatchResult,
    outcome: Result<IssuanceReport>,
    baselines: &mut CertBaselines,
) {
    let report = match outcome {
        Ok(report) => report,
        Err(e) => {
            // The baseline stays as it was, so nothing issued meanwhile is
            // missed by the next run that can read the log.
            result.issues.push(format!(
                "Certificate log unavailable: {}",
                e.sanitized_message()
            ));
            return;
        }
    };
    let previous = baselines.domains.get(&result.domain);
    let new: Vec<Issuance> = match previous {
        Some(seen) => report
            .certificates
            .iter()
            .filter(|c| !seen.0.contains_key(&c.key()))
            .cloned()
            .collect(),
        None => Vec::new(),
    };
    for cert in &new {
        let date = cert
            .not_before
            .map(crate::dates::ymd)
            .unwrap_or_else(|| "unknown date".to_string());
        result.issues.push(format!(
            "New certificate issued {date} by {} for {}",
            cert.issuer,
            cert.names.join(", ")
        ));
    }
    let had_baseline = previous.is_some();
    baselines
        .domains
        .entry(result.domain.clone())
        .or_default()
        .update(&report.certificates, Timestamp::now());
    result.certificates = Some(WatchCertificates {
        total: report.certificates.len(),
        had_baseline,
        new,
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    /// `watch add` echoed the name as typed; it now shows this key, which
    /// is what `add` stores and `remove` looks for.
    #[test]
    fn the_key_is_the_stored_spelling() {
        let mut wl = Watchlist::default();
        assert!(wl.add("WWW.Example.COM.").expect("valid"));
        assert_eq!(wl.domains, [Watchlist::key("WWW.Example.COM.")]);
        assert_eq!(Watchlist::key("WWW.Example.COM."), "www.example.com");
        assert_eq!(Watchlist::key("Not A Domain"), "not a domain");
    }

    fn status_with(
        dns: Option<crate::status::DnsResolution>,
        errors: &[(&str, &str)],
    ) -> crate::status::StatusResponse {
        let mut status = crate::status::StatusResponse::new("example.com".to_string());
        status.dns_resolution = dns;
        status.errors = errors
            .iter()
            .map(|(check, message)| crate::status::StatusError {
                check: check.to_string(),
                message: message.to_string(),
            })
            .collect();
        status
    }

    fn resolution(resolves: bool) -> crate::status::DnsResolution {
        crate::status::DnsResolution {
            a_records: vec![],
            aaaa_records: vec![],
            cname_target: None,
            nameservers: vec![],
            resolves,
        }
    }

    #[test]
    fn a_domain_that_stopped_resolving_is_critical() {
        // Previously every sub-check failure was swallowed into
        // `StatusResponse::errors`, so this read as a healthy green domain.
        let r = assess(
            "example.com".to_string(),
            Ok(status_with(Some(resolution(false)), &[])),
        );
        assert!(result_is_critical(&r), "issues: {:?}", r.issues);
        let r = assess(
            "example.com".to_string(),
            Ok(status_with(None, &[("dns", "DNS lookup timed out")])),
        );
        assert!(result_is_critical(&r), "issues: {:?}", r.issues);
    }

    #[test]
    fn unreachable_web_endpoints_are_warnings() {
        let r = assess(
            "example.com".to_string(),
            Ok(status_with(
                Some(resolution(true)),
                &[("http", "connection refused"), ("ssl", "handshake failed")],
            )),
        );
        assert_eq!(r.issues.len(), 2, "issues: {:?}", r.issues);
        // Mail-only domains legitimately serve no website: warn, not critical.
        assert!(!result_is_critical(&r));
    }

    /// Regression: a registration that could not be read left the expiry
    /// empty and said nothing, so the domain read as healthy.
    #[test]
    fn an_unreadable_registration_is_a_warning() {
        let r = assess(
            "example.com".to_string(),
            Ok(status_with(
                Some(resolution(true)),
                &[("registration", "rate limited")],
            )),
        );
        assert_eq!(r.issues, ["Registration check failed: rate limited"]);
        assert!(!result_is_critical(&r));
    }

    /// Domains with a known result are not probed again, gone ones are
    /// dropped and the tallies re-counted. (Nothing here touches the
    /// network: every listed domain is known.)
    #[tokio::test]
    async fn a_recheck_keeps_the_results_it_has() {
        let mut a = result_with(None, None, &["HTTP status 503"]);
        a.domain = "a.test".into();
        let mut gone = result_with(Some(1), None, &["SSL expires in 1 day"]);
        gone.domain = "gone.test".into();
        let report = recheck_watchlist_with(
            &["a.test".to_string()],
            vec![gone, a],
            StatusClient::new(),
            1,
        )
        .await;
        assert_eq!(report.total, 1);
        assert_eq!(report.results[0].domain, "a.test");
        assert_eq!((report.warnings, report.critical), (1, 0));
    }

    #[test]
    fn expiry_issues_use_the_shared_wording() {
        // These read "SSL expires in -5 days" and "Domain expires in 1 days".
        let expiring = |ssl_days: i64, domain_days: i64| {
            let mut status = status_with(Some(resolution(true)), &[]);
            status.certificate = Some(crate::status::CertificateInfo {
                issuer: "CN=Mock CA".to_string(),
                subject: "CN=example.com".to_string(),
                valid_from: Timestamp::UNIX_EPOCH,
                valid_until: Timestamp::UNIX_EPOCH,
                days_until_expiry: ssl_days,
                is_valid: true,
                hostname_verified: true,
            });
            status.domain_expiration = Some(crate::status::DomainExpiration {
                expiration_date: Timestamp::UNIX_EPOCH,
                days_until_expiry: domain_days,
                registrar: None,
            });
            assess("example.com".to_string(), Ok(status)).issues
        };
        assert_eq!(
            expiring(-5, 1),
            ["SSL expired 5 days ago", "Domain expires in 1 day"]
        );
        assert_eq!(
            expiring(10, -1),
            ["SSL expires in 10 days", "Domain expired 1 day ago"]
        );
    }

    #[test]
    fn a_healthy_domain_has_no_issues() {
        let r = assess(
            "example.com".to_string(),
            Ok(status_with(Some(resolution(true)), &[])),
        );
        assert!(r.issues.is_empty(), "issues: {:?}", r.issues);
    }

    #[test]
    fn test_watchlist_default() {
        let wl = Watchlist::default();
        assert!(wl.domains.is_empty());
    }

    #[test]
    fn test_watchlist_add_remove() {
        let mut wl = Watchlist::default();
        assert!(wl.add("example.com").unwrap());
        assert!(!wl.add("example.com").unwrap()); // duplicate
        assert_eq!(wl.domains.len(), 1);

        assert!(wl.add("test.org").unwrap());
        assert_eq!(wl.domains.len(), 2);
        // Should be sorted
        assert_eq!(wl.domains[0], "example.com");
        assert_eq!(wl.domains[1], "test.org");

        assert!(wl.remove("example.com"));
        assert!(!wl.remove("example.com")); // already removed
        assert_eq!(wl.domains.len(), 1);
    }

    #[test]
    fn test_watchlist_add_normalizes_case() {
        let mut wl = Watchlist::default();
        wl.add("EXAMPLE.COM").unwrap();
        assert_eq!(wl.domains[0], "example.com");
    }

    #[test]
    fn watchlist_keeps_www_hosts_distinct() {
        // `watch` probes the host's certificate and site; `www` is its own
        // host, so it must not collapse into the apex entry.
        let mut wl = Watchlist::default();
        assert!(wl.add("https://WWW.example.com/").unwrap());
        assert!(wl.add("example.com").unwrap());
        assert_eq!(wl.domains, vec!["example.com", "www.example.com"]);
        assert!(wl.remove("www.example.com"));
        assert_eq!(wl.domains, vec!["example.com"]);
    }

    #[test]
    fn test_watchlist_serialization() {
        let mut wl = Watchlist::default();
        wl.add("a.com").unwrap();
        wl.add("b.org").unwrap();
        let toml_str = toml::to_string_pretty(&wl).unwrap();
        assert!(toml_str.contains("a.com"));
        assert!(toml_str.contains("b.org"));

        let parsed: Watchlist = toml::from_str(&toml_str).unwrap();
        assert_eq!(parsed.domains.len(), 2);
    }

    /// Creates a unique temporary file path for a load-from-disk test.
    fn unique_temp_watchlist_path(tag: &str) -> PathBuf {
        let mut dir = std::env::temp_dir();
        dir.push(format!(
            "seer-watchlist-test-{}-{}",
            tag,
            std::process::id()
        ));
        let _ = std::fs::create_dir_all(&dir);
        dir.push("watchlist.toml");
        dir
    }

    #[test]
    fn load_from_path_returns_default_and_backs_up_corrupt_file() {
        let path = unique_temp_watchlist_path("corrupt");
        let backup = path.with_extension("corrupt");

        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(&backup);

        // TOML parsers reject stray garbage on the value side of `=`.
        std::fs::write(&path, b"domains = not-an-array-\n").expect("seed corrupt watchlist file");

        let loaded = Watchlist::load_from_path(&path).expect("load");
        assert!(
            loaded.domains.is_empty(),
            "corrupt watchlist must load as empty default"
        );
        assert!(
            !path.exists(),
            "original corrupt file should have been renamed away"
        );
        assert!(
            backup.exists(),
            "backup .corrupt file should exist at {}",
            backup.display()
        );

        let _ = std::fs::remove_file(&backup);
        if let Some(parent) = path.parent() {
            let _ = std::fs::remove_dir_all(parent);
        }
    }

    #[test]
    fn load_from_path_returns_default_when_missing() {
        let path = unique_temp_watchlist_path("missing");
        let _ = std::fs::remove_file(&path);

        let loaded = Watchlist::load_from_path(&path).expect("load");
        assert!(loaded.domains.is_empty());

        if let Some(parent) = path.parent() {
            let _ = std::fs::remove_dir_all(parent);
        }
    }

    #[test]
    fn concurrent_saves_do_not_corrupt_the_file() {
        // Two same-process writers saving to the same target concurrently:
        // with a shared (PID-only) temp path one writer truncates the other's
        // finished bytes and the loser's rename fails (or publishes a torn
        // file). With per-call temp paths every save succeeds and the last
        // rename wins with a complete file. Mirrors the history.rs test.
        let path = unique_temp_watchlist_path("concurrent");
        let _ = std::fs::remove_file(&path);

        let mut a = Watchlist::default();
        a.add("a.example").unwrap();
        let mut b = Watchlist::default();
        for i in 0..100 {
            b.add(&format!("b{i}.example")).unwrap();
        }

        let barrier = std::sync::Arc::new(std::sync::Barrier::new(2));
        let spawn_saver =
            |wl: Watchlist, path: PathBuf, barrier: std::sync::Arc<std::sync::Barrier>| {
                std::thread::spawn(move || {
                    for _ in 0..50 {
                        barrier.wait();
                        wl.save_to_path(&path).expect("concurrent save failed");
                    }
                })
            };
        let ta = spawn_saver(a, path.clone(), barrier.clone());
        let tb = spawn_saver(b, path.clone(), barrier);
        ta.join().expect("thread A panicked");
        tb.join().expect("thread B panicked");

        // Whichever writer won the last rename, the file must be complete.
        let content = std::fs::read_to_string(&path).expect("saved file exists");
        toml::from_str::<Watchlist>(&content)
            .expect("concurrently saved watchlist must parse (no torn rename)");

        if let Some(parent) = path.parent() {
            let _ = std::fs::remove_dir_all(parent);
        }
    }

    fn audit_report(findings: &[(&'static str, Severity)], complete: bool) -> AuditReport {
        use crate::audit::checks::CheckOutput;
        use crate::audit::{Category, Finding};
        let mut output = CheckOutput::default();
        output.ran(
            "web.headers",
            Category::Web,
            findings
                .iter()
                .map(|(id, severity)| {
                    Finding::new(id, Category::Web, *severity, "x.test", "A finding")
                })
                .collect(),
        );
        if !complete {
            output.incomplete("tls.certificate", Category::Tls, "timed out");
        }
        AuditReport::assemble("x.test".into(), "x.test".into(), output, None)
    }

    fn audited(
        findings: &[(&'static str, Severity)],
        complete: bool,
        baselines: &mut AuditBaselines,
    ) -> WatchResult {
        let mut result = result_with(None, None, &[]);
        apply_audit(&mut result, Ok(audit_report(findings, complete)), baselines);
        result
    }

    #[test]
    fn the_first_audited_run_records_and_reports_nothing_new() {
        let mut baselines = AuditBaselines::default();
        let result = audited(
            &[("web.hsts.missing", Severity::High)],
            true,
            &mut baselines,
        );
        let audit = result.audit.expect("audit recorded");
        assert!(!audit.had_baseline);
        assert!(audit.new.is_empty());
        assert!(result.issues.is_empty());
        assert_eq!(baselines.domains["x.test"].findings.len(), 1);
    }

    /// Regression: an incomplete run kept the old entry without subjects next
    /// to the new one that names its ports, so a port opened later was
    /// never reported.
    #[test]
    fn an_incomplete_run_does_not_keep_an_entry_that_accepts_anything() {
        use crate::audit::checks::CheckOutput;
        use crate::audit::{Category, Finding};
        const ID: &str = "web.ports.risky-open";
        let run = |ports: &[&str], baselines: &mut AuditBaselines| {
            let mut output = CheckOutput::default();
            let finding = Finding::new(ID, Category::Web, Severity::Medium, "x.test", "Open");
            let finding = finding.subjects(ports.iter().copied());
            output.ran("web.ports", Category::Web, vec![finding]);
            output.incomplete("tls.certificate", Category::Tls, "timed out");
            let report = AuditReport::assemble("x.test".into(), "x.test".into(), output, None);
            let mut result = result_with(None, None, &[]);
            apply_audit(&mut result, Ok(report), baselines);
            result.audit.unwrap().new.len()
        };
        let mut baselines = AuditBaselines::default();
        audited(&[(ID, Severity::Medium)], true, &mut baselines);
        assert_eq!(run(&["21"], &mut baselines), 0);
        assert_eq!(run(&["21", "6379"], &mut baselines), 1);
    }

    /// Regression: on a network where no audit completes, a repaired chain
    /// stayed in the baseline and accepted every later DNSSEC finding.
    #[test]
    fn a_repaired_dnssec_chain_leaves_an_incomplete_baseline() {
        use crate::audit::checks::CheckOutput;
        use crate::audit::{Category, Finding};
        let mut baselines = AuditBaselines::default();
        let mut run = |ids: &[&'static str]| {
            let find = |id: &&'static str| {
                Finding::new(id, Category::Dns, Severity::Medium, "x.test", "DNSSEC")
            };
            let mut output = CheckOutput::default();
            output.ran("dns.dnssec", Category::Dns, ids.iter().map(find).collect());
            output.incomplete("email.smtp-tls", Category::Email, "port 25 blocked");
            let report = AuditReport::assemble("x.test".into(), "x.test".into(), output, None);
            let mut result = result_with(None, None, &[]);
            apply_audit(&mut result, Ok(report), &mut baselines);
            result.audit.unwrap().new.len()
        };
        assert_eq!(run(&["dns.dnssec.broken"]), 0);
        assert_eq!(run(&[]), 0);
        assert_eq!(run(&["dns.dnssec.signature-expiring"]), 1);
    }

    #[test]
    fn only_findings_new_since_the_last_run_are_issues() {
        let mut baselines = AuditBaselines::default();
        audited(
            &[("web.hsts.missing", Severity::Medium)],
            true,
            &mut baselines,
        );
        let result = audited(
            &[
                ("web.hsts.missing", Severity::Medium),
                ("web.csp.missing", Severity::Medium),
                ("web.https-record.missing", Severity::Info),
            ],
            true,
            &mut baselines,
        );
        let audit = result.audit.clone().expect("audit recorded");
        assert!(audit.had_baseline);
        // The Info finding is new too, but never an issue.
        let ids: Vec<&str> = audit.new.iter().map(|f| f.id.as_str()).collect();
        assert_eq!(ids, ["web.csp.missing"]);
        assert_eq!(
            result.issues,
            ["New audit finding (medium): A finding [web.csp.missing]"]
        );
        // A Medium regression is a warning, not critical.
        assert!(!result_is_critical(&result));
        // Reported once: the next identical run has nothing new.
        let again = audited(
            &[
                ("web.hsts.missing", Severity::Medium),
                ("web.csp.missing", Severity::Medium),
            ],
            true,
            &mut baselines,
        );
        assert!(again.issues.is_empty());
    }

    #[test]
    fn a_new_high_finding_is_critical_and_a_fixed_one_is_counted() {
        let mut baselines = AuditBaselines::default();
        audited(
            &[("web.hsts.missing", Severity::Medium)],
            true,
            &mut baselines,
        );
        let result = audited(
            &[("web.https.unreachable", Severity::High)],
            true,
            &mut baselines,
        );
        assert!(result_is_critical(&result));
        assert_eq!(result.audit.expect("audit recorded").resolved, 1);
    }

    #[test]
    fn an_incomplete_audit_keeps_the_findings_it_could_not_recheck() {
        let mut baselines = AuditBaselines::default();
        audited(
            &[("web.hsts.missing", Severity::Medium)],
            true,
            &mut baselines,
        );
        // The check that found it did not report it this time.
        let partial = audited(&[], false, &mut baselines);
        assert_eq!(partial.audit.expect("audit recorded").resolved, 0);
        // So when it is seen again, it is not "new".
        let back = audited(
            &[("web.hsts.missing", Severity::Medium)],
            true,
            &mut baselines,
        );
        assert!(back.issues.is_empty(), "{:?}", back.issues);
    }

    #[test]
    fn graded_runs_are_kept_and_a_fallen_grade_is_an_issue() {
        let low = [("web.hsts.missing", Severity::Low)];
        let mut baselines = AuditBaselines::default();
        let first = audited(&low, true, &mut baselines);
        let top = first.audit.expect("audit").grade.expect("graded");
        audited(&low, true, &mut baselines);
        // The same finding, now critical: worse than what the baseline
        // accepted, so it is new again and says why the grade fell.
        let result = audited(
            &[("web.hsts.missing", Severity::Critical)],
            true,
            &mut baselines,
        );
        let audit = result.audit.expect("audit");
        let now = audit.grade.expect("graded");
        assert!(now < top, "a critical finding lowers the grade");
        assert_eq!(audit.new.len(), 1);
        assert_eq!(audit.new[0].severity, Severity::Critical);
        assert_eq!(audit.trend, vec![top, top, now]);
        assert!(audit.summary().contains("(trend "), "{}", audit.summary());
        assert_eq!(result.issues.len(), 1, "{:?}", result.issues);
        assert!(result.issues[0].starts_with("New audit finding (critical)"));
        assert_eq!(baselines.grades["x.test"].len(), 3);

        // The history is capped, oldest dropped.
        for _ in 0..GRADE_HISTORY_LIMIT + 5 {
            audited(&[], true, &mut baselines);
        }
        assert_eq!(baselines.grades["x.test"].len(), GRADE_HISTORY_LIMIT);
    }

    /// A baseline from before severities were recorded accepts the finding
    /// at any severity, so only the grade can say that it got worse.
    #[test]
    fn a_fallen_grade_with_nothing_new_is_an_issue() {
        let mut baselines = AuditBaselines::default();
        let first = audited(&[("web.hsts.missing", Severity::Low)], true, &mut baselines);
        let top = first.audit.expect("audit").grade.expect("graded");
        let recorded = baselines.domains.get_mut("x.test").expect("recorded");
        recorded.findings = std::mem::take(&mut recorded.findings)
            .into_iter()
            .map(|k| crate::audit::FindingKey {
                severity: None,
                ..k
            })
            .collect();
        let result = audited(
            &[("web.hsts.missing", Severity::Critical)],
            true,
            &mut baselines,
        );
        let audit = result.audit.expect("audit");
        assert!(audit.new.is_empty());
        let now = audit.grade.expect("graded");
        assert_eq!(
            result.issues,
            [format!("Audit grade fell from {top} to {now}")]
        );
    }

    fn issuance(serial: &str, name: &str) -> Issuance {
        Issuance {
            serial: serial.to_string(),
            issuer: "C=US, O=Example CA".to_string(),
            names: vec![name.to_string()],
            not_before: Some("2026-12-01T00:00:00Z".parse().expect("timestamp")),
            not_after: None,
        }
    }

    fn logged(certificates: Vec<Issuance>, baselines: &mut CertBaselines) -> WatchResult {
        let mut result = result_with(None, None, &[]);
        let report = IssuanceReport {
            domain: "x.test".to_string(),
            source: "test".to_string(),
            certificates,
        };
        apply_certificates(&mut result, Ok(report), baselines);
        result
    }

    #[test]
    fn a_certificate_issued_since_the_last_run_is_an_issue() {
        let mut baselines = CertBaselines::default();
        // First run: recorded, nothing reported.
        let first = logged(vec![issuance("01", "x.test")], &mut baselines);
        let certs = first.certificates.expect("checked");
        assert!(!certs.had_baseline && certs.new.is_empty() && certs.total == 1);
        assert!(first.issues.is_empty());

        // Same certificate again: nothing new.
        let same = logged(vec![issuance("01", "x.test")], &mut baselines);
        assert!(same.issues.is_empty());
        assert!(same.certificates.expect("checked").had_baseline);

        // A second certificate appears.
        let result = logged(
            vec![issuance("02", "login.x.test"), issuance("01", "x.test")],
            &mut baselines,
        );
        let certs = result.certificates.clone().expect("checked");
        assert_eq!(certs.new.len(), 1);
        assert_eq!(certs.summary(), "2 unexpired — 1 new");
        assert_eq!(
            result.issues,
            ["New certificate issued 2026-12-01 by C=US, O=Example CA for login.x.test"]
        );
        // It is a warning, and reported once.
        assert!(!result_is_critical(&result));
        assert!(logged(
            vec![issuance("02", "login.x.test"), issuance("01", "x.test")],
            &mut baselines
        )
        .issues
        .is_empty());
    }

    #[test]
    fn an_unreadable_log_is_an_issue_and_keeps_the_baseline() {
        let mut baselines = CertBaselines::default();
        logged(vec![issuance("01", "x.test")], &mut baselines);
        let mut result = result_with(None, None, &[]);
        apply_certificates(
            &mut result,
            Err(crate::error::SeerError::HttpError("crt.sh is down".into())),
            &mut baselines,
        );
        assert!(result.certificates.is_none());
        assert!(result.issues[0].starts_with("Certificate log unavailable"));
        assert_eq!(baselines.domains["x.test"].0.len(), 1);
    }

    /// Regression: each run replaced the baseline, so one short answer from
    /// the log made every old certificate "new" on the next run.
    #[test]
    fn a_short_answer_from_the_log_forgets_nothing() {
        let mut baselines = CertBaselines::default();
        logged(vec![issuance("01", "x.test")], &mut baselines);
        assert!(logged(vec![], &mut baselines).issues.is_empty());
        let back = logged(vec![issuance("01", "x.test")], &mut baselines);
        assert!(back.issues.is_empty(), "{:?}", back.issues);
    }

    #[test]
    fn seen_certificates_are_dropped_once_expired() {
        let at = |s: &str| Some(s.parse::<Timestamp>().expect("timestamp"));
        let now = at("2026-12-01T00:00:00Z").expect("now");
        let mut seen = SeenCertificates::default();
        let dated = |serial: &str, not_after| Issuance {
            not_after,
            ..issuance(serial, "x.test")
        };
        seen.update(
            &[
                dated("01", at("2026-12-10T00:00:00Z")),
                dated("02", at("2027-12-10T00:00:00Z")),
                dated("03", None),
            ],
            now,
        );
        assert_eq!(seen.0.len(), 3);
        seen.update(&[], at("2027-01-01T00:00:00Z").expect("later"));
        assert_eq!(seen.0.len(), 2);
        seen.update(&[], at("2028-06-01T00:00:00Z").expect("much later"));
        assert!(seen.0.is_empty(), "{seen:?}");
    }

    #[test]
    fn certificate_baselines_of_earlier_versions_load() {
        let old: CertBaselines =
            serde_json::from_str(r#"{"domains":{"x.test":["a","b"]}}"#).expect("the old shape");
        assert_eq!(old.domains["x.test"].0.len(), 2);
        let text = serde_json::to_string(&old).expect("serializes");
        let new: CertBaselines = serde_json::from_str(&text).expect("the new shape");
        assert_eq!(new.domains, old.domains);
    }

    #[test]
    fn a_failed_audit_is_an_issue_and_leaves_the_baseline_alone() {
        let mut baselines = AuditBaselines::default();
        audited(
            &[("web.hsts.missing", Severity::Medium)],
            true,
            &mut baselines,
        );
        let mut result = result_with(None, None, &[]);
        apply_audit(
            &mut result,
            Err(crate::error::SeerError::InvalidDomain("bad".into())),
            &mut baselines,
        );
        assert!(result.audit.is_none());
        assert!(
            result.issues[0].starts_with("Audit failed:"),
            "{:?}",
            result.issues
        );
        assert_eq!(baselines.domains["x.test"].findings.len(), 1);
    }

    #[test]
    fn audit_baselines_round_trip_through_the_store_file() {
        let dir = std::env::temp_dir().join(format!("seer-audit-baselines-{}", std::process::id()));
        let path = dir.join("audit-baselines.json");
        let mut baselines = AuditBaselines::default();
        audited(
            &[("web.hsts.missing", Severity::Medium)],
            true,
            &mut baselines,
        );
        baselines.save_to_path(&path).expect("saved");
        let loaded = AuditBaselines::load_from_path(&path).expect("loaded");
        assert_eq!(loaded.domains, baselines.domains);
        let _ = std::fs::remove_dir_all(dir);
    }

    fn result_with(ssl: Option<i64>, domain: Option<i64>, issues: &[&str]) -> WatchResult {
        WatchResult {
            domain: "x.test".to_string(),
            ssl_days_remaining: ssl,
            domain_days_remaining: domain,
            registrar: None,
            http_status: Some(200),
            issues: issues.iter().map(|s| s.to_string()).collect(),
            audit: None,
            certificates: None,
        }
    }

    #[test]
    fn critical_uses_explicit_expiry_bands() {
        // Registration expiry in the 30..90-day warning band is NOT critical,
        // even though it surfaces an issue line; < 30 days IS critical (#57).
        assert!(!result_is_critical(&result_with(
            None,
            Some(60),
            &["Domain expires in 60 days"]
        )));
        assert!(result_is_critical(&result_with(
            None,
            Some(20),
            &["Domain expires in 20 days"]
        )));
        // SSL critical band and invalid cert.
        assert!(result_is_critical(&result_with(Some(10), None, &[])));
        assert!(result_is_critical(&result_with(
            Some(200),
            None,
            &["SSL certificate invalid"]
        )));
        // Failed check is critical.
        assert!(result_is_critical(&result_with(
            None,
            None,
            &["Check failed: connection refused"]
        )));
    }

    #[test]
    fn warnings_and_critical_are_exclusive_bands() {
        // A critical result used to be counted as a warning too.
        let results = [
            result_with(Some(10), None, &["SSL expires in 10 days"]), // critical
            result_with(None, Some(60), &["Domain expires in 60 days"]), // warning
            result_with(Some(200), Some(200), &[]),                   // healthy
        ];
        assert_eq!(tally(&results), (1, 1));
    }

    #[test]
    fn critical_predicate_is_structured_not_freetext() {
        // A healthy domain whose issue text merely contains the word "failed"
        // (or "invalid") must NOT be counted critical — the old predicate
        // scanned free text and was locale/wording-fragile (issue #57).
        let r = result_with(
            Some(200),
            Some(200),
            &["Note: a prior validation failed last week"],
        );
        assert!(
            !result_is_critical(&r),
            "free-text 'failed' must not trip the critical predicate"
        );
    }

    #[test]
    fn test_watch_result_serialization() {
        let result = WatchResult {
            domain: "example.com".to_string(),
            ssl_days_remaining: Some(45),
            domain_days_remaining: Some(120),
            registrar: Some("Test Registrar".to_string()),
            http_status: Some(200),
            issues: vec![],
            audit: None,
            certificates: None,
        };
        let json = serde_json::to_string(&result).unwrap();
        assert!(json.contains("example.com"));
        assert!(json.contains("45"));
    }
}
