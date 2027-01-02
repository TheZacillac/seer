//! Graded, multi-layer security assessment of one domain (`seer audit`).
//!
//! Seer's single-purpose checks (email posture, HTTP headers, TLS, DNSSEC,
//! delegation, takeover, registration, plus DKIM, security.txt, the
//! HTTP→HTTPS upgrade, the HTTPS DNS record, the home page's resources, a
//! wildcard probe, certificate revocation, DNS blocklists and RPKI validity of the nameservers'
//! routes) each report in their own shape; opt-in checks (CT issuers, InternetDB,
//! the active probes) run only when named in `with` ([`audit_checks`] lists
//! them). This module runs them
//! together and normalises their results into [`Finding`]s — one model the
//! later phases (profiling, estate, impersonator hunting) build on.
//!
//! - [`finding`] — the model. Ids are a stable contract.
//! - [`score`] — category grades and coverage, overall grade, caps, the
//!   fixes worth most, pass gate.
//! - [`baseline`] — accepted findings, so the gate fails only on new ones.
//! - `export` — the report as SARIF 2.1.0 and JUnit XML
//!   ([`AuditReport::to_sarif`], [`AuditReport::to_junit`]).
//! - `estate` — the domain and its live CT hosts in one report
//!   ([`Auditor::audit_estate`]).
//! - `checks` — the adapter table; every adapter maps its source's typed
//!   report through a pure function, reading structured fields only.
//!
//! Unknown is never a fail: a source error marks its check incomplete and
//! produces no finding. [`Auditor::audit`] errors only for invalid input.
//! Every check runs concurrently under one deadline
//! ([`crate::config::SeerConfig::audit_timeout`]). Retry, SSRF and IPv4-first
//! rules are the sources' own, unchanged.

pub mod baseline;
pub(crate) mod checks;
mod estate;
mod export;
pub mod finding;
pub mod score;

use std::time::Duration;

use serde::{Deserialize, Serialize};

pub use baseline::{AuditBaseline, BaselineDiff, FindingKey};
pub use checks::{OPT_IN, WITH_ALL};
pub use estate::{
    EstateFinding, EstateOptions, EstateReport, ESTATE_DEFAULT_LIMIT, ESTATE_MAX_LIMIT,
};
pub use finding::{Category, CheckRun, CheckStatus, Finding, Severity};
pub use score::{CategoryGrade, CategoryState, OverallGrade, ScoreGain};

use crate::config::SeerConfig;
use crate::dns::{DelegationChecker, DnsResolver, DnssecChecker};
use crate::error::Result;
use crate::grade::Letter;
use crate::http::GuardedFetcher;
use crate::lookup::SmartLookup;
use crate::routing::RoutingChecker;
use crate::ssl::SslChecker;
use crate::validation::{normalize_domain, normalize_host};

/// One check the audit can run, as `seer audit --list-checks` shows it.
#[derive(Debug, Clone, Serialize)]
pub struct AuditCheckInfo {
    /// The name `--only`, `--skip` and `--with` take (`tls.cipher`).
    pub check: &'static str,
    pub category: Category,
    /// It asks an outside service about the domain (`--no-third-party`
    /// leaves it out).
    pub third_party: bool,
    /// It sends the host requests a lookup would not; runs only from the
    /// seer CLI.
    pub active: bool,
    /// What it does, for a check that runs only when `with` names it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub opt_in: Option<&'static str>,
}

/// Every check the audit can run, in the order the adapter table holds
/// them.
pub fn audit_checks() -> Vec<AuditCheckInfo> {
    checks::CHECKS
        .iter()
        .flat_map(|spec| {
            spec.checks.iter().map(|&(check, category)| AuditCheckInfo {
                check,
                category,
                third_party: spec.third_party,
                active: spec.active,
                opt_in: spec.opt_in,
            })
        })
        .collect()
}

/// Per-run options.
#[derive(Debug, Clone, Default)]
pub struct AuditOptions {
    /// Fail the gate ([`AuditReport::passed`]) when the overall letter is
    /// below this.
    pub fail_under: Option<Letter>,
    /// Run only these checks (empty = all). Each entry is a check name as
    /// [`CheckRun::check`] reports it (`tls.cipher`) or a category name
    /// (`email`).
    pub only: Vec<String>,
    /// Leave these checks out (same names as `only`), in addition to the
    /// config file's `[audit] skip`.
    pub skip: Vec<String>,
    /// Leave out the checks that ask an outside service about the domain
    /// (DNS blocklists, RPKI, revocation, CT), whatever the config
    /// file's `[audit] third_party` says.
    pub no_third_party: bool,
    /// Also run these opt-in checks (check names, or [`WITH_ALL`] for
    /// every one), in addition to the config file's `[audit] with`.
    pub with: Vec<String>,
    /// Let active probes run (checks that send the host unusual requests:
    /// the CORS, exposed-file, port and name-guessing probes) when `with`
    /// names them. Only the CLI sets it: a server auditing for strangers
    /// must not probe hosts on their behalf.
    pub allow_active: bool,
}

/// The graded audit of one domain.
#[derive(Debug, Clone, Serialize)]
pub struct AuditReport {
    /// Registration-level name (`normalize_domain`).
    pub domain: String,
    /// The host probed by web/TLS checks (`normalize_host`).
    pub host: String,
    /// `None` when no category could be graded.
    pub overall: Option<OverallGrade>,
    /// Every category, in display order.
    pub categories: Vec<CategoryGrade>,
    /// Severity descending, then category, then id.
    pub findings: Vec<Finding>,
    /// Every check's outcome, including incomplete and not-applicable ones.
    pub runs: Vec<CheckRun>,
    /// The fixes that would raise the overall grade most, best first
    /// (at most [`score::TOP_FIXES`]).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub top_fixes: Vec<ScoreGain>,
    /// False when any check was incomplete.
    pub complete: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fail_under: Option<Letter>,
    /// The gate: graded, no Critical finding, and at least `fail_under`.
    /// Compared with a baseline ([`AuditReport::with_baseline`]): graded,
    /// no new finding above Info, and at least `fail_under`.
    pub passed: bool,
    /// The comparison with a baseline, when one was given.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub baseline: Option<BaselineDiff>,
}

impl AuditReport {
    /// The opt-in checks this run left out because nobody named them.
    pub fn opt_ins_not_run(&self) -> Vec<&'static str> {
        self.runs
            .iter()
            .filter(
                |r| matches!(&r.status, CheckStatus::NotApplicable { reason } if reason == OPT_IN),
            )
            .map(|r| r.check)
            .collect()
    }

    /// Number of findings at `severity`.
    pub fn count(&self, severity: Severity) -> usize {
        self.findings
            .iter()
            .filter(|f| f.severity == severity)
            .count()
    }

    /// Sorts, grades and gates the raw check output.
    pub(crate) fn assemble(
        domain: String,
        host: String,
        mut output: checks::CheckOutput,
        fail_under: Option<Letter>,
    ) -> Self {
        output.findings.sort_by(|a, b| {
            b.severity
                .cmp(&a.severity)
                .then(a.category.cmp(&b.category))
                .then(a.id.cmp(b.id))
                .then(a.host.cmp(&b.host))
        });
        let categories = score::grade_categories(&output.runs, &output.findings);
        let complete = !output
            .runs
            .iter()
            .any(|r| matches!(r.status, CheckStatus::Incomplete { .. }));
        let overall = score::overall(&categories, &output.findings, complete);
        let passed = score::passed(overall.as_ref(), &output.findings, fail_under);
        let top_fixes = overall
            .as_ref()
            .map(|o| score::top_fixes(&output.runs, &output.findings, complete, o))
            .unwrap_or_default();
        Self {
            domain,
            host,
            overall,
            categories,
            findings: output.findings,
            runs: output.runs,
            top_fixes,
            complete,
            fail_under,
            passed,
            baseline: None,
        }
    }
}

/// The short form of an [`AuditReport`]: the grade, the gate and what was
/// found, without the per-check detail. It is what a bulk row, a rolled-up
/// estate report and the grade history carry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditSummary {
    pub domain: String,
    /// Letter grade, `None` when no category could be graded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grade: Option<Letter>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub score: Option<u32>,
    pub passed: bool,
    /// False when any check was incomplete.
    pub complete: bool,
    pub critical: usize,
    pub high: usize,
    pub medium: usize,
    pub low: usize,
    pub info: usize,
    /// Every finding, severity descending (the report's order).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub findings: Vec<SummaryFinding>,
}

/// One finding in an [`AuditSummary`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SummaryFinding {
    pub id: String,
    pub severity: Severity,
    pub title: String,
    /// The host the finding is about (the finding's `host`); empty in a
    /// summary saved before it was recorded.
    #[serde(default)]
    pub host: String,
}

impl AuditReport {
    /// The report's short form.
    pub fn summary(&self) -> AuditSummary {
        AuditSummary {
            domain: self.domain.clone(),
            grade: self.overall.as_ref().map(|o| o.letter),
            score: self.overall.as_ref().map(|o| o.score),
            passed: self.passed,
            complete: self.complete,
            critical: self.count(Severity::Critical),
            high: self.count(Severity::High),
            medium: self.count(Severity::Medium),
            low: self.count(Severity::Low),
            info: self.count(Severity::Info),
            findings: self
                .findings
                .iter()
                .map(|f| SummaryFinding {
                    id: f.id.to_string(),
                    severity: f.severity,
                    title: f.title.clone(),
                    host: f.host.clone(),
                })
                .collect(),
        }
    }
}

/// Runs the audit. Build once and reuse: it owns the clients.
pub struct Auditor {
    pub(crate) lookup: SmartLookup,
    pub(crate) dns: DnsResolver,
    pub(crate) ssl: SslChecker,
    pub(crate) dnssec: DnssecChecker,
    pub(crate) delegation: DelegationChecker,
    pub(crate) routing: RoutingChecker,
    pub(crate) smtp: crate::smtp::SmtpProber,
    pub(crate) ct: crate::subdomains::SubdomainEnumerator,
    pub(crate) http_timeout: Duration,
    pub(crate) deadline: Duration,
    /// `[audit] skip`, `with` and `third_party` from the config file.
    skip: Vec<String>,
    with: Vec<String>,
    third_party: bool,
}

impl std::fmt::Debug for Auditor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Auditor")
            .field("deadline", &self.deadline)
            .field("skip", &self.skip)
            .field("with", &self.with)
            .field("third_party", &self.third_party)
            .finish_non_exhaustive()
    }
}

impl Default for Auditor {
    fn default() -> Self {
        Self::new()
    }
}

impl Auditor {
    /// An auditor with default settings.
    pub fn new() -> Self {
        Self::from_config(&SeerConfig::default())
    }

    /// An auditor using the configured timeouts and resolver.
    pub fn from_config(config: &SeerConfig) -> Self {
        Self {
            lookup: SmartLookup::from_config(config),
            dns: DnsResolver::from_config(config),
            ssl: SslChecker::from_config(config),
            dnssec: DnssecChecker::from_config(config),
            delegation: DelegationChecker::from_config(config),
            routing: RoutingChecker::from_config(config),
            smtp: crate::smtp::SmtpProber::from_config(config),
            ct: crate::subdomains::SubdomainEnumerator::from_config(config),
            http_timeout: config.http_timeout(),
            deadline: config.audit_timeout(),
            skip: config.audit.skip.clone(),
            with: config.audit.with.clone(),
            third_party: config.audit.third_party,
        }
    }

    /// A guarded HTTP fetcher with the configured timeout.
    pub(crate) fn fetcher(&self) -> GuardedFetcher {
        GuardedFetcher::new().with_timeout(self.http_timeout)
    }

    /// Audits `input` (a domain or host).
    ///
    /// # Errors
    /// For input that fails normalization, or an `only`/`skip` entry that
    /// names no check; every check failure is reported inside the
    /// [`AuditReport`] as an incomplete check.
    pub async fn audit(&self, input: &str, options: AuditOptions) -> Result<AuditReport> {
        self.audit_inner(input, options, false).await
    }

    /// [`Self::audit`], with `below_domain` telling the checks that this is
    /// an estate host under the domain rather than the domain itself.
    pub(crate) async fn audit_inner(
        &self,
        input: &str,
        options: AuditOptions,
        below_domain: bool,
    ) -> Result<AuditReport> {
        let domain = audited_name(input)?;
        let host = normalize_host(input)?;
        let skip = selectors(self.skip.iter().chain(&options.skip));
        let with = selectors(self.with.iter().chain(&options.with));
        let only = selectors(&options.only);
        let selection = checks::Selection {
            only: &only,
            skip: &skip,
            with: &with,
            third_party: self.third_party && !options.no_third_party,
            allow_active: options.allow_active,
        };
        selection.validate(checks::CHECKS)?;
        let output = {
            let mut ctx = checks::AuditContext::new(self, &domain, &host);
            ctx.below_domain = below_domain;
            checks::run_specs(checks::CHECKS, &ctx, self.deadline, selection).await
        };
        Ok(AuditReport::assemble(
            domain,
            host,
            output,
            options.fail_under,
        ))
    }
}

/// `input` as a registration-level name; an IP address is refused, since
/// every check of the audit is about a domain.
pub(crate) fn audited_name(input: &str) -> Result<String> {
    let domain = normalize_domain(input)?;
    if domain.parse::<std::net::IpAddr>().is_ok() {
        return Err(crate::error::SeerError::InvalidInput(
            "the audit takes a domain name, not an IP address".to_string(),
        ));
    }
    Ok(domain)
}

/// Check selectors trimmed, empty ones dropped: `"takeover, email.blocklist"`
/// split at the comma is two names.
fn selectors<'a>(names: impl IntoIterator<Item = &'a String>) -> Vec<String> {
    names
        .into_iter()
        .map(|n| n.trim())
        .filter(|n| !n.is_empty())
        .map(str::to_string)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Regression: an IPv4 address passed normalization and was graded as
    /// a domain with no SPF or DMARC.
    #[tokio::test]
    async fn an_ip_address_is_refused() {
        for input in ["93.184.216.34", "https://93.184.216.34/"] {
            let err = Auditor::new()
                .audit(input, AuditOptions::default())
                .await
                .unwrap_err();
            assert!(
                matches!(err, crate::error::SeerError::InvalidInput(_)),
                "{input}"
            );
        }
        assert!(audited_name("example.com").is_ok());
    }

    /// Regression: `skip: "takeover, email.blocklist"` (the Action's comma
    /// list with a space) was an unknown check `" email.blocklist"`.
    #[test]
    fn selectors_are_trimmed() {
        let names = [
            " takeover".to_string(),
            String::new(),
            "email.blocklist ".to_string(),
        ];
        assert_eq!(selectors(&names), ["takeover", "email.blocklist"]);
    }

    #[tokio::test]
    async fn invalid_input_is_the_only_error() {
        assert!(Auditor::new()
            .audit("not a domain!!", AuditOptions::default())
            .await
            .is_err());
    }

    #[test]
    fn offline_like_run_is_ungraded_and_fails_the_gate() {
        let mut output = checks::CheckOutput::default();
        for category in Category::ALL {
            output.incomplete("x", category, "DNS resolution failed");
        }
        let report =
            AuditReport::assemble("example.com".into(), "example.com".into(), output, None);
        assert_eq!(report.overall, None);
        assert!(!report.complete);
        assert!(!report.passed);
    }

    #[test]
    fn findings_sort_by_severity_then_category_then_id() {
        let mut output = checks::CheckOutput::default();
        output.ran(
            "w",
            Category::Web,
            vec![
                Finding::new("web.b.low", Category::Web, Severity::Low, "h", "t"),
                Finding::new("web.a.high", Category::Web, Severity::High, "h", "t"),
            ],
        );
        output.ran(
            "e",
            Category::Email,
            vec![Finding::new(
                "email.a.high",
                Category::Email,
                Severity::High,
                "h",
                "t",
            )],
        );
        let report = AuditReport::assemble("h".into(), "h".into(), output, None);
        let ids: Vec<_> = report.findings.iter().map(|f| f.id).collect();
        assert_eq!(ids, vec!["email.a.high", "web.a.high", "web.b.low"]);
        assert!(report.complete);
    }

    #[test]
    fn json_shape_is_the_contract() {
        let mut output = checks::CheckOutput::default();
        output.ran(
            "web.headers",
            Category::Web,
            vec![Finding::new(
                "web.hsts.missing",
                Category::Web,
                Severity::Medium,
                "example.com",
                "No HSTS header",
            )],
        );
        output.incomplete("tls.caa", Category::Tls, "CAA lookup failed");
        output.not_applicable("email.bimi", Category::Email, "domain receives no mail");
        let report = AuditReport::assemble(
            "example.com".into(),
            "example.com".into(),
            output,
            Some(Letter::APlus),
        );
        let json = serde_json::to_value(&report).unwrap();

        // `status` is kebab-case and `reason` is flattened beside it.
        assert_eq!(
            json["runs"],
            serde_json::json!([
                {"check": "web.headers", "category": "web", "status": "ran"},
                {"check": "tls.caa", "category": "tls", "status": "incomplete",
                 "reason": "CAA lookup failed"},
                {"check": "email.bimi", "category": "email", "status": "not-applicable",
                 "reason": "domain receives no mail"},
            ])
        );
        let finding = &json["findings"][0];
        assert_eq!(finding["id"], "web.hsts.missing");
        assert_eq!(finding["category"], "web");
        assert_eq!(finding["severity"], "medium");
        assert_eq!(json["fail_under"], "A+");

        for category in Category::ALL {
            assert_eq!(serde_json::json!(category), category.as_str());
        }
        for severity in [
            Severity::Info,
            Severity::Low,
            Severity::Medium,
            Severity::High,
            Severity::Critical,
        ] {
            assert_eq!(serde_json::json!(severity), severity.as_str());
        }
        assert_eq!(Category::ALL.iter().map(|c| c.weight()).sum::<u32>(), 100);
    }

    #[tokio::test]
    #[ignore = "live network"]
    async fn live_audit_of_a_real_domain() {
        let report = Auditor::new()
            .audit("example.com", AuditOptions::default())
            .await
            .unwrap();
        assert_eq!(report.categories.len(), 6);
        assert!(report.runs.len() >= 16, "{:?}", report.runs);
        assert!(report.overall.is_some(), "{report:#?}");
        eprintln!("{}", serde_json::to_string_pretty(&report).unwrap());
    }
}
