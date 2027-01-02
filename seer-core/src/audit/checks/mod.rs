//! The adapter table: every check the audit runs, and how they run.
//!
//! Each adapter module owns one or more checks, a pure `assess`-style
//! function mapping its source report to [`Finding`]s, an async runner, its
//! [`CheckSpec`] row and a test-only `IDS` list (checked by the id-contract test). [`CHECKS`] is the one table of
//! adapters — add a row here, never a second list. [`run_specs`] runs every
//! spec concurrently under one deadline; a spec still running at the
//! deadline has each of its checks recorded as incomplete.

mod content;
pub(crate) mod ct;
mod dependencies;
mod dkim;
mod dns;
mod email;
mod exposure;
mod probes;
mod registration;
mod reputation;
mod revocation;
mod smtp;
mod takeover;
mod tls;
mod web;

use std::time::Duration;

use futures::future::BoxFuture;

use super::finding::{Category, CheckRun, CheckStatus, Finding};
use super::Auditor;
use crate::dns::{DnsRecord, RecordType};
use crate::error::{Result, SeerError};
use crate::http::{ResponseHead, SendError};
use crate::posture::{lookup_email_posture, EmailPosture};
use tokio::sync::OnceCell;

/// What an adapter runs against.
pub(crate) struct AuditContext<'a> {
    pub auditor: &'a Auditor,
    /// `normalize_domain` form (registration, email, DNS checks).
    pub domain: &'a str,
    /// `normalize_host` form (web, TLS checks).
    pub host: &'a str,
    /// True for a host audited inside an estate, below the domain (set by
    /// `audit_estate`; `host == domain` there too, since only `www.` is
    /// stripped).
    pub below_domain: bool,
    /// The domain's email posture, looked up once for every check that
    /// reads it (email, SMTP). Filled by the first caller; the others wait
    /// for that lookup rather than sending their own.
    posture: OnceCell<Result<EmailPosture>>,
    /// `https://<host>/`, fetched once for `web.headers` (the head) and
    /// `web.content` (the page), the same way as `posture`.
    home: OnceCell<HomePage>,
    /// A random name under the domain and its A lookup, asked once for
    /// `dns.wildcard` and `dns.guess`.
    wildcard: OnceCell<(String, Result<Vec<DnsRecord>>)>,
}

/// The home page fetch: its head, with the body read's own outcome.
pub(crate) type HomePage = std::result::Result<(ResponseHead, Result<String>), SendError>;

impl<'a> AuditContext<'a> {
    pub fn new(auditor: &'a Auditor, domain: &'a str, host: &'a str) -> Self {
        Self {
            auditor,
            domain,
            host,
            below_domain: false,
            posture: OnceCell::new(),
            home: OnceCell::new(),
            wildcard: OnceCell::new(),
        }
    }

    /// The domain's email posture, looked up on first use. A caller dropped
    /// mid-lookup (its check hit the deadline) leaves the cell empty, and
    /// the next caller starts the lookup again.
    pub async fn email_posture(&self) -> &Result<EmailPosture> {
        self.posture
            .get_or_init(|| lookup_email_posture(&self.auditor.dns, self.domain, None))
            .await
    }

    /// The A lookup of a random name under the domain, with that name, asked
    /// on first use (see `posture`): a non-empty answer is a wildcard.
    pub async fn wildcard_probe(&self) -> &(String, Result<Vec<DnsRecord>>) {
        self.wildcard
            .get_or_init(|| async {
                let probe = format!("{}.{}", crate::dns::random_probe_label(), self.domain);
                let records = self.auditor.dns.resolve(&probe, RecordType::A, None).await;
                (probe, records)
            })
            .await
    }

    /// `https://<host>/`, fetched on first use (see `posture`).
    pub async fn home_page(&self) -> &HomePage {
        self.home
            .get_or_init(|| async {
                self.auditor
                    .fetcher()
                    .get_page_traced(&format!("https://{}/", self.host))
                    .await
                    .result
            })
            .await
    }

    /// True for an estate host whose home page fetch could not connect:
    /// nothing serves HTTPS there (a mail or VPN host named in CT).
    pub async fn no_https_listener(&self) -> bool {
        self.below_domain && matches!(self.home_page().await, Err(SendError::Connect(_)))
    }
}

/// The first `max` of `items` joined by `sep`, then `+N more` for the rest:
/// a long list in a finding's evidence.
pub(super) fn listed(items: &[String], max: usize, sep: &str) -> String {
    let mut out = items
        .iter()
        .take(max)
        .map(String::as_str)
        .collect::<Vec<_>>()
        .join(sep);
    if items.len() > max {
        out.push_str(&format!("{sep}+{} more", items.len() - max));
    }
    out
}

/// Runs and findings produced by one adapter.
#[derive(Debug, Default)]
pub(crate) struct CheckOutput {
    pub runs: Vec<CheckRun>,
    pub findings: Vec<Finding>,
    /// The check each finding came from, index for index with `findings`
    /// (so a deselected check's findings can be dropped).
    owners: Vec<&'static str>,
}

impl CheckOutput {
    /// Records a completed check and its findings.
    pub fn ran(&mut self, check: &'static str, category: Category, findings: Vec<Finding>) {
        self.runs.push(CheckRun {
            check,
            category,
            status: CheckStatus::Ran,
        });
        self.owners
            .extend(std::iter::repeat_n(check, findings.len()));
        self.findings.extend(findings);
    }

    /// Records a check that could not finish: unknown, never a finding.
    pub fn incomplete(
        &mut self,
        check: &'static str,
        category: Category,
        reason: impl Into<String>,
    ) {
        self.runs.push(CheckRun {
            check,
            category,
            status: CheckStatus::Incomplete {
                reason: reason.into(),
            },
        });
    }

    /// Records a check that does not apply to this domain.
    pub fn not_applicable(
        &mut self,
        check: &'static str,
        category: Category,
        reason: impl Into<String>,
    ) {
        self.runs.push(CheckRun {
            check,
            category,
            status: CheckStatus::NotApplicable {
                reason: reason.into(),
            },
        });
    }

    /// Marks every check `selected` rejects as skipped and drops its
    /// findings.
    fn keeping(mut self, selected: impl Fn(&str) -> bool) -> Self {
        for run in &mut self.runs {
            if !selected(run.check) {
                run.status = CheckStatus::NotApplicable {
                    reason: SKIPPED.into(),
                };
            }
        }
        let owners = std::mem::take(&mut self.owners);
        let mut index = 0;
        self.findings.retain(|_| {
            let keep = owners.get(index).is_none_or(|check| selected(check));
            index += 1;
            keep
        });
        self
    }

    /// A source error: incomplete with the sanitized message; full detail
    /// goes to the log only.
    pub fn failed(&mut self, check: &'static str, category: Category, error: &SeerError) {
        tracing::debug!(check, error = %error, "audit check failed");
        self.incomplete(check, category, error.sanitized_message());
    }

    /// A failed TLS inspection, for each of `checks`: not applicable where
    /// nothing serves HTTPS ([`AuditContext::no_https_listener`]),
    /// otherwise incomplete.
    pub fn inspection_failed(
        &mut self,
        checks: &[(&'static str, Category)],
        error: &SeerError,
        no_listener: bool,
    ) {
        for &(check, category) in checks {
            if no_listener {
                self.not_applicable(check, category, "no HTTPS listener");
            } else {
                self.failed(check, category, error);
            }
        }
    }
}

/// An adapter's async entry point.
pub(crate) type Runner = for<'a> fn(&'a AuditContext<'a>) -> BoxFuture<'a, CheckOutput>;

/// One row of [`CHECKS`]: the checks a runner owns (so they can be marked
/// incomplete if it misses the deadline) and the runner.
pub(crate) struct CheckSpec {
    pub checks: &'static [(&'static str, Category)],
    pub run: Runner,
    /// True when the check asks an outside service about the domain (a
    /// reputation or routing service, a CA's OCSP responder or CRL, a CT
    /// log), not the domain's own hosts, its DNS or its registry, so
    /// `third_party = false` can leave it out.
    pub third_party: bool,
    /// `Some(what it does)` when the check runs only if a caller names it
    /// in `with` (or in `only`, by its check name): a slow outside source,
    /// or a probe that sends requests a passive lookup would not. The text
    /// is what `seer audit --list-checks` shows beside it.
    pub opt_in: Option<&'static str>,
    /// True when the check sends the host requests a lookup would not
    /// (unusual headers, guessed paths, TCP connects to other ports, a
    /// burst of guessed names). Such a check is opt-in too, and runs only
    /// where the caller allows active probes (the CLI), never for a server
    /// that audits on other people's behalf.
    pub active: bool,
}

/// The reason recorded for a check the caller left out.
pub(crate) const SKIPPED: &str = "skipped";

/// The `with` entry that turns on every opt-in check (active probes still
/// only where they are allowed).
pub const WITH_ALL: &str = "all";

/// The reason recorded for an opt-in check nobody asked for (its
/// `CheckRun` status in JSON, a stable string).
pub const OPT_IN: &str = "opt-in: name it in --with (or [audit] with) to run it";

/// The reason recorded for a third-party check when third-party checks are off.
pub(crate) const THIRD_PARTY_OFF: &str = "third-party checks are off";

/// The reason recorded for an active probe where active probes are off.
pub(crate) const ACTIVE_OFF: &str = "active probe: runs only from the seer CLI";

/// Which checks a run includes: `only` (empty = all) minus `skip`, each a
/// check name as [`CheckRun`] reports it or a category name; third-party
/// checks only when `third_party`; an opt-in check only when `with` or
/// `only` names it by its check name.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Selection<'a> {
    pub only: &'a [String],
    pub skip: &'a [String],
    pub with: &'a [String],
    pub third_party: bool,
    /// Whether active probes ([`CheckSpec::active`]) may run.
    pub allow_active: bool,
}

impl Selection<'_> {
    /// Everything: what a run with no options includes.
    #[cfg(test)]
    pub(crate) const ALL: Selection<'static> = Selection {
        only: &[],
        skip: &[],
        with: &[],
        third_party: true,
        allow_active: false,
    };

    pub(crate) fn includes(&self, spec: &CheckSpec, check: &str, category: Category) -> bool {
        let named = |names: &[String]| names.iter().any(|n| n == check || n == category.as_str());
        let asked = |names: &[String]| names.iter().any(|n| n == check);
        let chosen = if spec.opt_in.is_some() {
            asked(self.with) || asked(self.only) || self.with.iter().any(|n| n == WITH_ALL)
        } else {
            self.only.is_empty() || named(self.only)
        };
        (self.third_party || !spec.third_party) && chosen && !named(self.skip)
    }

    /// Errors on a selector that names no check and no category, or a
    /// `with` entry that names no opt-in check (opt-ins are chosen by check
    /// name, and the rest run already).
    pub(crate) fn validate(&self, specs: &[CheckSpec]) -> Result<()> {
        let check = |name: &str| {
            specs
                .iter()
                .flat_map(|s| s.checks.iter())
                .any(|(check, _)| *check == name)
        };
        let opt_in = |name: &str| {
            specs
                .iter()
                .filter(|s| s.opt_in.is_some())
                .flat_map(|s| s.checks.iter())
                .any(|(check, _)| *check == name)
        };
        let known = |name: &str| check(name) || Category::ALL.iter().any(|c| c.as_str() == name);
        let with = self.with.iter().filter(|n| *n != WITH_ALL);
        if let Some(name) = with.clone().find(|n| known(n) && !opt_in(n)) {
            let what = if check(name) {
                "runs by default"
            } else {
                "is a category"
            };
            return Err(SeerError::InvalidInput(format!(
                "\"{name}\" {what}; --with (and [audit] with) takes opt-in check names or \"{WITH_ALL}\" (opt-in checks: {})",
                specs
                    .iter()
                    .filter(|s| s.opt_in.is_some())
                    .flat_map(|s| s.checks.iter().map(|(c, _)| *c))
                    .collect::<Vec<_>>()
                    .join(", ")
            )));
        }
        match self
            .only
            .iter()
            .chain(self.skip)
            .chain(with)
            .find(|n| !known(n))
        {
            None => Ok(()),
            Some(unknown) => {
                let mut names: Vec<&str> = Category::ALL.iter().map(|c| c.as_str()).collect();
                for (check, _) in specs.iter().flat_map(|s| s.checks.iter()) {
                    if !names.contains(check) {
                        names.push(check);
                    }
                }
                Err(SeerError::InvalidInput(format!(
                    "unknown audit check \"{unknown}\" (known: {})",
                    names.join(", ")
                )))
            }
        }
    }
}

/// Every adapter the audit runs.
pub(crate) static CHECKS: &[CheckSpec] = &[
    registration::SPEC,
    email::SPEC,
    dkim::SPEC,
    web::HEADERS,
    web::UPGRADE,
    web::SECURITY_TXT,
    web::HTTPS_RECORD,
    content::SPEC,
    exposure::SPEC,
    probes::CORS,
    probes::FILES,
    probes::PORTS,
    tls::SPEC,
    ct::SPEC,
    revocation::SPEC,
    dns::DNSSEC,
    dns::DELEGATION,
    dns::WILDCARD,
    probes::GUESS,
    dependencies::SPEC,
    smtp::SPEC,
    reputation::BLOCKLIST,
    reputation::RPKI,
    takeover::SPEC,
];

/// Every finding id any adapter can emit (for the id-contract test).
#[cfg(test)]
pub(crate) fn all_ids() -> Vec<&'static str> {
    let lists: &[&[&str]] = &[
        registration::IDS,
        dependencies::IDS,
        smtp::IDS,
        reputation::IDS,
        email::IDS,
        dkim::IDS,
        web::IDS,
        content::IDS,
        exposure::IDS,
        probes::IDS,
        tls::IDS,
        ct::IDS,
        revocation::IDS,
        dns::IDS,
        takeover::IDS,
    ];
    lists.iter().flat_map(|ids| ids.iter().copied()).collect()
}

/// Runs the selected `specs` concurrently, all bounded by one `deadline`.
/// A spec with no selected check does not run; a deselected check is
/// recorded as not applicable ([`SKIPPED`]) and its findings are dropped.
pub(crate) async fn run_specs(
    specs: &[CheckSpec],
    ctx: &AuditContext<'_>,
    deadline: Duration,
    selection: Selection<'_>,
) -> CheckOutput {
    let until = tokio::time::Instant::now() + deadline;
    let outputs = futures::future::join_all(specs.iter().map(|spec| async move {
        let selected = |check: &str| {
            spec.checks
                .iter()
                .any(|&(c, category)| c == check && selection.includes(spec, c, category))
        };
        if spec.active
            && !selection.allow_active
            && spec.checks.iter().any(|(check, _)| selected(check))
        {
            let mut output = CheckOutput::default();
            for &(check, category) in spec.checks {
                output.not_applicable(check, category, ACTIVE_OFF);
            }
            return output;
        }
        if !spec.checks.iter().any(|(check, _)| selected(check)) {
            let skipped = selection.skip.iter().any(|n| {
                spec.checks
                    .iter()
                    .any(|(check, category)| n == check || n == category.as_str())
            });
            let reason = if skipped {
                SKIPPED
            } else if spec.third_party && !selection.third_party {
                THIRD_PARTY_OFF
            } else if spec.opt_in.is_some() {
                OPT_IN
            } else {
                SKIPPED
            };
            let mut output = CheckOutput::default();
            for &(check, category) in spec.checks {
                output.not_applicable(check, category, reason);
            }
            return output;
        }
        match tokio::time::timeout_at(until, (spec.run)(ctx)).await {
            Ok(output) => output.keeping(selected),
            Err(_) => {
                let mut output = CheckOutput::default();
                for &(check, category) in spec.checks {
                    output.incomplete(check, category, "deadline exceeded");
                }
                output.keeping(selected)
            }
        }
    }))
    .await;
    let mut all = CheckOutput::default();
    for output in outputs {
        all.runs.extend(output.runs);
        all.owners.extend(output.owners);
        all.findings.extend(output.findings);
    }
    all
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn listed_counts_what_it_leaves_out() {
        let items: Vec<String> = ["a", "b", "c"].map(String::from).into();
        assert_eq!(listed(&items, 3, ", "), "a, b, c");
        assert_eq!(listed(&items, 2, "; "), "a; b; +1 more");
    }

    /// Regression: an estate host with no HTTPS listener (a mail host named
    /// in CT) left every TLS check incomplete, so the host was held at A
    /// and the estate was never complete.
    #[test]
    fn a_failed_inspection_is_not_applicable_only_without_a_listener() {
        let checks = tls::SPEC.checks.iter().chain(revocation::SPEC.checks);
        let checks: Vec<_> = checks.copied().collect();
        let error = SeerError::SslError("connection refused".into());
        for (no_listener, na) in [(true, true), (false, false)] {
            let mut out = CheckOutput::default();
            out.inspection_failed(&checks, &error, no_listener);
            assert_eq!(out.runs.len(), 5);
            assert!(out
                .runs
                .iter()
                .all(
                    |r| matches!(r.status, CheckStatus::NotApplicable { .. }) == na
                        && matches!(r.status, CheckStatus::Incomplete { .. }) != na
                ));
        }
    }

    fn instant<'a>(_: &'a AuditContext<'a>) -> BoxFuture<'a, CheckOutput> {
        Box::pin(async {
            let mut out = CheckOutput::default();
            out.ran("fast", Category::Dns, Vec::new());
            out
        })
    }

    fn never<'a>(_: &'a AuditContext<'a>) -> BoxFuture<'a, CheckOutput> {
        Box::pin(futures::future::pending())
    }

    const SPECS: &[CheckSpec] = &[
        CheckSpec {
            checks: &[("fast", Category::Dns)],
            run: instant,
            third_party: false,
            opt_in: None,
            active: false,
        },
        CheckSpec {
            checks: &[("slow.a", Category::Web), ("slow.b", Category::Web)],
            run: never,
            third_party: false,
            opt_in: None,
            active: false,
        },
    ];

    /// The email and SMTP checks read one posture lookup: before, the SMTP
    /// prober ran the whole posture fan-out again on its own resolver.
    #[tokio::test]
    async fn email_and_smtp_checks_share_one_posture_lookup() {
        use crate::dns::test_support::{mock_dns_resolver_default, spawn_mock_dns_fn, MockReply};
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;

        let dmarc_queries = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&dmarc_queries);
        let port = spawn_mock_dns_fn(move |q, _| {
            if q == "_dmarc.m.test" {
                counter.fetch_add(1, Ordering::SeqCst);
            }
            MockReply::NoData
        })
        .await;
        // Separate resolvers, so neither cache can hide a second lookup.
        // A generous timeout: the fixture's 500 ms let a slow Windows runner
        // time out the first send, and hickory's one re-send counted twice.
        let resolver = || mock_dns_resolver_default(port).with_timeout(Duration::from_secs(5));
        let mut auditor = Auditor::new();
        auditor.dns = resolver();
        auditor.smtp = crate::smtp::SmtpProber::new().with_dns(resolver());
        let ctx = AuditContext::new(&auditor, "m.test", "m.test");
        let specs = [email::SPEC, smtp::SPEC];
        let out = run_specs(&specs, &ctx, Duration::from_secs(10), Selection::ALL).await;

        assert!(
            out.runs.iter().any(|r| r.check == "email.smtp-tls"),
            "{:?}",
            out.runs
        );
        assert_eq!(dmarc_queries.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn a_hanging_check_is_incomplete_and_the_rest_still_report() {
        let auditor = Auditor::new();
        let ctx = AuditContext::new(&auditor, "example.com", "example.com");
        let out = run_specs(SPECS, &ctx, Duration::from_millis(50), Selection::ALL).await;
        assert_eq!(out.runs.len(), 3);
        assert_eq!(out.runs[0].status, CheckStatus::Ran);
        for run in &out.runs[1..] {
            assert_eq!(
                run.status,
                CheckStatus::Incomplete {
                    reason: "deadline exceeded".into()
                }
            );
        }
    }

    fn finds<'a>(_: &'a AuditContext<'a>) -> BoxFuture<'a, CheckOutput> {
        Box::pin(async {
            let finding =
                |id| Finding::new(id, Category::Tls, crate::audit::Severity::Low, "h", "t");
            let mut out = CheckOutput::default();
            out.ran("pair.a", Category::Tls, vec![finding("tls.a.x")]);
            out.ran("pair.b", Category::Tls, vec![finding("tls.b.x")]);
            out
        })
    }

    const SELECTABLE: &[CheckSpec] = &[
        CheckSpec {
            checks: &[("fast", Category::Dns)],
            run: instant,
            third_party: true,
            opt_in: None,
            active: false,
        },
        CheckSpec {
            checks: &[("pair.a", Category::Tls), ("pair.b", Category::Tls)],
            run: finds,
            third_party: false,
            opt_in: None,
            active: false,
        },
        // Would hang: proves a spec with nothing selected never runs.
        CheckSpec {
            checks: &[("slow.a", Category::Web)],
            run: never,
            third_party: false,
            opt_in: None,
            active: false,
        },
    ];

    async fn select(only: &[&str], skip: &[&str], third_party: bool) -> CheckOutput {
        let auditor = Auditor::new();
        let ctx = AuditContext::new(&auditor, "example.com", "example.com");
        let names = |n: &[&str]| n.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        let (only, skip) = (names(only), names(skip));
        let selection = Selection {
            only: &only,
            skip: &skip,
            with: &[],
            third_party,
            allow_active: false,
        };
        run_specs(SELECTABLE, &ctx, Duration::from_secs(5), selection).await
    }

    fn statuses(out: &CheckOutput) -> Vec<(&str, bool)> {
        out.runs
            .iter()
            .map(|r| (r.check, r.status == CheckStatus::Ran))
            .collect()
    }

    #[tokio::test]
    async fn a_skipped_check_does_not_run_and_reports_no_finding() {
        // One check of a two-check spec: the other is skipped, and its
        // finding goes with it.
        let out = select(&[], &["pair.b", "web"], true).await;
        assert_eq!(
            statuses(&out),
            [
                ("fast", true),
                ("pair.a", true),
                ("pair.b", false),
                ("slow.a", false)
            ]
        );
        let ids: Vec<&str> = out.findings.iter().map(|f| f.id).collect();
        assert_eq!(ids, ["tls.a.x"]);
        assert_eq!(
            out.runs[2].status,
            CheckStatus::NotApplicable {
                reason: SKIPPED.into()
            }
        );
    }

    #[tokio::test]
    async fn only_selects_by_check_or_category_and_skip_wins() {
        let out = select(&["tls", "fast"], &["pair.a"], true).await;
        assert_eq!(
            statuses(&out),
            [
                ("fast", true),
                ("pair.a", false),
                ("pair.b", true),
                ("slow.a", false)
            ]
        );
    }

    #[tokio::test]
    async fn third_party_checks_can_be_left_out() {
        let out = select(&["dns", "tls"], &[], false).await;
        assert_eq!(statuses(&out)[0], ("fast", false));
        assert!(out.findings.len() == 2);
    }

    const OPT_INS: &[CheckSpec] = &[
        CheckSpec {
            checks: &[("fast", Category::Dns)],
            run: instant,
            third_party: false,
            opt_in: Some("test opt-in"),
            active: false,
        },
        CheckSpec {
            checks: &[("pair.a", Category::Tls), ("pair.b", Category::Tls)],
            run: finds,
            third_party: false,
            opt_in: None,
            active: false,
        },
    ];

    async fn select_with(only: &[&str], skip: &[&str], with: &[&str]) -> CheckOutput {
        select_specs(OPT_INS, only, skip, with, false).await
    }

    async fn select_specs(
        specs: &[CheckSpec],
        only: &[&str],
        skip: &[&str],
        with: &[&str],
        allow_active: bool,
    ) -> CheckOutput {
        let auditor = Auditor::new();
        let ctx = AuditContext::new(&auditor, "example.com", "example.com");
        let names = |n: &[&str]| n.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        let (only, skip, with) = (names(only), names(skip), names(with));
        let selection = Selection {
            only: &only,
            skip: &skip,
            with: &with,
            third_party: true,
            allow_active,
        };
        run_specs(specs, &ctx, Duration::from_secs(5), selection).await
    }

    #[tokio::test]
    async fn an_active_probe_runs_only_where_the_caller_allows_it() {
        const ACTIVE: &[CheckSpec] = &[CheckSpec {
            checks: &[("fast", Category::Dns)],
            run: instant,
            third_party: false,
            opt_in: Some("test opt-in"),
            active: true,
        }];
        // Named, but active probes are off here (a server): it says so.
        let out = select_specs(ACTIVE, &[], &[], &["fast"], false).await;
        assert_eq!(
            out.runs[0].status,
            CheckStatus::NotApplicable {
                reason: ACTIVE_OFF.into()
            }
        );
        // Allowed but not named: still opt-in.
        let out = select_specs(ACTIVE, &[], &[], &[], true).await;
        assert_eq!(
            out.runs[0].status,
            CheckStatus::NotApplicable {
                reason: OPT_IN.into()
            }
        );
        assert_eq!(
            statuses(&select_specs(ACTIVE, &[], &[], &["fast"], true).await)[0],
            ("fast", true)
        );
    }

    #[tokio::test]
    async fn an_opt_in_check_runs_only_when_named() {
        // Not asked for: not applicable, with the opt-in reason.
        let out = select_with(&[], &[], &[]).await;
        assert_eq!(statuses(&out)[0], ("fast", false));
        assert_eq!(
            out.runs[0].status,
            CheckStatus::NotApplicable {
                reason: OPT_IN.into()
            }
        );
        // Its category in `only` is not enough; its name is.
        assert_eq!(
            statuses(&select_with(&["dns"], &[], &[]).await)[0],
            ("fast", false)
        );
        assert_eq!(
            statuses(&select_with(&["fast"], &[], &[]).await)[0],
            ("fast", true)
        );
        let out = select_with(&[], &[], &["fast"]).await;
        assert_eq!(
            statuses(&out),
            [("fast", true), ("pair.a", true), ("pair.b", true)]
        );
        // Skip still wins, and says so.
        let out = select_with(&[], &["fast"], &["fast"]).await;
        assert_eq!(
            out.runs[0].status,
            CheckStatus::NotApplicable {
                reason: SKIPPED.into()
            }
        );
    }

    #[tokio::test]
    async fn with_all_runs_every_opt_in_check_and_skip_still_wins() {
        let out = select_with(&[], &[], &[WITH_ALL]).await;
        assert_eq!(statuses(&out)[0], ("fast", true));
        let out = select_with(&[], &["fast"], &[WITH_ALL]).await;
        assert_eq!(statuses(&out)[0], ("fast", false));
        // `all` is a `with` word only, and validates there.
        let with = [WITH_ALL.to_string()];
        let selection = Selection {
            with: &with,
            ..Selection::ALL
        };
        assert!(selection.validate(CHECKS).is_ok());
        let selection = Selection {
            only: &with,
            ..Selection::ALL
        };
        assert!(selection.validate(CHECKS).is_err());
    }

    #[test]
    fn every_opt_in_check_says_what_it_does() {
        for spec in CHECKS.iter().filter(|s| s.opt_in.is_some()) {
            assert!(
                spec.opt_in.is_some_and(|about| !about.is_empty()),
                "{:?}",
                spec.checks
            );
        }
        let names: Vec<_> = crate::audit::audit_checks()
            .into_iter()
            .filter(|c| c.opt_in.is_some())
            .map(|c| c.check)
            .collect();
        assert!(names.contains(&"web.exposure") && names.contains(&"dns.guess"));
    }

    #[test]
    fn an_unknown_selector_is_an_error_naming_the_known_ones() {
        let bad = ["tls.cypher".to_string()];
        let selection = Selection {
            only: &[],
            skip: &bad,
            with: &[],
            third_party: true,
            allow_active: false,
        };
        let err = selection.validate(CHECKS).unwrap_err().to_string();
        assert!(
            err.contains("tls.cypher") && err.contains("tls.cipher"),
            "{err}"
        );
        // Every real check and category validates.
        let all: Vec<String> = CHECKS
            .iter()
            .flat_map(|s| s.checks.iter().map(|(c, _)| c.to_string()))
            .chain(Category::ALL.iter().map(|c| c.as_str().to_string()))
            .collect();
        let selection = Selection {
            only: &all,
            skip: &[],
            with: &[],
            third_party: true,
            allow_active: false,
        };
        assert!(selection.validate(CHECKS).is_ok());

        // Regression: a category in `with` was accepted and chose nothing.
        let web = ["web".to_string()];
        let selection = Selection {
            with: &web,
            ..Selection::ALL
        };
        let err = selection.validate(CHECKS).unwrap_err().to_string();
        assert!(
            err.contains("\"web\"") && err.contains("web.exposure"),
            "{err}"
        );

        // Regression: a default check in `with` was accepted and did
        // nothing (`--only tls --with email.dkim` ran no DKIM check).
        let dkim = ["email.dkim".to_string()];
        let selection = Selection {
            with: &dkim,
            ..Selection::ALL
        };
        let err = selection.validate(CHECKS).unwrap_err().to_string();
        assert!(err.contains("runs by default"), "{err}");
    }

    /// Regression: an opt-in check named in `with` but left out because
    /// third-party checks were off said "name it in --with".
    #[tokio::test]
    async fn a_named_third_party_check_says_third_party_is_off() {
        const THIRD: &[CheckSpec] = &[CheckSpec {
            checks: &[("fast", Category::Dns)],
            run: instant,
            third_party: true,
            opt_in: Some("test opt-in"),
            active: false,
        }];
        let auditor = Auditor::new();
        let ctx = AuditContext::new(&auditor, "example.com", "example.com");
        let with = ["fast".to_string()];
        let selection = Selection {
            with: &with,
            third_party: false,
            ..Selection::ALL
        };
        let out = run_specs(THIRD, &ctx, Duration::from_secs(5), selection).await;
        assert_eq!(
            out.runs[0].status,
            CheckStatus::NotApplicable {
                reason: THIRD_PARTY_OFF.into()
            }
        );
    }

    #[test]
    fn only_the_checks_that_ask_outside_services_are_third_party() {
        let third: Vec<&str> = CHECKS
            .iter()
            .filter(|s| s.third_party)
            .flat_map(|s| s.checks.iter().map(|(c, _)| *c))
            .collect();
        assert_eq!(
            third,
            [
                "web.exposure",
                "tls.ct-issuers",
                "tls.revocation",
                "email.blocklist",
                "dns.rpki"
            ]
        );
    }

    #[test]
    fn ids_are_unique_and_well_formed() {
        let ids = all_ids();
        let mut seen = std::collections::HashSet::new();
        for id in &ids {
            assert!(seen.insert(*id), "duplicate id {id}");
            let parts: Vec<&str> = id.split('.').collect();
            assert_eq!(
                parts.len(),
                3,
                "{id} must be <category>.<check>.<condition>"
            );
            assert!(
                Category::ALL.iter().any(|c| c.as_str() == parts[0]),
                "{id}: unknown category"
            );
            assert!(
                parts[1..].iter().all(|p| !p.is_empty()
                    && p.chars()
                        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')),
                "{id}: not kebab-case"
            );
        }
    }
}
