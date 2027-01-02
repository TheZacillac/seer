//! The estate audit: one domain and every live host found under it.
//!
//! [`Auditor::audit_estate`] audits the domain in full, enumerates its
//! subdomains from Certificate Transparency, keeps the ones that resolve
//! (or whose CNAME points at nothing, audited for `takeover` alone: that is
//! what a dangling record looks like),
//! and audits each of those for what is theirs alone: the `web`, `tls` and
//! `takeover` categories (registration, mail and DNS belong to the domain
//! and are graded once, on it). Opt-in checks never run on a host, from
//! `--with` or `[audit] with`, and a host that refuses HTTPS (a mail or VPN
//! host named in CT) has `web.headers` and the TLS checks not applicable
//! rather than a High and incomplete checks.
//! [`EstateReport`] rolls the results up: the worst grade, each finding
//! with the hosts that have it, and one gate.
//!
//! The names are checked in DNS under the audit timeout, and the number of
//! hosts audited is capped ([`EstateOptions::limit`]), dangling hosts and
//! the site's own `www` first, then in alphabetical order; a capped or
//! cut-short enumeration or DNS check is said in the report, never hidden.

use std::collections::BTreeMap;

use futures::stream::{self, StreamExt};
use serde::{Deserialize, Serialize};

use super::{AuditOptions, AuditSummary, Auditor, Severity};
use crate::dns::{DnsResolver, RecordType};
use crate::error::Result;
use crate::grade::Letter;
use crate::subdomains::SubdomainEnumerator;

/// The categories a host under the domain is audited for.
const HOST_CATEGORIES: [&str; 3] = ["web", "tls", "takeover"];

/// Default cap on the hosts audited beside the domain itself.
pub const ESTATE_DEFAULT_LIMIT: usize = 25;
/// Largest accepted cap: each host costs a full web and TLS probe.
pub const ESTATE_MAX_LIMIT: usize = 200;

/// How an estate audit runs.
#[derive(Debug, Clone)]
pub struct EstateOptions {
    /// Hosts audited beside the domain, at most (clamped to 1–200).
    pub limit: usize,
    /// Hosts audited at once.
    pub concurrency: usize,
    /// The gate and check selection applied to every audit. `only` narrows
    /// the domain's audit; hosts are always limited to their categories.
    pub audit: AuditOptions,
}

impl Default for EstateOptions {
    fn default() -> Self {
        Self {
            limit: ESTATE_DEFAULT_LIMIT,
            concurrency: 4,
            audit: AuditOptions::default(),
        }
    }
}

/// One finding and the hosts that have it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EstateFinding {
    pub id: String,
    pub severity: Severity,
    pub title: String,
    /// Sorted.
    pub hosts: Vec<String>,
}

/// The rolled-up audit of a domain and its live hosts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EstateReport {
    /// The domain (normalized).
    pub domain: String,
    /// The lowest grade among the domain and its hosts; `None` when
    /// nothing could be graded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub worst: Option<Letter>,
    /// The domain's own, full audit.
    pub apex: AuditSummary,
    /// Each live host's audit, worst grade first.
    pub hosts: Vec<AuditSummary>,
    /// Subdomains the CT logs named.
    pub hosts_found: usize,
    /// Of those, the ones that resolve, plus those left with a CNAME that
    /// does not.
    pub hosts_live: usize,
    /// True when live hosts were left out by the cap, or the enumeration
    /// itself was cut short.
    pub truncated: bool,
    /// Every finding above Info with the hosts that have it, severity
    /// descending.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub findings: Vec<EstateFinding>,
    /// False when any audit was incomplete.
    pub complete: bool,
    /// Every audit passed its gate.
    pub passed: bool,
    /// Advisory notes (hosts that could not be audited, the cap).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
}

impl Auditor {
    /// Audits `domain` and the live hosts CT knows under it.
    ///
    /// # Errors
    /// For input that fails normalization or a bad check selection, and
    /// when the CT logs cannot be read: without the host list there is no
    /// estate to report.
    pub async fn audit_estate(
        &self,
        enumerator: &SubdomainEnumerator,
        domain: &str,
        options: EstateOptions,
    ) -> Result<EstateReport> {
        let domain = super::audited_name(domain)?;
        let limit = options.limit.clamp(1, ESTATE_MAX_LIMIT);
        let concurrency = options.concurrency.max(1);
        let (apex, enumerated) = tokio::join!(
            self.audit(&domain, options.audit.clone()),
            enumerator.enumerate(&domain)
        );
        let apex = apex?;
        let enumerated = enumerated?;

        let until = tokio::time::Instant::now() + self.deadline;
        let (found, unchecked) =
            live_hosts(&self.dns, &enumerated.subdomains, concurrency.max(8), until).await;
        let takeover_skipped = self
            .skip
            .iter()
            .chain(&options.audit.skip)
            .any(|s| s.trim() == "takeover");
        let (mut live, mut resolving, mut unknown) = (Vec::new(), Vec::new(), Vec::new());
        for (host, liveness) in found {
            match liveness {
                // First: they are the cheapest to audit and the likeliest
                // to matter, so the cap never drops them for a web host.
                Liveness::Dangling if !takeover_skipped => live.push((host, true)),
                // The site's own `www` leads the rest, which are in
                // alphabetical order, so the cap never drops it either.
                Liveness::Resolves if is_own_www(&host, &domain) => {
                    resolving.insert(0, (host, false));
                }
                Liveness::Resolves => resolving.push((host, false)),
                Liveness::Unknown => unknown.push(host),
                Liveness::Dangling | Liveness::Dead => {}
            }
        }
        live.append(&mut resolving);

        let mut notes = Vec::new();
        let hosts_live = live.len();
        let mut truncated = enumerated.truncated;
        if truncated {
            notes.push("The certificate-log enumeration was cut short.".to_string());
        }
        if unchecked > 0 {
            truncated = true;
            notes.push(format!(
                "{unchecked} host name(s) were not checked in DNS before the deadline."
            ));
        }
        if !unknown.is_empty() {
            let shown = unknown.iter().take(5).cloned().collect::<Vec<_>>();
            let more = if unknown.len() > shown.len() {
                ", …"
            } else {
                ""
            };
            notes.push(format!(
                "{} host(s) could not be audited: the DNS lookup failed ({}{more})",
                unknown.len(),
                shown.join(", ")
            ));
        }
        if hosts_live > limit {
            truncated = true;
            notes.push(cap_note(hosts_live, limit));
        }
        let host_options = host_options(&options.audit);
        type Audited = (String, Result<super::AuditReport>);
        let audited: Vec<Audited> = stream::iter(live.into_iter().take(limit))
            .map(|(host, dangling)| {
                let mut options = host_options.clone();
                if dangling {
                    options.only = vec!["takeover".to_string()];
                }
                let below_domain = !is_own_www(&host, &domain);
                async move {
                    let outcome = self.audit_inner(&host, options, below_domain).await;
                    (host, outcome)
                }
            })
            // Unordered: `roll_up` sorts the hosts, and `buffered` would
            // leave slots idle while a slow audit holds the queue's head.
            .buffer_unordered(concurrency)
            .collect()
            .await;
        let mut unaudited = !unknown.is_empty();
        let mut hosts = Vec::new();
        for (host, outcome) in audited {
            match outcome {
                Ok(report) => hosts.push(AuditSummary {
                    domain: report.host.clone(),
                    ..report.summary()
                }),
                Err(e) => {
                    unaudited = true;
                    notes.push(format!(
                        "{host} could not be audited: {}",
                        e.sanitized_message()
                    ));
                }
            }
        }
        Ok(roll_up(
            apex.summary(),
            hosts,
            enumerated.subdomains.len(),
            hosts_live,
            truncated,
            unaudited,
            notes,
        ))
    }
}

/// The note for an estate with more live hosts than `limit`, which can be
/// raised only below [`ESTATE_MAX_LIMIT`].
fn cap_note(hosts_live: usize, limit: usize) -> String {
    let advice = if limit < ESTATE_MAX_LIMIT {
        "raise the limit to cover more"
    } else {
        "the most one estate audit covers"
    };
    format!("{hosts_live} live hosts; the first {limit} were audited ({advice}).")
}

/// The options each host's audit runs with. Opt-in checks are skipped by
/// name: `[audit] with` in the config would otherwise turn them back on
/// for every host (active probes included), and `--with` never reaches
/// hosts either. The CT issuer check reads the whole domain's
/// certificates, so the domain's own audit covers it once.
fn host_options(audit: &AuditOptions) -> AuditOptions {
    let mut skip = audit.skip.clone();
    skip.extend(
        super::checks::CHECKS
            .iter()
            .filter(|s| s.opt_in.is_some())
            .flat_map(|s| s.checks.iter().map(|(c, _)| c.to_string())),
    );
    AuditOptions {
        only: HOST_CATEGORIES.iter().map(|c| c.to_string()).collect(),
        skip,
        with: Vec::new(),
        ..audit.clone()
    }
}

/// What DNS says about a host found in the CT logs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Liveness {
    /// It has an address: there is something to probe.
    Resolves,
    /// No address, but a CNAME: its target is gone, which is what an
    /// abandoned provider resource leaves behind.
    Dangling,
    /// Nothing is published any more.
    Dead,
    /// A lookup failed, so none of the above is known.
    Unknown,
}

/// The [`Liveness`] of each name in `names`, in their order, looked up
/// `concurrency` at a time until `until`; the second value counts the names
/// not looked up by then. Unordered, then put back in order: `buffered`
/// would start nothing new while a slow lookup holds the head of its queue.
async fn live_hosts(
    dns: &DnsResolver,
    names: &[String],
    concurrency: usize,
    until: tokio::time::Instant,
) -> (Vec<(String, Liveness)>, usize) {
    // Collected first: a lazy closure in the stream trips the borrow
    // checker's higher-ranked lifetimes (the future is then not `Send`).
    let lookups: Vec<_> = names
        .iter()
        .enumerate()
        .map(|(i, host)| async move { (i, liveness(dns, host).await) })
        .collect();
    let mut found: Vec<(usize, Liveness)> = stream::iter(lookups)
        .buffer_unordered(concurrency)
        .take_until(tokio::time::sleep_until(until))
        .collect()
        .await;
    found.sort_unstable_by_key(|(i, _)| *i);
    let unchecked = names.len() - found.len();
    let found = found
        .into_iter()
        .map(|(i, liveness)| (names[i].clone(), liveness))
        .collect();
    (found, unchecked)
}

/// A and AAAA go out together; the CNAME is asked only when neither
/// found an address, since most names resolve.
async fn liveness(dns: &DnsResolver, host: &str) -> Liveness {
    let (a, aaaa) = tokio::join!(
        dns.resolve(host, RecordType::A, None),
        dns.resolve(host, RecordType::AAAA, None),
    );
    let found = |r: &Result<Vec<_>>| r.as_ref().is_ok_and(|records| !records.is_empty());
    if found(&a) || found(&aaaa) {
        return Liveness::Resolves;
    }
    // With a failed address lookup, a CNAME alone proves nothing.
    if a.is_err() || aaaa.is_err() {
        return Liveness::Unknown;
    }
    // Asked only now: most names resolve, and a CNAME query for each would
    // add a third of the estate's DNS traffic for nothing.
    match dns.resolve(host, RecordType::CNAME, None).await {
        Ok(records) if !records.is_empty() => Liveness::Dangling,
        Ok(_) => Liveness::Dead,
        Err(_) => Liveness::Unknown,
    }
}

/// Folds the audits into one report. `unaudited` (a host that could not be
/// audited, said in `notes`) makes the estate incomplete. Pure.
fn roll_up(
    apex: AuditSummary,
    mut hosts: Vec<AuditSummary>,
    hosts_found: usize,
    hosts_live: usize,
    truncated: bool,
    unaudited: bool,
    notes: Vec<String>,
) -> EstateReport {
    let grade = |s: &AuditSummary| s.grade;
    // Worst first; ungraded hosts last, then by name.
    hosts.sort_by(|a, b| {
        let key = |s: &AuditSummary| (grade(s).is_none(), grade(s));
        key(a).cmp(&key(b)).then_with(|| a.domain.cmp(&b.domain))
    });
    let all = || std::iter::once(&apex).chain(hosts.iter());
    let worst = all().filter_map(grade).min();
    let mut by_id: BTreeMap<String, EstateFinding> = BTreeMap::new();
    for summary in all() {
        for f in summary
            .findings
            .iter()
            .filter(|f| f.severity > Severity::Info)
        {
            let entry = by_id.entry(f.id.clone()).or_insert_with(|| EstateFinding {
                id: f.id.clone(),
                severity: f.severity,
                title: f.title.clone(),
                hosts: Vec::new(),
            });
            entry.severity = entry.severity.max(f.severity);
            entry.hosts.push(f.host.clone());
        }
    }
    let mut findings: Vec<EstateFinding> = by_id
        .into_values()
        .map(|mut f| {
            f.hosts.sort();
            f.hosts.dedup();
            f
        })
        .collect();
    findings.sort_by(|a, b| b.severity.cmp(&a.severity).then_with(|| a.id.cmp(&b.id)));
    EstateReport {
        domain: apex.domain.clone(),
        worst,
        complete: !unaudited && all().all(|s| s.complete),
        passed: all().all(|s| s.passed),
        apex,
        hosts,
        hosts_found,
        hosts_live,
        truncated,
        findings,
        notes,
    }
}

/// The site's own `www`, which owes an HTTPS listener as the domain does; a
/// mail or VPN host below it does not.
fn is_own_www(host: &str, domain: &str) -> bool {
    host.strip_prefix("www.") == Some(domain)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit::SummaryFinding;
    use crate::dns::test_support::{mock_dns_resolver_default, spawn_mock_dns_fn, MockReply};
    use hickory_resolver::proto::op::ResponseCode;
    use hickory_resolver::proto::rr::rdata::{A, AAAA, CNAME};
    use hickory_resolver::proto::rr::{Name, RData, RecordType as WireType};
    use std::time::Duration;

    /// Regression: the note said to raise a limit already at its maximum.
    #[test]
    fn the_cap_note_advises_a_higher_limit_only_when_there_is_one() {
        assert!(cap_note(30, 25).contains("raise the limit"));
        assert!(!cap_note(300, ESTATE_MAX_LIMIT).contains("raise the limit"));
    }

    /// Regression: a subdomain whose CNAME target is gone has no address, so
    /// it was dropped as dead before the takeover check could see it, and a
    /// failed lookup was dropped the same way.
    #[tokio::test]
    async fn a_dangling_cname_is_kept_and_a_failed_lookup_is_unknown() {
        let port = spawn_mock_dns_fn(|qname, qtype| match (qname, qtype) {
            ("live.example.com", WireType::A) => {
                MockReply::Answer(vec![RData::A(A::new(192, 0, 2, 1))])
            }
            ("shop.example.com", WireType::CNAME) => MockReply::Answer(vec![RData::CNAME(CNAME(
                Name::from_ascii("gone.herokudns.com.").unwrap(),
            ))]),
            ("down.example.com", _) => MockReply::Rcode(ResponseCode::ServFail),
            ("v6.example.com", WireType::AAAA) => MockReply::Answer(vec![RData::AAAA(AAAA::new(
                0x2001, 0xdb8, 0, 0, 0, 0, 0, 1,
            ))]),
            // A failed address lookup: the CNAME beside it proves nothing.
            ("half.example.com", WireType::A) => MockReply::Rcode(ResponseCode::ServFail),
            ("half.example.com", WireType::CNAME) => MockReply::Answer(vec![RData::CNAME(CNAME(
                Name::from_ascii("gone.herokudns.com.").unwrap(),
            ))]),
            _ => MockReply::NxDomain,
        })
        .await;
        let dns = mock_dns_resolver_default(port);
        for (host, expected) in [
            ("live.example.com", Liveness::Resolves),
            ("shop.example.com", Liveness::Dangling),
            ("dead.example.com", Liveness::Dead),
            ("down.example.com", Liveness::Unknown),
            ("v6.example.com", Liveness::Resolves),
            ("half.example.com", Liveness::Unknown),
        ] {
            assert_eq!(liveness(&dns, host).await, expected, "{host}");
        }
    }

    /// Regression: the DNS check of the CT names had no overall deadline,
    /// so tens of thousands of names (or a lame zone) could hold the estate
    /// audit for many minutes before the 25 hosts were chosen.
    #[tokio::test]
    async fn the_liveness_stage_stops_at_its_deadline() {
        let port = spawn_mock_dns_fn(|qname, qtype| match (qname, qtype) {
            (q, WireType::A) if q.starts_with("fast") => {
                MockReply::Answer(vec![RData::A(A::new(192, 0, 2, 1))])
            }
            (q, _) if q.starts_with("fast") => MockReply::NoData,
            _ => MockReply::NoReply,
        })
        .await;
        let dns = mock_dns_resolver_default(port);
        let names: Vec<String> = (0..4)
            .flat_map(|i| {
                [
                    format!("fast{i}.example.com"),
                    format!("slow{i}.example.com"),
                ]
            })
            .collect();
        let started = tokio::time::Instant::now();
        let until = started + Duration::from_millis(200);
        let (found, unchecked) = live_hosts(&dns, &names, 8, until).await;
        assert!(started.elapsed() < Duration::from_millis(450));
        assert_eq!(unchecked, 4);
        let fast: Vec<&str> = found.iter().map(|(h, _)| h.as_str()).collect();
        assert_eq!(
            fast,
            [
                "fast0.example.com",
                "fast1.example.com",
                "fast2.example.com",
                "fast3.example.com"
            ]
        );
        assert!(found.iter().all(|(_, l)| *l == Liveness::Resolves));
    }

    /// A host that resolves costs its two address queries, not a CNAME
    /// query as well.
    #[tokio::test]
    async fn a_live_host_is_not_asked_for_its_cname() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;
        let cname_queries = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&cname_queries);
        let port = spawn_mock_dns_fn(move |_, qtype| match qtype {
            WireType::A => MockReply::Answer(vec![RData::A(A::new(192, 0, 2, 1))]),
            WireType::CNAME => {
                counter.fetch_add(1, Ordering::SeqCst);
                MockReply::NoData
            }
            _ => MockReply::NoData,
        })
        .await;
        let dns = mock_dns_resolver_default(port);
        assert_eq!(liveness(&dns, "live.example.com").await, Liveness::Resolves);
        assert_eq!(cname_queries.load(Ordering::SeqCst), 0);
    }

    /// Regression: `www` was excused from serving HTTPS like a mail host.
    #[test]
    fn only_the_sites_own_www_owes_https() {
        assert!(is_own_www("www.example.com", "example.com"));
        for host in ["mail.example.com", "www.shop.example.com", "example.com"] {
            assert!(!is_own_www(host, "example.com"), "{host}");
        }
    }

    fn summary(host: &str, grade: Option<Letter>, findings: &[(&str, Severity)]) -> AuditSummary {
        let count = |s: Severity| findings.iter().filter(|(_, f)| *f == s).count();
        AuditSummary {
            domain: host.to_string(),
            grade,
            score: grade.map(|_| 80),
            passed: count(Severity::Critical) == 0,
            complete: true,
            critical: count(Severity::Critical),
            high: count(Severity::High),
            medium: count(Severity::Medium),
            low: count(Severity::Low),
            info: count(Severity::Info),
            findings: findings
                .iter()
                .map(|(id, severity)| SummaryFinding {
                    id: id.to_string(),
                    severity: *severity,
                    title: format!("{id} title"),
                    host: host.to_string(),
                })
                .collect(),
        }
    }

    #[test]
    fn the_estate_takes_the_worst_grade_and_groups_findings_by_host() {
        let apex = summary(
            "example.com",
            Some(Letter::A),
            &[("web.csp.missing", Severity::Medium)],
        );
        let hosts = vec![
            summary(
                "www.example.com",
                Some(Letter::B),
                &[("web.csp.missing", Severity::Medium)],
            ),
            summary(
                "old.example.com",
                Some(Letter::F),
                &[
                    ("takeover.dangling", Severity::Critical),
                    ("web.https-record.missing", Severity::Info),
                ],
            ),
            summary("quiet.example.com", None, &[]),
        ];
        let report = roll_up(apex, hosts, 9, 3, false, false, vec![]);
        assert_eq!(report.worst, Some(Letter::F));
        assert!(!report.passed, "one failing host fails the estate");
        assert!(report.complete);
        // Worst first, the ungraded host last.
        let order: Vec<&str> = report.hosts.iter().map(|h| h.domain.as_str()).collect();
        assert_eq!(
            order,
            ["old.example.com", "www.example.com", "quiet.example.com"]
        );
        // Severity descending; Info is left out; hosts sorted.
        assert_eq!(report.findings.len(), 2);
        assert_eq!(report.findings[0].id, "takeover.dangling");
        assert_eq!(report.findings[1].id, "web.csp.missing");
        assert_eq!(report.findings[1].hosts, ["example.com", "www.example.com"]);
        assert_eq!((report.hosts_found, report.hosts_live), (9, 3));
    }

    /// Regression: a config `[audit] with` (`tls.ct-issuers`, then
    /// `dns.guess`, `web.ports`, …) was chained back into every host's
    /// audit, active probes included, dangling hosts too.
    #[test]
    fn host_audits_never_run_an_opt_in_check() {
        use crate::audit::checks::{Selection, CHECKS};
        let mut options = host_options(&AuditOptions::default());
        let opt_ins: Vec<_> = CHECKS
            .iter()
            .filter(|s| s.opt_in.is_some())
            .flat_map(|s| s.checks.iter().map(move |c| (s, c)))
            .collect();
        assert!(opt_ins.len() > 1);
        let config_with: Vec<String> = opt_ins.iter().map(|(_, (c, _))| c.to_string()).collect();
        for only in [options.only.clone(), vec!["takeover".to_string()]] {
            options.only = only;
            let selection = Selection {
                only: &options.only,
                skip: &options.skip,
                with: &config_with,
                third_party: true,
                allow_active: true,
            };
            for (spec, (check, category)) in &opt_ins {
                assert!(!selection.includes(spec, check, *category), "{check}");
            }
        }
    }

    /// Regression: every finding was filed under the audited host, so the
    /// apex audit's takeover hit on `www` was listed under the apex.
    #[test]
    fn a_finding_is_listed_under_its_own_host() {
        let mut apex = summary(
            "example.com",
            Some(Letter::F),
            &[("takeover.cname.vulnerable", Severity::Critical)],
        );
        apex.findings[0].host = "www.example.com".into();
        let report = roll_up(apex, vec![], 1, 0, false, false, vec![]);
        assert_eq!(report.findings[0].hosts, ["www.example.com"]);
    }

    #[test]
    fn a_host_that_could_not_be_audited_leaves_the_estate_incomplete() {
        let apex = summary("example.com", Some(Letter::A), &[]);
        let notes = vec!["api.example.com could not be audited: timed out".to_string()];
        let report = roll_up(apex.clone(), vec![], 1, 1, false, true, notes);
        assert!(!report.complete);
        assert!(report.passed);
        assert_eq!(report.worst, Some(Letter::A));
        // Completeness comes from the flag, not from the notes' wording.
        let worded = vec!["api.example.com was skipped".to_string()];
        assert!(!roll_up(apex, vec![], 1, 1, false, true, worded).complete);
    }
}
