//! A roll-up over a list of domains: what expires when, how the
//! registrations are spread over registrars and DNS providers, and how
//! many are locked and signed.
//!
//! [`portfolio`] looks each domain up through [`SmartLookup`] (a few at a
//! time) and [`summarize`] folds the answers into one
//! [`PortfolioSummary`]: expiry buckets, registrar and nameserver-domain
//! counts, transfer-lock and DNSSEC coverage. The list is the caller's —
//! the CLI passes the watchlist or a file.
//!
//! Coverage counts only domains whose registry says something on the
//! matter: a registry that publishes no `*Prohibited` status at all says
//! nothing about locks, so such a domain is in neither the locked nor the
//! unlocked count. At most [`MAX_DOMAINS`] domains are read in one run.

use std::collections::{BTreeMap, HashSet};

use futures::stream::{self, StreamExt};
use jiff::Timestamp;
use serde::{Deserialize, Serialize};

use crate::domain_info::{dnssec_signed, has_lock_vocabulary, has_status_key, DomainInfo};
use crate::error::{Result, SeerError};
use crate::lookup::{LookupResult, SmartLookup};
use crate::psl::registrable_domain;
use crate::validation::normalize_domain;

/// Domains read in one run at most.
pub const MAX_DOMAINS: usize = 1000;

/// Registry lookups in flight.
const CONCURRENCY: usize = 5;

/// The expiry buckets, in days left: fewer than 30 (the shared
/// [`crate::contract::EXPIRING_SOON_DAYS`]), 60 and 90.
const EXPIRY_WINDOWS: [i64; 3] = [crate::contract::EXPIRING_SOON_DAYS, 60, 90];

/// One domain of the portfolio.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortfolioDomain {
    pub domain: String,
    /// False when the registry has no such name.
    pub registered: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub registrar: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires: Option<Timestamp>,
    /// Whole days until expiry; negative once past.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub days_left: Option<i64>,
    /// The registrable domains of the nameservers (`cloudflare.com`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dns_providers: Vec<String>,
    /// Transfer lock set; `None` when the registry publishes no lock status.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub locked: Option<bool>,
    /// DNSSEC delegation signed; `None` when the registry does not say.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dnssec: Option<bool>,
    /// Why the lookup failed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// A name with how many domains use it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Tally {
    pub name: String,
    pub count: usize,
}

/// The portfolio in numbers.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct PortfolioSummary {
    pub total: usize,
    pub registered: usize,
    /// Domains the registry has no record of.
    pub unregistered: usize,
    /// Lookups that failed.
    pub failed: usize,
    pub expired: usize,
    /// Not yet expired, fewer than 30 days left.
    pub expiring_30: usize,
    /// 30 to 59 days left.
    pub expiring_60: usize,
    /// 60 to 89 days left.
    pub expiring_90: usize,
    pub locked: usize,
    pub unlocked: usize,
    pub signed: usize,
    pub unsigned: usize,
    /// Registrars, most domains first.
    pub registrars: Vec<Tally>,
    /// Nameserver domains, most domains first.
    pub dns_providers: Vec<Tally>,
}

/// The per-domain rows, soonest expiry first, and their roll-up.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortfolioReport {
    pub summary: PortfolioSummary,
    pub domains: Vec<PortfolioDomain>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
}

impl PortfolioReport {
    /// True when something needs attention soon: a domain expired, expiring
    /// within 30 days or no longer registered, or one whose lookup failed
    /// (it may be any of those).
    pub fn needs_attention(&self) -> bool {
        let s = &self.summary;
        s.expired > 0 || s.expiring_30 > 0 || s.unregistered > 0 || s.failed > 0
    }
}

/// Looks every domain up and rolls the answers up.
///
/// # Errors
/// When `domains` holds no valid domain name.
pub async fn portfolio(lookup: &SmartLookup, domains: &[String]) -> Result<PortfolioReport> {
    portfolio_with(domains, Timestamp::now(), |domain| async move {
        lookup.lookup(&domain).await
    })
    .await
}

/// The domains [`portfolio`] looks up from `lines` — blank lines and `#`
/// comments skipped, names normalized, duplicates dropped, at most
/// [`MAX_DOMAINS`] — with a note for each line skipped and for a cut list.
pub fn portfolio_domains(lines: &[String]) -> (Vec<String>, Vec<String>) {
    let mut notes = Vec::new();
    let mut names: Vec<String> = Vec::new();
    let mut seen = HashSet::new();
    for raw in lines {
        let raw = raw.trim();
        if raw.is_empty() || raw.starts_with('#') {
            continue;
        }
        match normalize_domain(raw) {
            Ok(domain) => {
                if seen.insert(domain.clone()) {
                    names.push(domain);
                }
            }
            Err(_) => notes.push(format!("{raw:?} is not a valid domain name; skipped.")),
        }
    }
    if names.len() > MAX_DOMAINS {
        notes.push(format!(
            "Reading the first {MAX_DOMAINS} of {} domains.",
            names.len()
        ));
        names.truncate(MAX_DOMAINS);
    }
    (names, notes)
}

/// [`portfolio`] with the lookup and the clock as parameters (the tests'
/// seam).
async fn portfolio_with<F, Fut>(
    domains: &[String],
    now: Timestamp,
    lookup: F,
) -> Result<PortfolioReport>
where
    F: Fn(String) -> Fut,
    Fut: std::future::Future<Output = Result<LookupResult>>,
{
    let (names, notes) = portfolio_domains(domains);
    if names.is_empty() {
        return Err(SeerError::InvalidInput(
            "the portfolio holds no valid domain name".into(),
        ));
    }

    let lookup = &lookup;
    let mut rows: Vec<PortfolioDomain> = stream::iter(names)
        .map(|domain| async move {
            let result = lookup(domain.clone()).await;
            row(domain, result, now)
        })
        // Unordered: the rows are sorted below, and `buffered` would start
        // nothing new while a slow lookup holds the head of its queue.
        .buffer_unordered(CONCURRENCY)
        .collect()
        .await;
    let summary = summarize(&rows);
    // Soonest expiry first; domains with no date last, by name.
    rows.sort_by(|a, b| {
        (a.days_left.is_none(), a.days_left, &a.domain).cmp(&(
            b.days_left.is_none(),
            b.days_left,
            &b.domain,
        ))
    });
    Ok(PortfolioReport {
        summary,
        domains: rows,
        notes,
    })
}

/// Whether the statuses show a transfer lock: `None` when the registry
/// publishes no `*Prohibited` status at all.
fn transfer_locked(statuses: &[String]) -> Option<bool> {
    has_lock_vocabulary(statuses).then(|| {
        has_status_key(statuses, "clienttransferprohibited")
            || has_status_key(statuses, "servertransferprohibited")
    })
}

/// One domain's row from its lookup. Pure.
fn row(domain: String, result: Result<LookupResult>, now: Timestamp) -> PortfolioDomain {
    let mut row = PortfolioDomain {
        domain,
        registered: false,
        registrar: None,
        expires: None,
        days_left: None,
        dns_providers: Vec::new(),
        locked: None,
        dnssec: None,
        error: None,
    };
    match result {
        Ok(LookupResult::Available { data, .. }) => match data.verdict() {
            "available" => {}
            "registered" | "likely_registered" => row.registered = true,
            verdict => row.error = Some(format!("registration {}", verdict.replace('_', " "))),
        },
        Ok(result) => {
            let info = DomainInfo::from_lookup_result(&result);
            row.registered = true;
            row.registrar = info.registrar;
            row.expires = info.expiration_date;
            row.days_left = info
                .expiration_date
                .map(|at| crate::dates::days_until(at, now));
            for ns in &info.nameservers {
                let ns = crate::dns::dns_name_key(ns);
                let provider = registrable_domain(&ns).unwrap_or(&ns).to_string();
                if !row.dns_providers.contains(&provider) {
                    row.dns_providers.push(provider);
                }
            }
            row.dns_providers.sort();
            row.locked = transfer_locked(&info.status);
            row.dnssec = info.dnssec.as_deref().and_then(dnssec_signed);
        }
        Err(e) => row.error = Some(e.sanitized_message()),
    }
    row
}

/// Names by how many rows use them, most first, then by name.
fn tally<'a>(names: impl Iterator<Item = &'a str>) -> Vec<Tally> {
    let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
    for name in names {
        *counts.entry(name).or_default() += 1;
    }
    let mut out: Vec<Tally> = counts
        .into_iter()
        .map(|(name, count)| Tally {
            name: name.to_string(),
            count,
        })
        .collect();
    out.sort_by(|a, b| b.count.cmp(&a.count).then_with(|| a.name.cmp(&b.name)));
    out
}

/// The roll-up of `rows`. Pure.
pub fn summarize(rows: &[PortfolioDomain]) -> PortfolioSummary {
    let mut s = PortfolioSummary {
        total: rows.len(),
        ..PortfolioSummary::default()
    };
    for row in rows {
        if row.error.is_some() {
            s.failed += 1;
            continue;
        }
        if !row.registered {
            s.unregistered += 1;
            continue;
        }
        s.registered += 1;
        match row.days_left {
            Some(days) if days < 0 => s.expired += 1,
            Some(days) if days < EXPIRY_WINDOWS[0] => s.expiring_30 += 1,
            Some(days) if days < EXPIRY_WINDOWS[1] => s.expiring_60 += 1,
            Some(days) if days < EXPIRY_WINDOWS[2] => s.expiring_90 += 1,
            _ => {}
        }
        match row.locked {
            Some(true) => s.locked += 1,
            Some(false) => s.unlocked += 1,
            None => {}
        }
        match row.dnssec {
            Some(true) => s.signed += 1,
            Some(false) => s.unsigned += 1,
            None => {}
        }
    }
    let registered = || rows.iter().filter(|r| r.registered && r.error.is_none());
    s.registrars = tally(registered().filter_map(|r| r.registrar.as_deref()));
    s.dns_providers = tally(registered().flat_map(|r| r.dns_providers.iter().map(String::as_str)));
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The CLI's spinner counted raw lines; it now counts these.
    #[test]
    fn the_domains_read_skip_blanks_comments_and_repeats() {
        let lines: Vec<String> = [
            "# mine",
            "",
            "Example.com",
            "example.com",
            "bad..name",
            "a.org",
        ]
        .map(String::from)
        .to_vec();
        let (names, notes) = portfolio_domains(&lines);
        assert_eq!(names, ["example.com", "a.org"]);
        assert_eq!(notes.len(), 1);
    }

    fn domain(name: &str, days: Option<i64>, registrar: &str, dns: &[&str]) -> PortfolioDomain {
        PortfolioDomain {
            domain: name.into(),
            registered: true,
            registrar: Some(registrar.into()),
            expires: None,
            days_left: days,
            dns_providers: dns.iter().map(|d| d.to_string()).collect(),
            locked: Some(true),
            dnssec: Some(false),
            error: None,
        }
    }

    #[test]
    fn expiry_falls_into_one_bucket_each() {
        let rows: Vec<PortfolioDomain> = [-3, 0, 29, 30, 59, 60, 89, 90]
            .iter()
            .map(|d| domain(&format!("d{d}.test"), Some(*d), "R", &[]))
            .collect();
        let s = summarize(&rows);
        assert_eq!(
            (s.expired, s.expiring_30, s.expiring_60, s.expiring_90),
            (1, 2, 2, 2)
        );
        assert_eq!(s.registered, 8);
    }

    #[test]
    fn failed_and_unregistered_rows_count_nowhere_else() {
        let mut failed = domain("f.test", Some(5), "R", &["dns.test"]);
        failed.error = Some("timed out".into());
        let mut free = domain("free.test", None, "R", &[]);
        free.registered = false;
        let mut silent = domain("quiet.test", None, "R", &[]);
        silent.locked = None;
        silent.dnssec = None;
        let s = summarize(&[failed, free, silent]);
        assert_eq!(
            (s.total, s.failed, s.unregistered, s.registered),
            (3, 1, 1, 1)
        );
        assert_eq!(s.expiring_30, 0);
        // A registry that says nothing is in neither count.
        assert_eq!((s.locked, s.unlocked, s.signed, s.unsigned), (0, 0, 0, 0));
        assert_eq!(
            s.registrars,
            vec![Tally {
                name: "R".into(),
                count: 1
            }]
        );
    }

    #[test]
    fn tallies_are_most_first_then_by_name() {
        let rows = [
            domain("a.test", None, "Beta", &["cloudflare.com"]),
            domain("b.test", None, "Alpha", &["cloudflare.com", "nsone.net"]),
            domain("c.test", None, "Beta", &["awsdns-1.org"]),
        ];
        let s = summarize(&rows);
        let names = |t: &[Tally]| {
            t.iter()
                .map(|t| format!("{}={}", t.name, t.count))
                .collect::<Vec<_>>()
        };
        assert_eq!(names(&s.registrars), vec!["Beta=2", "Alpha=1"]);
        assert_eq!(
            names(&s.dns_providers),
            vec!["cloudflare.com=2", "awsdns-1.org=1", "nsone.net=1"]
        );
    }

    #[test]
    fn lock_and_dnssec_wording_is_read_in_every_spelling() {
        let s = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(
            transfer_locked(&s(&["clientTransferProhibited"])),
            Some(true)
        );
        assert_eq!(
            transfer_locked(&s(&["client transfer prohibited", "ok"])),
            Some(true)
        );
        assert_eq!(
            transfer_locked(&s(&["server transfer prohibited (https://icann.org/epp)"])),
            Some(true)
        );
        assert_eq!(
            transfer_locked(&s(&["clientDeleteProhibited"])),
            Some(false)
        );
        assert_eq!(transfer_locked(&s(&["ok", "active"])), None);
        let signed = dnssec_signed;
        assert_eq!(signed("signedDelegation"), Some(true));
        assert_eq!(signed("Unsigned"), Some(false));
        // Regression: portfolio read `true`/`false` as unknown; drift did not.
        assert_eq!(signed("true"), Some(true));
        assert_eq!(signed("false"), Some(false));
        assert_eq!(signed("maybe"), None);
    }

    /// Regression: an expiry 30 hours past read as two days gone; the rest
    /// of Seer (`dates::days_until`) says one.
    #[test]
    fn days_left_rounds_like_the_rest_of_seer() {
        let result = LookupResult::Whois {
            data: crate::whois::WhoisResponse::parse(
                "example.com",
                "whois.example.com",
                "Domain Name: example.com\nRegistry Expiry Date: 2026-01-01T00:00:00Z\n",
            ),
            rdap_error: None,
            rdap_fallback: None,
            dns_nameservers: None,
        };
        let now: Timestamp = "2026-01-02T06:00:00Z".parse().unwrap();
        let r = row("example.com".into(), Ok(result), now);
        assert_eq!(r.days_left, Some(-1));
    }

    #[tokio::test]
    async fn the_list_is_cleaned_and_a_failed_lookup_is_a_row() {
        let list: Vec<String> = [
            "Example.TEST",
            "# comment",
            "",
            "example.test",
            "not a domain",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        let report = portfolio_with(&list, Timestamp::UNIX_EPOCH, |d| async move {
            Err(SeerError::Timeout(format!("{d} timed out")))
        })
        .await
        .unwrap();
        assert_eq!(report.domains.len(), 1);
        assert_eq!(report.summary.failed, 1);
        assert_eq!(report.notes.len(), 1);
        // Nothing is known about the domain, which is not the same as fine.
        assert!(report.needs_attention());
        let empty = portfolio_with(&["#x".to_string()], Timestamp::UNIX_EPOCH, |_| async {
            Err(SeerError::Timeout("unused".into()))
        })
        .await;
        assert!(empty.is_err());
    }
}
