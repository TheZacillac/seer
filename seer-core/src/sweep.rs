//! One label across many TLDs: where a name is registered, by whom, and
//! where it is still free.
//!
//! [`sweep`] asks the registry about `<label>.<tld>` for every TLD given
//! (by default [`DEFAULT_TLDS`]) through [`SmartLookup`], a few at a time.
//! It is `confusables` turned sideways: the same string under other
//! suffixes rather than similar strings under the same one, for finding
//! defensive-registration gaps and names someone else holds.
//!
//! Only a high-confidence "available" verdict is
//! [`SweepState::Available`]; a failed or uncertain lookup is `Unknown`.
//! At most [`MAX_TLDS`] TLDs are swept in one run.

use futures::stream::{self, StreamExt};
use jiff::Timestamp;
use serde::{Deserialize, Serialize};

use crate::domain_info::DomainInfo;
use crate::error::{Result, SeerError};
use crate::lookup::{LookupResult, SmartLookup};
use crate::validation::{domain_to_ascii, normalize_domain};

/// TLDs swept in one run at most: each is a registry lookup.
pub const MAX_TLDS: usize = 100;

/// Registry lookups in flight.
const CONCURRENCY: usize = 5;

/// The TLDs swept when none are named: the large generic TLDs, the ones
/// most used for brands and technology, and the biggest country codes.
pub const DEFAULT_TLDS: &[&str] = &[
    "com", "net", "org", "info", "biz", "co", "io", "ai", "app", "dev", "xyz", "online", "shop",
    "store", "tech", "site", "me", "us", "uk", "co.uk", "de", "fr", "es", "it", "nl", "eu", "ch",
    "at", "be", "se", "pl", "ca", "au", "com.au", "nz", "jp", "cn", "in", "br", "mx",
];

/// Whether `<label>.<tld>` is registered.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SweepState {
    Registered,
    /// The registry has no such name.
    Available,
    /// The lookup failed or was not certain either way.
    Unknown,
}

impl SweepState {
    /// The label reports use.
    pub fn as_str(self) -> &'static str {
        match self {
            SweepState::Registered => "registered",
            SweepState::Available => "available",
            SweepState::Unknown => "unknown",
        }
    }
}

/// The label under one TLD.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SweepEntry {
    pub domain: String,
    pub tld: String,
    pub state: SweepState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub registrar: Option<String>,
    /// The registrant organization, where the registry publishes one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub organization: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created: Option<Timestamp>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires: Option<Timestamp>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub nameservers: Vec<String>,
    /// Why the state is unknown.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// `label` across the swept TLDs, in the order they were given.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SweepReport {
    pub label: String,
    pub entries: Vec<SweepEntry>,
    pub registered: usize,
    pub available: usize,
    pub unknown: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
}

/// Looks `label` up under each of `tlds` ([`DEFAULT_TLDS`] when empty).
///
/// `label` may be a bare label (`example`) or a domain, whose brand label
/// (the first label of its registrable domain) is used: `example.com` and
/// `www.example.co.uk` both sweep `example`.
///
/// # Errors
/// For a label that is not a valid DNS label, or when no TLD given is
/// valid.
pub async fn sweep(lookup: &SmartLookup, label: &str, tlds: &[String]) -> Result<SweepReport> {
    sweep_with(
        label,
        tlds,
        |domain| async move { lookup.lookup(&domain).await },
    )
    .await
}

/// [`sweep`] with the registry lookup as a parameter (the tests' seam).
async fn sweep_with<F, Fut>(label: &str, tlds: &[String], lookup: F) -> Result<SweepReport>
where
    F: Fn(String) -> Fut,
    Fut: std::future::Future<Output = Result<LookupResult>>,
{
    let Plan {
        label,
        targets,
        notes,
    } = plan(label, tlds)?;
    let lookup = &lookup;
    // Unordered, then put back in the TLDs' order: `buffered` would start
    // nothing new while a slow registry holds the head of its queue.
    let mut entries: Vec<(usize, SweepEntry)> = stream::iter(targets.into_iter().enumerate())
        .map(|(i, (domain, tld))| async move {
            let result = lookup(domain.clone()).await;
            (i, entry(domain, tld, result))
        })
        .buffer_unordered(CONCURRENCY)
        .collect()
        .await;
    entries.sort_unstable_by_key(|(i, _)| *i);
    let entries: Vec<SweepEntry> = entries.into_iter().map(|(_, e)| e).collect();
    let count = |state| entries.iter().filter(|e| e.state == state).count();
    Ok(SweepReport {
        label,
        registered: count(SweepState::Registered),
        available: count(SweepState::Available),
        unknown: count(SweepState::Unknown),
        entries,
        notes,
    })
}

/// What a sweep will ask.
#[derive(Debug)]
struct Plan {
    label: String,
    /// `(domain, tld)` pairs, in the order given.
    targets: Vec<(String, String)>,
    /// One note per TLD left out.
    notes: Vec<String>,
}

/// The label and the names to look up.
fn plan(label: &str, tlds: &[String]) -> Result<Plan> {
    let label = label.trim().trim_matches('.').to_lowercase();
    // A full name sweeps its brand label, as every registration command
    // reads it: `www.example.co.uk` is `example`, not `www`.
    let registrable = label
        .contains('.')
        .then(|| normalize_domain(&label).ok())
        .flatten()
        .and_then(|d| crate::psl::registrable_domain(&d).map(str::to_string));
    let label = registrable.as_deref().unwrap_or(&label);
    let label = label.split('.').next().unwrap_or_default().to_string();
    if label.is_empty() {
        return Err(SeerError::InvalidInput(
            "a label to sweep is required".into(),
        ));
    }
    let defaults: Vec<String>;
    let tlds = if tlds.is_empty() {
        defaults = DEFAULT_TLDS.iter().map(|t| t.to_string()).collect();
        &defaults
    } else {
        tlds
    };
    // Normalization writes a Unicode label or TLD in its ASCII form.
    let ascii_label = domain_to_ascii(&label).unwrap_or_else(|_| label.clone());
    let mut notes = Vec::new();
    let mut targets: Vec<(String, String)> = Vec::new();
    for tld in tlds {
        let tld = tld.trim().trim_matches('.').to_lowercase();
        if tld.is_empty() {
            continue;
        }
        let wanted = format!(
            "{ascii_label}.{}",
            domain_to_ascii(&tld).unwrap_or_else(|_| tld.clone())
        );
        match normalize_domain(&wanted) {
            // Normalization must not have changed which name is asked.
            Ok(domain) if domain == wanted => {
                if !targets.iter().any(|(d, _)| *d == domain) {
                    targets.push((domain, tld));
                }
            }
            _ => notes.push(format!(
                "{label}.{tld} is not a valid domain name; skipped."
            )),
        }
    }
    if targets.is_empty() {
        return Err(SeerError::InvalidInput(format!(
            "no valid domain can be formed from the label {label:?}"
        )));
    }
    if targets.len() > MAX_TLDS {
        notes.push(format!(
            "Sweeping the first {MAX_TLDS} of {} TLDs.",
            targets.len()
        ));
        targets.truncate(MAX_TLDS);
    }
    Ok(Plan {
        label,
        targets,
        notes,
    })
}

/// One TLD's entry from its lookup. Pure.
fn entry(domain: String, tld: String, result: Result<LookupResult>) -> SweepEntry {
    let mut entry = SweepEntry {
        domain,
        tld,
        state: SweepState::Unknown,
        registrar: None,
        organization: None,
        created: None,
        expires: None,
        nameservers: Vec::new(),
        detail: None,
    };
    match result {
        Ok(LookupResult::Available { data, .. }) => match data.verdict() {
            "available" => entry.state = SweepState::Available,
            "registered" => entry.state = SweepState::Registered,
            verdict => entry.detail = Some(verdict.replace('_', " ")),
        },
        Ok(result) => {
            let info = DomainInfo::from_lookup_result(&result);
            entry.state = SweepState::Registered;
            entry.registrar = info.registrar;
            entry.organization = info.organization;
            entry.created = info.creation_date;
            entry.expires = info.expiration_date;
            entry.nameservers = info.nameservers;
        }
        Err(e) => entry.detail = Some(e.sanitized_message()),
    }
    entry
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tlds(names: &[&str]) -> Vec<String> {
        names.iter().map(|n| n.to_string()).collect()
    }

    #[test]
    fn default_tlds_are_unique_and_within_the_cap() {
        let mut sorted = DEFAULT_TLDS.to_vec();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(sorted.len(), DEFAULT_TLDS.len());
        assert!(DEFAULT_TLDS.len() <= MAX_TLDS);
        assert!(DEFAULT_TLDS.iter().all(|t| *t == t.to_lowercase()));
    }

    #[test]
    fn a_domain_is_swept_by_its_first_label() {
        let Plan {
            label,
            targets,
            notes,
        } = plan("Example.COM", &tlds(&["net", ".ORG.", "net"])).unwrap();
        assert_eq!(label, "example");
        assert_eq!(
            targets,
            vec![
                ("example.net".to_string(), "net".to_string()),
                ("example.org".to_string(), "org".to_string()),
            ]
        );
        assert!(notes.is_empty());
        // Regression (INT-10, third review): the first label was taken as
        // written, so `www.example.co.uk` swept `www`.
        for name in ["www.example.co.uk", "shop.example.com"] {
            assert_eq!(plan(name, &tlds(&["com"])).unwrap().label, "example");
        }
    }

    /// Regression: normalization punycodes the name, and the result was
    /// compared with the Unicode input, so every such label was refused.
    #[test]
    fn unicode_labels_and_tlds_are_swept_by_their_ascii_form() {
        let swept = plan("München", &tlds(&["de", "рф"])).unwrap();
        assert_eq!(swept.label, "münchen");
        assert_eq!(
            swept.targets,
            vec![
                ("xn--mnchen-3ya.de".to_string(), "de".to_string()),
                ("xn--mnchen-3ya.xn--p1ai".to_string(), "рф".to_string()),
            ]
        );
        assert!(swept.notes.is_empty(), "{:?}", swept.notes);
    }

    #[test]
    fn an_empty_tld_list_means_the_defaults() {
        let targets = plan("example", &[]).unwrap().targets;
        assert_eq!(targets.len(), DEFAULT_TLDS.len());
        assert_eq!(targets[0].0, "example.com");
    }

    #[test]
    fn invalid_names_are_noted_and_an_unusable_label_is_an_error() {
        let Plan { targets, notes, .. } = plan("example", &tlds(&["com", "bad tld"])).unwrap();
        assert_eq!(targets.len(), 1);
        assert_eq!(notes.len(), 1);
        assert!(plan("", &[]).is_err());
        assert!(plan("bad label", &tlds(&["com"])).is_err());
    }

    #[test]
    fn the_tld_list_is_capped() {
        let many: Vec<String> = (0..MAX_TLDS + 5).map(|i| format!("tld{i}")).collect();
        let Plan { targets, notes, .. } = plan("example", &many).unwrap();
        assert_eq!(targets.len(), MAX_TLDS);
        assert_eq!(notes.len(), 1);
    }

    #[tokio::test]
    async fn a_failed_lookup_is_unknown_and_order_is_kept() {
        let report = sweep_with("example", &tlds(&["com", "net"]), |domain| async move {
            Err(SeerError::Timeout(format!("{domain} timed out")))
        })
        .await
        .unwrap();
        assert_eq!(report.unknown, 2);
        assert_eq!(report.registered + report.available, 0);
        assert_eq!(report.entries[0].tld, "com");
        assert_eq!(report.entries[1].tld, "net");
        assert!(report.entries[0].detail.is_some());
    }

    /// Regression: an ordered `buffered` fan-out counted finished lookups
    /// waiting behind a slow first one as in flight, so nothing past the
    /// first few started until the slow registry answered.
    #[tokio::test(start_paused = true)]
    async fn a_slow_registry_does_not_hold_up_the_rest_and_order_is_kept() {
        use std::time::Duration;
        use tokio::time::Instant;
        let names: Vec<String> = (0..CONCURRENCY * 3).map(|i| format!("t{i}")).collect();
        let started = Instant::now();
        let last_start = std::sync::Mutex::new(Duration::ZERO);
        let report = sweep_with("example", &names, |domain| {
            let last_start = &last_start;
            async move {
                *last_start.lock().unwrap() = started.elapsed();
                if domain == "example.t0" {
                    tokio::time::sleep(Duration::from_secs(60)).await;
                }
                Err(SeerError::Timeout(format!("{domain} timed out")))
            }
        })
        .await
        .unwrap();
        assert!(
            *last_start.lock().unwrap() < Duration::from_secs(60),
            "the last lookup waited for the slow one"
        );
        let order: Vec<&str> = report.entries.iter().map(|e| e.tld.as_str()).collect();
        assert_eq!(order, names);
    }
}
