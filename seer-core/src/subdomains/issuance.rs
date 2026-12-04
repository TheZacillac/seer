//! Certificates issued for a domain, read from Certificate Transparency.
//!
//! [`SubdomainEnumerator::issuances`] asks crt.sh for the unexpired
//! certificates naming a domain or anything under it and returns one
//! [`Issuance`] per certificate (a precertificate and its final certificate
//! share a serial and issuer, so they count once). It is what
//! `seer watch --certs` compares between runs: a certificate nobody on the
//! team asked for is the earliest sign of a hijacked DNS record or a
//! mis-issuance.
//!
//! Only crt.sh is asked: certspotter's free tier does not return the issuer
//! and serial this needs. When crt.sh is down the call fails; nothing is
//! guessed.

use std::collections::BTreeMap;
use tokio::time::Instant;

use jiff::Timestamp;
use serde::{Deserialize, Serialize};

use super::{http, SubdomainEnumerator, SOURCE_BUDGET_TIMEOUTS};
use crate::error::{Result, SeerError};

/// One certificate found in the CT logs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Issuance {
    /// Serial number, lowercase hex.
    pub serial: String,
    /// The issuer's distinguished name, as logged (untrusted text).
    pub issuer: String,
    /// The names under the domain that the certificate covers, sorted.
    pub names: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not_before: Option<Timestamp>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not_after: Option<Timestamp>,
}

impl Issuance {
    /// What identifies the certificate between runs: issuer and serial.
    pub fn key(&self) -> String {
        format!("{}#{}", self.issuer.to_ascii_lowercase(), self.serial)
    }
}

/// The unexpired certificates CT has for a domain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IssuanceReport {
    /// The domain asked about (normalized).
    pub domain: String,
    pub source: String,
    /// Newest first.
    pub certificates: Vec<Issuance>,
}

const SOURCE_NAME: &str = "crt.sh (Certificate Transparency)";
const CRTSH_BASE: &str = "https://crt.sh";

impl SubdomainEnumerator {
    /// The unexpired certificates CT has logged for `domain` and the names
    /// under it.
    ///
    /// # Errors
    /// For a domain that fails normalization, and when crt.sh cannot be
    /// reached or answers with something unreadable.
    pub async fn issuances(&self, domain: &str) -> Result<IssuanceReport> {
        let domain = crate::validation::normalize_domain(domain)?;
        issuances_from(CRTSH_BASE, &domain, self.timeout).await
    }
}

async fn issuances_from(
    base: &str,
    domain: &str,
    timeout: std::time::Duration,
) -> Result<IssuanceReport> {
    let budget = http::Budget {
        timeout,
        deadline: Instant::now() + timeout * SOURCE_BUDGET_TIMEOUTS,
    };
    let url = format!("{base}/?q={domain}&exclude=expired&output=json");
    let body = http::fetch_with_retry(&url, budget).await?;
    Ok(IssuanceReport {
        domain: domain.to_string(),
        source: SOURCE_NAME.to_string(),
        certificates: parse_crtsh_certificates(&body, domain, Timestamp::now())?,
    })
}

#[derive(Debug, Deserialize)]
struct Entry {
    #[serde(default)]
    issuer_name: String,
    #[serde(default)]
    common_name: Option<String>,
    #[serde(default)]
    name_value: Option<String>,
    #[serde(default)]
    serial_number: String,
    #[serde(default)]
    not_before: Option<String>,
    #[serde(default)]
    not_after: Option<String>,
}

/// crt.sh writes times as `2026-01-15T00:00:00`, in UTC with no zone.
fn parse_time(text: &str) -> Option<Timestamp> {
    let civil: jiff::civil::DateTime = text.trim().parse().ok()?;
    jiff::tz::TimeZone::UTC.to_timestamp(civil).ok()
}

/// Whether `name` is `domain`, a name under it, or a wildcard for either.
fn covers(name: &str, domain: &str) -> bool {
    let name = name.strip_prefix("*.").unwrap_or(name);
    name == domain
        || name
            .strip_suffix(domain)
            .is_some_and(|rest| rest.ends_with('.'))
}

/// Turns crt.sh's JSON into one [`Issuance`] per certificate, newest first.
/// Entries with no name under `domain` (the search is a text match), no
/// serial, or already expired at `now` are left out. Pure.
fn parse_crtsh_certificates(body: &[u8], domain: &str, now: Timestamp) -> Result<Vec<Issuance>> {
    let entries: Vec<Entry> = serde_json::from_slice(body)
        .map_err(|e| SeerError::HttpError(format!("Failed to parse crt.sh response: {e}")))?;
    let mut by_key: BTreeMap<String, Issuance> = BTreeMap::new();
    for entry in entries {
        let serial = entry.serial_number.trim().to_ascii_lowercase();
        if serial.is_empty() || !serial.bytes().all(|b| b.is_ascii_hexdigit()) {
            continue;
        }
        let not_after = entry.not_after.as_deref().and_then(parse_time);
        if not_after.is_some_and(|t| t < now) {
            continue;
        }
        let mut names: Vec<String> = entry
            .common_name
            .iter()
            .chain(entry.name_value.iter())
            .flat_map(|field| field.split('\n'))
            .map(|n| n.trim().trim_end_matches('.').to_ascii_lowercase())
            .filter(|n| covers(n, domain))
            .collect();
        if names.is_empty() {
            continue;
        }
        let issuance = Issuance {
            serial,
            issuer: entry.issuer_name.trim().to_string(),
            names: Vec::new(),
            not_before: entry.not_before.as_deref().and_then(parse_time),
            not_after,
        };
        // The precertificate and the certificate are two log entries.
        let merged = by_key.entry(issuance.key()).or_insert(issuance);
        merged.names.append(&mut names);
    }
    let mut certificates: Vec<Issuance> = by_key
        .into_values()
        .map(|mut c| {
            c.names.sort();
            c.names.dedup();
            c
        })
        .collect();
    certificates.sort_by(|a, b| {
        b.not_before
            .cmp(&a.not_before)
            .then(a.serial.cmp(&b.serial))
    });
    Ok(certificates)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    use wiremock::matchers::{method, query_param};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    const BODY: &str = r#"[
      {"issuer_name":"C=US, O=Let's Encrypt, CN=R11","common_name":"example.com",
       "name_value":"example.com\nwww.example.com","serial_number":"03AB",
       "not_before":"2026-11-01T00:00:00","not_after":"2027-01-30T00:00:00"},
      {"issuer_name":"C=US, O=Let's Encrypt, CN=R11","common_name":"example.com",
       "name_value":"*.example.com","serial_number":"03ab",
       "not_before":"2026-11-01T00:00:00","not_after":"2027-01-30T00:00:00"},
      {"issuer_name":"C=US, O=Other CA","common_name":"api.example.com",
       "name_value":"api.example.com","serial_number":"7f",
       "not_before":"2026-12-01T00:00:00","not_after":"2027-03-01T00:00:00"},
      {"issuer_name":"C=US, O=Other CA","common_name":"old.example.com",
       "name_value":"old.example.com","serial_number":"01",
       "not_before":"2025-01-01T00:00:00","not_after":"2025-04-01T00:00:00"},
      {"issuer_name":"C=US, O=Other CA","common_name":"notexample.com",
       "name_value":"notexample.com","serial_number":"02",
       "not_before":"2026-12-01T00:00:00","not_after":"2027-03-01T00:00:00"},
      {"issuer_name":"C=US, O=Other CA","common_name":"x.example.com",
       "name_value":"x.example.com","serial_number":"",
       "not_before":"2026-12-01T00:00:00","not_after":"2027-03-01T00:00:00"}
    ]"#;

    fn now() -> Timestamp {
        "2026-12-04T00:00:00Z".parse().expect("timestamp")
    }

    #[test]
    fn one_issuance_per_certificate_newest_first() {
        let certs = parse_crtsh_certificates(BODY.as_bytes(), "example.com", now()).expect("ok");
        // The precert/cert pair merges; the expired, the look-alike name and
        // the entry with no serial are left out.
        assert_eq!(certs.len(), 2, "{certs:?}");
        assert_eq!(certs[0].serial, "7f");
        assert_eq!(certs[0].names, ["api.example.com"]);
        assert_eq!(certs[1].serial, "03ab");
        assert_eq!(
            certs[1].names,
            ["*.example.com", "example.com", "www.example.com"]
        );
        assert_ne!(certs[0].key(), certs[1].key());
    }

    #[test]
    fn an_unreadable_body_is_an_error_not_an_empty_list() {
        assert!(parse_crtsh_certificates(b"<html>busy</html>", "example.com", now()).is_err());
    }

    #[tokio::test]
    async fn asks_for_unexpired_certificates_of_the_domain() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(query_param("q", "example.com"))
            .and(query_param("exclude", "expired"))
            .respond_with(ResponseTemplate::new(200).set_body_string(BODY))
            .mount(&server)
            .await;
        let report = issuances_from(&server.uri(), "example.com", Duration::from_secs(5))
            .await
            .expect("report");
        assert_eq!(report.domain, "example.com");
        assert!(!report.certificates.is_empty());
    }
}
