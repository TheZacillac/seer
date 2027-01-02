//! A timestamped, hashed record of what a domain looked like: its
//! registration, its DNS, the certificate it serves and what its web
//! address answered.
//!
//! [`EvidenceCollector::collect`] gathers the four captures at once and
//! seals them with a SHA-256 digest, for a takedown request or a UDRP
//! complaint where "this is what it showed on that day" has to be shown
//! later. Each capture is independent: one that fails is recorded under
//! [`EvidenceBundle::errors`] and the others still stand.
//!
//! The digest ([`EvidenceBundle::sha256`]) covers the bundle's compact
//! JSON with the `sha256` member set to the empty string;
//! [`EvidenceBundle::verify`] recomputes it, so a saved bundle that was
//! edited afterwards no longer verifies. It shows the file is unchanged
//! since Seer wrote it — it is not a trusted timestamp, which needs a
//! third party.
//!
//! The page body is hashed, not stored: at most `MAX_BODY` bytes are
//! read, and the bundle keeps their SHA-256, their length and the page
//! title.

use std::time::Duration;

use hickory_resolver::proto::dnssec::crypto::Digest;
use hickory_resolver::proto::dnssec::DigestType;
use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::config::SeerConfig;
use crate::dns::{DnsRecord, DnsResolver, RecordType};
use crate::error::{Result, SeerError};
use crate::http::{GuardedFetcher, ResponseHead};
use crate::lookup::{LookupResult, SmartLookup};
use crate::parked::page_title;
use crate::psl::registrable_domain;
use crate::ssl::{SslChecker, SslReport};
use crate::validation::normalize_host;

/// The page bytes read and hashed.
const MAX_BODY: usize = 1024 * 1024;

/// The record types captured for the host.
pub const EVIDENCE_RECORD_TYPES: &[RecordType] = &[
    RecordType::A,
    RecordType::AAAA,
    RecordType::CNAME,
    RecordType::MX,
    RecordType::NS,
    RecordType::TXT,
];

/// What the web address answered.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpCapture {
    /// The URL requested.
    pub url: String,
    /// The URL that answered, after redirects.
    pub final_url: String,
    pub status: u16,
    pub redirects: usize,
    /// Response headers in wire order, names lowercase.
    pub headers: Vec<(String, String)>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    /// SHA-256 of the body bytes read, hex.
    pub body_sha256: String,
    /// How many body bytes were read (the read stops at 1 MiB).
    pub body_bytes: usize,
}

/// One sealed capture of a domain.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EvidenceBundle {
    /// The host captured.
    pub domain: String,
    /// The registrable domain the registration belongs to.
    pub registrable_domain: String,
    pub captured_at: Timestamp,
    /// The Seer version that wrote the bundle.
    pub seer_version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub registration: Option<LookupResult>,
    pub dns: Vec<DnsRecord>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub certificate: Option<SslReport>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http: Option<HttpCapture>,
    /// Captures that failed, one line each.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub errors: Vec<String>,
    /// SHA-256, hex, of this bundle's compact JSON with this member empty.
    pub sha256: String,
}

impl EvidenceBundle {
    /// Reads a saved bundle.
    ///
    /// # Errors
    /// When `text` is not a bundle, or holds a member Seer does not write:
    /// the digest cannot cover one, so [`verify`](Self::verify) would pass a
    /// file that was added to.
    pub fn from_json(text: &str) -> Result<Self> {
        let invalid =
            |why: String| SeerError::InvalidInput(format!("not an evidence bundle: {why}"));
        let bundle: Self = serde_json::from_str(text).map_err(|e| invalid(e.to_string()))?;
        let file: Value = serde_json::from_str(text).map_err(|e| invalid(e.to_string()))?;
        match unknown_member(&file, &serde_json::to_value(&bundle)?) {
            Some(path) => Err(invalid(format!(
                "{path:?} is not as Seer writes it; the file was changed"
            ))),
            None => Ok(bundle),
        }
    }

    /// The digest this bundle's content gives now.
    ///
    /// # Errors
    /// When the bundle cannot be serialized or hashed.
    pub fn digest(&self) -> Result<String> {
        let mut unsealed = self.clone();
        unsealed.sha256 = String::new();
        sha256_hex(serde_json::to_string(&unsealed)?.as_bytes())
    }

    /// True when [`sha256`](Self::sha256) matches the content.
    pub fn verify(&self) -> bool {
        self.digest().is_ok_and(|d| d == self.sha256)
    }

    /// Sets the digest over the current content.
    ///
    /// # Errors
    /// When the bundle cannot be serialized or hashed.
    pub fn seal(mut self) -> Result<Self> {
        self.sha256 = self.digest()?;
        Ok(self)
    }
}

/// SHA-256 of `bytes`, lowercase hex.
fn sha256_hex(bytes: &[u8]) -> Result<String> {
    let digest = Digest::new(bytes, DigestType::SHA256)
        .map_err(|e| SeerError::Other(format!("SHA-256 failed: {e}")))?;
    Ok(digest.as_ref().iter().map(|b| format!("{b:02x}")).collect())
}

/// Gathers an [`EvidenceBundle`].
#[derive(Debug, Clone)]
pub struct EvidenceCollector {
    dns: DnsResolver,
    lookup: SmartLookup,
    ssl: SslChecker,
    http_timeout: Duration,
}

impl Default for EvidenceCollector {
    fn default() -> Self {
        Self::new()
    }
}

impl EvidenceCollector {
    /// A collector with default settings.
    pub fn new() -> Self {
        Self::from_config(&SeerConfig::default())
    }

    /// A collector using the configured clients and timeouts.
    pub fn from_config(config: &SeerConfig) -> Self {
        Self {
            dns: DnsResolver::from_config(config),
            lookup: SmartLookup::from_config(config),
            ssl: SslChecker::from_config(config),
            http_timeout: config.http_timeout(),
        }
    }

    /// Captures `domain` now.
    ///
    /// # Errors
    /// For a domain that fails normalization, or when the bundle cannot be
    /// sealed. A capture that fails is a line in the bundle, not an error.
    pub async fn collect(&self, domain: &str) -> Result<EvidenceBundle> {
        let host = normalize_host(domain)?;
        let registrable = registrable_domain(&host).unwrap_or(&host).to_string();
        let captured_at = Timestamp::now();
        let mut errors = Vec::new();

        let (host_ref, zone_ref) = (host.as_str(), registrable.as_str());
        let records =
            futures::future::join_all(EVIDENCE_RECORD_TYPES.iter().map(|&t| async move {
                let name = host_for(t, host_ref, zone_ref);
                (t, self.dns.resolve(&name, t, None).await)
            }));
        let (registration, records, certificate, http) = tokio::join!(
            self.lookup.lookup(&registrable),
            records,
            self.ssl.check(&host),
            self.capture_http(&host),
        );

        let mut dns = Vec::new();
        for (record_type, result) in records {
            match result {
                Ok(found) => dns.extend(found),
                Err(e) => errors.push(format!("DNS {record_type}: {}", e.sanitized_message())),
            }
        }
        let mut keep = |what: &str, e: SeerError| {
            errors.push(format!("{what}: {}", e.sanitized_message()));
        };
        let registration = registration.map_err(|e| keep("Registration", e)).ok();
        let certificate = certificate.map_err(|e| keep("Certificate", e)).ok();
        let http = http.map_err(|e| keep("HTTP", e)).ok();

        EvidenceBundle {
            domain: host,
            registrable_domain: registrable,
            captured_at,
            seer_version: env!("CARGO_PKG_VERSION").to_string(),
            registration,
            dns,
            certificate,
            http,
            errors,
            sha256: String::new(),
        }
        .seal()
    }

    /// One guarded GET of the web address: HTTPS, then HTTP when HTTPS did
    /// not answer.
    async fn capture_http(&self, host: &str) -> Result<HttpCapture> {
        let fetcher = GuardedFetcher::new()
            .with_timeout(self.http_timeout)
            .with_max_body(MAX_BODY);
        let https = format!("https://{host}/");
        let (url, (head, body)) = match fetcher.get_bytes(&https).await {
            Ok(response) => (https, response),
            Err(_) => {
                let http = format!("http://{host}/");
                let response = fetcher.get_bytes(&http).await?;
                (http, response)
            }
        };
        http_capture(url, head, &body)
    }
}

/// The capture of one response. The hash and the length are of the bytes the
/// server sent, so anyone holding the same page can reproduce them.
fn http_capture(url: String, head: ResponseHead, body: &[u8]) -> Result<HttpCapture> {
    Ok(HttpCapture {
        url,
        final_url: head.final_url,
        status: head.status,
        redirects: head.redirects,
        headers: head.headers,
        title: page_title(&String::from_utf8_lossy(body)),
        body_sha256: sha256_hex(body)?,
        body_bytes: body.len(),
    })
}

/// The path of the first place `file` differs from `known` (the same bundle
/// as Seer writes it). A `null` stands for an absent member. A member
/// missing from `file` is not looked for: `known` has it, so the digest does.
fn unknown_member(file: &Value, known: &Value) -> Option<String> {
    let join = |key: &str, rest: &str| match rest {
        "" => key.to_string(),
        rest => format!("{key}.{rest}"),
    };
    match (file, known) {
        (Value::Object(file), Value::Object(known)) => {
            file.iter().find_map(|(key, value)| match known.get(key) {
                Some(known) => unknown_member(value, known).map(|rest| join(key, &rest)),
                None => (!value.is_null()).then(|| key.clone()),
            })
        }
        (Value::Array(file), Value::Array(known)) => {
            file.iter()
                .zip(known)
                .enumerate()
                .find_map(|(i, (file, known))| {
                    unknown_member(file, known).map(|rest| join(&i.to_string(), &rest))
                })
                // What the lenient RDAP reader dropped leaves `known` shorter.
                .or_else(|| (file.len() != known.len()).then(|| known.len().to_string()))
        }
        _ => (file != known).then(String::new),
    }
}

/// The name a record type is captured at: NS and MX belong to the zone,
/// everything else to the host asked about.
fn host_for(record_type: RecordType, host: &str, registrable: &str) -> String {
    match record_type {
        RecordType::NS | RecordType::MX => registrable.to_string(),
        _ => host.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bundle() -> EvidenceBundle {
        EvidenceBundle {
            domain: "shop.example.test".into(),
            registrable_domain: "example.test".into(),
            captured_at: Timestamp::UNIX_EPOCH,
            seer_version: "0.0.0".into(),
            registration: None,
            dns: vec![],
            certificate: None,
            http: Some(HttpCapture {
                url: "https://shop.example.test/".into(),
                final_url: "https://shop.example.test/login".into(),
                status: 200,
                redirects: 1,
                headers: vec![("server".into(), "nginx".into())],
                title: Some("Sign in".into()),
                body_sha256: sha256_hex(b"<html>").unwrap(),
                body_bytes: 6,
            }),
            errors: vec!["Certificate: timed out".into()],
            sha256: String::new(),
        }
    }

    #[test]
    fn sha256_matches_the_known_vector() {
        assert_eq!(
            sha256_hex(b"abc").unwrap(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn a_sealed_bundle_verifies_and_an_edited_one_does_not() {
        let sealed = bundle().seal().unwrap();
        assert_eq!(sealed.sha256.len(), 64);
        assert!(sealed.verify());

        // Survives a round trip through its JSON.
        let text = serde_json::to_string_pretty(&sealed).unwrap();
        let read: EvidenceBundle = serde_json::from_str(&text).unwrap();
        assert!(read.verify());

        let mut edited = read;
        edited.http.as_mut().unwrap().status = 404;
        assert!(!edited.verify());
        assert!(!bundle().verify(), "an unsealed bundle has no digest");
    }

    /// Regression: the digest is over the members Seer knows, so a file with
    /// members added to it still verified.
    #[test]
    fn a_bundle_with_added_members_is_refused() {
        let text = serde_json::to_string_pretty(&bundle().seal().unwrap()).unwrap();
        assert!(EvidenceBundle::from_json(&text).unwrap().verify());

        let mut file: Value = serde_json::from_str(&text).unwrap();
        file["certificate"] = Value::Null;
        assert!(EvidenceBundle::from_json(&file.to_string()).is_ok());
        file["http"]["injected"] = "x".into();
        let error = EvidenceBundle::from_json(&file.to_string()).unwrap_err();
        assert!(error.to_string().contains("http.injected"), "{error}");
    }

    /// Regression: what the lenient RDAP reader drops is outside the digest,
    /// so a file with it added still verified.
    #[test]
    fn a_registration_with_entries_the_reader_drops_is_refused() {
        let mut captured = bundle();
        captured.registration = Some(LookupResult::Rdap {
            data: Box::new(
                serde_json::from_value(serde_json::json!({
                    "objectClassName": "domain",
                    "events": [{"eventAction": "registration", "eventDate": "2020-01-01T00:00:00Z"}],
                    "nameservers": [{"ldhName": "ns1.example.test",
                                     "ipAddresses": {"v4": ["192.0.2.1"]}}],
                    "entities": [{"roles": ["registrar"], "vcardArray": ["vcard", [["fn", {}, "text", "R"]]]}]
                }))
                .unwrap(),
            ),
            whois_fallback: None,
        });
        let text = serde_json::to_string_pretty(&captured.seal().unwrap()).unwrap();
        assert!(EvidenceBundle::from_json(&text).unwrap().verify());
        let file: Value = serde_json::from_str(&text).unwrap();

        let mut longer = file.clone();
        let events = longer["registration"]["data"]["events"]
            .as_array_mut()
            .unwrap();
        events.push(serde_json::json!({"note": "transferred"}));
        let mut retyped = file.clone();
        retyped["registration"]["data"]["entities"] = "Registrant: Mallory".into();
        let mut secure = file;
        secure["registration"]["data"]["secureDNS"] = "x".into();
        for changed in [longer, retyped, secure] {
            assert!(
                EvidenceBundle::from_json(&changed.to_string()).is_err(),
                "{changed}"
            );
        }
    }

    /// Regression: the hash was of the body re-encoded as UTF-8, which
    /// nobody else could reproduce for a page in another encoding.
    #[test]
    fn the_body_hash_is_of_the_bytes_sent() {
        let body = b"<title>Caf\xe9</title>";
        let head = ResponseHead {
            final_url: "https://shop.example.test/".into(),
            status: 200,
            redirects: 0,
            own_hsts: None,
            headers: vec![],
        };
        let capture = http_capture("https://shop.example.test/".into(), head, body).unwrap();
        assert_eq!(capture.body_bytes, body.len());
        assert_eq!(capture.body_sha256, sha256_hex(body).unwrap());
        assert_eq!(capture.title.as_deref(), Some("Caf\u{fffd}"));
    }

    #[test]
    fn ns_and_mx_are_captured_at_the_zone() {
        assert_eq!(host_for(RecordType::NS, "a.b.test", "b.test"), "b.test");
        assert_eq!(host_for(RecordType::MX, "a.b.test", "b.test"), "b.test");
        assert_eq!(host_for(RecordType::A, "a.b.test", "b.test"), "a.b.test");
    }
}
