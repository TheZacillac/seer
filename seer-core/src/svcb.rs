//! How a host advertises its HTTPS service: the `HTTPS` (SVCB) record of
//! RFC 9460 and the `Alt-Svc` response header.
//!
//! [`ServiceChecker::check`] reads the host's `HTTPS` RRset into
//! [`ServiceBinding`]s — priority, target, ALPN list, port, address hints
//! and whether an Encrypted Client Hello configuration is published — and
//! makes one guarded GET to read `Alt-Svc`. From the two it reports
//! whether HTTP/3 is advertised and by which means: a browser that reads
//! the DNS record can start on HTTP/3; one that only sees `Alt-Svc`
//! switches after its first HTTP/2 response.
//!
//! An owner with AliasMode records only (priority 0, as at an apex CNAME'd
//! to a CDN) has no parameters of its own: its target's `HTTPS` records are
//! read once, one hop as RFC 9460 §2.4.2 allows, and HTTP/3 and ECH come
//! from those. `bindings` stays the owner's; a note names the target.
//!
//! Advertised is not verified: Seer does not open a QUIC connection.

use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::config::SeerConfig;
use crate::dns::{DnsRecord, DnsResolver, RecordData, RecordType};
use crate::error::Result;
use crate::http::GuardedFetcher;
use crate::validation::normalize_host;

/// One `HTTPS` record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceBinding {
    /// 0 is AliasMode: the record only points at `target`.
    pub priority: u16,
    /// The target name; `.` means the owner itself.
    pub target: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub alpn: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    /// An Encrypted Client Hello configuration is published.
    pub ech: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ipv4_hints: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ipv6_hints: Vec<String>,
}

impl ServiceBinding {
    /// True for an AliasMode record (priority 0).
    pub fn is_alias(&self) -> bool {
        self.priority == 0
    }
}

/// A host's HTTPS service advertisement.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceReport {
    pub domain: String,
    /// The `HTTPS` records, lowest priority first.
    pub bindings: Vec<ServiceBinding>,
    /// The `Alt-Svc` header of the HTTPS response, when one was sent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alt_svc: Option<String>,
    /// HTTP/3 is in an `HTTPS` record's ALPN list.
    pub http3_in_dns: bool,
    /// HTTP/3 is in the `Alt-Svc` header.
    pub http3_in_alt_svc: bool,
    /// Any record publishes an ECH configuration.
    pub ech: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
}

impl ServiceReport {
    /// HTTP/3 is advertised by either means.
    pub fn http3(&self) -> bool {
        self.http3_in_dns || self.http3_in_alt_svc
    }
}

/// Reads a host's `HTTPS` records and `Alt-Svc` header.
#[derive(Debug, Clone)]
pub struct ServiceChecker {
    dns: DnsResolver,
    timeout: Duration,
}

impl Default for ServiceChecker {
    fn default() -> Self {
        Self::new()
    }
}

impl ServiceChecker {
    /// A checker with default settings.
    pub fn new() -> Self {
        Self::from_config(&SeerConfig::default())
    }

    /// A checker using the configured resolver and HTTP timeout.
    pub fn from_config(config: &SeerConfig) -> Self {
        Self {
            dns: DnsResolver::from_config(config),
            timeout: config.http_timeout(),
        }
    }

    /// The HTTPS service advertisement of `domain`.
    ///
    /// # Errors
    /// For a domain that fails normalization, or when the `HTTPS` lookup
    /// itself fails. A failed GET is a note.
    pub async fn check(&self, domain: &str) -> Result<ServiceReport> {
        let host = normalize_host(domain)?;
        let fetcher = fetcher(self.timeout);
        let url = format!("https://{host}/");
        let (answer, response) =
            tokio::join!(self.records_and_alias(&host), alt_svc(&fetcher, &url));
        let mut notes = Vec::new();
        let alt_svc = match response {
            Ok(value) => value,
            Err(e) => {
                notes.push(format!(
                    "The Alt-Svc header could not be read ({}).",
                    e.sanitized_message()
                ));
                None
            }
        };
        let (records, alias) = answer?;
        Ok(report(host, &records, alt_svc, notes, alias))
    }

    /// The host's `HTTPS` records and, when they only alias another name,
    /// that name with its records. One hop: the target's own aliases are not
    /// followed.
    async fn records_and_alias(&self, host: &str) -> Result<(Vec<DnsRecord>, Option<Alias>)> {
        let records = self.dns.resolve(host, RecordType::HTTPS, None).await?;
        let Some(target) = alias_target(&bindings(&records)) else {
            return Ok((records, None));
        };
        let followed = self
            .dns
            .resolve(&target, RecordType::HTTPS, None)
            .await
            .map_err(|e| e.sanitized_message());
        Ok((records, Some((target, followed))))
    }
}

/// An AliasMode target with the outcome of its `HTTPS` lookup.
type Alias = (String, std::result::Result<Vec<DnsRecord>, String>);

/// The fetcher the `Alt-Svc` probe uses. It follows no redirect: the header
/// speaks for the origin that sent it (RFC 7838 §2).
fn fetcher(timeout: Duration) -> GuardedFetcher {
    GuardedFetcher::new()
        .with_timeout(timeout)
        .without_redirects()
}

/// The `Alt-Svc` header of the response to a GET of `url`, whose body is
/// not read.
async fn alt_svc(fetcher: &GuardedFetcher, url: &str) -> Result<Option<String>> {
    let head = fetcher.get_head_traced(url).await.result?;
    Ok(head.header("alt-svc").map(str::to_string))
}

/// The comma-separated items of an SvcParam list value.
fn list(value: &str) -> Vec<String> {
    value
        .split(',')
        .map(str::trim)
        .filter(|item| !item.is_empty())
        .map(str::to_string)
        .collect()
}

/// The `HTTPS` records in `records`, lowest priority first.
fn bindings(records: &[DnsRecord]) -> Vec<ServiceBinding> {
    let mut out: Vec<ServiceBinding> = records
        .iter()
        .filter_map(|record| match &record.data {
            RecordData::HTTPS {
                priority,
                target,
                params,
            } => {
                let param = |key: &str| params.iter().find(|p| p.key == key);
                Some(ServiceBinding {
                    priority: *priority,
                    target: target.clone(),
                    alpn: param("alpn").map(|p| list(&p.value)).unwrap_or_default(),
                    port: param("port").and_then(|p| p.value.parse().ok()),
                    ech: param("ech").is_some(),
                    ipv4_hints: param("ipv4hint")
                        .map(|p| list(&p.value))
                        .unwrap_or_default(),
                    ipv6_hints: param("ipv6hint")
                        .map(|p| list(&p.value))
                        .unwrap_or_default(),
                })
            }
            _ => None,
        })
        .collect();
    out.sort_by_key(|b| b.priority);
    out
}

/// The target to follow when every binding is AliasMode with a real target
/// (`.` would name the owner itself).
fn alias_target(bindings: &[ServiceBinding]) -> Option<String> {
    let first = bindings.first()?;
    (bindings.iter().all(ServiceBinding::is_alias) && first.target != ".")
        .then(|| first.target.clone())
}

/// True when an `Alt-Svc` value offers HTTP/3 (`h3` or a draft `h3-NN`).
fn alt_svc_offers_h3(value: &str) -> bool {
    value.split(',').any(|entry| {
        let protocol = entry.trim().split('=').next().unwrap_or_default().trim();
        protocol == "h3" || protocol.starts_with("h3-")
    })
}

/// Assembles the report; `alias` is the AliasMode target with the outcome
/// of its `HTTPS` lookup, when one was followed. Pure.
fn report(
    domain: String,
    records: &[DnsRecord],
    alt_svc: Option<String>,
    mut notes: Vec<String>,
    alias: Option<Alias>,
) -> ServiceReport {
    let bindings = bindings(records);
    // What the service advertises: the owner's records, or its alias
    // target's ServiceMode ones.
    let mut followed = None;
    match alias {
        Some((target, Ok(records))) => {
            let mut service = self::bindings(&records);
            service.retain(|b| !b.is_alias());
            notes.push(if service.is_empty() {
                format!("AliasMode to {target}, which publishes no HTTPS service record.")
            } else {
                format!("AliasMode to {target}: HTTP/3 and ECH are read from its HTTPS records.")
            });
            followed = Some(service);
        }
        Some((target, Err(why))) => notes.push(format!(
            "AliasMode to {target}: its HTTPS records could not be read ({why})."
        )),
        None => {}
    }
    let advertised = followed.as_deref().unwrap_or(&bindings);
    if bindings.is_empty() {
        notes.push(
            "No HTTPS record is published: clients learn about HTTP/3 only from Alt-Svc, after \
             a first connection."
                .to_string(),
        );
    }
    let http3_in_dns = advertised
        .iter()
        .any(|b| b.alpn.iter().any(|a| a == "h3" || a.starts_with("h3-")));
    ServiceReport {
        http3_in_dns,
        http3_in_alt_svc: alt_svc.as_deref().is_some_and(alt_svc_offers_h3),
        ech: advertised.iter().any(|b| b.ech),
        domain,
        bindings,
        alt_svc,
        notes,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns::SvcParam;

    fn https(priority: u16, target: &str, params: &[(&str, &str)]) -> DnsRecord {
        DnsRecord {
            name: "example.test".into(),
            record_type: RecordType::HTTPS,
            ttl: 300,
            data: RecordData::HTTPS {
                priority,
                target: target.into(),
                params: params
                    .iter()
                    .map(|(key, value)| SvcParam {
                        key: key.to_string(),
                        value: value.to_string(),
                    })
                    .collect(),
            },
        }
    }

    /// Regression: redirects were followed, so another origin's `Alt-Svc`
    /// was reported as the host's own.
    #[tokio::test]
    async fn alt_svc_is_read_from_the_host_itself() {
        use wiremock::matchers::path;
        use wiremock::{Mock, MockServer, ResponseTemplate};
        let server = MockServer::start().await;
        Mock::given(path("/"))
            .respond_with(ResponseTemplate::new(301).insert_header("location", "/elsewhere"))
            .mount(&server)
            .await;
        Mock::given(path("/elsewhere"))
            .respond_with(ResponseTemplate::new(200).insert_header("alt-svc", "h3=\":443\""))
            .mount(&server)
            .await;
        let fetcher = fetcher(Duration::from_secs(5)).allowing_private_hosts();
        let at = |p: &str| format!("{}{p}", server.uri());
        assert_eq!(alt_svc(&fetcher, &at("/")).await.unwrap(), None);
        assert_eq!(
            alt_svc(&fetcher, &at("/elsewhere"))
                .await
                .unwrap()
                .as_deref(),
            Some("h3=\":443\"")
        );
    }

    #[test]
    fn a_service_record_is_read_into_its_parts() {
        let records = [
            https(2, "backup.example.test.", &[("alpn", "h2")]),
            https(
                1,
                ".",
                &[
                    ("alpn", "h3,h2"),
                    ("port", "8443"),
                    ("ipv4hint", "192.0.2.1,192.0.2.2"),
                    ("ech", "AEX+DQBB"),
                ],
            ),
        ];
        let r = report("example.test".into(), &records, None, vec![], None);
        assert_eq!(r.bindings[0].priority, 1, "lowest priority first");
        assert_eq!(r.bindings[0].alpn, vec!["h3", "h2"]);
        assert_eq!(r.bindings[0].port, Some(8443));
        assert_eq!(r.bindings[0].ipv4_hints.len(), 2);
        assert!(r.bindings[0].ech && r.ech);
        assert!(r.http3_in_dns && r.http3());
        assert!(!r.http3_in_alt_svc);
        assert!(r.notes.is_empty());
    }

    #[test]
    fn an_alias_record_advertises_nothing_itself() {
        let owner = [https(0, "cdn.example.net.", &[])];
        assert_eq!(
            alias_target(&bindings(&owner)).as_deref(),
            Some("cdn.example.net.")
        );
        assert_eq!(alias_target(&bindings(&[https(0, ".", &[])])), None);
        let r = report("example.test".into(), &owner, None, vec![], None);
        assert!(r.bindings[0].is_alias());
        assert!(!r.http3());
    }

    /// The alias target is asked, once, and its own alias is not followed.
    #[tokio::test]
    async fn an_alias_is_followed_one_hop() {
        use crate::dns::test_support::{
            fq_name, mock_dns_resolver_default, spawn_mock_dns_fn, MockReply,
        };
        use hickory_resolver::proto::rr::rdata::{HTTPS, SVCB};
        use hickory_resolver::proto::rr::RData;
        let port = spawn_mock_dns_fn(|name, _| {
            let next = match name {
                "example.com" => "cdn.example.com.",
                "cdn.example.com" => "deep.example.com.",
                _ => panic!("{name} was asked"),
            };
            let svcb = SVCB::new(0, fq_name(next), Vec::new());
            MockReply::Answer(vec![RData::HTTPS(HTTPS(svcb))])
        })
        .await;
        let checker = ServiceChecker {
            dns: mock_dns_resolver_default(port),
            timeout: Duration::from_secs(1),
        };
        let (records, alias) = checker.records_and_alias("example.com").await.unwrap();
        let (target, followed) = alias.unwrap();
        assert_eq!(target.trim_end_matches('.'), "cdn.example.com");
        assert_eq!(followed.unwrap().len(), 1);
        assert_eq!(records.len(), 1);
    }

    /// Regression: an AliasMode owner was read alone, so HTTP/3 and ECH
    /// published at its target read as absent.
    #[test]
    fn an_alias_targets_service_records_are_what_it_advertises() {
        let owner = [https(0, "cdn.example.net.", &[])];
        let target = vec![https(1, ".", &[("alpn", "h3,h2"), ("ech", "AEX+DQBB")])];
        let followed = Some(("cdn.example.net.".to_string(), Ok(target)));
        let r = report("example.test".into(), &owner, None, vec![], followed);
        assert!(r.http3_in_dns && r.ech);
        assert_eq!(
            r.bindings,
            bindings(&owner),
            "the owner's records are shown"
        );
        assert!(
            r.notes[0].contains("AliasMode to cdn.example.net."),
            "{:?}",
            r.notes
        );

        let failed = Some(("cdn.example.net.".to_string(), Err("timed out".to_string())));
        let r = report("example.test".into(), &owner, None, vec![], failed);
        assert!(!r.http3_in_dns);
        assert!(r.notes[0].contains("could not be read"), "{:?}", r.notes);
    }

    #[test]
    fn alt_svc_alone_is_noted_as_the_slower_path() {
        let r = report(
            "example.test".into(),
            &[],
            Some("h3=\":443\"; ma=86400, h3-29=\":443\"".into()),
            vec![],
            None,
        );
        assert!(r.http3_in_alt_svc && !r.http3_in_dns);
        assert_eq!(r.notes.len(), 1);
        assert!(!alt_svc_offers_h3("h2=\":443\""));
        assert!(!alt_svc_offers_h3("clear"));
    }
}
