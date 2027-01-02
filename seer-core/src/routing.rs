//! The routing view of a domain: which networks announce the addresses its
//! web, mail and name servers live on, and whether those announcements are
//! covered by RPKI.
//!
//! For each public address of the domain itself (A/AAAA), of its first
//! `MAX_HOSTS_PER_ROLE` MX hosts and of its first `MAX_HOSTS_PER_ROLE`
//! nameservers, [`RoutingChecker::check`] reports:
//!
//! - the **origin**: the announced prefix that covers the address and the
//!   autonomous system announcing it, from Team Cymru's IP-to-ASN service —
//!   a TXT lookup under `origin.asn.cymru.com` (`origin6` for IPv6), plus
//!   one under `asn.cymru.com` for the AS's name. DNS only.
//! - the **RPKI state** of that announcement (RFC 6811): `valid` when a
//!   Route Origin Authorization covers the prefix for that AS, `invalid`
//!   when one covers it for another AS or a shorter length — networks that
//!   filter on RPKI drop such a route — and `not-found` when no ROA covers
//!   it. Asked of RIPEstat's `rpki-validation` data call, one SSRF-guarded
//!   GET per distinct announcement.
//!
//! **Unknown is not a verdict.** A failed origin lookup leaves `origin`
//! empty and a failed RPKI call leaves [`RpkiStatus::Unknown`]; neither is
//! read as "unrouted" or "invalid".
//!
//! **Bounds:** at most `MAX_ADDRESSES` addresses; every DNS lookup under
//! the resolver's timeout and every HTTP call under the HTTP timeout, at
//! most `RPKI_CONCURRENCY` of those at once. Each DNS lookup goes through
//! `DnsResolver::resolve`: at most two sends (see
//! `resolver::RESOLVER_ATTEMPTS`), each under the DNS timeout; each HTTP
//! call is sent once. Reserved addresses are skipped: they are announced by
//! nobody, and are never sent to a third party.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::time::Duration;

use futures::stream::{self, StreamExt};
use serde::{Deserialize, Serialize};

use crate::config::SeerConfig;
use crate::dns::{DnsRecord, DnsResolver, RecordData, RecordType};
use crate::error::Result;
use crate::http::GuardedFetcher;
use crate::validation::normalize_domain;

/// Hosts looked at per role (MX hosts, nameservers).
const MAX_HOSTS_PER_ROLE: usize = 5;
/// Addresses reported in all.
const MAX_ADDRESSES: usize = 16;
/// RPKI calls in flight at once.
const RPKI_CONCURRENCY: usize = 4;
/// An RPKI answer is a small JSON object.
const MAX_RPKI_BODY: usize = 256 * 1024;
/// RIPEstat's RPKI validation data call.
const RPKI_ENDPOINT: &str = "https://stat.ripe.net/data/rpki-validation/data.json";

/// What an address is used for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AddressRole {
    /// An address of the domain itself.
    Web,
    /// An address of an MX host.
    Mx,
    /// An address of a nameserver.
    Ns,
}

impl AddressRole {
    /// The serde name.
    pub fn as_str(self) -> &'static str {
        match self {
            AddressRole::Web => "web",
            AddressRole::Mx => "mx",
            AddressRole::Ns => "ns",
        }
    }
}

/// The RPKI origin-validation state of an announcement (RFC 6811).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RpkiStatus {
    /// A ROA authorizes this AS to announce this prefix.
    Valid,
    /// A ROA covers the prefix, but for another AS or a shorter maximum
    /// length. Networks that validate drop the route.
    Invalid,
    /// No ROA covers the prefix: nothing protects it from a hijack.
    NotFound,
    /// Not known: no origin was found, or the validation call failed.
    Unknown,
}

impl RpkiStatus {
    /// The serde name.
    pub fn as_str(self) -> &'static str {
        match self {
            RpkiStatus::Valid => "valid",
            RpkiStatus::Invalid => "invalid",
            RpkiStatus::NotFound => "not-found",
            RpkiStatus::Unknown => "unknown",
        }
    }
}

/// The announcement that covers an address.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteOrigin {
    /// The origin autonomous system number.
    pub asn: u32,
    /// The announced prefix (CIDR).
    pub prefix: String,
    /// The AS's registered name, when the lookup returned one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// The registry's country code for the prefix.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub country: Option<String>,
}

/// One address and how it is routed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoutedAddress {
    pub address: IpAddr,
    /// Every role the address has, in `web`, `mx`, `ns` order.
    pub roles: Vec<AddressRole>,
    /// The hosts that resolved to it.
    pub hosts: Vec<String>,
    /// `None` when no announcement was found or the lookup failed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin: Option<RouteOrigin>,
    pub rpki: RpkiStatus,
}

/// The routing view of one domain.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RoutingReport {
    /// The checked domain (normalized).
    pub domain: String,
    /// Web addresses first, then mail, then nameservers.
    pub addresses: Vec<RoutedAddress>,
    /// Advisory notes (lookups that failed, addresses left out).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
}

impl RoutingReport {
    /// The distinct origin ASNs of the addresses with `role`, ascending.
    pub fn asns(&self, role: AddressRole) -> Vec<u32> {
        let mut asns: Vec<u32> = self
            .addresses
            .iter()
            .filter(|a| a.roles.contains(&role))
            .filter_map(|a| a.origin.as_ref().map(|o| o.asn))
            .collect();
        asns.sort_unstable();
        asns.dedup();
        asns
    }

    /// The addresses with `role` whose announcement is RPKI-`status`.
    pub fn with_rpki(&self, role: AddressRole, status: RpkiStatus) -> Vec<&RoutedAddress> {
        self.addresses
            .iter()
            .filter(|a| a.roles.contains(&role) && a.rpki == status)
            .collect()
    }
}

/// Looks up the routing view of a domain. Build once and reuse.
#[derive(Debug, Clone)]
pub struct RoutingChecker {
    dns: DnsResolver,
    http_timeout: Duration,
    /// Where RPKI validation is asked. Always [`RPKI_ENDPOINT`] outside
    /// tests.
    rpki_endpoint: String,
    /// Test-only: let the RPKI call reach a loopback fixture.
    #[cfg(test)]
    allow_private_hosts: bool,
}

impl Default for RoutingChecker {
    fn default() -> Self {
        Self::new()
    }
}

impl RoutingChecker {
    /// A checker with default settings.
    pub fn new() -> Self {
        Self::from_config(&SeerConfig::default())
    }

    /// A checker using the configured resolver and DNS/HTTP timeouts.
    pub fn from_config(config: &SeerConfig) -> Self {
        Self {
            dns: DnsResolver::from_config(config),
            http_timeout: config.http_timeout(),
            rpki_endpoint: RPKI_ENDPOINT.to_string(),
            #[cfg(test)]
            allow_private_hosts: false,
        }
    }

    /// Test-only: a checker reading DNS from `dns` and RPKI from a loopback
    /// fixture at `rpki_endpoint`.
    #[cfg(test)]
    pub(crate) fn for_test(dns: DnsResolver, rpki_endpoint: String) -> Self {
        Self {
            dns,
            http_timeout: Duration::from_secs(5),
            rpki_endpoint,
            allow_private_hosts: true,
        }
    }

    fn fetcher(&self) -> GuardedFetcher {
        let fetcher = GuardedFetcher::new()
            .with_timeout(self.http_timeout)
            .with_max_body(MAX_RPKI_BODY);
        #[cfg(test)]
        let fetcher = if self.allow_private_hosts {
            fetcher.allowing_private_hosts()
        } else {
            fetcher
        };
        fetcher
    }

    /// The routing view of `domain`: its web, mail and nameserver
    /// addresses.
    ///
    /// # Errors
    /// Only for a domain that fails normalization; every failed lookup is a
    /// note or an unknown inside the report.
    pub async fn check(&self, domain: &str) -> Result<RoutingReport> {
        self.check_roles(
            domain,
            &[AddressRole::Web, AddressRole::Mx, AddressRole::Ns],
        )
        .await
    }

    /// [`check`](Self::check) for the given roles only (the audit asks
    /// about nameservers alone).
    pub(crate) async fn check_roles(
        &self,
        domain: &str,
        roles: &[AddressRole],
    ) -> Result<RoutingReport> {
        let domain = normalize_domain(domain)?;
        let mut notes = Vec::new();
        let mut found: Vec<Found> = Vec::new();
        // The roles' lookups are independent: asked side by side, merged in
        // role order.
        let domain_ref = domain.as_str();
        let per_role = futures::future::join_all(
            roles
                .iter()
                .map(|&role| async move { (role, self.addresses_for(domain_ref, role).await) }),
        )
        .await;
        for (role, (addresses, role_notes)) in per_role {
            notes.extend(role_notes);
            for (ip, host) in addresses {
                match found.iter_mut().find(|f| f.address == ip) {
                    Some(entry) => {
                        if !entry.roles.contains(&role) {
                            entry.roles.push(role);
                        }
                        if !entry.hosts.contains(&host) {
                            entry.hosts.push(host);
                        }
                    }
                    None => found.push(Found {
                        address: ip,
                        roles: vec![role],
                        hosts: vec![host],
                    }),
                }
            }
        }
        if found.len() > MAX_ADDRESSES {
            notes.push(format!(
                "Reporting the first {MAX_ADDRESSES} of {} addresses.",
                found.len()
            ));
            found.truncate(MAX_ADDRESSES);
        }

        // Origins, concurrently; then names and RPKI once per distinct
        // AS / announcement.
        let origins = futures::future::join_all(found.iter().map(|f| self.origin(f.address))).await;
        let mut asns: Vec<u32> = origins.iter().flatten().map(|o| o.asn).collect();
        asns.sort_unstable();
        asns.dedup();
        let names: BTreeMap<u32, String> = futures::future::join_all(
            asns.iter()
                .map(|asn| async move { (*asn, self.as_name(*asn).await) }),
        )
        .await
        .into_iter()
        .filter_map(|(asn, name)| Some((asn, name?)))
        .collect();
        let mut announcements: Vec<(u32, String)> = origins
            .iter()
            .flatten()
            .map(|o| (o.asn, o.prefix.clone()))
            .collect();
        announcements.sort();
        announcements.dedup();
        let fetcher = self.fetcher();
        let rpki: BTreeMap<(u32, String), RpkiStatus> = stream::iter(announcements)
            .map(|(asn, prefix)| {
                let fetcher = &fetcher;
                async move {
                    let status = self.rpki_status(fetcher, asn, &prefix).await;
                    ((asn, prefix), status)
                }
            })
            .buffer_unordered(RPKI_CONCURRENCY)
            .collect()
            .await;
        if rpki.values().any(|s| *s == RpkiStatus::Unknown) {
            notes.push(
                "RPKI validation could not be read for every announcement — those are unknown."
                    .to_string(),
            );
        }

        let addresses = found
            .into_iter()
            .zip(origins)
            .map(|(f, origin)| {
                let origin = origin.map(|mut o| {
                    o.name = names.get(&o.asn).cloned();
                    o
                });
                let rpki = origin
                    .as_ref()
                    .and_then(|o| rpki.get(&(o.asn, o.prefix.clone())).copied())
                    .unwrap_or(RpkiStatus::Unknown);
                RoutedAddress {
                    address: f.address,
                    roles: f.roles,
                    hosts: f.hosts,
                    origin,
                    rpki,
                }
            })
            .collect();
        Ok(RoutingReport {
            domain,
            addresses,
            notes,
        })
    }

    /// The public addresses behind `role`, each with the host it belongs
    /// to, and a note for every lookup that failed.
    async fn addresses_for(
        &self,
        domain: &str,
        role: AddressRole,
    ) -> (Vec<(IpAddr, String)>, Vec<String>) {
        let mut notes = Vec::new();
        let hosts: Vec<String> = match role {
            AddressRole::Web => vec![domain.to_string()],
            AddressRole::Mx | AddressRole::Ns => {
                let record_type = if role == AddressRole::Mx {
                    RecordType::MX
                } else {
                    RecordType::NS
                };
                match self.dns.resolve(domain, record_type, None).await {
                    Ok(records) => role_hosts(&records),
                    Err(e) => {
                        notes.push(format!(
                            "The {record_type} records could not be looked up ({}).",
                            e.sanitized_message()
                        ));
                        Vec::new()
                    }
                }
            }
        };
        let lookups = hosts
            .iter()
            .take(MAX_HOSTS_PER_ROLE)
            .map(|host| async move {
                let (a, aaaa) = tokio::join!(
                    self.dns.resolve(host, RecordType::A, None),
                    self.dns.resolve(host, RecordType::AAAA, None),
                );
                (host, a, aaaa)
            });
        let mut out = Vec::new();
        for (host, a, aaaa) in futures::future::join_all(lookups).await {
            if let (Err(e), Err(_)) = (&a, &aaaa) {
                notes.push(format!(
                    "{host} could not be looked up ({}).",
                    e.sanitized_message()
                ));
            }
            let found = out.len();
            let failed = a.is_err() || aaaa.is_err();
            for records in [a, aaaa].into_iter().flatten() {
                for ip in records.iter().filter_map(|r| r.data.ip()) {
                    if !crate::net::is_reserved_ip(ip) {
                        out.push((ip, host.clone()));
                    }
                }
            }
            if out.len() == found && !failed && role != AddressRole::Web {
                notes.push(format!("{host} has no public address."));
            }
        }
        (out, notes)
    }

    /// The announcement covering `ip` with its AS name, and no RPKI
    /// lookup: two DNS queries, nothing over HTTP.
    pub(crate) async fn named_origin(&self, ip: IpAddr) -> Option<RouteOrigin> {
        let mut origin = self.origin(ip).await?;
        if origin.name.is_none() {
            origin.name = self.as_name(origin.asn).await;
        }
        Some(origin)
    }

    /// The announcement covering `ip`, from Team Cymru's origin zone.
    async fn origin(&self, ip: IpAddr) -> Option<RouteOrigin> {
        let records = self
            .dns
            .resolve(&origin_query_name(ip), RecordType::TXT, None)
            .await
            .ok()?;
        // One record per covering prefix, in no particular order: the
        // longest is the one that routes the address.
        crate::posture::txt_strings(&records)
            .iter()
            .filter_map(|t| parse_origin(t))
            .reduce(|best, next| {
                if prefix_length(&next.prefix) > prefix_length(&best.prefix) {
                    next
                } else {
                    best
                }
            })
    }

    /// The registered name of `asn`.
    async fn as_name(&self, asn: u32) -> Option<String> {
        let records = self
            .dns
            .resolve(&format!("AS{asn}.asn.cymru.com"), RecordType::TXT, None)
            .await
            .ok()?;
        crate::posture::txt_strings(&records)
            .iter()
            .find_map(|t| parse_as_name(t))
    }

    /// Asks RIPEstat whether `asn` announcing `prefix` is RPKI-valid.
    async fn rpki_status(&self, fetcher: &GuardedFetcher, asn: u32, prefix: &str) -> RpkiStatus {
        let url = format!(
            "{}?resource=AS{asn}&prefix={prefix}&sourceapp=seer",
            self.rpki_endpoint
        );
        match fetcher.get(&url).await {
            Ok(response) if response.head.status == 200 => parse_rpki(&response.body),
            Ok(response) => {
                tracing::debug!(
                    status = response.head.status,
                    "RPKI validation call refused"
                );
                RpkiStatus::Unknown
            }
            Err(e) => {
                tracing::debug!(error = %e, "RPKI validation call failed");
                RpkiStatus::Unknown
            }
        }
    }
}

/// An address and what it was found as, before its origin is known.
struct Found {
    address: IpAddr,
    roles: Vec<AddressRole>,
    hosts: Vec<String>,
}

/// The MX or NS target hosts of `records`: lowercase, no trailing dot, MX
/// in preference order, each host once (at its best preference). A null MX
/// (`.`) names no host.
pub(crate) fn role_hosts(records: &[DnsRecord]) -> Vec<String> {
    let mut hosts: Vec<(u16, String)> = records
        .iter()
        .filter_map(|record| match &record.data {
            RecordData::MX {
                preference,
                exchange,
            } => Some((*preference, exchange)),
            RecordData::NS { nameserver } => Some((0, nameserver)),
            _ => None,
        })
        .map(|(order, host)| (order, crate::dns::dns_name_key(host)))
        .filter(|(_, host)| !host.is_empty())
        .collect();
    hosts.sort();
    let mut seen = std::collections::HashSet::new();
    hosts
        .into_iter()
        .filter_map(|(_, host)| seen.insert(host.clone()).then_some(host))
        .collect()
}

/// The Team Cymru origin query name for `ip`: reversed octets under
/// `origin.asn.cymru.com`, reversed nibbles under `origin6.asn.cymru.com`.
fn origin_query_name(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, c, d] = v4.octets();
            format!("{d}.{c}.{b}.{a}.origin.asn.cymru.com")
        }
        IpAddr::V6(v6) => {
            let nibbles: Vec<String> = v6
                .octets()
                .iter()
                .rev()
                .flat_map(|byte| [byte & 0x0F, byte >> 4])
                .map(|nibble| format!("{nibble:x}"))
                .collect();
            format!("{}.origin6.asn.cymru.com", nibbles.join("."))
        }
    }
}

/// The length of a CIDR prefix as [`parse_origin`] writes it.
fn prefix_length(prefix: &str) -> u8 {
    prefix
        .rsplit_once('/')
        .and_then(|(_, length)| length.parse().ok())
        .unwrap_or(0)
}

/// Parses an origin answer, `"15169 | 8.8.8.0/24 | US | arin | 2023-12-28"`.
/// A prefix announced by several ASes lists them space-separated; the first
/// is taken. `None` for anything that is not an AS number and a CIDR prefix
/// (the text is remote).
fn parse_origin(txt: &str) -> Option<RouteOrigin> {
    let mut fields = txt.split('|').map(str::trim);
    let asn: u32 = fields.next()?.split_whitespace().next()?.parse().ok()?;
    let prefix = fields.next()?;
    let (network, length) = prefix.split_once('/')?;
    let network: IpAddr = network.parse().ok()?;
    let length: u8 = length.parse().ok()?;
    let max = if network.is_ipv4() { 32 } else { 128 };
    if length > max {
        return None;
    }
    let country = fields
        .next()
        .filter(|c| c.len() == 2 && c.bytes().all(|b| b.is_ascii_alphabetic()))
        .map(str::to_ascii_uppercase);
    Some(RouteOrigin {
        asn,
        prefix: format!("{network}/{length}"),
        name: None,
        country,
    })
}

/// Parses an AS answer, `"15169 | US | arin | 2000-03-30 | GOOGLE, US"`,
/// into its name (the last field).
fn parse_as_name(txt: &str) -> Option<String> {
    let fields: Vec<&str> = txt.split('|').map(str::trim).collect();
    let name = fields.get(4).copied().filter(|name| !name.is_empty())?;
    Some(name.to_string())
}

/// Reads RIPEstat's `rpki-validation` answer: `data.status` is `valid`,
/// `invalid_asn`, `invalid_length`, or `unknown` (no covering ROA).
fn parse_rpki(body: &str) -> RpkiStatus {
    let status = serde_json::from_str::<serde_json::Value>(body)
        .ok()
        .and_then(|json| json["data"]["status"].as_str().map(str::to_ascii_lowercase));
    match status.as_deref() {
        Some("valid") => RpkiStatus::Valid,
        Some("invalid_asn" | "invalid_length" | "invalid") => RpkiStatus::Invalid,
        Some("unknown" | "not_found") => RpkiStatus::NotFound,
        _ => RpkiStatus::Unknown,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns::test_support::{
        a_rdata, mock_dns_resolver_default, spawn_mock_dns_fn, MockReply,
    };
    use hickory_resolver::proto::rr::rdata::{MX, NS, TXT};
    use hickory_resolver::proto::rr::{Name, RData, RecordType as WireType};
    use wiremock::matchers::{method, query_param};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    /// Regression: hosts were deduped only when adjacent after the sort, so
    /// a host listed at two preferences was kept twice.
    #[test]
    fn role_hosts_lists_each_host_once_at_its_best_preference() {
        let mx = |preference: u16, exchange: &str| DnsRecord {
            name: "example.test".into(),
            record_type: RecordType::MX,
            ttl: 60,
            data: RecordData::MX {
                preference,
                exchange: exchange.into(),
            },
        };
        let records = [
            mx(20, "a.mx.test."),
            mx(10, "B.mx.test."),
            mx(30, "b.mx.test"),
        ];
        assert_eq!(role_hosts(&records), ["b.mx.test", "a.mx.test"]);
    }

    #[test]
    fn origin_query_names_reverse_the_address() {
        assert_eq!(
            origin_query_name("8.8.4.1".parse().unwrap()),
            "1.4.8.8.origin.asn.cymru.com"
        );
        let v6 = origin_query_name("2001:4860:4860::8888".parse().unwrap());
        assert_eq!(
            v6,
            "8.8.8.8.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.6.8.4.0.6.8.4.1.0.0.2.origin6.asn.cymru.com"
        );
    }

    #[test]
    fn origin_and_as_answers_are_parsed_strictly() {
        let origin = parse_origin("15169 | 8.8.8.0/24 | us | arin | 2023-12-28").unwrap();
        assert_eq!(origin.asn, 15169);
        assert_eq!(origin.prefix, "8.8.8.0/24");
        assert_eq!(origin.country.as_deref(), Some("US"));
        // Multi-origin: the first AS.
        assert_eq!(
            parse_origin("64500 64501 | 2001:db8::/32 | | |")
                .unwrap()
                .asn,
            64500
        );
        for bad in [
            "",
            "NA | 8.8.8.0/24",
            "15169 | not-a-prefix",
            "15169 | 8.8.8.0/40",
            "15169 | <script>/24",
        ] {
            assert_eq!(parse_origin(bad), None, "{bad:?}");
        }
        assert_eq!(
            parse_as_name("15169 | US | arin | 2000-03-30 | GOOGLE, US").as_deref(),
            Some("GOOGLE, US")
        );
        assert_eq!(parse_as_name("15169 | US | arin"), None);
    }

    /// Regression: the first TXT record won, so a covering /8 could be
    /// reported in place of the /24 that routes the address.
    #[tokio::test]
    async fn the_longest_of_several_prefixes_is_the_origin() {
        let port = spawn_mock_dns_fn(|qname, _| {
            if qname.ends_with("origin.asn.cymru.com") {
                MockReply::Answer(
                    [
                        "64500 | 192.0.0.0/8 | US | arin |",
                        "64501 | 192.0.2.0/24 | US | arin |",
                        "64502 | 192.0.0.0/16 | US | arin |",
                    ]
                    .map(|t| RData::TXT(TXT::try_new(std::iter::once(t.as_bytes())).unwrap()))
                    .to_vec(),
                )
            } else {
                MockReply::NoData
            }
        })
        .await;
        let checker = RoutingChecker::for_test(mock_dns_resolver_default(port), String::new());
        let origin = checker.origin("192.0.2.1".parse().unwrap()).await.unwrap();
        assert_eq!(origin.asn, 64501);
        assert_eq!(origin.prefix, "192.0.2.0/24");
    }

    #[test]
    fn rpki_answers_map_to_the_four_states() {
        let body = |status: &str| format!(r#"{{"data":{{"status":"{status}"}}}}"#);
        assert_eq!(parse_rpki(&body("valid")), RpkiStatus::Valid);
        assert_eq!(parse_rpki(&body("invalid_asn")), RpkiStatus::Invalid);
        assert_eq!(parse_rpki(&body("invalid_length")), RpkiStatus::Invalid);
        assert_eq!(parse_rpki(&body("unknown")), RpkiStatus::NotFound);
        assert_eq!(parse_rpki(&body("surprise")), RpkiStatus::Unknown);
        assert_eq!(parse_rpki("<html>busy</html>"), RpkiStatus::Unknown);
    }

    fn txt(value: &str) -> MockReply {
        let txt = TXT::try_new([value.as_bytes()].into_iter()).unwrap();
        MockReply::Answer(vec![RData::TXT(txt)])
    }

    fn name(host: &str) -> Name {
        Name::from_ascii(host).unwrap()
    }

    /// End to end: addresses are gathered per role and merged, each gets
    /// its origin and AS name, and each distinct announcement its RPKI
    /// state — valid, invalid, and unknown when the call fails.
    #[tokio::test]
    async fn addresses_get_their_origin_and_rpki_state() {
        let port = spawn_mock_dns_fn(|qname, qtype| match (qname, qtype) {
            ("corp.example", WireType::A) => MockReply::Answer(vec![a_rdata([93, 184, 216, 34])]),
            ("corp.example", WireType::MX) => {
                MockReply::Answer(vec![RData::MX(MX::new(10, name("mail.corp.example.")))])
            }
            ("corp.example", WireType::NS) => MockReply::Answer(vec![
                RData::NS(NS(name("ns1.corp.example."))),
                RData::NS(NS(name("ns2.corp.example."))),
            ]),
            // The mail host shares the web address; the nameservers differ.
            ("mail.corp.example", WireType::A) => {
                MockReply::Answer(vec![a_rdata([93, 184, 216, 34])])
            }
            ("ns1.corp.example", WireType::A) => MockReply::Answer(vec![a_rdata([9, 9, 9, 9])]),
            ("ns2.corp.example", WireType::A) => MockReply::Answer(vec![a_rdata([1, 0, 0, 1])]),
            ("34.216.184.93.origin.asn.cymru.com", WireType::TXT) => {
                txt("64500 | 93.184.216.0/24 | US | arin | 2008-06-02")
            }
            ("9.9.9.9.origin.asn.cymru.com", WireType::TXT) => {
                txt("64501 | 9.9.9.0/24 | US | arin | 2017-09-13")
            }
            ("1.0.0.1.origin.asn.cymru.com", WireType::TXT) => {
                txt("64502 | 1.0.0.0/24 | AU | apnic | 2011-08-11")
            }
            ("as64500.asn.cymru.com", WireType::TXT) => {
                txt("64500 | US | arin | 2001-01-01 | EXAMPLE-NET, US")
            }
            _ => MockReply::NoData,
        })
        .await;

        let server = MockServer::start().await;
        for (asn, status) in [("AS64500", "valid"), ("AS64501", "invalid_asn")] {
            Mock::given(method("GET"))
                .and(query_param("resource", asn))
                .respond_with(
                    ResponseTemplate::new(200)
                        .set_body_string(format!(r#"{{"data":{{"status":"{status}"}}}}"#)),
                )
                .mount(&server)
                .await;
        }
        Mock::given(method("GET"))
            .and(query_param("resource", "AS64502"))
            .respond_with(ResponseTemplate::new(503))
            .mount(&server)
            .await;

        let checker = RoutingChecker::for_test(
            mock_dns_resolver_default(port),
            format!("{}/data/rpki-validation/data.json", server.uri()),
        );
        let report = checker.check("corp.example").await.unwrap();

        let rows: Vec<(String, Vec<AddressRole>, Option<u32>, RpkiStatus)> = report
            .addresses
            .iter()
            .map(|a| {
                (
                    a.address.to_string(),
                    a.roles.clone(),
                    a.origin.as_ref().map(|o| o.asn),
                    a.rpki,
                )
            })
            .collect();
        use AddressRole::{Mx, Ns, Web};
        assert_eq!(
            rows,
            vec![
                (
                    "93.184.216.34".into(),
                    vec![Web, Mx],
                    Some(64500),
                    RpkiStatus::Valid
                ),
                ("9.9.9.9".into(), vec![Ns], Some(64501), RpkiStatus::Invalid),
                ("1.0.0.1".into(), vec![Ns], Some(64502), RpkiStatus::Unknown),
            ]
        );
        let web = &report.addresses[0];
        assert_eq!(web.hosts, vec!["corp.example", "mail.corp.example"]);
        let origin = web.origin.as_ref().unwrap();
        assert_eq!(origin.prefix, "93.184.216.0/24");
        assert_eq!(origin.name.as_deref(), Some("EXAMPLE-NET, US"));
        assert_eq!(report.asns(Ns), vec![64501, 64502]);
        assert_eq!(report.with_rpki(Ns, RpkiStatus::Invalid).len(), 1);
        assert!(report.notes.iter().any(|n| n.contains("RPKI validation")));

        // The audit's view: nameservers only.
        let ns_only = checker.check_roles("corp.example", &[Ns]).await.unwrap();
        assert_eq!(ns_only.addresses.len(), 2);
    }

    /// An address nobody announces has no origin and an unknown RPKI
    /// state, and no validation call is made for it.
    /// Regression: an empty report without a note reads as "no nameservers".
    #[tokio::test]
    async fn a_nameserver_without_an_address_is_noted() {
        let port = spawn_mock_dns_fn(|_, qtype| match qtype {
            WireType::NS => MockReply::Answer(vec![RData::NS(NS(name("ns1.sub.example.")))]),
            _ => MockReply::NoData,
        })
        .await;
        let checker = RoutingChecker::for_test(mock_dns_resolver_default(port), String::new());
        let report = checker
            .check_roles("sub.example", &[AddressRole::Ns])
            .await
            .unwrap();
        assert!(report.addresses.is_empty());
        assert_eq!(report.notes, ["ns1.sub.example has no public address."]);
    }

    #[tokio::test]
    async fn an_unannounced_address_is_unknown() {
        let port = spawn_mock_dns_fn(|qname, qtype| match (qname, qtype) {
            ("quiet.example", WireType::A) => MockReply::Answer(vec![a_rdata([93, 184, 216, 1])]),
            _ => MockReply::NxDomain,
        })
        .await;
        let server = MockServer::start().await;
        let checker = RoutingChecker::for_test(
            mock_dns_resolver_default(port),
            format!("{}/rpki", server.uri()),
        );
        let report = checker
            .check_roles("quiet.example", &[AddressRole::Web])
            .await
            .unwrap();
        assert_eq!(report.addresses.len(), 1);
        assert_eq!(report.addresses[0].origin, None);
        assert_eq!(report.addresses[0].rpki, RpkiStatus::Unknown);
        assert!(server.received_requests().await.unwrap().is_empty());
    }
}
