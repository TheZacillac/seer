//! Who runs a domain's DNS, mail and web: the providers behind its
//! nameservers, its mail hosts and its web address.
//!
//! [`StackChecker::check`] names a provider per layer from, in order:
//!
//! 1. the host names — NS and MX targets, and the CNAME the web address
//!    points at — against [`DNS_PROVIDERS`], [`MAIL_PROVIDERS`] and
//!    [`WEB_PROVIDERS`] (the web CNAME is first held against the takeover
//!    module's provider table, so the two never name one CNAME
//!    differently);
//! 2. the network: the name of the AS announcing the layer's first address
//!    against [`NETWORK_PROVIDERS`].
//!
//! A layer no table recognizes is still reported with its hosts and
//! network, so "self-hosted" and "a provider Seer does not know" both
//! show their evidence. Everything is read from DNS (the origin AS comes
//! from Team Cymru's DNS zones, as in `routing`); no HTTP request is made.

use std::net::IpAddr;

use futures::FutureExt;
use serde::{Deserialize, Serialize};

use crate::config::SeerConfig;
use crate::dns::{DnsRecord, DnsResolver, RecordData, RecordType};
use crate::error::Result;
use crate::routing::{role_hosts, RoutingChecker};
use crate::takeover::match_provider;
use crate::validation::normalize_host;

/// Managed-DNS providers by nameserver suffix.
pub const DNS_PROVIDERS: &[(&str, &str)] = &[
    ("akam.net", "Akamai Edge DNS"),
    ("azure-dns.com", "Azure DNS"),
    ("azure-dns.info", "Azure DNS"),
    ("azure-dns.net", "Azure DNS"),
    ("azure-dns.org", "Azure DNS"),
    ("cloudflare.com", "Cloudflare"),
    ("comlaude-dns.com", "Com Laude"),
    ("comlaude-dns.net", "Com Laude"),
    ("cscdns.net", "CSC"),
    ("digitalocean.com", "DigitalOcean"),
    ("dnsimple.com", "DNSimple"),
    ("dnsmadeeasy.com", "DNS Made Easy"),
    ("domaincontrol.com", "GoDaddy"),
    ("dynect.net", "Oracle Dyn"),
    ("gandi.net", "Gandi"),
    ("googledomains.com", "Google Cloud DNS"),
    ("hetzner.com", "Hetzner"),
    ("linode.com", "Akamai (Linode)"),
    ("markmonitor.com", "MarkMonitor"),
    ("name-services.com", "Enom"),
    ("nsone.net", "NS1"),
    ("ovh.net", "OVH"),
    ("porkbun.com", "Porkbun"),
    ("registrar-servers.com", "Namecheap"),
    ("squarespacedns.com", "Squarespace"),
    ("ultradns.com", "UltraDNS"),
    ("ultradns.net", "UltraDNS"),
    ("vercel-dns.com", "Vercel"),
    ("wixdns.net", "Wix"),
    ("worldnic.com", "Network Solutions"),
];

/// `(fragment, provider)`: nameservers recognized by a fragment because
/// the provider spreads them over many domains (`ns-123.awsdns-45.org`).
pub const DNS_PROVIDER_FRAGMENTS: &[(&str, &str)] = &[(".awsdns-", "Amazon Route 53")];

/// Mail providers by MX-host suffix.
pub const MAIL_PROVIDERS: &[(&str, &str)] = &[
    ("amazonaws.com", "Amazon SES"),
    ("barracudanetworks.com", "Barracuda"),
    ("cloudflare.net", "Cloudflare Email Routing"),
    ("google.com", "Google Workspace"),
    ("googlemail.com", "Google Workspace"),
    ("icloud.com", "iCloud Mail"),
    ("mailgun.org", "Mailgun"),
    ("messagelabs.com", "Broadcom Email Security"),
    ("messagingengine.com", "Fastmail"),
    ("mimecast.com", "Mimecast"),
    ("outlook.com", "Microsoft 365"),
    ("ppe-hosted.com", "Proofpoint Essentials"),
    ("pphosted.com", "Proofpoint"),
    ("protonmail.ch", "Proton Mail"),
    ("secureserver.net", "GoDaddy"),
    ("sendgrid.net", "SendGrid"),
    ("yandex.net", "Yandex"),
    ("zoho.com", "Zoho Mail"),
    ("zoho.eu", "Zoho Mail"),
];

/// Web hosts and CDNs by CNAME suffix, for targets the takeover table does
/// not carry (it lists only services with a claimable resource).
pub const WEB_PROVIDERS: &[(&str, &str)] = &[
    ("akamai.net", "Akamai"),
    ("akamaiedge.net", "Akamai"),
    ("amazonaws.com", "Amazon Web Services"),
    ("azureedge.net", "Azure CDN"),
    ("azurefd.net", "Azure Front Door"),
    ("cdn.cloudflare.net", "Cloudflare"),
    ("cloudfront.net", "Amazon CloudFront"),
    ("edgekey.net", "Akamai"),
    ("edgesuite.net", "Akamai"),
    ("fastly.net", "Fastly"),
    ("googlehosted.com", "Google"),
    ("incapdns.net", "Imperva"),
    ("squarespace.com", "Squarespace"),
    ("sucuri.net", "Sucuri"),
    ("vercel-dns.com", "Vercel"),
    ("wixdns.net", "Wix"),
    ("wpengine.com", "WP Engine"),
];

/// Providers by a fragment of the announcing AS's name, uppercase: the
/// fallback when no host name gives the provider away.
pub const NETWORK_PROVIDERS: &[(&str, &str)] = &[
    ("AKAMAI", "Akamai"),
    ("AMAZON", "Amazon Web Services"),
    ("CLOUDFLARE", "Cloudflare"),
    ("DIGITALOCEAN", "DigitalOcean"),
    ("FASTLY", "Fastly"),
    ("GOOGLE", "Google"),
    ("HETZNER", "Hetzner"),
    ("MICROSOFT", "Microsoft"),
    ("OVH", "OVH"),
];

/// One part of a domain's infrastructure.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum StackLayer {
    Dns,
    Mail,
    Web,
}

impl StackLayer {
    /// The label reports use.
    pub fn as_str(self) -> &'static str {
        match self {
            StackLayer::Dns => "dns",
            StackLayer::Mail => "mail",
            StackLayer::Web => "web",
        }
    }
}

/// Who runs one layer, and how that was decided.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StackEntry {
    pub layer: StackLayer,
    /// Every provider recognized, the one with most hosts first. Empty
    /// when no table knows the hosts or the network.
    pub providers: Vec<String>,
    /// The hosts read: NS or MX targets, or the web address's CNAME target
    /// (the host itself when it has none).
    pub hosts: Vec<String>,
    /// The network announcing the first address (`AS13335 CLOUDFLARENET`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network: Option<String>,
}

/// The providers behind `domain`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StackReport {
    pub domain: String,
    /// One entry per layer that exists (a domain with no MX has no mail
    /// entry).
    pub layers: Vec<StackEntry>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
}

/// Names the providers behind a domain's DNS, mail and web.
#[derive(Debug, Clone)]
pub struct StackChecker {
    dns: DnsResolver,
    routing: RoutingChecker,
}

impl Default for StackChecker {
    fn default() -> Self {
        Self::new()
    }
}

impl StackChecker {
    /// A checker with default settings.
    pub fn new() -> Self {
        Self::from_config(&SeerConfig::default())
    }

    /// A checker using the configured resolver and DNS timeout.
    pub fn from_config(config: &SeerConfig) -> Self {
        Self {
            dns: DnsResolver::from_config(config),
            routing: RoutingChecker::from_config(config),
        }
    }

    /// The providers behind `domain`.
    ///
    /// # Errors
    /// Only for a domain that fails normalization.
    pub async fn check(&self, domain: &str) -> Result<StackReport> {
        let host = normalize_host(domain)?;
        let zone = crate::psl::registrable_domain(&host)
            .unwrap_or(&host)
            .to_string();
        let mut notes = Vec::new();
        let mut layers = Vec::new();

        let (ns, mx, cname) = tokio::join!(
            self.dns.resolve(&zone, RecordType::NS, None),
            self.dns.resolve(&zone, RecordType::MX, None),
            self.dns.resolve(&host, RecordType::CNAME, None),
        );
        let ns = ns.map(|records| role_hosts(&records));
        let mx = mx.map(|records| role_hosts(&records));
        let first =
            |hosts: &Result<Vec<String>>| hosts.as_ref().ok().and_then(|h| h.first().cloned());
        // The three networks are independent: asked side by side.
        let (ns_network, mx_network, web_network) = tokio::join!(
            self.network_of_first(first(&ns)),
            self.network_of_first(first(&mx)),
            self.network_of(&host).boxed(),
        );
        for (layer, table, hosts, network) in [
            (StackLayer::Dns, DNS_PROVIDERS, ns, ns_network),
            (StackLayer::Mail, MAIL_PROVIDERS, mx, mx_network),
        ] {
            match hosts {
                Ok(hosts) if hosts.is_empty() => {}
                Ok(hosts) => {
                    let network = network.and_then(|n| n.named(&hosts[0], &mut notes));
                    layers.push(entry(layer, table, hosts, network));
                }
                Err(e) => notes.push(format!(
                    "The {} hosts could not be looked up ({}).",
                    layer.as_str(),
                    e.sanitized_message()
                )),
            }
        }

        let target = cname.ok().and_then(|records| {
            records.iter().find_map(|r| match &r.data {
                RecordData::CNAME { target } => Some(crate::dns::dns_name_key(target)),
                _ => None,
            })
        });
        match (target, web_network) {
            (None, Network::NoAddress) => notes.push(format!("{host} has no public web address.")),
            (target, network) => {
                let network = network.named(&host, &mut notes);
                let hosts = vec![target.unwrap_or_else(|| host.clone())];
                layers.push(entry(StackLayer::Web, WEB_PROVIDERS, hosts, network));
            }
        }

        Ok(StackReport {
            domain: host,
            layers,
            notes,
        })
    }

    /// [`network_of`](Self::network_of) for `host`, when there is one.
    async fn network_of_first(&self, host: Option<String>) -> Option<Network> {
        Some(self.network_of(&host?).boxed().await)
    }

    /// The network announcing `host`'s first public address.
    async fn network_of(&self, host: &str) -> Network {
        let (v4, v6) = tokio::join!(
            self.dns.resolve(host, RecordType::A, None),
            self.dns.resolve(host, RecordType::AAAA, None),
        );
        let Some(ip) = [v4, v6]
            .into_iter()
            .flat_map(|r| first_public(&r.unwrap_or_default()))
            .next()
        else {
            return Network::NoAddress;
        };
        match self.routing.named_origin(ip).await {
            Some(origin) => Network::Named(match origin.name {
                Some(name) => format!("AS{} {name}", origin.asn),
                None => format!("AS{}", origin.asn),
            }),
            None => Network::Unknown,
        }
    }

    /// Test-only: a checker reading DNS (Team Cymru's zone included) from `dns`.
    #[cfg(test)]
    fn for_test(dns: DnsResolver) -> Self {
        Self {
            routing: RoutingChecker::for_test(dns.clone(), "http://127.0.0.1:9".into()),
            dns,
        }
    }
}

/// What [`StackChecker::network_of`] found for a host.
enum Network {
    /// It has no public address (or its lookup failed).
    NoAddress,
    /// It has one, but the origin lookup failed.
    Unknown,
    /// `AS<n> <name>`.
    Named(String),
}

impl Network {
    /// The network's name, noting in `notes` when `host` has an address
    /// whose network could not be looked up.
    fn named(self, host: &str, notes: &mut Vec<String>) -> Option<String> {
        match self {
            Network::Named(name) => Some(name),
            Network::Unknown => {
                notes.push(format!("The network behind {host} could not be looked up."));
                None
            }
            Network::NoAddress => None,
        }
    }
}

fn first_public(records: &[DnsRecord]) -> Option<IpAddr> {
    records
        .iter()
        .filter_map(|r| r.data.ip())
        .find(|ip| !crate::net::is_reserved_ip(*ip))
}

/// The table entry whose domain `host` is, or is under.
fn suffix_match(table: &'static [(&str, &str)], host: &str) -> Option<&'static str> {
    table
        .iter()
        .find(|(suffix, _)| crate::dns::in_zone(host, suffix))
        .map(|(_, name)| *name)
}

/// The provider one host name gives away, for `layer`.
fn provider_of_host(
    layer: StackLayer,
    table: &'static [(&str, &str)],
    host: &str,
) -> Option<&'static str> {
    let host = crate::dns::dns_name_key(host);
    match layer {
        StackLayer::Dns => suffix_match(table, &host).or_else(|| {
            DNS_PROVIDER_FRAGMENTS
                .iter()
                .find(|(fragment, _)| host.contains(fragment))
                .map(|(_, name)| *name)
        }),
        StackLayer::Mail => suffix_match(table, &host),
        StackLayer::Web => match_provider(&host)
            .map(|p| p.provider)
            .or_else(|| suffix_match(table, &host)),
    }
}

/// The provider an AS name gives away.
fn provider_of_network(network: &str) -> Option<&'static str> {
    let upper = network.to_ascii_uppercase();
    NETWORK_PROVIDERS
        .iter()
        .find(|(fragment, _)| upper.contains(fragment))
        .map(|(_, name)| *name)
}

/// One layer's entry: providers by host name, most hosts first; the
/// network's provider only when no host name named one. Pure.
fn entry(
    layer: StackLayer,
    table: &'static [(&str, &str)],
    hosts: Vec<String>,
    network: Option<String>,
) -> StackEntry {
    let mut counts: Vec<(&'static str, usize)> = Vec::new();
    for host in &hosts {
        if let Some(provider) = provider_of_host(layer, table, host) {
            match counts.iter_mut().find(|(name, _)| *name == provider) {
                Some((_, n)) => *n += 1,
                None => counts.push((provider, 1)),
            }
        }
    }
    // Stable: ties keep host order.
    counts.sort_by_key(|count| std::cmp::Reverse(count.1));
    let mut providers: Vec<String> = counts.into_iter().map(|(name, _)| name.into()).collect();
    if providers.is_empty() {
        providers.extend(
            network
                .as_deref()
                .and_then(provider_of_network)
                .map(String::from),
        );
    }
    StackEntry {
        layer,
        providers,
        hosts,
        network,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hosts(names: &[&str]) -> Vec<String> {
        names.iter().map(|n| n.to_string()).collect()
    }

    /// Regression (INT-5, third review): a failed origin lookup dropped the
    /// web layer and claimed the host had no public web address.
    #[tokio::test]
    async fn a_failed_origin_lookup_keeps_the_web_layer() {
        use crate::dns::test_support::MockReply;
        use crate::dns::test_support::{a_rdata, mock_dns_resolver_default, spawn_mock_dns_fn};
        use hickory_resolver::proto::op::ResponseCode;
        use hickory_resolver::proto::rr::RecordType as WireType;

        let port = spawn_mock_dns_fn(|qname, qtype| match (qname, qtype) {
            ("shop.example", WireType::A) => MockReply::Answer(vec![a_rdata([93, 184, 216, 7])]),
            (name, _) if name.ends_with("origin.asn.cymru.com") => {
                MockReply::Rcode(ResponseCode::ServFail)
            }
            _ => MockReply::NoData,
        })
        .await;
        let report = StackChecker::for_test(mock_dns_resolver_default(port))
            .check("shop.example")
            .await
            .unwrap();
        let web = report
            .layers
            .iter()
            .find(|l| l.layer == StackLayer::Web)
            .unwrap_or_else(|| panic!("{report:?}"));
        assert_eq!(web.network, None);
        assert!(
            report
                .notes
                .iter()
                .all(|n| !n.contains("no public web address")),
            "{:?}",
            report.notes
        );
        assert!(
            report
                .notes
                .contains(&"The network behind shop.example could not be looked up.".to_string()),
            "{:?}",
            report.notes
        );
    }

    #[test]
    fn the_suffix_tables_are_sorted_and_lowercase() {
        for table in [DNS_PROVIDERS, MAIL_PROVIDERS, WEB_PROVIDERS] {
            assert!(table.windows(2).all(|w| w[0].0 < w[1].0));
            assert!(table.iter().all(|(d, _)| *d == d.to_ascii_lowercase()));
        }
        assert!(NETWORK_PROVIDERS.windows(2).all(|w| w[0].0 < w[1].0));
        assert!(NETWORK_PROVIDERS
            .iter()
            .all(|(f, _)| *f == f.to_ascii_uppercase()));
    }

    #[test]
    fn nameservers_name_the_dns_provider() {
        let e = entry(
            StackLayer::Dns,
            DNS_PROVIDERS,
            hosts(&["ada.ns.cloudflare.com", "bob.ns.cloudflare.com."]),
            None,
        );
        assert_eq!(e.providers, vec!["Cloudflare"]);
        let aws = entry(
            StackLayer::Dns,
            DNS_PROVIDERS,
            hosts(&["ns-12.awsdns-34.org", "NS-5.AWSDNS-6.co.uk"]),
            None,
        );
        assert_eq!(aws.providers, vec!["Amazon Route 53"]);
    }

    #[test]
    fn two_providers_are_listed_most_hosts_first() {
        let e = entry(
            StackLayer::Dns,
            DNS_PROVIDERS,
            hosts(&[
                "dns1.p01.nsone.net",
                "a.ns.cloudflare.com",
                "b.ns.cloudflare.com",
            ]),
            None,
        );
        assert_eq!(e.providers, vec!["Cloudflare", "NS1"]);
    }

    #[test]
    fn a_suffix_is_matched_on_a_label_boundary() {
        // `notgoogle.com` is not Google; nor is a name that merely contains it.
        let e = entry(
            StackLayer::Mail,
            MAIL_PROVIDERS,
            hosts(&["mx.notgoogle.com", "google.com.attacker.test"]),
            None,
        );
        assert!(e.providers.is_empty());
        let ms = entry(
            StackLayer::Mail,
            MAIL_PROVIDERS,
            hosts(&["example-com.mail.protection.outlook.com"]),
            None,
        );
        assert_eq!(ms.providers, vec!["Microsoft 365"]);
    }

    #[test]
    fn the_web_cname_is_read_through_the_takeover_table_first() {
        let pages = entry(
            StackLayer::Web,
            WEB_PROVIDERS,
            hosts(&["org.github.io"]),
            None,
        );
        assert_eq!(pages.providers, vec!["GitHub Pages"]);
        let cdn = entry(
            StackLayer::Web,
            WEB_PROVIDERS,
            hosts(&["d111111abcdef8.cloudfront.net"]),
            None,
        );
        assert_eq!(cdn.providers.len(), 1);
    }

    #[test]
    fn the_network_names_the_provider_only_when_no_host_does() {
        let by_network = entry(
            StackLayer::Web,
            WEB_PROVIDERS,
            hosts(&["example.test"]),
            Some("AS13335 CLOUDFLARENET, US".into()),
        );
        assert_eq!(by_network.providers, vec!["Cloudflare"]);
        let by_host = entry(
            StackLayer::Mail,
            MAIL_PROVIDERS,
            hosts(&["aspmx.l.google.com"]),
            Some("AS16509 AMAZON-02".into()),
        );
        assert_eq!(by_host.providers, vec!["Google Workspace"]);
        let unknown = entry(
            StackLayer::Web,
            WEB_PROVIDERS,
            hosts(&["example.test"]),
            Some("AS64500 EXAMPLE-NET".into()),
        );
        assert!(unknown.providers.is_empty());
        assert_eq!(unknown.network.as_deref(), Some("AS64500 EXAMPLE-NET"));
    }
}
