//! Who to report a domain to.
//!
//! An abuse report goes to whoever can act on it: the **registrar** (it can
//! suspend the name), the **hosting network** behind the web address (it can
//! take the content down), and the networks behind the domain's **DNS** and
//! **mail**. [`AbuseLookup::lookup`] joins what Seer already fetches into
//! that list:
//!
//! - the registrar's abuse contact, from the nested `abuse` entity of the
//!   registry's RDAP answer (RFC 9083), else from the
//!   `Registrar Abuse Contact` lines of the WHOIS text;
//! - for the web, mail and nameserver roles, the abuse contact of the
//!   network holding the first public address, from the RIR's RDAP answer
//!   for that address.
//!
//! The input may be a domain, a host, a URL or an IP address. Registration is looked up
//! for the registrable domain (PSL); addresses are resolved for the host
//! as given. One RIR lookup is made per distinct address (so at most one
//! per role), all side by side; roles that share an address share its
//! contact. A lookup that fails is a note, never an
//! error: a report with only the registrar contact is still useful. An IP
//! address has only its network, so there a failed lookup is the error.

use std::net::IpAddr;

use serde::{Deserialize, Serialize};

use crate::config::SeerConfig;
use crate::dns::{DnsRecord, DnsResolver, RecordType};
use crate::error::{Result, SeerError};
use crate::lookup::{LookupResult, SmartLookup};
use crate::psl::registrable_domain;

use crate::rdap::{RdapClient, RdapEntity, RdapResponse};
use crate::routing::role_hosts;
use crate::validation::normalize_host;

/// How deep the `abuse` entity may be nested inside an RDAP answer.
const MAX_ENTITY_DEPTH: usize = 4;

static_regex! {
    WHOIS_ABUSE_EMAIL = r"(?im)^\s*Registrar Abuse Contact Email:\s*(\S+@\S+)\s*$";
    WHOIS_ABUSE_PHONE = r"(?im)^\s*Registrar Abuse Contact Phone:\s*(\+?[0-9. ()\-]{5,})\s*$";
}

/// What the party behind a contact does for the domain.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AbuseRole {
    /// The registrar: it can suspend or lock the name.
    Registrar,
    /// The network hosting the web address.
    Hosting,
    /// The network of the first nameserver.
    Dns,
    /// The network of the first mail host.
    Mail,
}

impl AbuseRole {
    /// The lowercase label reports and JSON use.
    pub fn as_str(self) -> &'static str {
        match self {
            AbuseRole::Registrar => "registrar",
            AbuseRole::Hosting => "hosting",
            AbuseRole::Dns => "dns",
            AbuseRole::Mail => "mail",
        }
    }
}

/// One party an abuse report can go to.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AbuseContact {
    /// Every role this party holds (one network may host web and mail).
    pub roles: Vec<AbuseRole>,
    /// The registrar or network name, when the registry gave one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub phone: Option<String>,
    /// The host and address the network was found through (`mx.example.net
    /// 192.0.2.1`); empty for the registrar and when an address was asked about.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub found_via: Option<String>,
    /// The network's registry handle (`NET-192-0-2-0-1`), for a network.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub handle: Option<String>,
}

/// Where to report `domain`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AbuseReport {
    /// The host that was asked about.
    pub domain: String,
    /// The registrable domain the registrar contact belongs to.
    pub registrable_domain: String,
    pub contacts: Vec<AbuseContact>,
    /// Lookups that failed and roles with no public address.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
}

/// Finds the abuse contacts for a domain, host or URL.
#[derive(Debug, Clone)]
pub struct AbuseLookup {
    dns: DnsResolver,
    lookup: SmartLookup,
    rdap: RdapClient,
}

impl Default for AbuseLookup {
    fn default() -> Self {
        Self::new()
    }
}

impl AbuseLookup {
    /// A lookup with default settings.
    pub fn new() -> Self {
        Self::from_config(&SeerConfig::default())
    }

    /// A lookup using the configured resolver and registry timeouts.
    pub fn from_config(config: &SeerConfig) -> Self {
        Self {
            dns: DnsResolver::from_config(config),
            lookup: SmartLookup::from_config(config),
            rdap: RdapClient::from_config(config),
        }
    }

    /// The abuse contacts for `target` (a domain, a host, a URL or an IP address).
    ///
    /// # Errors
    /// For a target that is not a valid public host name or address, and for an
    /// address whose network lookup fails.
    pub async fn lookup(&self, target: &str) -> Result<AbuseReport> {
        let host = host_of(target)?;
        if let Ok(ip) = host.parse::<IpAddr>() {
            return self.lookup_address(host, ip).await;
        }
        let registrable = registrable_domain(&host).unwrap_or(&host).to_string();
        let mut notes = Vec::new();
        let mut contacts = Vec::new();

        let (registration, web, ns, mx) = tokio::join!(
            self.lookup.lookup(&registrable),
            self.first_address(&host),
            self.dns.resolve(&registrable, RecordType::NS, None),
            self.dns.resolve(&registrable, RecordType::MX, None),
        );

        match registration {
            Ok(result) => match registrar_contact(&result) {
                Some(contact) => contacts.push(contact),
                None => notes
                    .push("The registry's answer names no registrar abuse contact.".to_string()),
            },
            Err(e) => notes.push(format!(
                "The registration could not be looked up ({}).",
                e.sanitized_message()
            )),
        }

        // (role, host, address) for the first public address of each role.
        let mut targets: Vec<(AbuseRole, String, IpAddr)> = Vec::new();
        match web {
            Ok(ip) => targets.push((AbuseRole::Hosting, host.clone(), ip)),
            Err(note) => notes.push(note),
        }
        // The NS and MX hosts' addresses, side by side.
        let mut role_hosts_of = Vec::new();
        for (role, records) in [(AbuseRole::Dns, ns), (AbuseRole::Mail, mx)] {
            match records {
                Ok(records) => {
                    if let Some(role_host) = role_hosts(&records).into_iter().next() {
                        role_hosts_of.push((role, role_host));
                    }
                }
                Err(e) => notes.push(format!(
                    "The {} records could not be looked up ({}).",
                    if role == AbuseRole::Dns { "NS" } else { "MX" },
                    e.sanitized_message()
                )),
            }
        }
        let addresses = futures::future::join_all(role_hosts_of.into_iter().map(
            |(role, role_host)| async move {
                let ip = self.first_address(&role_host).await;
                (role, role_host, ip)
            },
        ))
        .await;
        for (role, role_host, ip) in addresses {
            match ip {
                Ok(ip) => targets.push((role, role_host, ip)),
                Err(note) => notes.push(note),
            }
        }

        // One RIR lookup per distinct address, all side by side; merged in
        // role order, so a later role on the same network joins the contact
        // an earlier one produced.
        let mut distinct: Vec<IpAddr> = Vec::new();
        for (_, _, ip) in &targets {
            if !distinct.contains(ip) {
                distinct.push(*ip);
            }
        }
        let networks = futures::future::join_all(
            distinct
                .iter()
                .map(|ip| async move { self.rdap.lookup_ip(&ip.to_string()).await }),
        )
        .await;
        let mut networks: Vec<Option<_>> = networks.into_iter().map(Some).collect();
        let mut asked: Vec<(IpAddr, Option<usize>)> = Vec::new();
        for (role, role_host, ip) in targets {
            if let Some((_, index)) = asked.iter().find(|(seen, _)| *seen == ip) {
                if let Some(contact) = index.and_then(|i| contacts.get_mut(i)) {
                    push_role(contact, role);
                }
                continue;
            }
            let slot = distinct.iter().position(|seen| *seen == ip);
            let Some(network) = slot.and_then(|i| networks[i].take()) else {
                continue;
            };
            match network {
                Ok(network) => {
                    let found = network_contact(role, &network, &role_host, ip);
                    let index = merge_contact(&mut contacts, found);
                    asked.push((ip, Some(index)));
                }
                Err(e) => {
                    notes.push(format!(
                        "The network holding {ip} ({role_host}) could not be looked up ({}).",
                        e.sanitized_message()
                    ));
                    asked.push((ip, None));
                }
            }
        }

        Ok(AbuseReport {
            domain: host,
            registrable_domain: registrable,
            contacts,
            notes,
        })
    }

    /// The report for a bare address: only the network holding it can act.
    async fn lookup_address(&self, host: String, ip: IpAddr) -> Result<AbuseReport> {
        if crate::net::is_reserved_ip(ip) {
            return Err(SeerError::InvalidInput(format!(
                "{ip} is not a public address"
            )));
        }
        let network = self.rdap.lookup_ip(&host).await?;
        let contact = AbuseContact {
            found_via: None,
            ..network_contact(AbuseRole::Hosting, &network, &host, ip)
        };
        Ok(AbuseReport {
            registrable_domain: host.clone(),
            domain: host,
            contacts: vec![contact],
            notes: Vec::new(),
        })
    }

    /// The first public address of `host`, IPv4 first; else the note saying
    /// why there is none.
    async fn first_address(&self, host: &str) -> std::result::Result<IpAddr, String> {
        let (v4, v6) = tokio::join!(
            self.dns.resolve(host, RecordType::A, None),
            self.dns.resolve(host, RecordType::AAAA, None),
        );
        let mut failed = None;
        for records in [v4, v6] {
            match records {
                Ok(records) => {
                    if let Some(ip) = public_addresses(&records).into_iter().next() {
                        return Ok(ip);
                    }
                }
                Err(e) => failed = Some(e),
            }
        }
        Err(match failed {
            Some(e) => format!("{host} could not be looked up ({}).", e.sanitized_message()),
            None => format!("{host} has no public address."),
        })
    }
}

/// The host of a domain, host or URL, normalized.
fn host_of(target: &str) -> Result<String> {
    let target = target.trim();
    if target.contains("://") {
        let url = url::Url::parse(target)
            .map_err(|e| SeerError::InvalidInput(format!("not a URL: {e}")))?;
        let host = url
            .host_str()
            .ok_or_else(|| SeerError::InvalidInput("the URL has no host".to_string()))?;
        return address_or_host(host);
    }
    // `example.com/path` without a scheme.
    address_or_host(target.split(['/', '?', '#']).next().unwrap_or(target))
}

/// `host` as an IP literal (an IPv6 one with or without its URL brackets),
/// else normalized as a host name.
fn address_or_host(host: &str) -> Result<String> {
    match host.trim_matches(['[', ']']).parse::<IpAddr>() {
        Ok(ip) => Ok(ip.to_canonical().to_string()),
        Err(_) => normalize_host(host),
    }
}

/// The addresses in `records` that are not in a reserved range.
fn public_addresses(records: &[DnsRecord]) -> Vec<IpAddr> {
    records
        .iter()
        .filter_map(|record| record.data.ip())
        .filter(|ip| !crate::net::is_reserved_ip(*ip))
        .collect()
}

fn push_role(contact: &mut AbuseContact, role: AbuseRole) {
    if !contact.roles.contains(&role) {
        contact.roles.push(role);
    }
}

/// Adds `found` to `contacts`, or its role to an existing network contact
/// with the same handle or abuse address. Returns the contact's index.
fn merge_contact(contacts: &mut Vec<AbuseContact>, found: AbuseContact) -> usize {
    let same = |c: &AbuseContact| {
        !c.roles.contains(&AbuseRole::Registrar)
            && ((c.handle.is_some() && c.handle == found.handle)
                || (c.email.is_some() && c.email == found.email))
    };
    match contacts.iter().position(same) {
        Some(index) => {
            for &role in &found.roles {
                push_role(&mut contacts[index], role);
            }
            index
        }
        None => {
            contacts.push(found);
            contacts.len() - 1
        }
    }
}

/// The registrar's abuse contact from a registration lookup: RDAP's nested
/// `abuse` entity, else the WHOIS text's `Registrar Abuse Contact` lines.
fn registrar_contact(result: &LookupResult) -> Option<AbuseContact> {
    let (rdap, whois) = match result {
        LookupResult::Rdap {
            data,
            whois_fallback,
        } => (Some(data.as_ref()), whois_fallback.as_ref()),
        LookupResult::Whois {
            data,
            rdap_fallback,
            ..
        } => (rdap_fallback.as_deref(), Some(data)),
        LookupResult::Available { .. } => return None,
    };
    let detail = rdap.and_then(RdapResponse::get_registrar_detail);
    let whois_text = whois.map(|w| w.raw_response.as_str()).unwrap_or_default();
    let capture = |re: &regex::Regex| {
        re.captures(whois_text)
            .and_then(|c| c.get(1))
            .map(|m| m.as_str().trim().to_string())
    };
    let email = detail
        .as_ref()
        .and_then(|d| d.abuse_email.clone())
        .or_else(|| capture(&WHOIS_ABUSE_EMAIL));
    let phone = detail
        .as_ref()
        .and_then(|d| d.abuse_phone.clone())
        .or_else(|| capture(&WHOIS_ABUSE_PHONE));
    if email.is_none() && phone.is_none() {
        return None;
    }
    Some(AbuseContact {
        roles: vec![AbuseRole::Registrar],
        name: result.registrar(),
        email,
        phone,
        found_via: None,
        handle: None,
    })
}

/// The first entity holding the `abuse` role, searched depth-first.
fn abuse_entity(entities: &[RdapEntity], depth: usize) -> Option<&RdapEntity> {
    if depth > MAX_ENTITY_DEPTH {
        return None;
    }
    entities
        .iter()
        .find(|e| e.roles.iter().any(|r| r.eq_ignore_ascii_case("abuse")))
        .or_else(|| {
            entities
                .iter()
                .find_map(|e| abuse_entity(&e.entities, depth + 1))
        })
}

/// The abuse contact of the network in an RIR's answer for `ip`. A network
/// with no abuse entity still yields a contact naming it, so the report
/// says who holds the address.
fn network_contact(
    role: AbuseRole,
    network: &RdapResponse,
    host: &str,
    ip: IpAddr,
) -> AbuseContact {
    let abuse = abuse_entity(&network.entities, 0);
    AbuseContact {
        roles: vec![role],
        name: network.name.clone(),
        email: abuse.and_then(RdapEntity::get_email),
        phone: abuse.and_then(RdapEntity::get_phone),
        found_via: Some(format!("{host} {ip}")),
        handle: network.handle.clone(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn network(json: serde_json::Value) -> RdapResponse {
        serde_json::from_value(json).unwrap()
    }

    #[test]
    fn a_url_a_path_and_a_bare_host_all_name_the_host() {
        assert_eq!(
            host_of("https://Shop.Example.com/login?x=1").unwrap(),
            "shop.example.com"
        );
        assert_eq!(host_of("example.com/path").unwrap(), "example.com");
        assert_eq!(host_of(" www.example.com ").unwrap(), "www.example.com");
        assert!(host_of("https:///nohost").is_err());
        assert_eq!(host_of("https://192.0.2.7/x").unwrap(), "192.0.2.7");
        assert_eq!(host_of("http://[2001:db8::1]:80/").unwrap(), "2001:db8::1");
        assert_eq!(host_of("2001:db8::1").unwrap(), "2001:db8::1");
        assert_eq!(host_of("::ffff:192.0.2.7").unwrap(), "192.0.2.7");
    }

    #[tokio::test]
    async fn a_reserved_address_is_refused() {
        let e = AbuseLookup::new().lookup("127.0.0.1").await.unwrap_err();
        assert!(e.to_string().contains("not a public address"), "{e}");
    }

    /// Regression: a failed lookup read as "has no public address".
    #[tokio::test]
    async fn a_failed_address_lookup_is_not_no_address() {
        use crate::dns::test_support::{mock_dns_resolver_default, spawn_mock_dns_fn, MockReply};
        use hickory_resolver::proto::op::ResponseCode;

        for (fails, said) in [
            (true, "could not be looked up"),
            (false, "has no public address"),
        ] {
            let port = spawn_mock_dns_fn(move |_, _| match fails {
                true => MockReply::Rcode(ResponseCode::ServFail),
                false => MockReply::NoData,
            })
            .await;
            let mut lookup = AbuseLookup::new();
            lookup.dns = mock_dns_resolver_default(port);
            let note = lookup.first_address("shop.example.test").await.unwrap_err();
            assert!(note.contains(said), "{note}");
        }
    }

    #[test]
    fn the_abuse_entity_is_found_under_the_registrant() {
        // ARIN nests the abuse contact inside the organization entity.
        let net = network(serde_json::json!({
            "handle": "NET-192-0-2-0-1",
            "name": "EXAMPLE-NET",
            "entities": [{
                "roles": ["registrant"],
                "entities": [{
                    "roles": ["technical"],
                    "vcardArray": ["vcard", [["email", {}, "text", "noc@net.example"]]]
                }, {
                    "roles": ["abuse"],
                    "vcardArray": ["vcard", [
                        ["email", {}, "text", "abuse@net.example"],
                        ["tel", {}, "text", "+1-555-0100"]
                    ]]
                }]
            }]
        }));
        let contact = network_contact(
            AbuseRole::Hosting,
            &net,
            "example.com",
            "192.0.2.1".parse().unwrap(),
        );
        assert_eq!(contact.email.as_deref(), Some("abuse@net.example"));
        assert_eq!(contact.phone.as_deref(), Some("+1-555-0100"));
        assert_eq!(contact.name.as_deref(), Some("EXAMPLE-NET"));
        assert_eq!(contact.found_via.as_deref(), Some("example.com 192.0.2.1"));
    }

    #[test]
    fn a_network_without_an_abuse_entity_is_still_named() {
        let net = network(serde_json::json!({"handle": "H", "name": "BARE-NET"}));
        let contact = network_contact(
            AbuseRole::Dns,
            &net,
            "ns1.example.net",
            "192.0.2.9".parse().unwrap(),
        );
        assert_eq!(contact.name.as_deref(), Some("BARE-NET"));
        assert_eq!(contact.email, None);
    }

    #[test]
    fn roles_on_one_network_share_a_contact() {
        let contact = |role, handle: &str, email: &str| AbuseContact {
            roles: vec![role],
            name: None,
            email: Some(email.into()),
            phone: None,
            found_via: None,
            handle: Some(handle.into()),
        };
        let mut contacts = vec![contact(AbuseRole::Registrar, "R", "abuse@net.example")];
        // The registrar never absorbs a network, even with the same address.
        assert_eq!(
            merge_contact(
                &mut contacts,
                contact(AbuseRole::Hosting, "N1", "abuse@net.example")
            ),
            1
        );
        assert_eq!(
            merge_contact(
                &mut contacts,
                contact(AbuseRole::Mail, "N1", "other@net.example")
            ),
            1
        );
        assert_eq!(
            merge_contact(
                &mut contacts,
                contact(AbuseRole::Dns, "N2", "abuse@dns.example")
            ),
            2
        );
        assert_eq!(contacts[1].roles, vec![AbuseRole::Hosting, AbuseRole::Mail]);
    }

    #[test]
    fn whois_text_supplies_the_registrar_contact_when_rdap_has_none() {
        let text = "Domain Name: EXAMPLE.TEST\r\n\
                    Registrar: Example Registrar, Inc.\r\n\
                    Registrar Abuse Contact Email: abuse@registrar.example\r\n\
                    Registrar Abuse Contact Phone: +1.5550100\r\n";
        assert_eq!(
            WHOIS_ABUSE_EMAIL
                .captures(text)
                .unwrap()
                .get(1)
                .unwrap()
                .as_str(),
            "abuse@registrar.example"
        );
        assert_eq!(
            WHOIS_ABUSE_PHONE
                .captures(text)
                .unwrap()
                .get(1)
                .unwrap()
                .as_str()
                .trim(),
            "+1.5550100"
        );
        // An empty line (a registry that prints the label with no value).
        assert!(WHOIS_ABUSE_EMAIL
            .captures("Registrar Abuse Contact Email:\r\n")
            .is_none());
    }

    #[test]
    fn reserved_addresses_are_never_looked_up() {
        let a = |address: &str| DnsRecord {
            name: "x.test".into(),
            record_type: RecordType::A,
            ttl: 60,
            data: crate::dns::RecordData::A {
                address: address.into(),
            },
        };
        assert_eq!(
            public_addresses(&[a("10.0.0.1"), a("127.0.0.1"), a("93.184.216.34")]),
            vec!["93.184.216.34".parse::<IpAddr>().unwrap()]
        );
    }
}
