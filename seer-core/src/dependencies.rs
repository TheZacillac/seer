//! Domains a domain depends on for DNS and mail, and whether each is still
//! registered.
//!
//! A zone delegated to `ns1.old-provider.net`, or mail routed to
//! `mx.old-provider.net`, keeps working only while someone holds
//! `old-provider.net`. When that registration lapses, whoever registers it
//! next answers the zone's DNS or receives its mail. [`check_dependencies`]
//! lists the registrable domains (PSL, ICANN section) of the domain's NS
//! and MX hosts, leaves out the domain itself, and asks the registry about
//! each through [`SmartLookup`].
//!
//! The NS hosts are the zone's own set together with the parent's
//! delegation. The delegation matters most when things are at their worst:
//! once every nameserver's domain has lapsed, no resolver can read the
//! zone's own records, while the parent still names the hosts.
//!
//! Only a high-confidence "available" verdict is [`DependencyState::Available`];
//! a failed or uncertain lookup is `Unknown`, never a finding. A role whose
//! NS or MX lookup failed is listed in [`DependencyReport::unresolved`], so
//! "no hosts found" is never mistaken for "no outside dependency". At most
//! `MAX_DEPENDENCIES` domains are checked, NS before MX.

use serde::{Deserialize, Serialize};

use crate::dns::{DelegationChecker, DnsResolver, RecordType};
use crate::error::Result;
use crate::lookup::{LookupResult, SmartLookup};
use crate::psl::registrable_domain;
use crate::routing::role_hosts;
use crate::validation::{normalize_domain, normalize_host};

/// Registry lookups per run: each is an RDAP (and possibly WHOIS) query.
const MAX_DEPENDENCIES: usize = 6;

/// What a host under a dependency does for the domain.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DependencyRole {
    Ns,
    Mx,
}

/// Whether a dependency is still registered.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DependencyState {
    Registered,
    /// The registry has no such name: anyone can register it.
    Available,
    /// The lookup failed or was not certain either way.
    Unknown,
}

/// One registrable domain the audited domain relies on.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Dependency {
    /// The registrable domain (`old-provider.net`).
    pub domain: String,
    pub roles: Vec<DependencyRole>,
    /// The NS and MX hosts under it.
    pub hosts: Vec<String>,
    pub state: DependencyState,
}

/// The domains `domain` depends on for DNS and mail.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DependencyReport {
    pub domain: String,
    pub dependencies: Vec<Dependency>,
    /// Roles whose NS or MX lookup failed: their hosts, and so their
    /// dependencies, are not known.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unresolved: Vec<DependencyRole>,
    /// Lookups that failed and dependencies left unchecked.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
}

impl DependencyReport {
    /// The dependencies with `role` that anyone can register.
    pub fn available(&self, role: DependencyRole) -> Vec<&Dependency> {
        self.dependencies
            .iter()
            .filter(|d| d.state == DependencyState::Available && d.roles.contains(&role))
            .collect()
    }
}

/// Lists the registrable domains of `domain`'s NS and MX hosts and whether
/// each is registered.
///
/// # Errors
/// Only for a domain that fails normalization.
pub async fn check_dependencies(
    dns: &DnsResolver,
    delegation: &DelegationChecker,
    lookup: &SmartLookup,
    domain: &str,
) -> Result<DependencyReport> {
    let delegated = delegation.delegated_ns(domain);
    check_with(dns, domain, delegated, |name| async move {
        match lookup.lookup(&name).await {
            Ok(LookupResult::Available { data, .. }) if data.verdict() == "available" => {
                DependencyState::Available
            }
            Ok(LookupResult::Available { .. }) | Err(_) => DependencyState::Unknown,
            Ok(_) => DependencyState::Registered,
        }
    })
    .await
}

/// [`check_dependencies`] with the parent's delegation and the registry
/// lookup as parameters (the tests' seam: the DNS half runs against the mock
/// server).
async fn check_with<F, Fut>(
    dns: &DnsResolver,
    domain: &str,
    delegated: impl std::future::Future<Output = Result<Vec<String>>>,
    state_of: F,
) -> Result<DependencyReport>
where
    F: Fn(String) -> Fut,
    Fut: std::future::Future<Output = DependencyState>,
{
    let domain = normalize_domain(domain)?;
    let mut notes = Vec::new();
    let mut unresolved = Vec::new();
    let mut found: Vec<Dependency> = Vec::new();
    // A subdomain's own registrable domain is the domain itself, not an
    // outside dependency.
    let own = registrable_domain(&domain).unwrap_or(&domain).to_string();
    let (ns, mx, delegated) = futures::join!(
        dns.resolve(&domain, RecordType::NS, None),
        dns.resolve(&domain, RecordType::MX, None),
        delegated,
    );
    let mut delegated = delegated.unwrap_or_else(|e| {
        notes.push(format!(
            "The parent zone's delegation could not be read ({}).",
            e.sanitized_message()
        ));
        Vec::new()
    });
    for (role, record_type, answer) in [
        (DependencyRole::Ns, RecordType::NS, ns),
        (DependencyRole::Mx, RecordType::MX, mx),
    ] {
        let from_parent = match role {
            DependencyRole::Ns => std::mem::take(&mut delegated),
            DependencyRole::Mx => Vec::new(),
        };
        let mut hosts = match answer {
            // In the delegation's spelling: resolved names print in Unicode.
            Ok(records) => role_hosts(&records)
                .into_iter()
                .map(|host| normalize_host(&host).unwrap_or(host))
                .collect(),
            Err(e) => {
                notes.push(format!(
                    "The {record_type} records could not be looked up ({}).",
                    e.sanitized_message()
                ));
                // The delegation alone still names the hosts.
                if from_parent.is_empty() {
                    unresolved.push(role);
                }
                Vec::new()
            }
        };
        for host in from_parent {
            if !hosts.contains(&host) {
                hosts.push(host);
            }
        }
        for host in hosts {
            let Some(registrable) = registrable_domain(&host) else {
                continue;
            };
            if registrable == own {
                continue;
            }
            match found.iter_mut().find(|d| d.domain == registrable) {
                Some(entry) => {
                    if !entry.roles.contains(&role) {
                        entry.roles.push(role);
                    }
                    if !entry.hosts.contains(&host) {
                        entry.hosts.push(host);
                    }
                }
                None => found.push(Dependency {
                    domain: registrable.to_string(),
                    roles: vec![role],
                    hosts: vec![host],
                    state: DependencyState::Unknown,
                }),
            }
        }
    }
    if found.len() > MAX_DEPENDENCIES {
        notes.push(format!(
            "{} more domains were not checked.",
            found.len() - MAX_DEPENDENCIES
        ));
        found.truncate(MAX_DEPENDENCIES);
    }
    let states = futures::future::join_all(found.iter().map(|d| state_of(d.domain.clone()))).await;
    for (dependency, state) in found.iter_mut().zip(states) {
        dependency.state = state;
    }
    Ok(DependencyReport {
        domain,
        dependencies: found,
        unresolved,
        notes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns::test_support::{mock_dns_resolver_default, spawn_mock_dns_fn, MockReply};
    use hickory_resolver::proto::rr::rdata::{MX, NS};
    use hickory_resolver::proto::rr::{Name, RData, RecordType as WireType};

    fn name(s: &str) -> Name {
        Name::from_ascii(s).unwrap()
    }

    async fn report(state_of: fn(&str) -> DependencyState) -> DependencyReport {
        let port = spawn_mock_dns_fn(|qname, qtype| match (qname, qtype) {
            ("corp.example", WireType::NS) => MockReply::Answer(vec![
                RData::NS(NS(name("ns1.corp.example."))),
                RData::NS(NS(name("ns1.old-dns.net."))),
                RData::NS(NS(name("ns2.old-dns.net."))),
            ]),
            ("corp.example", WireType::MX) => MockReply::Answer(vec![
                RData::MX(MX::new(10, name("mx.mailhost.co.uk."))),
                RData::MX(MX::new(20, name("backup.old-dns.net."))),
            ]),
            _ => MockReply::NoData,
        })
        .await;
        let dns = mock_dns_resolver_default(port);
        check_with(&dns, "corp.example", async { Ok(vec![]) }, |name| {
            let state = state_of(&name);
            async move { state }
        })
        .await
        .unwrap()
    }

    #[tokio::test]
    async fn hosts_are_grouped_by_registrable_domain_and_the_domain_itself_is_left_out() {
        let report = report(|_| DependencyState::Registered).await;
        let got: Vec<(&str, &[DependencyRole], usize)> = report
            .dependencies
            .iter()
            .map(|d| (d.domain.as_str(), d.roles.as_slice(), d.hosts.len()))
            .collect();
        assert_eq!(
            got,
            [
                (
                    "old-dns.net",
                    &[DependencyRole::Ns, DependencyRole::Mx][..],
                    3
                ),
                // A multi-label public suffix keeps its registrable label.
                ("mailhost.co.uk", &[DependencyRole::Mx][..], 1),
            ]
        );
        assert!(report.available(DependencyRole::Ns).is_empty());
    }

    /// Regression (INT-8, third review): for a subdomain, its own
    /// registrable domain was listed as an outside dependency.
    #[tokio::test]
    async fn a_subdomain_does_not_depend_on_its_own_registrable_domain() {
        let port = spawn_mock_dns_fn(|qname, qtype| match (qname, qtype) {
            ("shop.corp.example", WireType::NS) => {
                MockReply::Answer(vec![RData::NS(NS(name("ns1.corp.example.")))])
            }
            ("shop.corp.example", WireType::MX) => {
                MockReply::Answer(vec![RData::MX(MX::new(10, name("mx.mailhost.co.uk.")))])
            }
            _ => MockReply::NoData,
        })
        .await;
        let dns = mock_dns_resolver_default(port);
        let report = check_with(&dns, "shop.corp.example", async { Ok(vec![]) }, |_| async {
            DependencyState::Registered
        })
        .await
        .unwrap();
        let got: Vec<&str> = report
            .dependencies
            .iter()
            .map(|d| d.domain.as_str())
            .collect();
        assert_eq!(got, ["mailhost.co.uk"]);
    }

    #[tokio::test]
    async fn an_available_dependency_is_reported_for_each_role_it_serves() {
        let report = report(|name| match name {
            "old-dns.net" => DependencyState::Available,
            _ => DependencyState::Unknown,
        })
        .await;
        let ns: Vec<&str> = report
            .available(DependencyRole::Ns)
            .iter()
            .map(|d| d.domain.as_str())
            .collect();
        assert_eq!(ns, ["old-dns.net"]);
        assert_eq!(report.available(DependencyRole::Mx).len(), 1);
        // Unknown is not available.
        assert_eq!(report.dependencies[1].state, DependencyState::Unknown);
    }

    #[tokio::test]
    async fn a_failed_record_lookup_is_a_note_not_an_error() {
        let port = spawn_mock_dns_fn(|_, _| {
            MockReply::Rcode(hickory_resolver::proto::op::ResponseCode::ServFail)
        })
        .await;
        let dns = mock_dns_resolver_default(port);
        let report = check_with(&dns, "corp.example", async { Ok(vec![]) }, |_| async {
            DependencyState::Registered
        })
        .await
        .unwrap();
        assert!(report.dependencies.is_empty());
        assert_eq!(report.notes.len(), 2, "{:?}", report.notes);
        assert_eq!(
            report.unresolved,
            [DependencyRole::Ns, DependencyRole::Mx],
            "a failed lookup must not read as no dependencies"
        );
    }

    /// Regression: with every nameserver's domain lapsed the zone's own NS
    /// records cannot be read (SERVFAIL), and the check stopped there: the
    /// one case it exists for was never found.
    #[tokio::test]
    async fn a_lapsed_nameserver_domain_is_found_through_the_parent() {
        let port = spawn_mock_dns_fn(|_, _| {
            MockReply::Rcode(hickory_resolver::proto::op::ResponseCode::ServFail)
        })
        .await;
        let dns = mock_dns_resolver_default(port);
        let delegated = async { Ok(vec!["ns1.lapsed.net".to_string()]) };
        let report = check_with(&dns, "corp.example", delegated, |_| async {
            DependencyState::Available
        })
        .await
        .unwrap();
        assert_eq!(report.available(DependencyRole::Ns)[0].domain, "lapsed.net");
        assert_eq!(report.unresolved, [DependencyRole::Mx]);
    }

    #[tokio::test]
    async fn no_records_is_resolved_not_unresolved() {
        let port = spawn_mock_dns_fn(|_, _| MockReply::NoData).await;
        let dns = mock_dns_resolver_default(port);
        let report = check_with(&dns, "corp.example", async { Ok(vec![]) }, |_| async {
            DependencyState::Registered
        })
        .await
        .unwrap();
        assert!(report.dependencies.is_empty());
        assert!(report.unresolved.is_empty());
    }
}
