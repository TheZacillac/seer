//! NS delegation health: compares the parent zone's delegation NS set
//! against the zone's own authoritative NS RRset and probes each delegated
//! server for lameness.
//!
//! Flow (see [`DelegationChecker::check`]):
//! 1. Resolve the parent zone's NS set through the recursive resolver.
//! 2. Query up to two responsive parent servers directly with recursion
//!    disabled for the domain's NS — the delegation lives in the referral's
//!    AUTHORITY section (or the ANSWER section when the parent server also
//!    happens to be authoritative for the child). The union is `delegated_ns`.
//!    A server counts as responsive only when it answers for the parent
//!    zone — a delegation, or a negative answer backed by the zone's SOA; an
//!    empty reply or a referral elsewhere is a lame parent, noted in the
//!    warnings while the next one is asked.
//! 3. Query each delegated NS directly (RD=0) for the domain's own NS RRset.
//!    A server that fails to answer authoritatively for its own zone is lame
//!    (refused / timeout / non-authoritative / empty). The union of
//!    authoritative answers is `zone_ns`.
//! 4. Compare the two sets case-insensitively with trailing dots normalized.
//!
//! The addresses each probed server resolved to are kept
//! ([`DelegationReport::nameserver_addresses`]), so
//! [`DelegationReport::shared_network`] can say when every nameserver sits
//! in one routed network (RFC 2182 §3.1 asks for separate ones).
//!
//! Each server that answered is then asked two questions it should refuse
//! ([`DelegationChecker::check`], step 5): a zone transfer (AXFR, over TCP)
//! and a recursive query for a name it does not serve. One that hands
//! over the zone is listed in [`DelegationReport::open_zone_transfer`]; one
//! that resolves for strangers in [`DelegationReport::open_recursion`].
//! Only the first message of a transfer is read, to see whether it began —
//! the zone's contents are never kept. A probe with no usable answer says
//! nothing either way.
//!
//! **Registry fallback:** when no parent-zone server answers at all — most
//! often a network that blocks or redirects direct DNS on port 53 — `check`
//! reads the delegation from the registry's RDAP record over HTTPS instead
//! and takes the zone's NS set from the recursive resolver. The report says
//! so ([`DelegationReport::source`] is [`DelegationSource::RegistryRdap`]),
//! and no nameserver is probed: on such a network every probe would time
//! out, which would read as lameness that is not there.
//!
//! [`DelegationChecker::delegated_ns`] runs steps 1–2 only, on a shorter
//! deadline: [`crate::SmartLookup`] uses it to cross-check a WHOIS-only
//! result's nameservers ([`DnsNameservers`]), since some registries' WHOIS
//! lags their own zone.
//!
//! **Parent-zone simplification:** the parent zone is derived by stripping the
//! domain's leftmost label (`example.com` → `com`, `example.co.uk` → `co.uk`).
//! For multi-label public suffixes this is exactly the registrable parent, and
//! for registrable domains it is the TLD — the common cases. A PSL-aware
//! parent derivation (needed only for exotic zone cuts below private suffixes)
//! is future work; for a subdomain whose immediate parent is not a zone cut,
//! the NS lookup on the synthesized parent simply fails with a typed error.
//!
//! **Retry boundary (deliberate):** like [`crate::dns::resolver`], this module
//! does not wrap queries in [`crate::retry::RetryPolicy`]. hickory sends a
//! lookup or query that ended without an answer once more — two sends in
//! all, each under its own full per-query timeout (`opts.attempts = 1`,
//! which counts the re-sends; see `resolver::RESOLVER_SENDS`). A lameness
//! probe wrapped in an outer retry loop would only multiply worst-case
//! latency without changing the verdict.
//!
//! **SSRF:** delegated NS hostnames come from untrusted DNS data, so every
//! address they resolve to is checked against
//! [`crate::validation::describe_reserved_ip`] before a direct query is sent.
//! Servers that resolve only to reserved/private space are skipped with a
//! warning. Tests reach loopback fixtures through `#[cfg(test)]`-only seams
//! (`allowing_private_hosts` / `with_port_map` / `with_recursive_upstream`);
//! the production validation path is never weakened.
//!
//! **Bounded work:** at most [`MAX_PARENT_SERVERS_TRIED`] parent servers are
//! contacted (stopping after [`PARENT_SERVERS_WANTED`] respond), at most
//! [`MAX_NS_PROBED`] delegated servers are probed (concurrently), each
//! address lookup and query runs under the per-query timeout, and each server
//! is asked on one vetted address at a time, IPv4 first: an address this
//! host has no route to (IPv6 on an IPv4-only host, or the reverse) fails at
//! once and the server's next address is tried. The whole check runs under
//! one deadline of [`CHECK_BUDGET_TIMEOUTS`] per-query timeouts; a probe
//! still running when it passes is reported as not probed.

use std::collections::BTreeSet;
use std::net::IpAddr;
use std::time::Duration;

use hickory_resolver::config::{ConnectionConfig, ResolverOpts};
use hickory_resolver::net::runtime::TokioRuntimeProvider;
use hickory_resolver::net::{DnsError, NetError};
use hickory_resolver::proto::op::ResponseCode;
use hickory_resolver::proto::rr::{
    Name, RData as HickoryRData, Record, RecordType as HickoryRecordType,
};
use hickory_resolver::TokioResolver;
use serde::{Deserialize, Serialize};
use tracing::{debug, instrument};

use super::resolver::{
    apply_standard_opts, build_recursive_resolver, fqdn, single_server_config, FamilyResolver,
};
use super::seams::Seams;
use super::transport::{is_local_no_route, partition_reserved, Transport};
use super::{dns_name_key, in_zone, DEFAULT_DNS_TIMEOUT};
use crate::error::{Result, SeerError};
use crate::rdap::RdapClient;
use crate::validation::normalize_domain;

/// The whole check's deadline, in per-query timeouts. An address lookup is
/// held to one timeout, but a lookup or query that hickory sends twice
/// (`resolver::RESOLVER_SENDS`: once, and once more when that send times
/// out, each under a full timeout) may take two: the parent NS lookup (2),
/// then [`PARENT_SERVERS_WANTED`] parent servers that each answer only on
/// the second send (3 each: lookup + query), then the concurrent probes (3)
/// and one more for the exposure probes that follow them (1).
/// Without the bound, silent servers held the caller for up to 17 timeouts
/// (85s at the default 5s): the parent phase is sequential over
/// [`MAX_PARENT_SERVERS_TRIED`] servers.
const CHECK_BUDGET_TIMEOUTS: u32 = 2 + 3 * PARENT_SERVERS_WANTED as u32 + 3 + 1;

/// Overall deadline of [`DelegationChecker::delegated_ns`], in per-query
/// timeouts. It is supplementary detail on a lookup, so it gets far less
/// than a full [`DelegationChecker::check`]: a parent zone that answers at
/// all does so well within it, and one that doesn't is not worth waiting on.
const DELEGATED_NS_BUDGET_TIMEOUTS: u32 = 2;

/// Maximum delegated NS servers probed for lameness. Delegations larger than
/// this are unusual; the cap bounds total probe work and a warning notes the
/// truncation.
const MAX_NS_PROBED: usize = 6;

/// Maximum parent-zone servers contacted while hunting for responsive ones.
const MAX_PARENT_SERVERS_TRIED: usize = 4;

/// Stop querying parent servers once this many have answered.
const PARENT_SERVERS_WANTED: usize = 2;

/// Deadline of the registry fallback (the RDAP read and the recursive NS and
/// address lookups after it), in per-query timeouts. It starts after the
/// parent phase has failed, so a blocked network still gets an answer.
const REGISTRY_FALLBACK_TIMEOUTS: u32 = 4;

/// Where [`DelegationReport::delegated_ns`] and
/// [`DelegationReport::zone_ns`] came from.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DelegationSource {
    /// The parent zone's servers, asked directly, and the delegated
    /// nameservers themselves: the live delegation, with lameness probes.
    #[default]
    ParentZone,
    /// No parent-zone server answered, so the delegation is the registry's
    /// RDAP record and the zone's NS set is the recursive resolver's view.
    /// No nameserver was probed.
    RegistryRdap,
}

impl DelegationSource {
    /// True for the default, live source (skips the field in JSON).
    pub fn is_parent_zone(&self) -> bool {
        *self == Self::ParentZone
    }
}

/// Why a delegated nameserver is lame, for consumers that act on the cause
/// without parsing [`LameNs::reason`] (the security audit grades a server
/// that answered wrongly apart from one that never answered).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum LameKind {
    /// Answered NXDOMAIN for its own zone.
    Nxdomain,
    /// Answered authoritatively, but with no NS records.
    NoNsRecords,
    /// Answered the NS set without the AA bit (a cache, not the authority).
    NotAuthoritative,
    /// Referred the query elsewhere instead of answering.
    Referral,
    /// Answered with an empty, non-authoritative response.
    EmptyAnswer,
    /// Answered with an error RCODE (REFUSED, SERVFAIL, …).
    ErrorRcode,
    /// Gave no usable response (timeout, transport failure) — the server may
    /// be dead, or the probe may have been lost.
    Unresponsive,
}

/// A delegated nameserver that failed to answer authoritatively for its own
/// zone, with a structured [`LameKind`] and a human-readable reason.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LameNs {
    /// Nameserver host name (normalized: lowercase, no trailing dot).
    pub host: String,
    /// What made the server lame.
    pub kind: LameKind,
    /// Why the server is considered lame, for display.
    pub reason: String,
}

/// Result of an NS delegation health check.
///
/// All NS host names are normalized (lowercase, trailing dot stripped) and
/// sorted, so the report is deterministic and set comparisons are exact.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DelegationReport {
    /// The checked domain (normalized).
    pub domain: String,
    /// The parent zone the delegation was read from (domain minus its
    /// leftmost label — see the module docs for this simplification).
    pub parent_zone: String,
    /// Parent-zone servers that answered the delegation query (empty when
    /// [`source`](Self::source) is the registry).
    pub parent_server_queried: Vec<String>,
    /// The parent's view: NS names in the delegation (referral) for the domain.
    pub delegated_ns: Vec<String>,
    /// The authoritative view: union of NS RRsets returned (with the AA bit
    /// set) by the delegated servers themselves.
    pub zone_ns: Vec<String>,
    /// True when the parent and zone NS sets match exactly and no probed
    /// server is lame.
    pub in_sync: bool,
    /// NS names the parent lists but the zone's own RRset omits.
    pub missing_from_zone: Vec<String>,
    /// NS names the zone's RRset lists but the parent delegation omits.
    pub missing_from_parent: Vec<String>,
    /// Delegated servers that failed to answer authoritatively.
    pub lame: Vec<LameNs>,
    /// Non-fatal anomalies (unresolvable glue, skipped servers, truncated
    /// probe list, ...).
    pub warnings: Vec<String>,
    /// The public addresses each probed delegated server resolved to, in
    /// `delegated_ns` order. A server whose name did not resolve, or that
    /// was not probed, has no entry.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub nameserver_addresses: Vec<NsAddresses>,
    /// Delegated servers that began a zone transfer (AXFR) for a stranger,
    /// handing out every name in the zone. A server not listed refused, or
    /// could not be asked.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub open_zone_transfer: Vec<String>,
    /// Delegated servers that resolved a name outside their zones for a
    /// stranger (an open resolver: usable for amplification attacks, and
    /// its cache is exposed to poisoning). A server not listed refused, or
    /// could not be asked.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub open_recursion: Vec<String>,
    /// Where the two NS sets came from. Omitted from JSON for the live
    /// parent zone.
    #[serde(default, skip_serializing_if = "DelegationSource::is_parent_zone")]
    pub source: DelegationSource,
}

/// One delegated nameserver and the addresses it resolved to.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NsAddresses {
    /// The nameserver host (normalized).
    pub host: String,
    /// Its public addresses, IPv4 first.
    pub addresses: Vec<IpAddr>,
}

/// The routed network an address belongs to, at the longest prefix the
/// public Internet carries: a /24 for IPv4, a /48 for IPv6. Two servers
/// inside one such prefix share a route, so they fail together.
fn routed_prefix(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, c, _] = v4.octets();
            format!("{a}.{b}.{c}.0/24")
        }
        IpAddr::V6(v6) => {
            let [a, b, c, ..] = v6.segments();
            format!("{}/48", std::net::Ipv6Addr::new(a, b, c, 0, 0, 0, 0, 0))
        }
    }
}

impl DelegationReport {
    /// Whether any delegated nameserver has an IPv6 address: `Some(false)`
    /// when every one resolved and none has, so an IPv6-only resolver
    /// cannot reach the zone at all. `None` when a server's addresses are
    /// not known.
    pub fn ipv6_reachable(&self) -> Option<bool> {
        let any_v6 = self
            .nameserver_addresses
            .iter()
            .any(|a| a.addresses.iter().any(IpAddr::is_ipv6));
        let all_known = !self.delegated_ns.is_empty()
            && self.delegated_ns.iter().all(|ns| {
                self.nameserver_addresses
                    .iter()
                    .any(|a| &a.host == ns && !a.addresses.is_empty())
            });
        match (any_v6, all_known) {
            (true, _) => Some(true),
            (false, true) => Some(false),
            (false, false) => None,
        }
    }

    /// The one routed network that holds every delegated nameserver — an
    /// IPv4 /24, an IPv6 /48, or one of each when every server has an
    /// address in both — or `None` when they are spread over more than one.
    ///
    /// A network counts only if every nameserver has an address in it. So
    /// an address family that only some of the servers use is diversity,
    /// not a shared network: an IPv4-only and an IPv6-only server share
    /// nothing, and a dual-stack server beside a single-stack one is still
    /// reachable over a network the other is not on.
    ///
    /// Also `None` when it cannot be told: fewer than two nameservers (a
    /// single one is its own finding), or one whose addresses are not known.
    pub fn shared_network(&self) -> Option<String> {
        if self.delegated_ns.len() < 2
            || !self.delegated_ns.iter().all(|ns| {
                self.nameserver_addresses
                    .iter()
                    .any(|a| &a.host == ns && !a.addresses.is_empty())
            })
        {
            return None;
        }
        let known = || {
            self.nameserver_addresses
                .iter()
                .filter(|a| !a.addresses.is_empty())
        };
        let mut networks = Vec::new();
        for v4 in [true, false] {
            let prefixes: BTreeSet<String> = known()
                .flat_map(|a| &a.addresses)
                .filter(|ip| ip.is_ipv4() == v4)
                .map(|ip| routed_prefix(*ip))
                .collect();
            if prefixes.is_empty() {
                continue;
            }
            // Diverse: the family is spread over two networks, or only some
            // of the servers have an address in it.
            let held_by_all = known().all(|a| a.addresses.iter().any(|ip| ip.is_ipv4() == v4));
            if prefixes.len() > 1 || !held_by_all {
                return None;
            }
            networks.extend(prefixes);
        }
        Some(networks.join(" and "))
    }
}

/// A registry's WHOIS nameserver list checked against the live parent-zone
/// delegation ([`DelegationChecker::delegated_ns`]).
///
/// Some registries' WHOIS lags their own zone (NIC Togo listed 2 of the 4
/// nameservers `.tg` delegates for `nic.tg`), and a WHOIS-only lookup has no
/// RDAP record to cross-check against, so [`crate::SmartLookup`] attaches
/// this to WHOIS-sourced results. Names are normalized (lowercase, no
/// trailing dot) and sorted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsNameservers {
    /// NS names the parent zone delegates for the domain.
    pub delegated: Vec<String>,
    /// True when WHOIS lists exactly the delegated set.
    pub in_sync: bool,
    /// Delegated NS names WHOIS does not list.
    pub missing_from_whois: Vec<String>,
    /// NS names WHOIS lists that the parent does not delegate.
    pub missing_from_dns: Vec<String>,
}

impl DnsNameservers {
    /// Compares `whois` (any case, trailing dots allowed) with the
    /// `delegated` set.
    pub fn compare(whois: &[String], delegated: Vec<String>) -> Self {
        let norm = |n: &String| dns_name_key(n);
        let whois: BTreeSet<String> = whois.iter().map(norm).collect();
        let delegated: BTreeSet<String> = delegated.iter().map(norm).collect();
        let missing_from_whois: Vec<String> = delegated.difference(&whois).cloned().collect();
        let missing_from_dns: Vec<String> = whois.difference(&delegated).cloned().collect();
        Self {
            in_sync: missing_from_whois.is_empty() && missing_from_dns.is_empty(),
            delegated: delegated.into_iter().collect(),
            missing_from_whois,
            missing_from_dns,
        }
    }

    /// True when WHOIS lists no nameservers but the parent delegates some.
    /// Many registries' WHOIS omits nameservers entirely, so unlike a partial
    /// list this is no sign of a stale record.
    pub fn whois_lists_none(&self) -> bool {
        // Any WHOIS name either shrinks `missing_from_whois` below the
        // delegated set or lands in `missing_from_dns`.
        !self.delegated.is_empty()
            && self.missing_from_dns.is_empty()
            && self.missing_from_whois.len() == self.delegated.len()
    }
}

/// The parent zone's answer for a delegation (steps 1–2 of
/// [`DelegationChecker::check`]).
struct ParentDelegation {
    /// Parent-zone servers that answered.
    servers_queried: Vec<String>,
    /// Union of the NS names they delegate (normalized, sorted).
    delegated: BTreeSet<String>,
    warnings: Vec<String>,
}

/// Steps 1–2 once the parent zone's NS set is known.
enum ParentOutcome {
    /// At least one parent server answered.
    Answered(ParentDelegation),
    /// None did; the message says why, server by server.
    Unanswered(String),
}

/// Classified result of a single non-recursive NS query against one server.
///
/// hickory folds a referral for an NS query (empty ANSWER, matching NS
/// records in AUTHORITY) into a successful `Lookup` — `contains_answer`
/// scans all sections for the queried type — so both the `Ok` and the
/// `NoRecordsFound` paths are normalized into the same `Response` shape
/// here, keeping ANSWER and AUTHORITY NS sets separate.
#[derive(Debug)]
enum DirectNs {
    /// The server produced a DNS response (any RCODE except hard errors).
    Response {
        /// The response AA bit. `false` for the `NoRecordsFound` path, which
        /// does not carry the header — for this module's queries that path
        /// only occurs for NODATA/NXDOMAIN responses, whose authority is
        /// read from `soa_zone` instead.
        authoritative: bool,
        response_code: ResponseCode,
        /// NS targets for the queried domain from the ANSWER section.
        answer_ns: Vec<String>,
        /// NS targets for the queried domain from the AUTHORITY section
        /// (where a parent publishes the delegation / referral).
        authority_ns: Vec<String>,
        /// Owner of an SOA record in AUTHORITY (normalized): the zone a
        /// negative answer speaks for (RFC 2308). A server that is not
        /// authoritative for the name's zone has none to give.
        soa_zone: Option<String>,
    },
    /// The server responded with an error RCODE (REFUSED, SERVFAIL, ...).
    Rcode(ResponseCode),
    /// No usable response (timeout / transport failure), with the reason.
    Unreachable(String),
    /// The probe packet never left this host (no route for the address
    /// family, or no socket of that family at all — e.g. an IPv6-only
    /// server probed from an IPv4-only host).
    /// The same epistemic state as unresolvable glue: nothing is known
    /// about the server's authority, so this maps to a skip, not lameness.
    LocalNoRoute(String),
}

/// Per-server outcome of a lameness probe.
#[derive(Debug)]
enum ProbeOutcome {
    /// Authoritative NS answer — contributes to `zone_ns`.
    Healthy(Vec<String>),
    /// The server is lame: its kind and the display reason.
    Lame(LameKind, String),
    /// The server could not be probed at all (e.g. unresolvable glue);
    /// reported as a warning, not as lameness.
    Skipped(String),
}

impl ProbeOutcome {
    /// True when the server sent a response of any kind, so it is there to
    /// be asked more.
    fn answered(&self) -> bool {
        match self {
            ProbeOutcome::Healthy(_) => true,
            ProbeOutcome::Lame(kind, _) => *kind != LameKind::Unresponsive,
            ProbeOutcome::Skipped(_) => false,
        }
    }
}

/// What one nameserver gave a stranger that it should have refused.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct Exposure {
    zone_transfer: bool,
    recursion: bool,
}

/// Checks NS delegation health for a domain.
///
/// Construct with [`DelegationChecker::new`] (defaults) or
/// [`DelegationChecker::from_config`] (honors `~/.seer/config.toml`
/// `timeouts.dns_secs`), then call [`check`](DelegationChecker::check).
#[derive(Clone)]
pub struct DelegationChecker {
    /// Per-query timeout for both recursive and direct queries.
    timeout: Duration,
    /// Recursive resolver used to discover the parent zone's NS set and to
    /// resolve nameserver host addresses ("glue", loosely — resolution goes
    /// through recursion rather than the parent's additional section).
    recursive: FamilyResolver,
    /// Sends the exposure probes (AXFR, a recursive query) and returns each
    /// server's response as sent.
    transport: Transport,
    /// Reads the registry's nameserver list when no parent server answers.
    rdap: RdapClient,
    /// Test-only: the registry's nameservers, in place of an RDAP read.
    #[cfg(test)]
    registry_ns: Option<std::result::Result<Vec<String>, String>>,
    /// The `#[cfg(test)]` hooks for direct queries (see [`Seams`]).
    seams: Seams,
    /// Test-only: the whole check's deadline, instead of
    /// [`CHECK_BUDGET_TIMEOUTS`] per-query timeouts.
    #[cfg(test)]
    budget: Option<Duration>,
}

impl std::fmt::Debug for DelegationChecker {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DelegationChecker")
            .field("timeout", &self.timeout)
            .finish()
    }
}

impl Default for DelegationChecker {
    fn default() -> Self {
        Self::new()
    }
}

impl DelegationChecker {
    /// Creates a delegation checker with default settings (5s per-query
    /// timeout, Google DNS as the recursive resolver).
    pub fn new() -> Self {
        Self {
            timeout: DEFAULT_DNS_TIMEOUT,
            recursive: build_recursive_resolver(DEFAULT_DNS_TIMEOUT, None),
            transport: Transport::new(DEFAULT_DNS_TIMEOUT),
            rdap: RdapClient::new(),
            seams: Seams::default(),
            // Hermetic by default: a test that reaches the fallback sets
            // its own registry answer.
            #[cfg(test)]
            registry_ns: Some(Err("no RDAP in tests".to_string())),
            #[cfg(test)]
            budget: None,
        }
    }

    /// Builds a checker honoring `~/.seer/config.toml` settings.
    ///
    /// Reads `timeouts.dns_secs` (already clamped to 1–60s by
    /// [`crate::config::SeerConfig::load`]) through
    /// [`DelegationChecker::with_timeout`], and `timeouts.rdap_secs` for the
    /// registry fallback.
    pub fn from_config(config: &crate::config::SeerConfig) -> Self {
        let mut checker = Self::new().with_timeout(config.dns_timeout());
        checker.rdap = RdapClient::from_config(config);
        checker
    }

    /// Sets the per-query timeout (applies to recursive lookups, parent
    /// delegation queries, and lameness probes alike).
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self.recursive = build_recursive_resolver(timeout, self.seams.recursive_upstream());
        self.transport = Transport::new(timeout);
        self
    }

    /// Test-only: point the recursive resolver at a loopback mock server.
    #[cfg(test)]
    fn with_recursive_upstream(mut self, ip: IpAddr, port: u16) -> Self {
        self.seams.recursive_upstream = Some((ip, port));
        self.recursive = build_recursive_resolver(self.timeout, self.seams.recursive_upstream);
        self
    }

    /// Test-only: route direct queries for the given (normalized) host names
    /// to per-host mock ports instead of port 53.
    #[cfg(test)]
    fn with_port_map(mut self, map: std::collections::HashMap<String, u16>) -> Self {
        self.seams.set_port_map(map);
        self
    }

    /// Test-only: allow direct queries to loopback/private hosts (mock servers).
    #[cfg(test)]
    fn allowing_private_hosts(mut self) -> Self {
        self.seams.allow_private_hosts = true;
        self
    }

    /// Test-only: direct queries to `addrs` fail at once with a local
    /// no-route error, as on a host without a route to that family.
    #[cfg(test)]
    fn with_unroutable(mut self, addrs: &[IpAddr]) -> Self {
        let no_route = || std::io::Error::from(std::io::ErrorKind::NetworkUnreachable);
        self.seams.add_unroutable(addrs, no_route);
        self
    }

    /// Test-only: the registry's nameservers (or the RDAP failure) the
    /// fallback reads, instead of a live RDAP lookup.
    #[cfg(test)]
    fn with_registry_ns(mut self, ns: std::result::Result<&[&str], &str>) -> Self {
        self.registry_ns = Some(
            ns.map(|ns| ns.iter().map(|n| n.to_string()).collect())
                .map_err(str::to_string),
        );
        self
    }

    /// Test-only: hold the whole check to `budget`.
    #[cfg(test)]
    fn with_budget(mut self, budget: Duration) -> Self {
        self.budget = Some(budget);
        self
    }

    /// Steps 1–2 of [`check`](Self::check): the parent zone's NS set, then the
    /// delegation for `domain` from up to [`PARENT_SERVERS_WANTED`] of its
    /// servers. A server counts only when it answers for the parent zone
    /// (see [`parent_answer`]); a lame one is a warning and the next is
    /// asked, up to [`MAX_PARENT_SERVERS_TRIED`] within the deadline. Errors
    /// when the parent's NS set cannot be read; no parent server answering
    /// is [`ParentOutcome::Unanswered`]; an empty delegation is a warning.
    async fn parent_delegation(
        &self,
        domain: &str,
        parent_zone: &str,
        deadline: tokio::time::Instant,
        budget: Duration,
    ) -> Result<ParentOutcome> {
        let mut warnings = Vec::new();
        let out_of_time = || {
            SeerError::DnsError(format!(
                "delegation check for {domain} gave up after {budget:?} without a parent-zone answer"
            ))
        };

        // 1. Parent zone NS set via the recursive resolver.
        let parent_hosts = tokio::time::timeout_at(deadline, self.recursive_ns_set(parent_zone))
            .await
            .map_err(|_| out_of_time())??;
        if parent_hosts.is_empty() {
            return Err(SeerError::DnsError(format!(
                "parent zone {} has no NS records — cannot locate the delegation for {}",
                parent_zone, domain
            )));
        }

        // 2. Ask up to PARENT_SERVERS_WANTED responsive parent servers for the
        //    delegation (RD=0). Referrals carry the NS set in AUTHORITY; a
        //    parent that is also authoritative for the child answers in ANSWER.
        let mut parent_server_queried = Vec::new();
        let mut delegated: BTreeSet<String> = BTreeSet::new();
        for host in parent_hosts.iter().take(MAX_PARENT_SERVERS_TRIED) {
            if parent_server_queried.len() >= PARENT_SERVERS_WANTED {
                break;
            }
            let Ok(asked) = tokio::time::timeout_at(deadline, self.ask_host(host, domain)).await
            else {
                warnings.push(format!(
                    "stopped asking parent servers: the check's {budget:?} budget ran out"
                ));
                break;
            };
            let direct = match asked {
                Ok(direct) => direct,
                Err(reason) => {
                    warnings.push(format!("skipped parent server {}: {}", host, reason));
                    continue;
                }
            };
            // Only a real answer counts toward PARENT_SERVERS_WANTED: a lame
            // server's empty reply would otherwise stop the hunt before a
            // healthy one is asked.
            match parent_answer(direct, domain) {
                ParentAnswer::Delegation(ns) => {
                    delegated.extend(ns);
                    parent_server_queried.push(host.clone());
                }
                ParentAnswer::Negative(code) => {
                    if code == ResponseCode::NXDomain {
                        warnings.push(format!(
                            "parent server {} returned NXDOMAIN for {}",
                            host, domain
                        ));
                    }
                    parent_server_queried.push(host.clone());
                }
                ParentAnswer::Lame(reason) => {
                    warnings.push(format!("parent server {host} {reason}"));
                }
            }
        }

        if parent_server_queried.is_empty() {
            // The warnings hold each server's reason; without them the
            // error cannot tell a blocked network from a timeout.
            return Ok(ParentOutcome::Unanswered(format!(
                "no parent-zone ({}) nameserver answered the delegation query for {}: {}",
                parent_zone,
                domain,
                warnings.join("; ")
            )));
        }
        if delegated.is_empty() {
            warnings.push(format!(
                "parent zone {} returned no NS delegation for {} — the domain may not be delegated",
                parent_zone, domain
            ));
        }

        Ok(ParentOutcome::Answered(ParentDelegation {
            servers_queried: parent_server_queried,
            delegated,
            warnings,
        }))
    }

    /// The NS set the parent zone delegates for `domain` (normalized:
    /// lowercase, no trailing dot; sorted) — the registry's live view, without
    /// [`check`](Self::check)'s per-server lameness probes. Bounded by two
    /// per-query timeouts overall (`DELEGATED_NS_BUDGET_TIMEOUTS`), far less
    /// than a full check: it is supplementary detail on a lookup.
    #[instrument(skip(self), fields(domain = %domain))]
    pub async fn delegated_ns(&self, domain: &str) -> Result<Vec<String>> {
        let domain = normalize_domain(domain)?;
        let parent_zone = parent_zone_of(&domain);
        let budget = self.timeout.saturating_mul(DELEGATED_NS_BUDGET_TIMEOUTS);
        let deadline = tokio::time::Instant::now() + budget;
        match self
            .parent_delegation(&domain, &parent_zone, deadline, budget)
            .await?
        {
            ParentOutcome::Answered(delegation) => Ok(delegation.delegated.into_iter().collect()),
            ParentOutcome::Unanswered(reason) => Err(SeerError::DnsError(reason)),
        }
    }

    #[cfg(not(test))]
    fn budget(&self) -> Duration {
        self.timeout.saturating_mul(CHECK_BUDGET_TIMEOUTS)
    }

    #[cfg(test)]
    fn budget(&self) -> Duration {
        self.budget
            .unwrap_or_else(|| self.timeout.saturating_mul(CHECK_BUDGET_TIMEOUTS))
    }

    /// Runs the delegation health check for `domain`.
    ///
    /// # Arguments
    /// * `domain` - The domain to check (e.g. "example.com"); normalized first
    ///
    /// # Returns
    /// * `Ok(DelegationReport)` - the comparison + lameness report
    /// * `Err(SeerError)` - when the input is invalid, the parent zone's NS
    ///   set cannot be resolved, or no parent server answers and the
    ///   registry's RDAP record cannot be read either (without parent data
    ///   there is nothing to compare)
    #[instrument(skip(self), fields(domain = %domain))]
    pub async fn check(&self, domain: &str) -> Result<DelegationReport> {
        let domain = normalize_domain(domain)?;
        let parent_zone = parent_zone_of(&domain);
        let budget = self.budget();
        let deadline = tokio::time::Instant::now() + budget;

        // 1–2. The parent zone's delegation, or the registry's record when
        //      no parent server answers.
        let ParentDelegation {
            servers_queried: parent_server_queried,
            delegated,
            mut warnings,
        } = match self
            .parent_delegation(&domain, &parent_zone, deadline, budget)
            .await?
        {
            ParentOutcome::Answered(delegation) => delegation,
            ParentOutcome::Unanswered(reason) => {
                return self.registry_fallback(domain, parent_zone, reason).await;
            }
        };

        // 3. Probe the delegated servers (bounded, concurrent) for lameness.
        let probe_hosts: Vec<String> = delegated.iter().take(MAX_NS_PROBED).cloned().collect();
        if delegated.len() > MAX_NS_PROBED {
            warnings.push(format!(
                "probing only {} of {} delegated nameservers",
                MAX_NS_PROBED,
                delegated.len()
            ));
        }
        // Each probe under the check's deadline, so one that runs out is
        // reported on its own and the probes that finished are kept.
        let outcomes = futures::future::join_all(probe_hosts.iter().map(|host| async {
            tokio::time::timeout_at(deadline, self.probe_delegated_ns(host, &domain))
                .await
                .unwrap_or_else(|_| {
                    (
                        Vec::new(),
                        ProbeOutcome::Skipped(format!(
                            "not probed within the check's {budget:?} budget"
                        )),
                    )
                })
        }))
        .await;

        // 5. Ask each server that answered for what it should refuse. Each
        //    probe under the deadline: one cut off says nothing.
        let exposures = futures::future::join_all(probe_hosts.iter().zip(&outcomes).map(
            |(host, (addresses, outcome))| async {
                if !outcome.answered() {
                    return Exposure::default();
                }
                tokio::time::timeout_at(deadline, self.probe_exposure(host, addresses, &domain))
                    .await
                    .unwrap_or_default()
            },
        ))
        .await;
        let exposed = |pick: fn(&Exposure) -> bool| -> Vec<String> {
            probe_hosts
                .iter()
                .zip(&exposures)
                .filter(|(_, exposure)| pick(exposure))
                .map(|(host, _)| host.clone())
                .collect()
        };
        let open_zone_transfer = exposed(|e| e.zone_transfer);
        let open_recursion = exposed(|e| e.recursion);
        for host in &open_zone_transfer {
            warnings.push(format!(
                "{host} allows zone transfers (AXFR) to anyone — the whole zone can be listed"
            ));
        }
        for host in &open_recursion {
            warnings.push(format!(
                "{host} answers recursive queries from anyone (an open resolver)"
            ));
        }

        let mut zone_ns: BTreeSet<String> = BTreeSet::new();
        let mut lame = Vec::new();
        let mut nameserver_addresses = Vec::new();
        for (host, (addresses, outcome)) in probe_hosts.iter().zip(outcomes) {
            if !addresses.is_empty() {
                nameserver_addresses.push(NsAddresses {
                    host: host.clone(),
                    addresses,
                });
            }
            match outcome {
                ProbeOutcome::Healthy(ns) => zone_ns.extend(ns),
                ProbeOutcome::Lame(kind, reason) => lame.push(LameNs {
                    host: host.clone(),
                    kind,
                    reason,
                }),
                ProbeOutcome::Skipped(reason) => {
                    warnings.push(format!("could not probe {}: {}", host, reason));
                }
            }
        }

        // 4. Set comparison. When no server produced an authoritative answer
        //    there is no zone view to diff against — flag it instead of
        //    reporting every delegated NS as "missing from zone".
        let (missing_from_zone, missing_from_parent) = if zone_ns.is_empty() {
            if !delegated.is_empty() {
                warnings.push(
                    "no delegated nameserver returned an authoritative NS answer — \
                     parent/zone set comparison skipped"
                        .to_string(),
                );
            }
            (Vec::new(), Vec::new())
        } else {
            (
                delegated.difference(&zone_ns).cloned().collect(),
                zone_ns.difference(&delegated).cloned().collect(),
            )
        };

        let in_sync = !delegated.is_empty()
            && !zone_ns.is_empty()
            && missing_from_zone.is_empty()
            && missing_from_parent.is_empty()
            && lame.is_empty();

        lame.sort_by(|a, b| a.host.cmp(&b.host));

        Ok(DelegationReport {
            domain,
            parent_zone,
            parent_server_queried,
            delegated_ns: delegated.into_iter().collect(),
            zone_ns: zone_ns.into_iter().collect(),
            in_sync,
            missing_from_zone,
            missing_from_parent,
            lame,
            warnings,
            nameserver_addresses,
            open_zone_transfer,
            open_recursion,
            source: DelegationSource::ParentZone,
        })
    }

    /// The report when no parent-zone server answered (`unanswered` says
    /// why): the delegation from the registry's RDAP record, the zone's NS
    /// set from the recursive resolver, and no nameserver probed. Errors
    /// with both reasons when the registry gives no nameservers either.
    async fn registry_fallback(
        &self,
        domain: String,
        parent_zone: String,
        unanswered: String,
    ) -> Result<DelegationReport> {
        let deadline =
            tokio::time::Instant::now() + self.timeout.saturating_mul(REGISTRY_FALLBACK_TIMEOUTS);
        let registry = tokio::time::timeout_at(deadline, self.registry_nameservers(&domain))
            .await
            .unwrap_or_else(|_| Err("timed out".to_string()));
        let delegated: BTreeSet<String> = match registry {
            Ok(ns) if !ns.is_empty() => ns.iter().map(|n| dns_name_key(n)).collect(),
            Ok(_) => {
                return Err(SeerError::DnsError(format!(
                    "{unanswered}; the registry's RDAP record lists no nameservers either"
                )))
            }
            Err(reason) => {
                return Err(SeerError::DnsError(format!(
                    "{unanswered}; the registry's RDAP record could not be read either: {reason}"
                )))
            }
        };

        let mut warnings = vec![
            unanswered,
            "the parent zone's servers could not be reached directly (a network that blocks \
             DNS on port 53 does this), so the delegation is the registry's RDAP record and \
             the zone's NS set is the recursive resolver's view; no nameserver was probed for \
             lameness, zone transfers or open recursion"
                .to_string(),
        ];

        let zone_ns: BTreeSet<String> =
            match tokio::time::timeout_at(deadline, self.recursive_ns_set(&domain)).await {
                Ok(Ok(ns)) => ns.into_iter().collect(),
                Ok(Err(e)) => {
                    warnings.push(format!("the zone's NS set could not be read: {e}"));
                    BTreeSet::new()
                }
                Err(_) => {
                    warnings.push("the zone's NS set could not be read: timed out".to_string());
                    BTreeSet::new()
                }
            };

        // Addresses come through the recursive resolver too, so the network
        // checks on the report (IPv6, one shared network) still work.
        let hosts: Vec<&String> = delegated.iter().take(MAX_NS_PROBED).collect();
        let resolved = futures::future::join_all(hosts.iter().map(|host| async {
            tokio::time::timeout_at(deadline, self.resolve_host_ips(host))
                .await
                .ok()
                .and_then(|r| r.ok())
        }))
        .await;
        let nameserver_addresses = hosts
            .into_iter()
            .zip(resolved)
            .filter_map(|(host, ips)| {
                ips.map(|addresses| NsAddresses {
                    host: host.clone(),
                    addresses,
                })
            })
            .collect();

        let (missing_from_zone, missing_from_parent): (Vec<String>, Vec<String>) =
            if zone_ns.is_empty() {
                (Vec::new(), Vec::new())
            } else {
                (
                    delegated.difference(&zone_ns).cloned().collect(),
                    zone_ns.difference(&delegated).cloned().collect(),
                )
            };
        let in_sync =
            !zone_ns.is_empty() && missing_from_zone.is_empty() && missing_from_parent.is_empty();

        Ok(DelegationReport {
            domain,
            parent_zone,
            parent_server_queried: Vec::new(),
            delegated_ns: delegated.into_iter().collect(),
            zone_ns: zone_ns.into_iter().collect(),
            in_sync,
            missing_from_zone,
            missing_from_parent,
            lame: Vec::new(),
            warnings,
            nameserver_addresses,
            open_zone_transfer: Vec::new(),
            open_recursion: Vec::new(),
            source: DelegationSource::RegistryRdap,
        })
    }

    /// The nameservers the registry's RDAP record lists for `domain`.
    async fn registry_nameservers(&self, domain: &str) -> std::result::Result<Vec<String>, String> {
        #[cfg(test)]
        if let Some(ns) = &self.registry_ns {
            return ns.clone();
        }
        self.rdap
            .lookup_domain(domain)
            .await
            .map(|r| r.nameserver_names())
            .map_err(|e| e.to_string())
    }

    /// Asks the server at `host` for a zone transfer and for a recursive
    /// lookup, on the first of `ips` this host has a route to. Each is one
    /// query; no answer, or an error, counts as "not open".
    async fn probe_exposure(&self, host: &str, ips: &[IpAddr], domain: &str) -> Exposure {
        let Ok(zone) = Name::from_ascii(fqdn(domain)) else {
            return Exposure::default();
        };
        let port = self.seams.direct_port(host);
        let mut tcp = ConnectionConfig::tcp();
        tcp.port = port;
        let mut udp = ConnectionConfig::udp();
        udp.port = port;
        // AXFR has no meaning with RD; the recursion probe needs it set.
        let transfer = self.transport.request(zone, HickoryRecordType::AXFR, false);
        let recursive = self
            .transport
            .request(Name::root(), HickoryRecordType::NS, true);
        for &ip in ips {
            if self.seams.simulated_no_route(ip).is_some() {
                continue;
            }
            debug!(server = %host, %ip, "exposure probes");
            let (transfer, recursive) = tokio::join!(
                self.transport.exchange(ip, &tcp, &transfer),
                self.transport.exchange(ip, &udp, &recursive),
            );
            let no_route = |r: &std::result::Result<_, NetError>| matches!(r, Err(NetError::Io(io)) if is_local_no_route(io));
            if no_route(&transfer) && no_route(&recursive) {
                continue;
            }
            return Exposure {
                // A transfer starts with the zone's SOA (RFC 5936 §2.2).
                zone_transfer: transfer.is_ok_and(|m| {
                    m.metadata.response_code == ResponseCode::NoError
                        && m.answers
                            .first()
                            .is_some_and(|r| r.record_type() == HickoryRecordType::SOA)
                }),
                // The root's NS set, relayed: recursion on offer (RA), an
                // answer, and not from the server's own authority.
                recursion: recursive.is_ok_and(|m| {
                    m.metadata.recursion_available
                        && !m.metadata.authoritative
                        && m.metadata.response_code == ResponseCode::NoError
                        && m.answers
                            .iter()
                            .any(|r| r.record_type() == HickoryRecordType::NS)
                }),
            };
        }
        Exposure::default()
    }

    /// Resolves a zone's NS set through the recursive resolver, returning
    /// normalized host names (sorted, deduplicated). NXDOMAIN/NODATA fold to
    /// an empty set; transport failures surface as errors.
    async fn recursive_ns_set(&self, zone: &str) -> Result<Vec<String>> {
        match self
            .recursive
            .lookup(&fqdn(zone), HickoryRecordType::NS)
            .await
        {
            Ok(lookup) => {
                let set: BTreeSet<String> =
                    ns_targets_for(lookup.answers(), zone).into_iter().collect();
                Ok(set.into_iter().collect())
            }
            Err(e) if e.is_no_records_found() => Ok(Vec::new()),
            Err(e) => Err(SeerError::DnsError(format!(
                "NS lookup for {} failed: {}",
                zone, e
            ))),
        }
    }

    /// Resolves the usable (public, unless the test seam allows private)
    /// addresses of a nameserver host, IPv4 first ([`crate::net::ipv4_first`]). Errors
    /// carry a human-readable reason for the report's warnings.
    async fn resolve_host_ips(&self, host: &str) -> std::result::Result<Vec<IpAddr>, String> {
        // The resolver sends a lookup that timed out once more
        // (`resolver::RESOLVER_SENDS`), so only this deadline holds the
        // lookup to one per-query timeout.
        let response = tokio::time::timeout(self.timeout, self.recursive.lookup_ip(&fqdn(host)))
            .await
            .unwrap_or(Err(NetError::Timeout))
            .map_err(|e| format!("could not resolve {}: {}", host, e))?;
        let ips: Vec<IpAddr> = response.iter().collect();
        if ips.is_empty() {
            return Err(format!("{} did not resolve to any address", host));
        }
        // SSRF protection: NS host names come from untrusted DNS data, so
        // reserved/private targets are refused. The test seam is
        // `#[cfg(test)]`-only; production always validates.
        let (vetted, refused) = partition_reserved(&ips, self.seams.allow_private());
        if vetted.is_empty() {
            return Err(match refused.first() {
                Some((_, reason)) => format!("{} resolves to a blocked address ({})", host, reason),
                None => format!("{} did not resolve to a usable address", host),
            });
        }
        let mut vetted = vetted;
        crate::net::ipv4_first(&mut vetted, |ip| *ip);
        Ok(vetted)
    }

    /// Asks `host` for `domain`'s NS set (RD=0) on its addresses in turn,
    /// until a query leaves this host: an address with no local route
    /// ([`DirectNs::LocalNoRoute`]) fails at once and the next is tried —
    /// an IPv6-only server from an IPv4-only host, or the reverse. `Err` is
    /// an address-lookup failure; when no address is routable, the last
    /// `LocalNoRoute`.
    async fn ask_host(&self, host: &str, domain: &str) -> std::result::Result<DirectNs, String> {
        let ips = self.resolve_host_ips(host).await?;
        Ok(self.ask_addresses(host, &ips, domain).await)
    }

    /// [`ask_host`](Self::ask_host) once the host's addresses are known.
    async fn ask_addresses(&self, host: &str, ips: &[IpAddr], domain: &str) -> DirectNs {
        let mut last = None;
        for &ip in ips {
            debug!(server = %host, %ip, "direct NS query");
            match self.direct_ns_query(host, ip, domain).await {
                DirectNs::LocalNoRoute(reason) => {
                    last = Some(DirectNs::LocalNoRoute(format!("{ip}: {reason}")));
                }
                direct => return direct,
            }
        }
        // `resolve_host_ips` returns at least one address.
        last.unwrap_or_else(|| DirectNs::Unreachable("no address to query".to_string()))
    }

    /// Sends a single non-recursive NS query for `domain` to the server at
    /// `ip` and classifies the outcome. Never fails hard: construction and
    /// transport errors fold into [`DirectNs::Unreachable`] so callers can
    /// record them per-server.
    async fn direct_ns_query(&self, host: &str, ip: IpAddr, domain: &str) -> DirectNs {
        if self.seams.simulated_no_route(ip).is_some() {
            return DirectNs::LocalNoRoute("network is unreachable (simulated)".to_string());
        }
        let resolver = match self.build_direct_resolver(host, ip) {
            Ok(resolver) => resolver,
            Err(e) => return DirectNs::Unreachable(format!("resolver construction failed: {}", e)),
        };
        match resolver.lookup(fqdn(domain), HickoryRecordType::NS).await {
            // The Lookup preserves the raw response message, so the AA bit
            // is the server's own claim of authority, and a referral's NS
            // records are still sitting in the AUTHORITY section.
            Ok(lookup) => {
                let message = lookup.message();
                DirectNs::Response {
                    authoritative: message.metadata.authoritative,
                    response_code: message.metadata.response_code,
                    answer_ns: ns_targets_for(&message.answers, domain),
                    authority_ns: ns_targets_for(&message.authorities, domain),
                    soa_zone: soa_zone_in(&message.authorities),
                }
            }
            Err(e) => classify_net_error(e, domain),
        }
    }

    /// Builds a one-shot stub resolver pinned to `ip` with recursion
    /// disabled, mirroring the construction pattern in
    /// [`crate::dns::resolver`]. UDP with TCP fallback, so truncated NS sets
    /// retry over TCP.
    fn build_direct_resolver(&self, host: &str, ip: IpAddr) -> Result<TokioResolver> {
        let config = single_server_config(ip, self.seams.direct_port(host), true);
        let mut builder =
            TokioResolver::builder_with_config(config, TokioRuntimeProvider::default())
                .with_tls_config(super::resolver::tls_client_config());
        apply_direct_opts(builder.options_mut(), self.timeout);
        builder
            .build()
            .map_err(|e| SeerError::DnsError(format!("failed to construct DNS resolver: {}", e)))
    }

    /// Probes one delegated nameserver: resolves it, sends the RD=0 NS
    /// query ([`ask_addresses`](Self::ask_addresses)) and classifies the
    /// result. Returns the addresses it resolved to alongside.
    async fn probe_delegated_ns(&self, host: &str, domain: &str) -> (Vec<IpAddr>, ProbeOutcome) {
        match self.resolve_host_ips(host).await {
            Ok(ips) => {
                let direct = self.ask_addresses(host, &ips, domain).await;
                (ips, outcome_for_direct(direct, domain))
            }
            // Unresolvable "glue" is a warning, not lameness: the server was
            // never reached, so nothing is known about its authority.
            Err(reason) => (Vec::new(), ProbeOutcome::Skipped(reason)),
        }
    }
}

/// Maps a direct-query result onto the per-server probe verdict for
/// `domain`'s zone. Pure so the lameness-vs-skip policy is unit-testable
/// without a live probe.
///
/// hickory's negative path drops the AA bit, so an authoritative NODATA
/// for the zone's own NS set is recognized as [`parent_answer`] recognizes
/// the parent's: by the SOA of `domain` itself in AUTHORITY, which only a
/// server answering for that zone gives.
fn outcome_for_direct(direct: DirectNs, domain: &str) -> ProbeOutcome {
    match direct {
        DirectNs::Response {
            response_code: ResponseCode::NXDomain,
            ..
        } => ProbeOutcome::Lame(
            LameKind::Nxdomain,
            "returned NXDOMAIN for its own zone".to_string(),
        ),
        DirectNs::Response {
            authoritative: true,
            answer_ns,
            ..
        } if !answer_ns.is_empty() => ProbeOutcome::Healthy(answer_ns),
        DirectNs::Response {
            authoritative: true,
            ..
        } => ProbeOutcome::Lame(
            LameKind::NoNsRecords,
            "authoritative answer contained no NS records".to_string(),
        ),
        DirectNs::Response {
            response_code: ResponseCode::NoError,
            ref answer_ns,
            ref authority_ns,
            soa_zone: Some(ref zone),
            ..
        } if answer_ns.is_empty() && authority_ns.is_empty() && zone == domain => {
            ProbeOutcome::Lame(
                LameKind::NoNsRecords,
                "answered for the zone (its SOA) with no NS records".to_string(),
            )
        }
        DirectNs::Response { answer_ns, .. } if !answer_ns.is_empty() => ProbeOutcome::Lame(
            LameKind::NotAuthoritative,
            "answered non-authoritatively (AA bit not set)".to_string(),
        ),
        DirectNs::Response { authority_ns, .. } if !authority_ns.is_empty() => ProbeOutcome::Lame(
            LameKind::Referral,
            "not authoritative — referred the query elsewhere".to_string(),
        ),
        DirectNs::Response { .. } => ProbeOutcome::Lame(
            LameKind::EmptyAnswer,
            "returned an empty answer (no NS records)".to_string(),
        ),
        DirectNs::Rcode(code) => ProbeOutcome::Lame(
            LameKind::ErrorRcode,
            format!("refused the query ({})", code),
        ),
        DirectNs::Unreachable(reason) => ProbeOutcome::Lame(
            LameKind::Unresponsive,
            format!("no usable response: {}", reason),
        ),
        DirectNs::LocalNoRoute(reason) => ProbeOutcome::Skipped(format!(
            "no route from this host ({}) — server not probed (e.g. an IPv6-only nameserver on an IPv4-only host)",
            reason
        )),
    }
}

/// Options for a direct (RD=0) query to one server: the shared option set
/// (timeout, attempts, no hosts file, pinned server order — hand-copied here
/// it had drifted and lacked the ordering) with recursion disabled, since
/// delegation data must come from the server's own authority, not from
/// recursion or a forwarder's cache.
fn apply_direct_opts(opts: &mut ResolverOpts, timeout: Duration) {
    apply_standard_opts(opts, timeout);
    opts.recursion_desired = false;
}

/// Classifies a hickory lookup error into a [`DirectNs`] outcome, extracting
/// referral NS names for `domain` from the AUTHORITY section when present.
/// The `NoRecordsFound` path only occurs when no NS record for the domain
/// exists in any section (NODATA / NXDOMAIN) — see [`DirectNs`].
fn classify_net_error(err: NetError, domain: &str) -> DirectNs {
    match err {
        NetError::Dns(DnsError::NoRecordsFound(no_records)) => {
            let authorities = no_records.authorities.as_deref().unwrap_or_default();
            DirectNs::Response {
                authoritative: false,
                response_code: no_records.response_code,
                answer_ns: Vec::new(),
                authority_ns: ns_targets_for(authorities, domain),
                soa_zone: no_records
                    .soa
                    .as_ref()
                    .map(|soa| dns_name_key(&soa.name.to_ascii()))
                    .or_else(|| soa_zone_in(authorities)),
            }
        }
        NetError::Dns(DnsError::ResponseCode(code)) => DirectNs::Rcode(code),
        NetError::Timeout => DirectNs::Unreachable("timed out".to_string()),
        // What `resolver.lookup()` actually returns when every transport
        // attempt died at the local socket layer (verified against
        // hickory-resolver 0.26): the pool's error fold (`most_specific`)
        // always prefers the non-`Io` side and its accumulator starts as
        // `NoConnections`, so all-`Io` failures surface as `NoConnections`.
        // For these fresh single-server pools that can only mean local
        // socket errors (no route / address family unavailable): hickory's
        // UDP is unconnected (`send_to`/`recv_from`), so a *remote* refusal
        // never yields `Io` on the UDP leg — a dark or refusing server
        // times out instead, and `Timeout` outranks `NoConnections` in the
        // fold. The server was therefore never reached: local, not lame.
        NetError::NoConnections => DirectNs::LocalNoRoute(
            "every connection attempt failed at the local socket layer".to_string(),
        ),
        // Defense in depth should hickory ever surface the socket error
        // directly instead of folding it into `NoConnections`.
        NetError::Io(io_err) if is_local_no_route(&io_err) => {
            DirectNs::LocalNoRoute(io_err.to_string())
        }
        other => DirectNs::Unreachable(other.to_string()),
    }
}

/// The parent zone of a normalized domain: everything after the leftmost
/// label. `normalize_domain` guarantees at least one interior dot, so the
/// fallback branch is unreachable in practice (kept panic-free regardless).
fn parent_zone_of(domain: &str) -> String {
    domain
        .split_once('.')
        .map(|(_, rest)| rest.to_string())
        .unwrap_or_else(|| domain.to_string())
}

/// Extracts the normalized NS target names owned by `owner` from a record
/// slice (answer or authority section). Records for other owners — e.g. the
/// parent zone's own SOA in a NODATA response — are ignored.
///
/// Names are rendered with `to_ascii()`, never `to_string()`: hickory's
/// `Display` decodes `xn--` labels to Unicode, so for every IDN the owner
/// (`münchen.de.`) never equalled the punycode `owner` from
/// `normalize_domain` (`xn--mnchen-3ya.de`). Every IDN domain came back with
/// an empty delegation ("not delegated"), and IDN TLDs hard-errored on an
/// empty parent NS set.
fn ns_targets_for(records: &[Record], owner: &str) -> Vec<String> {
    let owner = dns_name_key(owner);
    records
        .iter()
        .filter_map(|record| {
            if dns_name_key(&record.name.to_ascii()) != owner {
                return None;
            }
            match &record.data {
                HickoryRData::NS(ns) => Some(dns_name_key(&ns.0.to_ascii())),
                _ => None,
            }
        })
        .collect()
}

/// The normalized owner of the first SOA record in `records` (an AUTHORITY
/// section), if any.
fn soa_zone_in(records: &[Record]) -> Option<String> {
    records
        .iter()
        .find(|record| matches!(record.data, HickoryRData::SOA(_)))
        .map(|record| dns_name_key(&record.name.to_ascii()))
}

/// What one parent-zone server's reply says about `domain`'s delegation.
#[derive(Debug, PartialEq)]
enum ParentAnswer {
    /// The NS names it delegates (ANSWER and AUTHORITY, unioned).
    Delegation(Vec<String>),
    /// An authoritative "no delegation": NXDOMAIN or NODATA carrying the SOA
    /// of a zone that contains `domain`.
    Negative(ResponseCode),
    /// Not an answer for `domain` — the server is lame for the parent zone,
    /// so it does not count toward [`PARENT_SERVERS_WANTED`]. The reason,
    /// for the report's warnings.
    Lame(String),
}

/// Reads a parent server's reply to `domain NS` (RD=0). A delegation is an
/// answer, and so is a negative one backed by the SOA of a zone containing
/// `domain` (the parent's own "no such delegation"; hickory's negative path
/// drops the AA bit, so the SOA is the evidence of authority). Anything else
/// — an empty reply without that SOA, a referral to some other zone — comes
/// from a server that does not serve the parent zone.
fn parent_answer(direct: DirectNs, domain: &str) -> ParentAnswer {
    match direct {
        DirectNs::Response {
            answer_ns,
            authority_ns,
            ..
        } if !answer_ns.is_empty() || !authority_ns.is_empty() => {
            ParentAnswer::Delegation(answer_ns.into_iter().chain(authority_ns).collect())
        }
        DirectNs::Response {
            response_code,
            soa_zone: Some(zone),
            ..
        } if in_zone(domain, &zone) => ParentAnswer::Negative(response_code),
        DirectNs::Response { response_code, .. } => ParentAnswer::Lame(format!(
            "gave no delegation for {domain} ({response_code} without the zone's SOA)"
        )),
        DirectNs::Rcode(code) => ParentAnswer::Lame(format!("answered with {code}")),
        DirectNs::Unreachable(reason) => ParentAnswer::Lame(format!("did not respond: {reason}")),
        DirectNs::LocalNoRoute(reason) => {
            ParentAnswer::Lame(format!("not probed — no route from this host ({reason})"))
        }
    }
}

#[cfg(test)]
mod tests {
    //! Hermetic tests: every DNS "server" in a scenario (the recursive
    //! resolver, the parent server, and each delegated NS) is a loopback UDP
    //! mock on its own ephemeral port, reached through the `#[cfg(test)]`
    //! seams (`with_recursive_upstream` / `with_port_map` /
    //! `allowing_private_hosts`). Scenarios script the shared
    //! [`crate::dns::test_support`] fixture, whose replies cover the AA bit,
    //! AUTHORITY-section referrals and error RCODEs; its `MockMode::Ignore`
    //! serves the timeout case.

    use std::collections::HashMap;
    use std::net::Ipv4Addr;

    use hickory_resolver::proto::rr::rdata as wire;
    use hickory_resolver::proto::rr::Name;

    use super::*;
    use crate::dns::test_support::{spawn_mock_dns, spawn_mock_dns_fn, MockMode, MockReply};
    use crate::dns::transport::ADDRESS_FAMILY_UNSUPPORTED;

    // --- pure helpers --------------------------------------------------

    #[test]
    fn parent_zone_strips_leftmost_label() {
        assert_eq!(parent_zone_of("example.com"), "com");
        assert_eq!(parent_zone_of("sub.example.co.uk"), "example.co.uk");
        assert_eq!(parent_zone_of("example.co.uk"), "co.uk");
    }

    #[test]
    fn direct_opts_share_the_standard_set_and_disable_recursion() {
        // Regression: the hand-copied option set lacked the pinned
        // `UserProvidedOrder` server ordering.
        let mut opts = ResolverOpts::default();
        apply_direct_opts(&mut opts, Duration::from_secs(7));
        assert_eq!(
            opts.server_ordering_strategy,
            hickory_resolver::config::ServerOrderingStrategy::UserProvidedOrder
        );
        assert_eq!(opts.timeout, Duration::from_secs(7));
        assert!(!opts.recursion_desired);
    }

    #[test]
    fn ns_targets_match_idn_owners_in_punycode() {
        // Regression: owners were compared via `Name`'s Display, which
        // renders `xn--` labels as Unicode, so this punycode owner (what
        // `normalize_domain("münchen.de")` produces) matched nothing.
        let owner = Name::from_ascii("xn--mnchen-3ya.de.").unwrap();
        let records = vec![
            Record::from_rdata(
                owner.clone(),
                300,
                HickoryRData::NS(wire::NS(
                    Name::from_ascii("ns1.xn--mnchen-3ya.de.").unwrap(),
                )),
            ),
            Record::from_rdata(
                owner,
                300,
                HickoryRData::NS(wire::NS(Name::from_ascii("NS2.Example.NET.").unwrap())),
            ),
        ];
        let mut targets = ns_targets_for(&records, "xn--mnchen-3ya.de");
        targets.sort();
        assert_eq!(
            targets,
            vec![
                "ns1.xn--mnchen-3ya.de".to_string(),
                "ns2.example.net".to_string()
            ]
        );
        // An IDN TLD (`рф` = `xn--p1ai`) as the owner, for the parent-zone
        // NS lookup path.
        let tld = vec![Record::from_rdata(
            Name::from_ascii("xn--p1ai.").unwrap(),
            300,
            HickoryRData::NS(wire::NS(Name::from_ascii("a.dns.ripn.net.").unwrap())),
        )];
        assert_eq!(
            ns_targets_for(&tld, "xn--p1ai"),
            vec!["a.dns.ripn.net".to_string()]
        );
    }

    #[test]
    fn ns_name_normalization_is_case_and_dot_insensitive() {
        assert_eq!(dns_name_key("NS1.Example.COM."), "ns1.example.com");
        assert_eq!(dns_name_key("ns1.example.com"), "ns1.example.com");
    }

    #[test]
    fn local_no_route_transport_errors_classify_as_local() {
        use std::io;
        // ENETUNREACH/EHOSTUNREACH mean the probe packet never left this
        // host (e.g. an IPv6-only NS probed from an IPv4-only host); hickory
        // surfaces them as `NetError::Io`. They say nothing about the
        // server's authority, so they must not classify as a remote failure.
        for kind in [
            io::ErrorKind::NetworkUnreachable,
            io::ErrorKind::HostUnreachable,
        ] {
            let direct = classify_net_error(io::Error::new(kind, "no route").into(), "example.com");
            assert!(
                matches!(direct, DirectNs::LocalNoRoute(_)),
                "{kind:?} classified as {direct:?}"
            );
        }
        // What `resolver.lookup()` actually surfaces for the all-local-
        // failure case: the pool folds per-attempt `Io` errors away
        // (`most_specific` always prefers the non-`Io` side, and the
        // accumulator starts as `NoConnections`), so a no-route probe comes
        // back as `NoConnections`, never `Io`. It must classify as local.
        let pooled = classify_net_error(NetError::NoConnections, "example.com");
        assert!(
            matches!(pooled, DirectNs::LocalNoRoute(_)),
            "NoConnections classified as {pooled:?}"
        );
        // A refused connection is the remote host answering: a genuine
        // remote signal that must keep reading as Unreachable (→ lame).
        let refused = classify_net_error(
            io::Error::new(io::ErrorKind::ConnectionRefused, "refused").into(),
            "example.com",
        );
        assert!(
            matches!(refused, DirectNs::Unreachable(_)),
            "refused classified as {refused:?}"
        );
    }

    #[test]
    fn address_family_unsupported_classifies_as_local() {
        use std::io;
        // EAFNOSUPPORT (WSAEAFNOSUPPORT on Windows): no socket of the
        // server's address family can be opened on this host, e.g. an IPv6
        // server when the kernel has IPv6 disabled. Nothing was sent. std
        // gives the code no ErrorKind, so it is matched by the raw OS code,
        // which is how a failed socket call reports it.
        let code = ADDRESS_FAMILY_UNSUPPORTED.expect("a Unix or Windows target");
        let err = io::Error::from_raw_os_error(code);
        assert!(is_local_no_route(&err), "{err:?} ({:?})", err.kind());
        let direct = classify_net_error(err.into(), "example.com");
        assert!(
            matches!(direct, DirectNs::LocalNoRoute(_)),
            "EAFNOSUPPORT classified as {direct:?}"
        );
        // The code decides, not the wording or a nearby kind: an error with
        // no OS code, or an unsupported operation, stays a remote failure.
        for other in [
            io::Error::other("Address family not supported by protocol"),
            io::Error::from(io::ErrorKind::Unsupported),
        ] {
            assert!(!is_local_no_route(&other), "{other:?}");
        }
    }

    /// Every lameness branch carries its own structured kind, so consumers
    /// (the security audit) never parse `reason`.
    #[test]
    fn each_lame_outcome_has_its_kind() {
        let response =
            |authoritative, code, answer: &[&str], authority: &[&str]| DirectNs::Response {
                authoritative,
                response_code: code,
                answer_ns: answer.iter().map(|s| s.to_string()).collect(),
                authority_ns: authority.iter().map(|s| s.to_string()).collect(),
                soa_zone: None,
            };
        let kind = |direct| match outcome_for_direct(direct, "example.test") {
            ProbeOutcome::Lame(kind, _) => kind,
            other => panic!("expected lame, got {other:?}"),
        };
        assert_eq!(
            kind(response(true, ResponseCode::NXDomain, &[], &[])),
            LameKind::Nxdomain
        );
        assert_eq!(
            kind(response(true, ResponseCode::NoError, &[], &[])),
            LameKind::NoNsRecords
        );
        assert_eq!(
            kind(response(false, ResponseCode::NoError, &["ns1.test"], &[])),
            LameKind::NotAuthoritative
        );
        assert_eq!(
            kind(response(
                false,
                ResponseCode::NoError,
                &[],
                &["ns.parent.test"]
            )),
            LameKind::Referral
        );
        assert_eq!(
            kind(response(false, ResponseCode::NoError, &[], &[])),
            LameKind::EmptyAnswer
        );
        // Regression: NODATA arrives without the AA bit, so the zone's own
        // "no NS" read as an empty answer and `NoNsRecords` was dead. The
        // zone's SOA marks it; another zone's SOA does not.
        let nodata = |zone: &str| DirectNs::Response {
            authoritative: false,
            response_code: ResponseCode::NoError,
            answer_ns: vec![],
            authority_ns: vec![],
            soa_zone: Some(zone.to_string()),
        };
        assert_eq!(kind(nodata("example.test")), LameKind::NoNsRecords);
        assert_eq!(kind(nodata("test")), LameKind::EmptyAnswer);
        assert_eq!(
            kind(DirectNs::Rcode(ResponseCode::Refused)),
            LameKind::ErrorRcode
        );
        assert_eq!(
            kind(DirectNs::Unreachable("timed out".to_string())),
            LameKind::Unresponsive
        );
    }

    #[test]
    fn local_no_route_probe_outcome_is_skipped_not_lame() {
        let outcome = outcome_for_direct(
            DirectNs::LocalNoRoute("Network is unreachable".to_string()),
            "x.test",
        );
        assert!(
            matches!(outcome, ProbeOutcome::Skipped(_)),
            "got {outcome:?}"
        );
    }

    #[test]
    fn from_config_applies_dns_timeout() {
        let mut config = crate::config::SeerConfig::default();
        config.timeouts.dns_secs = 9;
        let checker = DelegationChecker::from_config(&config);
        assert_eq!(checker.timeout, Duration::from_secs(9));
    }

    fn ns_rdata(target: &str) -> HickoryRData {
        HickoryRData::NS(wire::NS(
            Name::from_ascii(target).expect("valid test NS name"),
        ))
    }

    fn loopback_a() -> HickoryRData {
        HickoryRData::A(wire::A(Ipv4Addr::LOCALHOST))
    }

    /// Recursive-resolver mock for the standard scenario: parent zone `test`
    /// served by `a.parent.test`, and A records (→127.0.0.1) for every host
    /// in `resolvable`.
    async fn spawn_recursive_mock(resolvable: &[&str]) -> u16 {
        let resolvable: Vec<String> = resolvable.iter().map(|s| s.to_string()).collect();
        spawn_mock_dns_fn(move |qname, qtype| {
            match (qname, qtype) {
                ("test", HickoryRecordType::NS) => {
                    MockReply::Answer(vec![ns_rdata("a.parent.test.")])
                }
                (host, HickoryRecordType::A)
                    if host == "a.parent.test" || resolvable.iter().any(|r| r == host) =>
                {
                    MockReply::Answer(vec![loopback_a()])
                }
                // AAAA and unknown hosts: NODATA (lookup_ip falls back / fails).
                _ => MockReply::NoData,
            }
        })
        .await
    }

    /// An authoritative zone server answering `domain NS` with `rrset`.
    async fn spawn_zone_server(rrset: &[&str]) -> u16 {
        let records: Vec<HickoryRData> = rrset.iter().map(|ns| ns_rdata(ns)).collect();
        spawn_mock_dns_fn(move |_qname, qtype| {
            if qtype == HickoryRecordType::NS {
                MockReply::AuthoritativeAnswer(records.clone())
            } else {
                MockReply::NoData
            }
        })
        .await
    }

    /// A parent server that refers `seer.test` to `referral` (glueless).
    async fn spawn_parent_server(referral: &[&str]) -> u16 {
        let servers: Vec<(String, Vec<IpAddr>)> = referral
            .iter()
            .map(|ns| (ns.to_string(), Vec::new()))
            .collect();
        spawn_mock_dns_fn(move |qname, qtype| {
            if qname == "seer.test" && qtype == HickoryRecordType::NS {
                MockReply::Delegation {
                    zone: "seer.test".to_string(),
                    servers: servers.clone(),
                }
            } else {
                MockReply::NoData
            }
        })
        .await
    }

    fn checker(recursive_port: u16, port_map: HashMap<String, u16>) -> DelegationChecker {
        DelegationChecker::new()
            .with_timeout(Duration::from_millis(500))
            .allowing_private_hosts()
            .with_recursive_upstream(Ipv4Addr::LOCALHOST.into(), recursive_port)
            .with_port_map(port_map)
    }

    // --- end-to-end scenarios -------------------------------------------

    #[tokio::test]
    async fn healthy_in_sync_delegation() {
        let recursive = spawn_recursive_mock(&["ns1.seer.test", "ns2.seer.test"]).await;
        let parent = spawn_parent_server(&["ns1.seer.test.", "ns2.seer.test."]).await;
        let ns1 = spawn_zone_server(&["ns1.seer.test.", "ns2.seer.test."]).await;
        let ns2 = spawn_zone_server(&["ns1.seer.test.", "ns2.seer.test."]).await;

        let report = checker(
            recursive,
            HashMap::from([
                ("a.parent.test".to_string(), parent),
                ("ns1.seer.test".to_string(), ns1),
                ("ns2.seer.test".to_string(), ns2),
            ]),
        )
        .check("seer.test")
        .await
        .expect("healthy delegation check must succeed");

        assert_eq!(report.domain, "seer.test");
        assert_eq!(report.parent_zone, "test");
        assert_eq!(report.parent_server_queried, vec!["a.parent.test"]);
        assert_eq!(report.delegated_ns, vec!["ns1.seer.test", "ns2.seer.test"]);
        assert_eq!(report.zone_ns, vec!["ns1.seer.test", "ns2.seer.test"]);
        assert!(report.in_sync, "report should be in sync: {report:?}");
        assert!(report.missing_from_zone.is_empty());
        assert!(report.missing_from_parent.is_empty());
        assert!(report.lame.is_empty());
        // Both fixtures answer on loopback: one network, and it is named.
        let hosts: Vec<&str> = report
            .nameserver_addresses
            .iter()
            .map(|a| a.host.as_str())
            .collect();
        assert_eq!(hosts, vec!["ns1.seer.test", "ns2.seer.test"]);
        assert_eq!(report.shared_network().as_deref(), Some("127.0.0.0/24"));
    }

    /// A server that starts an AXFR for a stranger, or resolves the root's
    /// NS set for one, is named; the one beside it that refuses is not.
    #[tokio::test]
    async fn open_zone_transfer_and_recursion_are_reported() {
        use crate::dns::test_support::{soa_rdata, spawn_mock_dns_split};
        let recursive = spawn_recursive_mock(&["ns1.seer.test", "ns2.seer.test"]).await;
        let parent = spawn_parent_server(&["ns1.seer.test.", "ns2.seer.test."]).await;
        let zone_ns = || {
            MockReply::AuthoritativeAnswer(vec![
                ns_rdata("ns1.seer.test."),
                ns_rdata("ns2.seer.test."),
            ])
        };
        // ns1: transfers over TCP, and relays the root NS set (RA, no AA).
        let ns1 = spawn_mock_dns_split(
            move |qname, qtype| match (qname, qtype) {
                ("seer.test", HickoryRecordType::NS) => zone_ns(),
                ("", HickoryRecordType::NS) => {
                    MockReply::Answer(vec![ns_rdata("a.root-servers.net.")])
                }
                _ => MockReply::Rcode(ResponseCode::Refused),
            },
            |qname, qtype| match (qname, qtype) {
                ("seer.test", HickoryRecordType::AXFR) => {
                    MockReply::AuthoritativeAnswer(vec![soa_rdata("seer.test")])
                }
                _ => MockReply::Rcode(ResponseCode::Refused),
            },
        )
        .await;
        // ns2: refuses both.
        let ns2 = spawn_mock_dns_split(
            move |qname, qtype| match (qname, qtype) {
                ("seer.test", HickoryRecordType::NS) => zone_ns(),
                _ => MockReply::Rcode(ResponseCode::Refused),
            },
            |_, _| MockReply::Rcode(ResponseCode::Refused),
        )
        .await;

        let report = checker(
            recursive,
            HashMap::from([
                ("a.parent.test".to_string(), parent),
                ("ns1.seer.test".to_string(), ns1),
                ("ns2.seer.test".to_string(), ns2),
            ]),
        )
        .check("seer.test")
        .await
        .unwrap();
        assert!(report.in_sync, "{report:?}");
        assert_eq!(report.open_zone_transfer, vec!["ns1.seer.test"]);
        assert_eq!(report.open_recursion, vec!["ns1.seer.test"]);
        assert_eq!(
            report
                .warnings
                .iter()
                .filter(|w| w.contains("ns1.seer.test"))
                .count(),
            2,
            "{:?}",
            report.warnings
        );
        // Both resolved, to IPv4 only.
        assert_eq!(report.ipv6_reachable(), Some(false));
    }

    #[test]
    fn shared_network_needs_every_nameserver_in_one_routed_prefix() {
        let report = |servers: &[(&str, &[&str])]| DelegationReport {
            domain: "example.com".into(),
            parent_zone: "com".into(),
            parent_server_queried: vec![],
            delegated_ns: servers.iter().map(|(h, _)| h.to_string()).collect(),
            zone_ns: vec![],
            in_sync: true,
            missing_from_zone: vec![],
            missing_from_parent: vec![],
            lame: vec![],
            warnings: vec![],
            nameserver_addresses: servers
                .iter()
                .filter(|(_, ips)| !ips.is_empty())
                .map(|(h, ips)| NsAddresses {
                    host: h.to_string(),
                    addresses: ips.iter().map(|ip| ip.parse().unwrap()).collect(),
                })
                .collect(),
            open_zone_transfer: vec![],
            open_recursion: vec![],
            source: Default::default(),
        };
        let shared = |servers: &[(&str, &[&str])]| report(servers).shared_network();

        assert_eq!(
            shared(&[("ns1", &["192.0.2.1"]), ("ns2", &["192.0.2.200"])]).as_deref(),
            Some("192.0.2.0/24")
        );
        assert_eq!(
            shared(&[("ns1", &["192.0.2.1"]), ("ns2", &["192.0.3.1"])]),
            None
        );
        // One family in one network, the other spread: diverse.
        assert_eq!(
            shared(&[
                ("ns1", &["192.0.2.1", "2001:db8:1::1"]),
                ("ns2", &["192.0.2.2", "2001:db8:2::1"]),
            ]),
            None
        );
        assert_eq!(
            shared(&[
                ("ns1", &["192.0.2.1", "2001:db8:1::1"]),
                ("ns2", &["192.0.2.2", "2001:db8:1:ffff::1"]),
            ])
            .as_deref(),
            Some("192.0.2.0/24 and 2001:db8:1::/48")
        );
        assert_eq!(
            shared(&[("ns1", &["2001:db8:1::1"]), ("ns2", &["2001:db8:1::2"])]).as_deref(),
            Some("2001:db8:1::/48")
        );
        // Regression: prefixes were pooled per family across all servers,
        // so a family only some servers use was reported as a network
        // holding all of them. An IPv4-only and an IPv6-only server share
        // no network.
        assert_eq!(
            shared(&[("ns1", &["192.0.2.1"]), ("ns2", &["2001:db8:9::1"])]),
            None
        );
        // A dual-stack server beside a single-stack one in the same /24 (or
        // /48) is also on a network the other is not: not "all on one".
        assert_eq!(
            shared(&[
                ("ns1", &["192.0.2.1"]),
                ("ns2", &["192.0.2.2", "2001:db8:9::1"]),
            ]),
            None
        );
        assert_eq!(
            shared(&[
                ("ns1", &["2001:db8:9::1"]),
                ("ns2", &["192.0.2.2", "2001:db8:9::2"]),
            ]),
            None
        );
        // Three servers: the IPv6-only one keeps the two that share a /24
        // from being the whole set.
        assert_eq!(
            shared(&[
                ("ns1", &["192.0.2.1"]),
                ("ns2", &["192.0.2.2"]),
                ("ns3", &["2001:db8:9::1"]),
            ]),
            None
        );
        // Not known is not shared: a single server, or one with no address.
        assert_eq!(shared(&[("ns1", &["192.0.2.1"])]), None);
        assert_eq!(shared(&[("ns1", &["192.0.2.1"]), ("ns2", &[])]), None);
    }

    #[tokio::test]
    async fn parent_lists_ns_the_zone_omits() {
        // Parent delegates to ns1 + ns3; both answer authoritatively but the
        // zone RRset only contains ns1 → ns3 is missing_from_zone.
        let recursive = spawn_recursive_mock(&["ns1.seer.test", "ns3.seer.test"]).await;
        let parent = spawn_parent_server(&["ns1.seer.test.", "ns3.seer.test."]).await;
        let zone = spawn_zone_server(&["ns1.seer.test."]).await;
        let zone2 = spawn_zone_server(&["ns1.seer.test."]).await;

        let report = checker(
            recursive,
            HashMap::from([
                ("a.parent.test".to_string(), parent),
                ("ns1.seer.test".to_string(), zone),
                ("ns3.seer.test".to_string(), zone2),
            ]),
        )
        .check("seer.test")
        .await
        .expect("check must succeed");

        assert_eq!(report.delegated_ns, vec!["ns1.seer.test", "ns3.seer.test"]);
        assert_eq!(report.zone_ns, vec!["ns1.seer.test"]);
        assert_eq!(report.missing_from_zone, vec!["ns3.seer.test"]);
        assert!(report.missing_from_parent.is_empty());
        assert!(!report.in_sync);
        assert!(report.lame.is_empty(), "set mismatch is not lameness");
    }

    #[tokio::test]
    async fn zone_lists_ns_the_parent_omits() {
        // Parent only delegates ns1, but the zone's RRset advertises ns1 +
        // ns2 → ns2 is missing_from_parent.
        let recursive = spawn_recursive_mock(&["ns1.seer.test"]).await;
        let parent = spawn_parent_server(&["ns1.seer.test."]).await;
        let zone = spawn_zone_server(&["ns1.seer.test.", "ns2.seer.test."]).await;

        let report = checker(
            recursive,
            HashMap::from([
                ("a.parent.test".to_string(), parent),
                ("ns1.seer.test".to_string(), zone),
            ]),
        )
        .check("seer.test")
        .await
        .expect("check must succeed");

        assert_eq!(report.delegated_ns, vec!["ns1.seer.test"]);
        assert_eq!(report.zone_ns, vec!["ns1.seer.test", "ns2.seer.test"]);
        assert_eq!(report.missing_from_parent, vec!["ns2.seer.test"]);
        assert!(report.missing_from_zone.is_empty());
        assert!(!report.in_sync);
    }

    #[tokio::test]
    async fn refusing_server_is_lame() {
        let recursive = spawn_recursive_mock(&["ns1.seer.test", "ns2.seer.test"]).await;
        let parent = spawn_parent_server(&["ns1.seer.test.", "ns2.seer.test."]).await;
        let ns1 = spawn_zone_server(&["ns1.seer.test.", "ns2.seer.test."]).await;
        let ns2 = spawn_mock_dns_fn(|_, _| MockReply::Rcode(ResponseCode::Refused)).await;

        let report = checker(
            recursive,
            HashMap::from([
                ("a.parent.test".to_string(), parent),
                ("ns1.seer.test".to_string(), ns1),
                ("ns2.seer.test".to_string(), ns2),
            ]),
        )
        .check("seer.test")
        .await
        .expect("check must succeed");

        // The sets still match (ns1 serves the full RRset), but the lame
        // server alone must break in_sync.
        assert!(report.missing_from_zone.is_empty());
        assert!(report.missing_from_parent.is_empty());
        assert_eq!(report.lame.len(), 1, "lame: {:?}", report.lame);
        assert_eq!(report.lame[0].host, "ns2.seer.test");
        assert!(
            report.lame[0].reason.to_lowercase().contains("refused"),
            "reason should mention the refusal: {}",
            report.lame[0].reason
        );
        assert_eq!(report.lame[0].kind, LameKind::ErrorRcode);
        assert!(!report.in_sync);
    }

    #[tokio::test]
    async fn non_authoritative_answer_is_lame() {
        let recursive = spawn_recursive_mock(&["ns1.seer.test", "ns2.seer.test"]).await;
        let parent = spawn_parent_server(&["ns1.seer.test.", "ns2.seer.test."]).await;
        let ns1 = spawn_zone_server(&["ns1.seer.test.", "ns2.seer.test."]).await;
        // ns2 answers the right RRset but without the AA bit — a cache, not
        // an authority.
        let ns2 = spawn_mock_dns_fn(|_, qtype| {
            if qtype == HickoryRecordType::NS {
                MockReply::Answer(vec![ns_rdata("ns1.seer.test."), ns_rdata("ns2.seer.test.")])
            } else {
                MockReply::NoData
            }
        })
        .await;

        let report = checker(
            recursive,
            HashMap::from([
                ("a.parent.test".to_string(), parent),
                ("ns1.seer.test".to_string(), ns1),
                ("ns2.seer.test".to_string(), ns2),
            ]),
        )
        .check("seer.test")
        .await
        .expect("check must succeed");

        assert_eq!(report.lame.len(), 1, "lame: {:?}", report.lame);
        assert_eq!(report.lame[0].host, "ns2.seer.test");
        assert!(
            report.lame[0].reason.contains("non-authoritatively"),
            "reason: {}",
            report.lame[0].reason
        );
        assert_eq!(report.lame[0].kind, LameKind::NotAuthoritative);
        assert!(!report.in_sync);
        // The healthy server still provides the zone view.
        assert_eq!(report.zone_ns, vec!["ns1.seer.test", "ns2.seer.test"]);
    }

    #[tokio::test]
    async fn unresponsive_server_is_lame_with_timeout_reason() {
        let recursive = spawn_recursive_mock(&["ns1.seer.test", "ns2.seer.test"]).await;
        let parent = spawn_parent_server(&["ns1.seer.test.", "ns2.seer.test."]).await;
        let ns1 = spawn_zone_server(&["ns1.seer.test.", "ns2.seer.test."]).await;
        // Reuse the shared fixture's black-hole mode for the no-response case.
        let ns2 = spawn_mock_dns(MockMode::Ignore).await;

        let report = checker(
            recursive,
            HashMap::from([
                ("a.parent.test".to_string(), parent),
                ("ns1.seer.test".to_string(), ns1),
                ("ns2.seer.test".to_string(), ns2),
            ]),
        )
        .check("seer.test")
        .await
        .expect("check must succeed");

        assert_eq!(report.lame.len(), 1, "lame: {:?}", report.lame);
        assert_eq!(report.lame[0].host, "ns2.seer.test");
        assert!(
            report.lame[0].reason.contains("no usable response"),
            "reason: {}",
            report.lame[0].reason
        );
        assert_eq!(report.lame[0].kind, LameKind::Unresponsive);
        assert!(!report.in_sync);
    }

    #[tokio::test]
    async fn unresolvable_glue_is_warned_and_skipped_not_lame() {
        // ns2 has no A record at the recursive resolver → skipped with a
        // warning; the remaining server still proves the sets match.
        let recursive = spawn_recursive_mock(&["ns1.seer.test"]).await;
        let parent = spawn_parent_server(&["ns1.seer.test.", "ns2.seer.test."]).await;
        let ns1 = spawn_zone_server(&["ns1.seer.test.", "ns2.seer.test."]).await;

        let report = checker(
            recursive,
            HashMap::from([
                ("a.parent.test".to_string(), parent),
                ("ns1.seer.test".to_string(), ns1),
            ]),
        )
        .check("seer.test")
        .await
        .expect("check must succeed");

        assert!(report.lame.is_empty(), "skip must not be lame: {report:?}");
        assert!(
            report.warnings.iter().any(|w| w.contains("ns2.seer.test")),
            "warnings should mention the skipped host: {:?}",
            report.warnings
        );
        assert!(report.in_sync, "sets match and nothing is lame: {report:?}");
    }

    #[tokio::test]
    async fn no_responsive_parent_server_is_an_error() {
        // The parent host resolves but its server never answers.
        let recursive = spawn_recursive_mock(&[]).await;
        let parent = spawn_mock_dns(MockMode::Ignore).await;

        let err = checker(
            recursive,
            HashMap::from([("a.parent.test".to_string(), parent)]),
        )
        .check("seer.test")
        .await
        .expect_err("no parent answer must be an error");
        assert!(
            matches!(err, SeerError::DnsError(_)),
            "expected DnsError, got: {err:?}"
        );
        // Regression: the reason each server was skipped was dropped.
        let message = err.to_string();
        assert!(
            message.contains("parent server a.parent.test did not respond"),
            "got: {message}"
        );
        assert!(
            message.contains("RDAP record could not be read"),
            "got: {message}"
        );
    }

    /// No parent server answers (as on a network that blocks port 53): the
    /// registry's RDAP record stands in for the delegation, the recursive
    /// resolver gives the zone's NS set, and no nameserver is probed — so
    /// none can be reported lame.
    #[tokio::test]
    async fn unanswered_parent_falls_back_to_the_registry() {
        let recursive = spawn_mock_dns_fn(|qname, qtype| match (qname, qtype) {
            ("test", HickoryRecordType::NS) => MockReply::Answer(vec![ns_rdata("a.parent.test.")]),
            ("seer.test", HickoryRecordType::NS) => {
                MockReply::Answer(vec![ns_rdata("ns1.seer.test.")])
            }
            (_, HickoryRecordType::A) => MockReply::Answer(vec![loopback_a()]),
            _ => MockReply::NoData,
        })
        .await;
        let parent = spawn_mock_dns(MockMode::Ignore).await;
        // ns1 never answers: probing it would make it lame.
        let ns1 = spawn_mock_dns(MockMode::Ignore).await;
        let ports = HashMap::from([
            ("a.parent.test".to_string(), parent),
            ("ns1.seer.test".to_string(), ns1),
        ]);

        let report = checker(recursive, ports)
            .with_registry_ns(Ok(&["NS1.seer.test."]))
            .check("seer.test")
            .await
            .expect("the registry fallback must answer");
        assert_eq!(report.source, DelegationSource::RegistryRdap);
        assert!(report.parent_server_queried.is_empty());
        assert_eq!(report.delegated_ns, vec!["ns1.seer.test"]);
        assert_eq!(report.zone_ns, vec!["ns1.seer.test"]);
        assert!(report.in_sync, "{report:?}");
        assert!(report.lame.is_empty(), "{:?}", report.lame);
        assert_eq!(report.nameserver_addresses.len(), 1);
        assert!(
            report.warnings[0].contains("parent server a.parent.test did not respond"),
            "{:?}",
            report.warnings
        );
        let json = serde_json::to_value(&report).expect("serializes");
        assert_eq!(json["source"], "registry-rdap");
    }

    #[tokio::test]
    async fn registry_without_nameservers_keeps_the_error() {
        let recursive = spawn_recursive_mock(&[]).await;
        let parent = spawn_mock_dns(MockMode::Ignore).await;
        let err = checker(
            recursive,
            HashMap::from([("a.parent.test".to_string(), parent)]),
        )
        .with_registry_ns(Ok(&[]))
        .check("seer.test")
        .await
        .expect_err("no nameservers anywhere must be an error");
        assert!(
            err.to_string().contains("lists no nameservers"),
            "got: {err}"
        );
    }

    /// Regression: each server was probed on one address only, so a server
    /// whose first (IPv4) address this host cannot route to — an IPv6-only
    /// host — was never reached. The next address is tried instead.
    #[tokio::test]
    async fn unroutable_address_falls_back_to_the_next() {
        let unroutable: IpAddr = Ipv4Addr::new(127, 0, 0, 2).into();
        let recursive = spawn_mock_dns_fn(move |qname, qtype| match (qname, qtype) {
            ("test", HickoryRecordType::NS) => MockReply::Answer(vec![ns_rdata("a.parent.test.")]),
            (_, HickoryRecordType::A) => MockReply::Answer(vec![
                HickoryRData::A(wire::A(Ipv4Addr::new(127, 0, 0, 2))),
                loopback_a(),
            ]),
            _ => MockReply::NoData,
        })
        .await;
        let parent = spawn_parent_server(&["ns1.seer.test."]).await;
        let ns1 = spawn_zone_server(&["ns1.seer.test."]).await;
        let ports = HashMap::from([
            ("a.parent.test".to_string(), parent),
            ("ns1.seer.test".to_string(), ns1),
        ]);

        let report = checker(recursive, ports.clone())
            .with_unroutable(&[unroutable])
            .check("seer.test")
            .await
            .expect("check must succeed");
        assert_eq!(report.parent_server_queried, vec!["a.parent.test"]);
        assert_eq!(report.zone_ns, vec!["ns1.seer.test"]);
        assert!(report.in_sync, "{report:?}");

        // With no routable address at all, the server is not reached.
        let err = checker(recursive, ports)
            .with_unroutable(&[unroutable, Ipv4Addr::LOCALHOST.into()])
            .check("seer.test")
            .await
            .expect_err("no parent server reachable");
        assert!(err.to_string().contains("parent"), "{err}");
    }

    /// Regression: the check had no overall deadline, so silent servers
    /// held the caller for up to 17 timeouts. A probe still running at the
    /// deadline is reported as not probed, and the answers that arrived are
    /// kept.
    #[tokio::test]
    async fn the_check_is_held_to_one_deadline() {
        assert_eq!(CHECK_BUDGET_TIMEOUTS, 12);
        let recursive = spawn_recursive_mock(&["ns1.seer.test", "ns2.seer.test"]).await;
        let parent = spawn_parent_server(&["ns1.seer.test.", "ns2.seer.test."]).await;
        let ns1 = spawn_zone_server(&["ns1.seer.test.", "ns2.seer.test."]).await;
        let ns2 = spawn_mock_dns(MockMode::Ignore).await;

        let started = std::time::Instant::now();
        let report = checker(
            recursive,
            HashMap::from([
                ("a.parent.test".to_string(), parent),
                ("ns1.seer.test".to_string(), ns1),
                ("ns2.seer.test".to_string(), ns2),
            ]),
        )
        .with_budget(Duration::from_millis(300))
        .check("seer.test")
        .await
        .expect("the parent answered in time");

        // ns2 would time out after 500ms (twice); the deadline cut it short.
        assert!(started.elapsed() < Duration::from_millis(500));
        assert!(report.lame.is_empty(), "{report:?}");
        assert!(
            report
                .warnings
                .iter()
                .any(|w| w.contains("ns2.seer.test") && w.contains("budget")),
            "{:?}",
            report.warnings
        );
        assert_eq!(report.zone_ns, vec!["ns1.seer.test", "ns2.seer.test"]);
    }

    // --- delegated_ns (lookup cross-check) ---------------------------------

    #[tokio::test]
    async fn delegated_ns_reads_the_parent_referral_without_probing() {
        // No zone servers exist: delegated_ns must not need them.
        let recursive = spawn_recursive_mock(&[]).await;
        let parent = spawn_parent_server(&["NS2.seer.test.", "ns1.seer.test."]).await;
        let delegated = checker(
            recursive,
            HashMap::from([("a.parent.test".to_string(), parent)]),
        )
        .delegated_ns("seer.test")
        .await
        .expect("parent answers the delegation");
        assert_eq!(delegated, vec!["ns1.seer.test", "ns2.seer.test"]);
    }

    #[tokio::test]
    async fn delegated_ns_errors_when_no_parent_server_answers() {
        let recursive = spawn_recursive_mock(&[]).await;
        // a.parent.test resolves, but nothing listens on its mapped port.
        let dead = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let port = dead.local_addr().unwrap().port();
        drop(dead);
        let result = checker(
            recursive,
            HashMap::from([("a.parent.test".to_string(), port)]),
        )
        .delegated_ns("seer.test")
        .await;
        assert!(result.is_err(), "{result:?}");
    }

    #[test]
    fn dns_nameservers_compare_normalizes_and_diffs() {
        // NIC Togo (.tg): WHOIS lists 2 of the 4 delegated hosts.
        let whois = vec!["NS1.nic.tg.".to_string(), "ns2.nic.tg".to_string()];
        let delegated = ["ns1.nic.tg", "ns2.nic.tg", "ns4.nic.tg", "ns5.netmaster.tg"]
            .map(String::from)
            .to_vec();
        let ns = DnsNameservers::compare(&whois, delegated);
        assert!(!ns.in_sync);
        assert_eq!(
            ns.missing_from_whois,
            vec!["ns4.nic.tg", "ns5.netmaster.tg"]
        );
        assert!(ns.missing_from_dns.is_empty());

        let same = DnsNameservers::compare(&whois, vec!["ns2.nic.tg".into(), "ns1.nic.tg".into()]);
        assert!(same.in_sync);
        assert_eq!(same.delegated, vec!["ns1.nic.tg", "ns2.nic.tg"]);
    }

    // --- lame parent servers -------------------------------------------------

    /// Recursive mock: parent zone `test` served by each of `parents`, and
    /// every A lookup → 127.0.0.1.
    async fn spawn_recursive_with_parents(parents: &'static [&'static str]) -> u16 {
        spawn_mock_dns_fn(move |qname, qtype| match (qname, qtype) {
            ("test", HickoryRecordType::NS) => {
                MockReply::Answer(parents.iter().map(|p| ns_rdata(&format!("{p}."))).collect())
            }
            (_, HickoryRecordType::A) => MockReply::Answer(vec![loopback_a()]),
            _ => MockReply::NoData,
        })
        .await
    }

    /// Regression: any NOERROR reply counted toward `PARENT_SERVERS_WANTED`,
    /// so two lame parents (empty answer, no SOA) ended the hunt with an
    /// empty delegation before the healthy third was asked.
    #[tokio::test]
    async fn lame_parents_do_not_count_toward_wanted() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;

        let recursive =
            spawn_recursive_with_parents(&["a.parent.test", "b.parent.test", "c.parent.test"])
                .await;
        let lame_a = spawn_mock_dns_fn(|_, _| MockReply::NoData).await;
        // b refers the query to some other zone: no delegation for seer.test.
        let lame_b = spawn_mock_dns_fn(|_, _| MockReply::Delegation {
            zone: "elsewhere.test".to_string(),
            servers: vec![("ns.elsewhere.test".to_string(), Vec::new())],
        })
        .await;
        let asked = Arc::new(AtomicUsize::new(0));
        let seen = asked.clone();
        let healthy_c = spawn_mock_dns_fn(move |qname, qtype| {
            seen.fetch_add(1, Ordering::SeqCst);
            if qname == "seer.test" && qtype == HickoryRecordType::NS {
                MockReply::Delegation {
                    zone: "seer.test".to_string(),
                    servers: vec![("ns1.seer.test".to_string(), Vec::new())],
                }
            } else {
                MockReply::NoData
            }
        })
        .await;
        let checker = checker(
            recursive,
            HashMap::from([
                ("a.parent.test".to_string(), lame_a),
                ("b.parent.test".to_string(), lame_b),
                ("c.parent.test".to_string(), healthy_c),
            ]),
        );

        let delegated = checker.delegated_ns("seer.test").await.expect("c answers");
        assert_eq!(delegated, vec!["ns1.seer.test"]);
        assert!(asked.load(Ordering::SeqCst) >= 1);

        let Ok(ParentOutcome::Answered(ParentDelegation {
            servers_queried,
            warnings,
            ..
        })) = checker
            .parent_delegation(
                "seer.test",
                "test",
                tokio::time::Instant::now() + Duration::from_secs(10),
                Duration::from_secs(10),
            )
            .await
        else {
            panic!("c answers");
        };
        assert_eq!(servers_queried, vec!["c.parent.test"]);
        for lame in ["a.parent.test", "b.parent.test"] {
            assert!(
                warnings
                    .iter()
                    .any(|w| w.contains(lame) && w.contains("no delegation")),
                "{warnings:?}"
            );
        }
    }

    /// The parent's own negative answer (NXDOMAIN with its SOA) is an
    /// answer: the server counts and the domain reads as not delegated.
    #[tokio::test]
    async fn parent_nxdomain_with_its_soa_counts_as_an_answer() {
        let recursive = spawn_recursive_mock(&[]).await;
        let parent = spawn_mock_dns_fn(|_, _| MockReply::AuthoritativeNxDomain("test")).await;
        let report = checker(
            recursive,
            HashMap::from([("a.parent.test".to_string(), parent)]),
        )
        .check("seer.test")
        .await
        .expect("the parent answered");
        assert_eq!(report.parent_server_queried, vec!["a.parent.test"]);
        assert!(report.delegated_ns.is_empty());
        assert!(
            report.warnings.iter().any(|w| w.contains("NXDOMAIN")),
            "{:?}",
            report.warnings
        );
    }

    #[test]
    fn parent_answer_needs_a_delegation_or_the_zones_soa() {
        let response = |code, authority: &[&str], soa: Option<&str>| DirectNs::Response {
            authoritative: false,
            response_code: code,
            answer_ns: Vec::new(),
            authority_ns: authority.iter().map(|s| s.to_string()).collect(),
            soa_zone: soa.map(str::to_string),
        };
        let nx = ResponseCode::NXDomain;
        let ok = ResponseCode::NoError;
        assert_eq!(
            parent_answer(response(ok, &["ns1.seer.test"], None), "seer.test"),
            ParentAnswer::Delegation(vec!["ns1.seer.test".to_string()])
        );
        for soa in ["test", "", "seer.test"] {
            assert_eq!(
                parent_answer(response(nx, &[], Some(soa)), "seer.test"),
                ParentAnswer::Negative(nx),
                "{soa:?}"
            );
        }
        assert_eq!(
            parent_answer(response(ok, &[], Some("test")), "seer.test"),
            ParentAnswer::Negative(ok)
        );
        // No SOA, or the SOA of a zone that does not contain the name.
        for soa in [None, Some("other.test"), Some("eer.test")] {
            assert!(
                matches!(
                    parent_answer(response(ok, &[], soa), "seer.test"),
                    ParentAnswer::Lame(_)
                ),
                "{soa:?}"
            );
            assert!(matches!(
                parent_answer(response(nx, &[], soa), "seer.test"),
                ParentAnswer::Lame(_)
            ));
        }
        assert!(matches!(
            parent_answer(DirectNs::Rcode(ResponseCode::Refused), "seer.test"),
            ParentAnswer::Lame(_)
        ));
    }
}
