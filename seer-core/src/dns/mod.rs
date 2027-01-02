//! DNS resolution and analysis over hickory-resolver.
//!
//! - [`DnsResolver`]: the 20 [`RecordType`]s, against Google Public DNS by
//!   default or a custom nameserver over UDP, DoT (`tls://`) or DoH
//!   (`https://`) — see [`NameserverSpec`]. A hostname nameserver's resolved
//!   addresses are tried IPv4 first. [`DnsResolver::resolve`] returns the
//!   records of the requested type; [`DnsResolver::query`] returns the whole
//!   response as dig reports it ([`DnsQueryResult`]: status, flags, CNAME
//!   chain under real owner names, negative-answer SOA, wildcard probe).
//! - [`PropagationChecker`]: fans one query out to 20 public resolvers across
//!   3 regions and reports consensus and inconsistencies.
//! - [`DnsComparator`] (two nameservers side by side), [`DnsFollower`] (live
//!   monitor), [`DnssecChecker`] and [`DelegationChecker`] (parent NS set vs.
//!   the zone's own NS RRset, plus lameness probes).
//! - [`DnsTracer`]: iterative resolution from the root servers down, one
//!   [`TraceHop`] per delegation level (`dig +trace`).
//!
//! No outer retry loop at this layer: a resolver lookup that ended without
//! an answer is sent once more by hickory itself — two sends in all, each
//! under a full timeout — and that is the only retry (see `resolver.rs`).
//! The direct paths (`query`, trace) send each query to each server once.

use std::time::Duration;

mod compare;
mod delegation;
mod dnssec;
mod follow;
mod names;
mod nameserver;
mod propagation;
mod query;
mod rdata;
mod records;
mod resolver;
mod seams;
#[cfg(test)]
pub(crate) mod test_support;
mod trace;
mod transport;

pub use compare::{DnsComparator, DnsComparison, ServerResult};
pub use delegation::{
    DelegationChecker, DelegationReport, DelegationSource, DnsNameservers, LameKind, LameNs,
    NsAddresses,
};
pub use dnssec::{
    AuthenticationTier, DnskeyInfo, DnssecChecker, DnssecReport, DnssecWeakness, DsInfo,
    Nsec3Params, SignatureValidity,
};
pub use follow::{
    DnsFollower, FollowConfig, FollowIteration, FollowProgressCallback, FollowResult,
    MAX_FOLLOW_INTERVAL_SECS, MAX_FOLLOW_ITERATIONS,
};
pub use nameserver::{NameserverProtocol, NameserverSpec};
pub use propagation::{
    ConsensusValue, DnsServer, Inconsistency, NameserverDetails, NameserverIpInconsistency,
    PropagationChecker, PropagationResult, PropagationServerResult, PropagationVerdict,
    ServerVerdict, UnreachableServer,
};
pub use query::{DnsQueryResult, DnsStatus, FailedType, WildcardProbe};
pub(crate) use transport::is_local_no_route;
// Crate-internal: the one wildcard-probe label generator, shared with
// subdomain classification.
pub(crate) use names::{dns_name_key, in_zone};
pub(crate) use query::random_probe_label;
pub(crate) use rdata::to_dns_record;
pub use records::{DnsRecord, RecordData, RecordType, SvcParam};
pub use resolver::{DnsPresence, DnsResolver};
#[cfg(feature = "cli")]
pub(crate) use trace::{query_root_directly, root_probe_targets};
pub use trace::{DnsTrace, DnsTracer, TraceHop};
// Crate-internal: `net.rs`'s SSRF fallback resolver is built like the main
// resolver's default upstream, so the two cannot drift apart.
pub(crate) use resolver::{default_upstream_config, FamilyResolver};

/// The per-query DNS timeout when no config supplies one — the config
/// file's `timeouts.dns_secs` default. One definition for every DNS client's
/// `new()`.
pub(crate) const DEFAULT_DNS_TIMEOUT: Duration = Duration::from_secs(5);
