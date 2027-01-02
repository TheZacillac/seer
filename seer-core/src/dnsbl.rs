//! DNS blocklist (DNSBL) lookups: is a domain, or an address it serves mail
//! or web from, listed for abuse?
//!
//! A DNSBL answers one DNS question per listing (RFC 5782): an A query for
//! the reversed IPv4 address (or the domain) under the list's zone returns
//! an address in `127.0.0.0/8` when listed and NXDOMAIN when not.
//! [`check_blocklists`] asks every list in [`BLOCKLISTS`] about:
//!
//! - the IPv4 addresses of its MX hosts (the first `MAX_MX_HOSTS`, 16),
//! - the domain's own IPv4 addresses (its A records), and
//! - the registrable domain itself, on the domain lists.
//!
//! An address is checked once, under the first role that names it: mail
//! first, so a mail server sharing the web address is graded as mail.
//!
//! **Refusals are not listings.** Several lists refuse queries that arrive
//! through a large public resolver — seer's default upstream is one — and
//! say so with a reserved answer (Spamhaus `127.255.255.x`, SURBL and URIBL
//! `127.0.0.1`). Those, a failed lookup and any answer outside `127.0.0.0/8`
//! (a parked or hijacked list zone) put the list in
//! [`BlocklistReport::unavailable`] with the reason; they are never read as
//! "listed" or as "clean". Pass a nameserver that the lists accept (your own
//! recursive resolver) to query them all.
//!
//! **Test entries.** Spamhaus answers a public resolver's query with
//! NXDOMAIN through some resolvers (Google) and `127.255.255.254` through
//! others, so silence from it proves nothing. Each list with a
//! `test_entry` (`127.0.0.2` on SBL+XBL, `dbltest.com` on the DBL) is
//! asked for that entry first; a list that does not return it goes in
//! `unavailable` for the whole check instead of reading every target as
//! clean.
//!
//! **Spamhaus key.** With a Spamhaus Data Query Service key in
//! `SEER_SPAMHAUS_DQS_KEY` ([`SPAMHAUS_KEY_ENV`]), the two Spamhaus lists are
//! asked through their DQS zones (`<key>.sbl-xbl.dq.spamhaus.net`), which
//! answer through any resolver. A key the test entry rejects (Spamhaus
//! answers SERVFAIL) is reported under the variable's name. The key is a
//! secret: reports name the zone without it, it is cut from error text, and
//! [`redact`] cuts it from log text. seer's own spans and events record
//! names through [`redact`]; hickory logs every query name itself, so each
//! sink cuts it too: [`Redacting`] wraps seer-cli's console and file logs
//! and seer-server's, seer-py's bridge to Python `logging` (seer-api,
//! seer-mcp) passes every record through [`redact`], and the OTLP layer
//! drops hickory's records while a key is set. Only a usable key (16 to
//! 63 letters and digits) is ever put in a query name, so
//! only that one is cut: a junk value does not rewrite every log line.
//! Without a key nothing changes.
//!
//! IPv6 addresses are not checked: most lists publish IPv4 data only.
//!
//! **Bounds:** DNS only — nothing connects to the addresses. At most
//! `MAX_ADDRESSES` addresses are checked (mail first; a role cut by the cap
//! is listed in [`BlocklistReport::unchecked`]), `CONCURRENCY` queries at a
//! time. Each query goes through [`DnsResolver::resolve`]: at most two
//! sends (see `resolver::RESOLVER_ATTEMPTS`), each under the DNS timeout.

use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::sync::LazyLock;

use futures::stream::{self, StreamExt};
use serde::{Deserialize, Serialize};

use crate::dns::{DnsResolver, RecordType};
use crate::error::Result;
use crate::validation::normalize_domain;

/// What a blocklist lists.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum BlocklistKind {
    /// IPv4 addresses, queried reversed (`4.3.2.1.<zone>`).
    Address,
    /// Domain names, queried as written (`example.com.<zone>`).
    Domain,
}

/// One blocklist: its display name, DNS zone and what it lists.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Blocklist {
    pub name: &'static str,
    pub zone: &'static str,
    pub kind: BlocklistKind,
    /// The Spamhaus DQS zone asked instead, under the key, when
    /// `SEER_SPAMHAUS_DQS_KEY` is set.
    pub dqs_zone: Option<&'static str>,
    /// An entry the list always carries (RFC 5782 §5), asked before the
    /// real queries: a list that does not return it is not answering this
    /// resolver, and its silence would read as "clean".
    pub test_entry: Option<&'static str>,
}

/// Every list [`check_blocklists`] asks. Extend this table; never fork it.
///
/// Spamhaus is asked through `sbl-xbl`, not `zen`: `zen` also carries the
/// PBL, a list of address ranges that should not send mail directly — a
/// policy listing, not a reputation one, and true of most web hosts.
pub const BLOCKLISTS: &[Blocklist] = &[
    Blocklist {
        name: "Spamhaus SBL+XBL",
        zone: "sbl-xbl.spamhaus.org",
        kind: BlocklistKind::Address,
        dqs_zone: Some("sbl-xbl.dq.spamhaus.net"),
        test_entry: Some("2.0.0.127"),
    },
    Blocklist {
        name: "SpamCop",
        zone: "bl.spamcop.net",
        kind: BlocklistKind::Address,
        dqs_zone: None,
        test_entry: None,
    },
    Blocklist {
        name: "Barracuda",
        zone: "b.barracudacentral.org",
        kind: BlocklistKind::Address,
        dqs_zone: None,
        test_entry: None,
    },
    Blocklist {
        name: "PSBL",
        zone: "psbl.surriel.com",
        kind: BlocklistKind::Address,
        dqs_zone: None,
        test_entry: None,
    },
    Blocklist {
        name: "Mailspike",
        zone: "bl.mailspike.net",
        kind: BlocklistKind::Address,
        dqs_zone: None,
        test_entry: None,
    },
    Blocklist {
        name: "UCEPROTECT Level 1",
        zone: "dnsbl-1.uceprotect.net",
        kind: BlocklistKind::Address,
        dqs_zone: None,
        test_entry: None,
    },
    Blocklist {
        name: "DroneBL",
        zone: "dnsbl.dronebl.org",
        kind: BlocklistKind::Address,
        dqs_zone: None,
        test_entry: None,
    },
    Blocklist {
        name: "Spamhaus DBL",
        zone: "dbl.spamhaus.org",
        kind: BlocklistKind::Domain,
        dqs_zone: Some("dbl.dq.spamhaus.net"),
        test_entry: Some("dbltest.com"),
    },
    Blocklist {
        name: "SURBL",
        zone: "multi.surbl.org",
        kind: BlocklistKind::Domain,
        dqs_zone: None,
        test_entry: None,
    },
    Blocklist {
        name: "URIBL",
        zone: "multi.uribl.com",
        kind: BlocklistKind::Domain,
        dqs_zone: None,
        test_entry: None,
    },
];

/// MX hosts whose addresses are checked, in preference order: as many as
/// the address cap, which bounds the list queries anyway. A domain with
/// more has its mail role listed as unchecked.
const MAX_MX_HOSTS: usize = MAX_ADDRESSES;
/// Addresses checked in all (mail first, then web).
const MAX_ADDRESSES: usize = 16;
/// Blocklist queries in flight at once.
const CONCURRENCY: usize = 10;

/// Why an address or name was checked.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TargetRole {
    /// An address of the domain itself (its A records).
    Web,
    /// An address of one of its MX hosts.
    Mx,
    /// The domain name, on the domain lists.
    Domain,
}

impl TargetRole {
    /// The serde name.
    pub fn as_str(self) -> &'static str {
        match self {
            TargetRole::Web => "web",
            TargetRole::Mx => "mx",
            TargetRole::Domain => "domain",
        }
    }
}

/// One thing that was looked up on the lists.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlocklistTarget {
    /// The IPv4 address or domain name.
    pub value: String,
    pub role: TargetRole,
    /// The host the address belongs to (the MX host, or the domain).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
}

/// One listing: `target` is on `list`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlocklistListing {
    /// The listed address or domain.
    pub target: String,
    /// The list's display name.
    pub list: String,
    /// The list's DNS zone.
    pub zone: String,
    /// The return codes (`127.0.0.x`), which say why on most lists.
    pub codes: Vec<String>,
}

/// A list that could not be asked, and why.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnavailableBlocklist {
    pub list: String,
    pub zone: String,
    pub reason: String,
}

/// The blocklist check of one domain.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BlocklistReport {
    /// The checked domain (normalized).
    pub domain: String,
    /// What was looked up.
    pub targets: Vec<BlocklistTarget>,
    /// Every listing found, in target then list order.
    pub listings: Vec<BlocklistListing>,
    /// How many lists gave a usable answer for every target.
    pub lists_checked: usize,
    /// Lists that refused or failed a query: their verdict is not known.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unavailable: Vec<UnavailableBlocklist>,
    /// True when `listings` is non-empty.
    pub listed: bool,
    /// Roles whose addresses were not all checked (a failed A or MX lookup,
    /// a mail host past the host cap, or an address cut by the address
    /// cap): some of their targets were
    /// never asked about, so a clean result says nothing about them.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unchecked: Vec<TargetRole>,
    /// Advisory notes (targets skipped, lookups that failed).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
}

/// What one list said about one target.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Verdict {
    Listed(Vec<String>),
    Clean,
    /// Refused, failed, or an answer that is not a DNSBL return code.
    Unavailable(String),
}

/// Reads a list's A answer. Pure.
///
/// Listed means an address in `127.0.0.0/8`. The reserved refusals are
/// told apart first: `127.255.255.x` (Spamhaus: the query came through a
/// public resolver or over the free-use limit) and, on the domain lists, a
/// bare `127.0.0.1` (SURBL and URIBL: query refused). Any other address is
/// not a blocklist answer at all. `keyed`: the list was asked with the
/// Spamhaus key, so a refusal is the key's, not the resolver's.
fn read_answer(list: &Blocklist, addresses: &[Ipv4Addr], keyed: bool) -> Verdict {
    if addresses.is_empty() {
        return Verdict::Clean;
    }
    let refused = |ip: &Ipv4Addr| {
        let [a, b, c, d] = ip.octets();
        (a, b, c) == (127, 255, 255)
            || (list.kind == BlocklistKind::Domain && (a, b, c, d) == (127, 0, 0, 1))
    };
    if addresses.iter().any(refused) {
        return Verdict::Unavailable(if keyed {
            format!(
                "Spamhaus refused the query made with the key in {SPAMHAUS_KEY_ENV} \
                 (over the key's limit, or a key it does not accept)"
            )
        } else {
            "refused the query (it arrived through a public resolver, or over the list's \
             free-use limit)"
                .to_string()
        });
    }
    if addresses.iter().any(|ip| ip.octets()[0] != 127) {
        return Verdict::Unavailable("gave an answer that is not a blocklist code".to_string());
    }
    let mut codes: Vec<String> = addresses.iter().map(Ipv4Addr::to_string).collect();
    codes.sort();
    codes.dedup();
    Verdict::Listed(codes)
}

/// The environment variable holding an optional Spamhaus Data Query Service
/// key. A secret, so it is not in `~/.seer/config.toml`.
pub const SPAMHAUS_KEY_ENV: &str = "SEER_SPAMHAUS_DQS_KEY";

/// The Spamhaus key from the environment, read once.
static SPAMHAUS_KEY: LazyLock<Option<String>> =
    LazyLock::new(|| clean_key(std::env::var(SPAMHAUS_KEY_ENV).ok()));

/// Trimmed and lowercased; blank means none. DNS names are case-blind and
/// hickory logs them lowercased, so one spelling lets [`redact`] find it.
fn clean_key(raw: Option<String>) -> Option<String> {
    raw.map(|k| k.trim().to_ascii_lowercase())
        .filter(|k| !k.is_empty())
}

/// Whether `key` can be a Spamhaus DQS key (a 26-character code): 16 to 63
/// letters and digits. Anything else would change the DNS name it is
/// pasted into, so it is never sent; the Spamhaus lists are then reported
/// unavailable, naming [`SPAMHAUS_KEY_ENV`].
fn is_dqs_key(key: &str) -> bool {
    (16..=63).contains(&key.len()) && key.bytes().all(|b| b.is_ascii_alphanumeric())
}

/// The key log text is cleaned of: the configured one, when usable (no
/// other value ever reaches a query name). Tests use `TEST_LOG_KEY`, so
/// the span and sink tests need no environment.
#[cfg(not(test))]
fn log_key() -> Option<&'static str> {
    SPAMHAUS_KEY.as_deref().filter(|k| is_dqs_key(k))
}

#[cfg(test)]
fn log_key() -> Option<&'static str> {
    Some(TEST_LOG_KEY)
}

/// The key [`log_key`] answers in this crate's tests.
#[cfg(test)]
pub(crate) const TEST_LOG_KEY: &str = "seerlogkey0123456789abcdef";

/// Whether a Spamhaus key is in use, so log sinks that cannot rewrite text
/// (the OTLP layer) must drop hickory's records, which name each query.
#[cfg(feature = "otel")]
pub(crate) fn key_in_use() -> bool {
    log_key().is_some()
}

/// `text` with the Spamhaus key replaced by `<key>`, for anything that
/// reaches a log: seer's span fields for a queried name, and each sink that
/// passes on hickory's own records. Borrowed when there is no key in it.
pub fn redact(text: &str) -> std::borrow::Cow<'_, str> {
    match log_key() {
        Some(key) if text.contains(key) => text.replace(key, "<key>").into(),
        _ => text.into(),
    }
}

/// The zone `list` is asked under: its DQS zone beneath the key when it has
/// one and a key is in use, else its public zone.
fn query_zone(list: &Blocklist, key: Option<&str>) -> String {
    match (list.dqs_zone, key) {
        (Some(dqs), Some(key)) => format!("{key}.{dqs}"),
        _ => list.zone.to_string(),
    }
}

/// The zone a report names for `list`: as asked, less the key.
fn shown_zone(list: &Blocklist, keyed: bool) -> &'static str {
    match list.dqs_zone {
        Some(dqs) if keyed => dqs,
        _ => list.zone,
    }
}

/// The name to query for `target` under `zone` (from [`query_zone`]).
fn query_name(list: &Blocklist, zone: &str, target: &BlocklistTarget) -> Option<String> {
    match (list.kind, target.role) {
        (BlocklistKind::Domain, TargetRole::Domain) => Some(format!("{}.{zone}", target.value)),
        (BlocklistKind::Address, TargetRole::Web | TargetRole::Mx) => {
            let [a, b, c, d] = target.value.parse::<Ipv4Addr>().ok()?.octets();
            Some(format!("{d}.{c}.{b}.{a}.{zone}"))
        }
        _ => None,
    }
}

/// Asks `list` for its test entry under `key` (when the list takes one).
/// `None` when the entry is listed; otherwise why the list cannot be
/// trusted for this check, key-free.
async fn test_entry_problem(
    resolver: &DnsResolver,
    list: &Blocklist,
    entry: &str,
    key: Option<&str>,
    nameserver: Option<&str>,
) -> Option<String> {
    let keyed = key.filter(|_| list.dqs_zone.is_some());
    if keyed.is_some_and(|k| !is_dqs_key(k)) {
        return Some(format!(
            "{SPAMHAUS_KEY_ENV} is not a Spamhaus DQS key (16 to 63 letters and digits), \
             so it was not used"
        ));
    }
    let name = format!("{entry}.{}", query_zone(list, keyed));
    let verdict = match resolver.resolve(&name, RecordType::A, nameserver).await {
        Ok(records) => read_answer(list, &ipv4_addresses(&records), keyed.is_some()),
        Err(e) => {
            let why = e.sanitized_message();
            let why = keyed.map_or(why.clone(), |k| why.replace(k, "<key>"));
            return Some(match keyed {
                // DQS answers a key it does not accept with SERVFAIL.
                Some(_) => format!(
                    "Spamhaus did not accept the key in {SPAMHAUS_KEY_ENV} \
                     (its test lookup failed: {why}); check the key and its account"
                ),
                None => format!("lookup failed ({why})"),
            });
        }
    };
    match verdict {
        Verdict::Listed(_) => None,
        // Spamhaus refuses some public resolvers with `127.255.255.254`
        // rather than silence: the fix is the same.
        Verdict::Unavailable(reason) if keyed.is_none() && list.dqs_zone.is_some() => Some(
            format!("{reason}; set {SPAMHAUS_KEY_ENV} or use your own resolver"),
        ),
        Verdict::Unavailable(reason) => Some(reason),
        Verdict::Clean => Some(match keyed {
            Some(_) => format!(
                "Spamhaus did not accept the key in {SPAMHAUS_KEY_ENV} (its test entry \
                 is not listed); check the key and its account"
            ),
            None => format!(
                "did not list its own test entry, so it is not answering this resolver \
                 (Spamhaus gives public resolvers no data): set {SPAMHAUS_KEY_ENV} or use \
                 your own resolver"
            ),
        }),
    }
}

/// A writer that cuts the Spamhaus key from what passes through it, for
/// log sinks: debug-level lines (seer's `resolve` span, hickory's own
/// events) name the DNS query, key included. Each `fmt` event reaches the
/// writer as one buffer, so a key is never split across writes.
pub struct Redacting<W>(pub W);

impl<W: std::io::Write> std::io::Write for Redacting<W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        write_redacted(&mut self.0, buf, log_key())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.0.flush()
    }
}

/// [`Redacting`]'s write with the key passed in (tests pass theirs).
/// Byte-wise, so a buffer that is not UTF-8 is cut as well.
fn write_redacted<W: std::io::Write>(
    out: &mut W,
    buf: &[u8],
    key: Option<&str>,
) -> std::io::Result<usize> {
    let Some(key) = key.map(str::as_bytes).filter(|k| !k.is_empty()) else {
        return out.write(buf);
    };
    let Some(first) = buf.windows(key.len()).position(|w| w == key) else {
        return out.write(buf);
    };
    let mut rest = buf;
    let mut at = Some(first);
    while let Some(i) = at {
        out.write_all(&rest[..i])?;
        out.write_all(b"<key>")?;
        rest = &rest[i + key.len()..];
        at = rest.windows(key.len()).position(|w| w == key);
    }
    out.write_all(rest)?;
    Ok(buf.len())
}

/// The IPv4 addresses in an A answer.
fn ipv4_addresses(records: &[crate::dns::DnsRecord]) -> Vec<Ipv4Addr> {
    records
        .iter()
        .filter_map(|record| match record.data.ip()? {
            std::net::IpAddr::V4(ip) => Some(ip),
            std::net::IpAddr::V6(_) => None,
        })
        .collect()
}

/// Collects what to check: its MX hosts' addresses, the domain's addresses
/// and the domain name. A failed lookup is a note; nothing is guessed.
async fn collect_targets(
    resolver: &DnsResolver,
    domain: &str,
    nameserver: Option<&str>,
) -> (Vec<BlocklistTarget>, Vec<String>, Vec<TargetRole>) {
    let mut notes = Vec::new();
    let mut unchecked = Vec::new();
    let mut targets: Vec<BlocklistTarget> = Vec::new();
    let push = |targets: &mut Vec<BlocklistTarget>, ip: Ipv4Addr, role, host: &str| {
        let value = ip.to_string();
        // Public addresses only: a reserved one is on no list, and asking
        // would hand an internal address to a third party.
        if crate::validation::describe_reserved_ip(&ip.into()).is_some()
            || targets.iter().any(|t| t.value == value)
        {
            return;
        }
        targets.push(BlocklistTarget {
            value,
            role,
            host: Some(host.to_string()),
        });
    };

    // MX addresses are pushed first: an address shared by the web and mail
    // hosts is recorded as Mx (the graver role), and the address cap cuts
    // web addresses before mail ones.
    let (web, mx) = tokio::join!(
        resolver.resolve(domain, RecordType::A, nameserver),
        resolver.resolve(domain, RecordType::MX, nameserver),
    );
    match mx {
        Ok(records) => {
            let hosts = crate::routing::role_hosts(&records);
            if hosts.len() > MAX_MX_HOSTS {
                notes.push(format!(
                    "Checked the first {MAX_MX_HOSTS} of {} mail hosts.",
                    hosts.len()
                ));
                unchecked.push(TargetRole::Mx);
            }
            let lookups = hosts.iter().take(MAX_MX_HOSTS).map(|host| async move {
                (
                    host,
                    resolver.resolve(host, RecordType::A, nameserver).await,
                )
            });
            for (host, answer) in futures::future::join_all(lookups).await {
                match answer {
                    Ok(records) => {
                        for ip in ipv4_addresses(&records) {
                            push(&mut targets, ip, TargetRole::Mx, host);
                        }
                    }
                    Err(e) => {
                        notes.push(format!(
                            "MX host {host} could not be looked up ({}), so it was not checked.",
                            e.sanitized_message()
                        ));
                        if !unchecked.contains(&TargetRole::Mx) {
                            unchecked.push(TargetRole::Mx);
                        }
                    }
                }
            }
        }
        Err(e) => {
            notes.push(format!(
                "The MX records could not be looked up ({}), so the mail hosts were not checked.",
                e.sanitized_message()
            ));
            unchecked.push(TargetRole::Mx);
        }
    }
    match web {
        Ok(records) => {
            for ip in ipv4_addresses(&records) {
                push(&mut targets, ip, TargetRole::Web, domain);
            }
        }
        Err(e) => {
            notes.push(format!(
                "The domain's addresses could not be looked up ({}), so they were not checked.",
                e.sanitized_message()
            ));
            unchecked.push(TargetRole::Web);
        }
    }
    if targets.len() > MAX_ADDRESSES {
        notes.push(format!(
            "Checked the first {MAX_ADDRESSES} of {} addresses.",
            targets.len()
        ));
        // A role whose address was cut was not fully checked: a clean
        // result says nothing about it.
        for target in targets.drain(MAX_ADDRESSES..) {
            if !unchecked.contains(&target.role) {
                unchecked.push(target.role);
            }
        }
    }
    // The domain lists key on the registrable domain.
    let registrable = crate::psl::registrable_domain(domain).unwrap_or(domain);
    targets.push(BlocklistTarget {
        value: registrable.to_string(),
        role: TargetRole::Domain,
        host: None,
    });
    (targets, notes, unchecked)
}

/// Checks `domain`, its web addresses and its mail hosts against every list
/// in [`BLOCKLISTS`], querying `nameserver` (a nameserver spec as for
/// [`DnsResolver::resolve`]; `None` = the resolver's default upstream).
///
/// # Errors
/// Only for a domain that fails normalization. A list that refuses or fails
/// is reported in [`BlocklistReport::unavailable`].
pub async fn check_blocklists(
    resolver: &DnsResolver,
    domain: &str,
    nameserver: Option<&str>,
) -> Result<BlocklistReport> {
    check_blocklists_keyed(resolver, domain, nameserver, SPAMHAUS_KEY.as_deref()).await
}

/// [`check_blocklists`] with the Spamhaus key passed in (tests pass theirs).
async fn check_blocklists_keyed(
    resolver: &DnsResolver,
    domain: &str,
    nameserver: Option<&str>,
    key: Option<&str>,
) -> Result<BlocklistReport> {
    let domain = normalize_domain(domain)?;
    // The targets and the test entries are independent: asked side by side.
    // `problems`: list index -> why its test entry says it cannot be trusted.
    let ((targets, notes, unchecked), problems): (_, Vec<Option<String>>) = tokio::join!(
        collect_targets(resolver, &domain, nameserver),
        futures::future::join_all(BLOCKLISTS.iter().map(|list| async move {
            match list.test_entry {
                Some(entry) => test_entry_problem(resolver, list, entry, key, nameserver).await,
                None => None,
            }
        })),
    );
    let problems = &problems;

    let queries: Vec<(usize, usize, String)> = targets
        .iter()
        .enumerate()
        .flat_map(|(t, target)| {
            BLOCKLISTS.iter().enumerate().filter_map(move |(l, list)| {
                let zone = query_zone(list, key);
                Some((t, l, query_name(list, &zone, target)?))
            })
        })
        .collect();
    let answers: Vec<(usize, usize, Verdict)> = stream::iter(queries)
        .map(|(t, l, name)| async move {
            let list = &BLOCKLISTS[l];
            let keyed = key.is_some() && list.dqs_zone.is_some();
            let verdict = match &problems[l] {
                Some(problem) => Verdict::Unavailable(problem.clone()),
                None => match resolver.resolve(&name, RecordType::A, nameserver).await {
                    Ok(records) => read_answer(list, &ipv4_addresses(&records), keyed),
                    Err(e) => {
                        let why = e.sanitized_message();
                        let why = key.map_or(why.clone(), |k| why.replace(k, "<key>"));
                        Verdict::Unavailable(format!("lookup failed ({why})"))
                    }
                },
            };
            (t, l, verdict)
        })
        .buffer_unordered(CONCURRENCY)
        .collect()
        .await;

    let mut report = assemble(domain, targets, answers, notes, key.is_some());
    report.unchecked = unchecked;
    Ok(report)
}

/// Builds the report from the per-query verdicts. Pure.
fn assemble(
    domain: String,
    targets: Vec<BlocklistTarget>,
    mut answers: Vec<(usize, usize, Verdict)>,
    notes: Vec<String>,
    keyed: bool,
) -> BlocklistReport {
    answers.sort_by_key(|(t, l, _)| (*t, *l));
    let mut listings = Vec::new();
    // list index -> first reason it could not answer.
    let mut unavailable: BTreeMap<usize, String> = BTreeMap::new();
    let mut asked: Vec<usize> = Vec::new();
    for (t, l, verdict) in answers {
        if !asked.contains(&l) {
            asked.push(l);
        }
        match verdict {
            Verdict::Listed(codes) => listings.push(BlocklistListing {
                target: targets[t].value.clone(),
                list: BLOCKLISTS[l].name.to_string(),
                zone: shown_zone(&BLOCKLISTS[l], keyed).to_string(),
                codes,
            }),
            Verdict::Clean => {}
            Verdict::Unavailable(reason) => {
                unavailable.entry(l).or_insert(reason);
            }
        }
    }
    let lists_checked = asked
        .iter()
        .filter(|l| !unavailable.contains_key(l))
        .count();
    BlocklistReport {
        domain,
        targets,
        listed: !listings.is_empty(),
        listings,
        lists_checked,
        unavailable: unavailable
            .into_iter()
            .map(|(l, reason)| UnavailableBlocklist {
                list: BLOCKLISTS[l].name.to_string(),
                zone: shown_zone(&BLOCKLISTS[l], keyed).to_string(),
                reason,
            })
            .collect(),
        unchecked: Vec::new(),
        notes,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns::test_support::{
        a_rdata, mock_dns_resolver_default, spawn_mock_dns_fn, MockReply,
    };
    use hickory_resolver::proto::op::ResponseCode;
    use hickory_resolver::proto::rr::rdata::MX;
    use hickory_resolver::proto::rr::{Name, RData, RecordType as WireType};

    fn list(zone: &str) -> &'static Blocklist {
        BLOCKLISTS.iter().find(|l| l.zone == zone).unwrap()
    }

    fn ips(values: &[&str]) -> Vec<Ipv4Addr> {
        values.iter().map(|v| v.parse().unwrap()).collect()
    }

    #[test]
    fn the_table_is_well_formed() {
        let mut zones: Vec<_> = BLOCKLISTS.iter().map(|l| l.zone).collect();
        zones.sort_unstable();
        zones.dedup();
        assert_eq!(zones.len(), BLOCKLISTS.len(), "duplicate zone");
        for l in BLOCKLISTS {
            assert!(
                crate::validation::normalize_host(l.zone).is_ok(),
                "{}",
                l.zone
            );
            assert!(!l.name.is_empty());
        }
        for kind in [BlocklistKind::Address, BlocklistKind::Domain] {
            assert!(BLOCKLISTS.iter().any(|l| l.kind == kind));
        }
        // The key check reads its answer as the first row's.
        assert_eq!(BLOCKLISTS[0].dqs_zone, Some("sbl-xbl.dq.spamhaus.net"));
        for l in BLOCKLISTS.iter().filter(|l| l.dqs_zone.is_some()) {
            assert!(l.zone.ends_with(".spamhaus.org"), "{}", l.zone);
        }
    }

    #[test]
    fn answers_are_read_as_listed_clean_or_unavailable() {
        let spamcop = list("bl.spamcop.net");
        assert_eq!(read_answer(spamcop, &[], false), Verdict::Clean);
        assert_eq!(
            read_answer(
                spamcop,
                &ips(&["127.0.0.4", "127.0.0.2", "127.0.0.2"]),
                false
            ),
            Verdict::Listed(vec!["127.0.0.2".into(), "127.0.0.4".into()])
        );
        // 127.0.0.1 is an ordinary code on an address list…
        assert!(matches!(
            read_answer(spamcop, &ips(&["127.0.0.1"]), false),
            Verdict::Listed(_)
        ));
        // …and "query refused" on the domain lists.
        assert!(matches!(
            read_answer(list("multi.uribl.com"), &ips(&["127.0.0.1"]), false),
            Verdict::Unavailable(_)
        ));
        // Spamhaus's error codes, on either kind of list.
        for zone in ["sbl-xbl.spamhaus.org", "dbl.spamhaus.org"] {
            assert!(matches!(
                read_answer(list(zone), &ips(&["127.255.255.254"]), false),
                Verdict::Unavailable(_)
            ));
        }
        // A list zone that resolves to a real address has been parked.
        assert!(matches!(
            read_answer(spamcop, &ips(&["203.0.113.9"]), false),
            Verdict::Unavailable(_)
        ));
    }

    #[test]
    fn query_names_reverse_addresses_and_keep_domains() {
        let target = |value: &str, role| BlocklistTarget {
            value: value.into(),
            role,
            host: None,
        };
        let address = target("192.0.2.25", TargetRole::Mx);
        let domain = target("example.com", TargetRole::Domain);
        assert_eq!(
            query_name(list("bl.spamcop.net"), "bl.spamcop.net", &address).as_deref(),
            Some("25.2.0.192.bl.spamcop.net")
        );
        assert_eq!(
            query_name(list("dbl.spamhaus.org"), "dbl.spamhaus.org", &domain).as_deref(),
            Some("example.com.dbl.spamhaus.org")
        );
        // Each kind of list is asked only about its own kind of target.
        assert_eq!(
            query_name(list("bl.spamcop.net"), "bl.spamcop.net", &domain),
            None
        );
        assert_eq!(
            query_name(list("dbl.spamhaus.org"), "dbl.spamhaus.org", &address),
            None
        );
    }

    const KEY: &str = "abcdefghijklmnopqrstuvwxyz";

    /// With a working key the Spamhaus lists are asked under their DQS zones,
    /// the others as before, and nothing in the report carries the key.
    #[tokio::test]
    async fn a_spamhaus_key_moves_spamhaus_to_dqs_and_stays_out_of_the_report() {
        let port = spawn_mock_dns_fn(|qname, qtype| match (qname, qtype) {
            ("shop.example", WireType::A) => MockReply::Answer(vec![a_rdata([93, 184, 216, 7])]),
            ("2.0.0.127.abcdefghijklmnopqrstuvwxyz.sbl-xbl.dq.spamhaus.net", WireType::A)
            | ("7.216.184.93.abcdefghijklmnopqrstuvwxyz.sbl-xbl.dq.spamhaus.net", WireType::A) => {
                MockReply::Answer(vec![a_rdata([127, 0, 0, 2])])
            }
            ("shop.example.abcdefghijklmnopqrstuvwxyz.dbl.dq.spamhaus.net", WireType::A) => {
                MockReply::Rcode(ResponseCode::ServFail)
            }
            (name, _) if name.ends_with(".spamhaus.org") => {
                panic!("a public Spamhaus zone was asked with a key set: {name}")
            }
            _ => MockReply::NxDomain,
        })
        .await;
        let report = check_blocklists_keyed(
            &mock_dns_resolver_default(port),
            "shop.example",
            None,
            Some(KEY),
        )
        .await
        .unwrap();

        assert_eq!(report.listings.len(), 1);
        assert_eq!(report.listings[0].zone, "sbl-xbl.dq.spamhaus.net");
        assert_eq!(report.unavailable.len(), 1);
        assert_eq!(report.unavailable[0].zone, "dbl.dq.spamhaus.net");
        assert!(!serde_json::to_string(&report).unwrap().contains(KEY));
    }

    /// Regression guard: a key that does not list the test entry would read
    /// every Spamhaus answer as clean; instead both lists are unavailable,
    /// and the reason names the variable, never the key.
    #[tokio::test]
    async fn a_key_that_fails_its_test_entry_makes_spamhaus_unavailable() {
        let port = spawn_mock_dns_fn(|qname, qtype| match (qname, qtype) {
            ("shop.example", WireType::A) => MockReply::Answer(vec![a_rdata([93, 184, 216, 7])]),
            _ => MockReply::NxDomain,
        })
        .await;
        let resolver = mock_dns_resolver_default(port);
        // A well-formed key the test entry rejects, one that would change
        // the name, and (OUT-5, third review) one too short to be a key.
        for key in [KEY, "not.a-key", "test"] {
            let report = check_blocklists_keyed(&resolver, "shop.example", None, Some(key))
                .await
                .unwrap();
            let zones: Vec<&str> = report.unavailable.iter().map(|u| u.zone.as_str()).collect();
            assert_eq!(
                zones,
                vec!["sbl-xbl.dq.spamhaus.net", "dbl.dq.spamhaus.net"]
            );
            for u in &report.unavailable {
                assert!(u.reason.contains(SPAMHAUS_KEY_ENV), "{}", u.reason);
            }
            assert!(!serde_json::to_string(&report).unwrap().contains(key));
            assert_eq!(report.lists_checked, BLOCKLISTS.len() - 2);
        }
    }

    /// Spamhaus's test entries on its public zones, as a resolver it
    /// answers would return them.
    fn is_public_test_entry(name: &str) -> bool {
        matches!(
            name,
            "2.0.0.127.sbl-xbl.spamhaus.org" | "dbltest.com.dbl.spamhaus.org"
        )
    }

    /// Regression: through Google's resolvers Spamhaus answers NXDOMAIN to
    /// everything, test entries included, and every target read as clean
    /// with `lists_checked` counting both Spamhaus lists.
    #[tokio::test]
    async fn spamhaus_silent_on_its_test_entry_is_unavailable_not_clean() {
        let port = spawn_mock_dns_fn(|qname, qtype| match (qname, qtype) {
            ("shop.example", WireType::A) => MockReply::Answer(vec![a_rdata([93, 184, 216, 7])]),
            _ => MockReply::NxDomain,
        })
        .await;
        let report =
            check_blocklists_keyed(&mock_dns_resolver_default(port), "shop.example", None, None)
                .await
                .unwrap();
        let zones: Vec<&str> = report.unavailable.iter().map(|u| u.zone.as_str()).collect();
        assert_eq!(zones, vec!["sbl-xbl.spamhaus.org", "dbl.spamhaus.org"]);
        for u in &report.unavailable {
            assert!(u.reason.contains("test entry"), "{}", u.reason);
            assert!(u.reason.contains(SPAMHAUS_KEY_ENV), "{}", u.reason);
        }
        assert_eq!(report.lists_checked, BLOCKLISTS.len() - 2);
    }

    /// Spamhaus answers a key it does not accept with SERVFAIL; the reason
    /// names the variable and never the key.
    #[tokio::test]
    async fn a_refused_key_servfail_names_the_variable() {
        let port = spawn_mock_dns_fn(|qname, qtype| match (qname, qtype) {
            ("shop.example", WireType::A) => MockReply::Answer(vec![a_rdata([93, 184, 216, 7])]),
            (name, _) if name.contains(".dq.spamhaus.net") => {
                MockReply::Rcode(ResponseCode::ServFail)
            }
            _ => MockReply::NxDomain,
        })
        .await;
        let report = check_blocklists_keyed(
            &mock_dns_resolver_default(port),
            "shop.example",
            None,
            Some(KEY),
        )
        .await
        .unwrap();
        assert_eq!(report.unavailable.len(), 2);
        for u in &report.unavailable {
            assert!(u.reason.contains("did not accept the key"), "{}", u.reason);
            assert!(u.reason.contains(SPAMHAUS_KEY_ENV), "{}", u.reason);
        }
        assert!(!serde_json::to_string(&report).unwrap().contains(KEY));
    }

    #[test]
    fn log_writes_lose_the_key() {
        let mut out = Vec::new();
        let line = format!("querying: 2.0.0.127.{KEY}.sbl-xbl.dq.spamhaus.net A\n");
        let n = write_redacted(&mut out, line.as_bytes(), Some(KEY)).unwrap();
        assert_eq!(n, line.len());
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "querying: 2.0.0.127.<key>.sbl-xbl.dq.spamhaus.net A\n"
        );
        let mut out = Vec::new();
        write_redacted(&mut out, b"no key here", Some(KEY)).unwrap();
        assert_eq!(out, b"no key here");
        // A capitalised key is stored as the lowercase spelling hickory logs.
        let key = clean_key(Some(" ABCdefghijklmnopqrstuvwXYZ \n".into()));
        assert_eq!(key.as_deref(), Some(KEY));
        assert_eq!(clean_key(Some("  ".into())), None);
    }

    /// Regression (INT-12, third review): a buffer that was not UTF-8 was
    /// written as it was, key and all.
    #[test]
    fn log_writes_lose_the_key_in_bytes_that_are_not_utf8() {
        let mut out = Vec::new();
        let line = [
            b"\xff querying 2.0.0.127.".as_slice(),
            KEY.as_bytes(),
            b".x ",
            KEY.as_bytes(),
        ]
        .concat();
        let n = write_redacted(&mut out, &line, Some(KEY)).unwrap();
        assert_eq!(n, line.len());
        assert_eq!(out, b"\xff querying 2.0.0.127.<key>.x <key>");
    }

    #[test]
    fn redact_cuts_the_key_and_borrows_otherwise() {
        let line = format!("a {TEST_LOG_KEY}.dq b {TEST_LOG_KEY}");
        assert_eq!(redact(&line), "a <key>.dq b <key>");
        assert!(matches!(
            redact("no key"),
            std::borrow::Cow::Borrowed("no key")
        ));
    }

    /// Regression (OUT-5, third review): any non-blank value was taken for a
    /// key and cut from every log line, so `test` rewrote each `test`. Only
    /// a value that can be a DQS key is ever used, so only that one is cut.
    #[test]
    fn only_a_usable_key_counts_as_one() {
        for junk in ["1", "x", "test", "has space", "dots.in.it", &"a".repeat(64)] {
            assert!(!is_dqs_key(junk), "{junk}");
        }
        assert!(is_dqs_key(KEY));
        assert!(is_dqs_key("0123456789abcdef"));
    }

    fn mx(preference: u16, exchange: &str) -> RData {
        RData::MX(MX::new(preference, Name::from_ascii(exchange).unwrap()))
    }

    /// End to end against a scripted resolver (public addresses: the
    /// documentation ranges are reserved, and so never sent to a list): the web and MX addresses are
    /// found, a listing is reported with its codes, a refusing list and a
    /// failing one are unavailable, and the rest count as checked.
    #[tokio::test]
    async fn listings_refusals_and_failures_are_told_apart() {
        let port = spawn_mock_dns_fn(|qname, qtype| match (qname, qtype) {
            ("shop.example", WireType::A) => MockReply::Answer(vec![a_rdata([93, 184, 216, 7])]),
            ("shop.example", WireType::MX) => MockReply::Answer(vec![mx(10, "mail.shop.example.")]),
            ("mail.shop.example", WireType::A) => {
                MockReply::Answer(vec![a_rdata([93, 184, 216, 25])])
            }
            (name, WireType::A) if is_public_test_entry(name) => {
                MockReply::Answer(vec![a_rdata([127, 0, 0, 2])])
            }
            ("25.216.184.93.bl.spamcop.net", WireType::A) => {
                MockReply::Answer(vec![a_rdata([127, 0, 0, 2])])
            }
            ("shop.example.dbl.spamhaus.org", WireType::A) => {
                MockReply::Answer(vec![a_rdata([127, 255, 255, 254])])
            }
            (name, WireType::A) if name.ends_with(".psbl.surriel.com") => {
                MockReply::Rcode(ResponseCode::ServFail)
            }
            _ => MockReply::NxDomain,
        })
        .await;
        let report = check_blocklists(&mock_dns_resolver_default(port), "www.shop.example", None)
            .await
            .unwrap();

        assert_eq!(report.domain, "shop.example");
        let targets: Vec<(&str, TargetRole)> = report
            .targets
            .iter()
            .map(|t| (t.value.as_str(), t.role))
            .collect();
        assert_eq!(
            targets,
            vec![
                ("93.184.216.25", TargetRole::Mx),
                ("93.184.216.7", TargetRole::Web),
                ("shop.example", TargetRole::Domain),
            ]
        );
        assert_eq!(report.targets[0].host.as_deref(), Some("mail.shop.example"));
        assert!(report.listed);
        assert_eq!(
            report.listings,
            vec![BlocklistListing {
                target: "93.184.216.25".into(),
                list: "SpamCop".into(),
                zone: "bl.spamcop.net".into(),
                codes: vec!["127.0.0.2".into()],
            }]
        );
        let unavailable: Vec<&str> = report.unavailable.iter().map(|u| u.zone.as_str()).collect();
        assert_eq!(unavailable, vec!["psbl.surriel.com", "dbl.spamhaus.org"]);
        assert!(report.unavailable[0].reason.contains("lookup failed"));
        assert!(report.unavailable[1].reason.contains("refused"));
        assert_eq!(report.lists_checked, BLOCKLISTS.len() - 2);
        assert!(report.unchecked.is_empty());
    }

    /// Regression: a mail host sharing the web address was recorded as Web
    /// (graded Low), and eight web addresses cut every MX address with the
    /// check still counted complete.
    #[tokio::test]
    async fn mail_addresses_come_first_and_a_capped_role_is_unchecked() {
        let port = spawn_mock_dns_fn(|qname, qtype| match (qname, qtype) {
            ("shop.example", WireType::A) => {
                MockReply::Answer((1..=17).map(|d| a_rdata([93, 184, 216, d])).collect())
            }
            ("shop.example", WireType::MX) => MockReply::Answer(vec![mx(10, "mail.shop.example.")]),
            ("mail.shop.example", WireType::A) => {
                MockReply::Answer(vec![a_rdata([93, 184, 216, 1])])
            }
            _ => MockReply::NxDomain,
        })
        .await;
        let report = check_blocklists(&mock_dns_resolver_default(port), "shop.example", None)
            .await
            .unwrap();
        let roles: Vec<(&str, TargetRole)> = report
            .targets
            .iter()
            .map(|t| (t.value.as_str(), t.role))
            .collect();
        // The shared address is the mail host's; the seventeenth web address
        // falls past the cap.
        assert_eq!(roles[0], ("93.184.216.1", TargetRole::Mx));
        assert_eq!(roles.len(), MAX_ADDRESSES + 1);
        assert!(roles[1..MAX_ADDRESSES]
            .iter()
            .all(|(_, r)| *r == TargetRole::Web));
        assert_eq!(report.unchecked, vec![TargetRole::Web]);
    }

    /// Regression: the cap was eight, so five mail hosts behind a four-address
    /// CDN never got a complete answer.
    #[tokio::test]
    async fn five_mail_hosts_and_four_web_addresses_are_all_checked() {
        let port = spawn_mock_dns_fn(|qname, qtype| match (qname, qtype) {
            ("shop.example", WireType::A) => {
                MockReply::Answer((1..=4).map(|d| a_rdata([93, 184, 216, d])).collect())
            }
            ("shop.example", WireType::MX) => MockReply::Answer(
                (1..=5)
                    .map(|n| mx(n, &format!("mx{n}.shop.example.")))
                    .collect(),
            ),
            (host, WireType::A) if host.starts_with("mx") => {
                MockReply::Answer(vec![a_rdata([93, 184, 217, host.as_bytes()[2]])])
            }
            _ => MockReply::NxDomain,
        })
        .await;
        let report = check_blocklists(&mock_dns_resolver_default(port), "shop.example", None)
            .await
            .unwrap();
        assert_eq!(report.targets.len(), 10);
        assert!(report.unchecked.is_empty());
    }

    /// Regression (INT-11, third review): through a resolver Spamhaus
    /// answers with its refusal code, the reason gave no hint of the key.
    #[tokio::test]
    async fn a_spamhaus_refusal_names_the_key_variable() {
        let port = spawn_mock_dns_fn(|qname, qtype| match (qname, qtype) {
            ("shop.example", WireType::A) => MockReply::Answer(vec![a_rdata([93, 184, 216, 7])]),
            ("2.0.0.127.sbl-xbl.spamhaus.org", WireType::A) => {
                MockReply::Answer(vec![a_rdata([127, 255, 255, 254])])
            }
            _ => MockReply::NxDomain,
        })
        .await;
        let report =
            check_blocklists_keyed(&mock_dns_resolver_default(port), "shop.example", None, None)
                .await
                .unwrap();
        let sbl = report
            .unavailable
            .iter()
            .find(|u| u.zone == "sbl-xbl.spamhaus.org")
            .unwrap_or_else(|| panic!("{:?}", report.unavailable));
        assert!(
            sbl.reason.starts_with("refused the query"),
            "{}",
            sbl.reason
        );
        assert!(sbl.reason.contains(SPAMHAUS_KEY_ENV), "{}", sbl.reason);
    }

    /// Regression (INT-4, third review): MX hosts past the fifth were
    /// dropped without a note, so a listed sixth host read as clean.
    #[tokio::test]
    async fn every_mail_host_is_checked_and_a_cut_one_is_reported() {
        let spawn = |hosts: u16| {
            spawn_mock_dns_fn(move |qname, qtype| match (qname, qtype) {
                ("shop.example", WireType::MX) => MockReply::Answer(
                    (1..=hosts)
                        .map(|n| mx(n, &format!("mx{n}.shop.example.")))
                        .collect(),
                ),
                (host, WireType::A) if host.starts_with("mx") => {
                    let n: u8 = host[2..host.find('.').unwrap()].parse().unwrap();
                    MockReply::Answer(vec![a_rdata([93, 184, 217, n])])
                }
                _ => MockReply::NxDomain,
            })
        };
        let six = spawn(6).await;
        let report = check_blocklists(&mock_dns_resolver_default(six), "shop.example", None)
            .await
            .unwrap();
        assert_eq!(report.targets.len(), 7, "six mail hosts and the domain");
        assert!(report.unchecked.is_empty(), "{:?}", report.unchecked);

        let many = spawn(MAX_MX_HOSTS as u16 + 1).await;
        let report = check_blocklists(&mock_dns_resolver_default(many), "shop.example", None)
            .await
            .unwrap();
        assert_eq!(report.unchecked, vec![TargetRole::Mx]);
        let note = format!(
            "Checked the first {MAX_MX_HOSTS} of {} mail hosts.",
            MAX_MX_HOSTS + 1
        );
        assert!(report.notes.contains(&note), "{:?}", report.notes);
    }

    /// A failed A or MX lookup leaves those targets unasked: the report
    /// says so, even when the domain lists answer clean.
    #[tokio::test]
    async fn failed_address_lookups_are_reported_as_unchecked() {
        let port = spawn_mock_dns_fn(|qname, qtype| match (qname, qtype) {
            ("shop.example", WireType::A | WireType::MX) => {
                MockReply::Rcode(ResponseCode::ServFail)
            }
            _ => MockReply::NxDomain,
        })
        .await;
        let report = check_blocklists(&mock_dns_resolver_default(port), "shop.example", None)
            .await
            .unwrap();
        assert_eq!(report.targets.len(), 1, "only the domain itself");
        assert!(report.lists_checked > 0);
        assert!(!report.listed);
        assert_eq!(report.unchecked, vec![TargetRole::Mx, TargetRole::Web]);
    }

    /// A reserved address is never sent to a list, and a domain with no
    /// addresses still has its name checked.
    #[tokio::test]
    async fn reserved_addresses_are_not_sent_to_the_lists() {
        let port = spawn_mock_dns_fn(|qname, qtype| match (qname, qtype) {
            ("intranet.example", WireType::A) => MockReply::Answer(vec![a_rdata([10, 0, 0, 5])]),
            (name, WireType::A) if is_public_test_entry(name) => {
                MockReply::Answer(vec![a_rdata([127, 0, 0, 2])])
            }
            (name, _) if name.contains(".0.0.10.") => {
                panic!("a private address was sent to a blocklist: {name}")
            }
            _ => MockReply::NxDomain,
        })
        .await;
        let report = check_blocklists(&mock_dns_resolver_default(port), "intranet.example", None)
            .await
            .unwrap();
        assert_eq!(report.targets.len(), 1);
        assert_eq!(report.targets[0].role, TargetRole::Domain);
        assert!(!report.listed);
        assert!(report.unavailable.is_empty());
    }
}
