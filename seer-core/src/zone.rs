//! A zone file held against what the nameservers serve.
//!
//! [`parse_zone`] reads an RFC 1035 master file (hickory's parser) into
//! [`ZoneRecord`]s, [`lint`] reports structural mistakes that need no
//! network, and [`ZoneChecker::check`] asks a nameserver for every RRset
//! in the file and lists the ones whose live answer is missing or
//! different. It is the pre-flight check for moving a zone between DNS
//! providers: load the export, point `--ns` at the new provider, and the
//! report is what would change at cutover.
//!
//! A name the file delegates to another zone is not the asked server's to
//! answer: it refers the query on. Its `NS` set is then held against the
//! referral, and what lies below the cut (glue) is left out and counted in
//! a note, since a referral does not say whether it is right.
//!
//! What it does not see: records the server has that the file lacks (that
//! needs a zone transfer). TTLs are not compared — a recursive resolver
//! counts them down — and `SOA` is left out, since the serial and primary
//! differ between providers by design. `$INCLUDE` is refused: only the
//! text given is read.
//!
//! Bounded: `MAX_ZONE_BYTES` of text, `MAX_RRSETS` RRsets queried, a
//! few at a time under one overall deadline. Each RRset is asked once,
//! through a resolver whose cache starts empty for each check
//! (`DnsResolver::emptied`), so a server changed a moment ago is seen as it
//! is now, and one DoT or DoH connection serves the whole check.

use std::collections::{BTreeMap, HashSet};
use std::time::Duration;

use futures::stream::{self, StreamExt};
use hickory_resolver::proto::rr::Name;
use hickory_resolver::proto::serialize::txt::Parser;
use serde::{Deserialize, Serialize};
use tokio::time::Instant;

use crate::config::SeerConfig;
use crate::dns::{
    to_dns_record, DnsQueryResult, DnsRecord, DnsResolver, DnsStatus, RecordData, RecordType,
};
use crate::error::{Result, SeerError};

/// Zone text read at most.
pub const MAX_ZONE_BYTES: usize = 5 * 1024 * 1024;

/// RRsets queried at most.
pub const MAX_RRSETS: usize = 2000;

/// Queries in flight.
const CONCURRENCY: usize = 10;

/// The whole comparison's deadline.
const OVERALL_DEADLINE: Duration = Duration::from_secs(180);

/// One record of a zone file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ZoneRecord {
    /// The owner name, absolute, without the trailing dot.
    pub name: String,
    pub record_type: RecordType,
    pub ttl: u32,
    /// The record data in presentation form.
    pub value: String,
}

/// A parsed zone file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Zone {
    /// The zone's origin, without the trailing dot.
    pub origin: String,
    pub records: Vec<ZoneRecord>,
    /// Records of types Seer does not model (left out of `records`).
    pub unmodelled: usize,
}

/// How a live RRset differs from the file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ZoneDiffKind {
    /// The server has no such RRset.
    Missing,
    /// The server answers with other data.
    Differs,
    /// The query failed, or the deadline passed before it was asked.
    Failed,
}

impl ZoneDiffKind {
    /// The label reports use.
    pub fn as_str(self) -> &'static str {
        match self {
            ZoneDiffKind::Missing => "missing",
            ZoneDiffKind::Differs => "differs",
            ZoneDiffKind::Failed => "failed",
        }
    }
}

/// One RRset whose live answer is not the file's.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ZoneDifference {
    pub name: String,
    pub record_type: RecordType,
    pub kind: ZoneDiffKind,
    /// The file's values, sorted.
    pub expected: Vec<String>,
    /// The server's values, sorted.
    pub live: Vec<String>,
    /// Why the query failed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// A zone file compared with a nameserver.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ZoneCheckReport {
    pub origin: String,
    /// The nameserver asked; `None` for the default resolver.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nameserver: Option<String>,
    /// RRsets in the file (SOA aside).
    pub rrsets: usize,
    /// RRsets whose live answer equals the file's. With `differences` this
    /// falls short of `rrsets` when some were not compared (see `notes`).
    pub matching: usize,
    pub differences: Vec<ZoneDifference>,
    /// Structural problems in the file itself.
    pub lint: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
}

impl ZoneCheckReport {
    /// True when every RRset asked about matched.
    pub fn matches(&self) -> bool {
        self.differences.is_empty()
    }
}

/// Parses zone-file text. `origin` is the zone name when the file has no
/// `$ORIGIN` of its own.
///
/// # Errors
/// For text over [`MAX_ZONE_BYTES`], an invalid origin, or a file the
/// parser rejects (the message carries its line).
pub fn parse_zone(text: &str, origin: Option<&str>) -> Result<Zone> {
    if text.len() > MAX_ZONE_BYTES {
        return Err(SeerError::InvalidInput(format!(
            "the zone file is larger than {} MiB",
            MAX_ZONE_BYTES / (1024 * 1024)
        )));
    }
    let origin = origin
        .map(|o| {
            Name::from_utf8(o.trim())
                .map_err(|e| SeerError::InvalidInput(format!("invalid origin {o:?}: {e}")))
        })
        .transpose()?;
    // No path: a relative `$INCLUDE` is then an error, never a file read.
    let (origin, sets) = Parser::new(text, None, origin)
        .parse()
        .map_err(|e| SeerError::InvalidInput(format!("the zone file could not be parsed: {e}")))?;
    let mut records = Vec::new();
    let mut unmodelled = 0;
    for set in sets.values() {
        for record in set.records_without_rrsigs() {
            match to_dns_record(record) {
                Some(r) => records.push(ZoneRecord {
                    name: r.name.to_ascii_lowercase(),
                    record_type: r.record_type,
                    ttl: r.ttl,
                    value: r.data.to_string(),
                }),
                None => unmodelled += 1,
            }
        }
    }
    let origin = origin.to_ascii();
    Ok(Zone {
        origin: origin.trim_end_matches('.').to_ascii_lowercase(),
        records,
        unmodelled,
    })
}

/// A value as compared: host names fold case and lose the trailing dot;
/// text (TXT, CAA and the like) is compared as written.
fn canonical(record_type: RecordType, value: &str) -> String {
    match record_type {
        RecordType::A
        | RecordType::AAAA
        | RecordType::CNAME
        | RecordType::MX
        | RecordType::NS
        | RecordType::PTR
        | RecordType::SRV => value
            .split_whitespace()
            .map(|token| match token.trim_end_matches('.') {
                "" => ".".to_string(),
                name => ascii_name(name),
            })
            .collect::<Vec<_>>()
            .join(" "),
        _ => value.to_string(),
    }
}

/// `name` in lowercase and in its ASCII (`xn--`) form: a live answer's
/// target may be shown in Unicode where the file spells it in ASCII. A name
/// that has no ASCII form is left as it is.
fn ascii_name(name: &str) -> String {
    if name.is_ascii() {
        return name.to_ascii_lowercase();
    }
    crate::validation::domain_to_ascii(name).unwrap_or_else(|_| name.to_lowercase())
}

/// The host a record points at, for the types that name one.
fn target_of(record: &ZoneRecord) -> Option<String> {
    let token = match record.record_type {
        RecordType::NS | RecordType::CNAME => record.value.split_whitespace().next(),
        RecordType::MX => record.value.split_whitespace().nth(1),
        RecordType::SRV => record.value.split_whitespace().nth(3),
        _ => None,
    }?;
    Some(token.trim_end_matches('.').to_ascii_lowercase())
}

/// True when `name` is `zone` or under it.
fn in_zone(name: &str, zone: &str) -> bool {
    name == zone
        || name
            .strip_suffix(zone)
            .is_some_and(|rest| rest.ends_with('.'))
}

/// Structural problems in a zone that need no network to see. Pure.
pub fn lint(zone: &Zone) -> Vec<String> {
    let mut out = Vec::new();
    let count = |name: &str, t: RecordType| {
        zone.records
            .iter()
            .filter(|r| r.name == name && r.record_type == t)
            .count()
    };
    if count(&zone.origin, RecordType::SOA) == 0 {
        out.push(format!("{} has no SOA record.", zone.origin));
    }
    let apex_ns = count(&zone.origin, RecordType::NS);
    if apex_ns < 2 {
        out.push(format!(
            "{} has {apex_ns} NS record(s); a zone needs at least two (RFC 1034 §4.1).",
            zone.origin
        ));
    }

    let mut types_at: BTreeMap<&str, Vec<RecordType>> = BTreeMap::new();
    for r in &zone.records {
        let types = types_at.entry(r.name.as_str()).or_default();
        if !types.contains(&r.record_type) {
            types.push(r.record_type);
        }
    }
    for (name, types) in &types_at {
        if !types.contains(&RecordType::CNAME) {
            continue;
        }
        if *name == zone.origin {
            out.push(format!(
                "{name} is the zone apex and has a CNAME; the apex must carry SOA and NS \
                 (RFC 1034 §3.6.2)."
            ));
        } else if types.len() > 1 {
            out.push(format!(
                "{name} has a CNAME beside other records; a CNAME must stand alone \
                 (RFC 1034 §3.6.2)."
            ));
        }
    }

    for r in &zone.records {
        if !matches!(
            r.record_type,
            RecordType::NS | RecordType::MX | RecordType::SRV
        ) {
            continue;
        }
        let Some(target) = target_of(r) else { continue };
        let label = format!("{} {} {}", r.name, r.record_type, target);
        if target.parse::<std::net::IpAddr>().is_ok() {
            out.push(format!(
                "{label}: the target is an address, not a host name."
            ));
        } else if types_at
            .get(target.as_str())
            .is_some_and(|t| t.contains(&RecordType::CNAME))
        {
            out.push(format!(
                "{label}: the target is a CNAME; NS, MX and SRV must name a host with \
                 addresses (RFC 2181 §10.3)."
            ));
        } else if in_zone(&target, &zone.origin)
            && !target.starts_with("*.")
            && target != "."
            && !types_at.get(target.as_str()).is_some_and(|t| {
                t.contains(&RecordType::A) || t.contains(&RecordType::AAAA)
            })
            // A name under a delegated child zone gets its address there.
            && !zone.records.iter().any(|ns| {
                ns.record_type == RecordType::NS
                    && ns.name != zone.origin
                    && in_zone(&target, &ns.name)
                    && ns.name != target
            })
        {
            out.push(format!(
                "{label}: the target is in this zone but has no A or AAAA record."
            ));
        }
    }
    out
}

/// The file's RRsets in owner-then-type order, values canonical and
/// sorted; SOA left out.
fn rrsets(zone: &Zone) -> Vec<((String, RecordType), Vec<String>)> {
    // Keyed by the type's name: `RecordType` has no ordering of its own.
    let mut sets: BTreeMap<(String, String), (RecordType, Vec<String>)> = BTreeMap::new();
    for r in &zone.records {
        if r.record_type == RecordType::SOA {
            continue;
        }
        sets.entry((r.name.clone(), r.record_type.to_string()))
            .or_insert_with(|| (r.record_type, Vec::new()))
            .1
            .push(canonical(r.record_type, &r.value));
    }
    sets.into_iter()
        .map(|((name, _), (record_type, mut values))| {
            values.sort();
            values.dedup();
            ((name, record_type), values)
        })
        .collect()
}

/// The values of `record_type` in a live answer, canonical and sorted.
fn live_values(record_type: RecordType, records: &[DnsRecord]) -> Vec<String> {
    let mut values: Vec<String> = records
        .iter()
        .filter(|r| r.record_type == record_type)
        // Seer reports a TXT record's joined text; the file's is the same
        // presentation form, so both go through `Display`.
        .map(|r: &DnsRecord| canonical(record_type, &display(&r.data)))
        .collect();
    values.sort();
    values.dedup();
    values
}

fn display(data: &RecordData) -> String {
    data.to_string()
}

/// What became of one RRset of the file.
enum Outcome {
    Same,
    Different(ZoneDifference),
    /// Below a delegation the nameserver refers on.
    NotCompared,
}

/// One RRset's difference, if any. Pure.
fn compare(
    name: String,
    record_type: RecordType,
    expected: Vec<String>,
    live: std::result::Result<Vec<DnsRecord>, String>,
) -> Option<ZoneDifference> {
    let (kind, live, detail) = match live {
        Err(reason) => (ZoneDiffKind::Failed, Vec::new(), Some(reason)),
        Ok(records) => {
            let live = live_values(record_type, &records);
            if live == expected {
                return None;
            }
            let kind = if live.is_empty() {
                ZoneDiffKind::Missing
            } else {
                ZoneDiffKind::Differs
            };
            (kind, live, None)
        }
    };
    Some(ZoneDifference {
        name,
        record_type,
        kind,
        expected,
        live,
        detail,
    })
}

/// The records an answer gives for one RRset at or below a delegation:
/// `None` when it is a referral that says nothing about them. Pure.
fn records_at_cut(
    name: &str,
    record_type: RecordType,
    answer: DnsQueryResult,
) -> std::result::Result<Option<Vec<DnsRecord>>, String> {
    if let Some(zone) = answer.referral_zone() {
        let names_this_cut = record_type == RecordType::NS
            && ascii_name(zone.trim_end_matches('.')) == ascii_name(name);
        return Ok(names_this_cut.then_some(answer.authority));
    }
    match answer.status {
        DnsStatus::NoError | DnsStatus::NxDomain => Ok(Some(answer.answers)),
        status => Err(format!("the nameserver answered {status}")),
    }
}

/// Compares zone files with what a nameserver serves.
#[derive(Debug, Clone)]
pub struct ZoneChecker {
    dns: DnsResolver,
    deadline: Duration,
}

impl Default for ZoneChecker {
    fn default() -> Self {
        Self::new()
    }
}

impl ZoneChecker {
    /// A checker with default settings.
    pub fn new() -> Self {
        Self::from_config(&SeerConfig::default())
    }

    /// A checker using the configured resolver and DNS timeout.
    pub fn from_config(config: &SeerConfig) -> Self {
        Self::with_resolver(DnsResolver::from_config(config))
    }

    /// A checker asking through `dns`.
    pub fn with_resolver(dns: DnsResolver) -> Self {
        Self {
            dns,
            deadline: OVERALL_DEADLINE,
        }
    }

    /// The live records of one RRset; `None` when the nameserver only
    /// refers to the delegated zone they are in. `below_cut` says the file
    /// delegates the name: hickory's resolver folds a referral into "no
    /// records", so those are asked through the raw query path.
    async fn live(
        dns: &DnsResolver,
        name: &str,
        record_type: RecordType,
        nameserver: Option<&str>,
        below_cut: bool,
    ) -> std::result::Result<Option<Vec<DnsRecord>>, String> {
        if below_cut {
            let answer = dns
                .query_unprobed(name, record_type, nameserver)
                .await
                .map_err(|e| e.sanitized_message())?;
            records_at_cut(name, record_type, answer)
        } else {
            dns.resolve(name, record_type, nameserver)
                .await
                .map(Some)
                .map_err(|e| e.sanitized_message())
        }
    }

    /// Parses `text`, lints it and compares every RRset with the answer
    /// from `nameserver` (the default resolver when `None`).
    ///
    /// # Errors
    /// For a zone file that cannot be parsed (see [`parse_zone`]).
    pub async fn check(
        &self,
        text: &str,
        origin: Option<&str>,
        nameserver: Option<&str>,
    ) -> Result<ZoneCheckReport> {
        let zone = parse_zone(text, origin)?;
        let mut notes = Vec::new();
        if zone.unmodelled > 0 {
            notes.push(format!(
                "{} record(s) of types Seer does not model were not compared.",
                zone.unmodelled
            ));
        }
        let mut sets = rrsets(&zone);
        let total = sets.len();
        if total > MAX_RRSETS {
            notes.push(format!(
                "Comparing the first {MAX_RRSETS} of {total} RRsets."
            ));
            sets.truncate(MAX_RRSETS);
        }
        let asked = sets.len();
        let cuts: HashSet<&str> = zone
            .records
            .iter()
            .filter(|r| r.record_type == RecordType::NS && r.name != zone.origin)
            .map(|r| r.name.as_str())
            .collect();
        // A recursive resolver follows the delegation itself; only a server
        // the user named may refer the query on.
        let below_cut = |name: &str| {
            nameserver.is_some()
                && std::iter::successors(Some(name), |n| n.split_once('.').map(|(_, up)| up))
                    .any(|ancestor| cuts.contains(ancestor))
        };
        let deadline = Instant::now() + self.deadline;
        let dns = &self.dns.emptied();
        // Unordered, then put back in the file's order: `buffered` would
        // start nothing new while a slow query holds the head of its queue,
        // and those stalls spend the overall deadline.
        let mut outcomes: Vec<(usize, Outcome)> = stream::iter(sets.into_iter().enumerate())
            .map(|(i, ((name, record_type), expected))| {
                let below_cut = below_cut(&name);
                async move {
                    let lookup = Self::live(dns, &name, record_type, nameserver, below_cut);
                    let live = match tokio::time::timeout_at(deadline, lookup).await {
                        Ok(Ok(None)) => return (i, Outcome::NotCompared),
                        Ok(Ok(Some(records))) => Ok(records),
                        Ok(Err(reason)) => Err(reason),
                        Err(_) => Err("not asked before the deadline".to_string()),
                    };
                    let outcome = match compare(name, record_type, expected, live) {
                        Some(difference) => Outcome::Different(difference),
                        None => Outcome::Same,
                    };
                    (i, outcome)
                }
            })
            .buffer_unordered(CONCURRENCY)
            .collect()
            .await;
        outcomes.sort_unstable_by_key(|(i, _)| *i);
        let mut differences = Vec::new();
        let mut not_compared = 0;
        for (_, outcome) in outcomes {
            match outcome {
                Outcome::Same => {}
                Outcome::Different(difference) => differences.push(difference),
                Outcome::NotCompared => not_compared += 1,
            }
        }
        if not_compared > 0 {
            notes.push(format!(
                "{not_compared} RRset(s) below a delegation (glue) were not compared: the \
                 nameserver refers those names to the delegated zone."
            ));
        }
        Ok(ZoneCheckReport {
            lint: lint(&zone),
            origin: zone.origin,
            nameserver: nameserver.map(str::to_string),
            rrsets: total,
            matching: asked - differences.len() - not_compared,
            differences,
            notes,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns::test_support::{mock_dns_resolver, spawn_mock_dns_fn, MockReply};

    const ZONE: &str = "\
$ORIGIN example.test.
$TTL 3600
@   IN SOA ns1.example.test. hostmaster.example.test. ( 1 7200 3600 1209600 3600 )
@   IN NS  ns1.example.test.
@   IN NS  ns2.example.test.
@   IN MX  10 Mail.Example.Test.
@   IN A   192.0.2.10
@   IN TXT \"v=spf1 -all\"
ns1 IN A   192.0.2.1
ns2 IN A   192.0.2.2
mail IN A  192.0.2.25
www IN CNAME example.test.
";

    #[test]
    fn a_zone_file_parses_into_absolute_lowercase_names() {
        let zone = parse_zone(ZONE, None).unwrap();
        assert_eq!(zone.origin, "example.test");
        assert_eq!(zone.unmodelled, 0);
        let www = zone
            .records
            .iter()
            .find(|r| r.name == "www.example.test")
            .unwrap();
        assert_eq!(www.record_type, RecordType::CNAME);
        assert_eq!(www.ttl, 3600);
        assert!(lint(&zone).is_empty(), "{:?}", lint(&zone));
    }

    #[test]
    fn the_origin_argument_stands_in_for_a_missing_origin_line() {
        let text = "@ 300 IN A 192.0.2.1\nwww 300 IN A 192.0.2.2\n";
        let zone = parse_zone(text, Some("example.test")).unwrap();
        assert_eq!(zone.origin, "example.test");
        assert!(zone.records.iter().any(|r| r.name == "www.example.test"));
    }

    #[test]
    fn bad_input_is_an_error_and_include_reads_no_file() {
        assert!(parse_zone("@ IN A not-an-address\n", Some("example.test")).is_err());
        assert!(parse_zone("x", Some("bad origin..")).is_err());
        assert!(parse_zone("$INCLUDE /etc/passwd\n", Some("example.test")).is_err());
        assert!(parse_zone("$INCLUDE other.zone\n", Some("example.test")).is_err());
    }

    #[test]
    fn lint_reports_each_structural_mistake() {
        let text = "\
$ORIGIN bad.test.
$TTL 300
@    IN NS ns1.bad.test.
@    IN MX 10 alias.bad.test.
@    IN MX 20 192.0.2.5.
alias IN CNAME elsewhere.example.
both IN CNAME elsewhere.example.
both IN A 192.0.2.9
sub  IN NS ns.sub.bad.test.
";
        let found = lint(&parse_zone(text, None).unwrap());
        let has = |needle: &str| found.iter().any(|l| l.contains(needle));
        assert!(has("no SOA"), "{found:?}");
        assert!(has("1 NS record"), "{found:?}");
        assert!(
            has("both.bad.test has a CNAME beside other records"),
            "{found:?}"
        );
        assert!(has("the target is a CNAME"), "{found:?}");
        assert!(has("the target is an address"), "{found:?}");
        // ns1 is in the zone with no address; ns.sub is under a delegation.
        assert!(has("ns1.bad.test: the target is in this zone"), "{found:?}");
        assert!(
            !has("ns.sub.bad.test: the target is in this zone"),
            "{found:?}"
        );
    }

    #[test]
    fn names_fold_case_and_text_does_not() {
        assert_eq!(
            canonical(RecordType::MX, "10 Mail.Example.Test."),
            "10 mail.example.test"
        );
        assert_eq!(canonical(RecordType::MX, "0 ."), "0 .");
        assert_eq!(
            canonical(RecordType::TXT, "\"Case Matters\""),
            "\"Case Matters\""
        );
    }

    /// Regression: a server answers for a delegated name with a referral,
    /// so every delegation in the file was reported missing.
    #[tokio::test]
    async fn a_delegation_is_held_against_the_referral() {
        let text = "\
$ORIGIN example.test.
$TTL 300
@      IN NS ns1.example.test.
sub    IN NS ns.sub.example.test.
sub    IN NS ns.other.test.
ns.sub IN A  192.0.2.53
moved  IN NS ns.old.test.
";
        let port = spawn_mock_dns_fn(|qname, _| {
            let to = |zone: &str, hosts: &[&str]| MockReply::Delegation {
                zone: zone.to_string(),
                servers: hosts.iter().map(|h| (h.to_string(), vec![])).collect(),
            };
            match qname {
                "sub.example.test" | "ns.sub.example.test" => to(
                    "sub.example.test",
                    &["NS.other.test", "ns.sub.example.test"],
                ),
                "moved.example.test" => to("moved.example.test", &["ns.new.test"]),
                _ => MockReply::NoData,
            }
        })
        .await;
        let checker = ZoneChecker::with_resolver(mock_dns_resolver(port));
        let report = checker.check(text, None, Some("127.0.0.1")).await.unwrap();
        let of = |name: &str| report.differences.iter().find(|d| d.name == name);
        assert_eq!(of("sub.example.test"), None);
        assert_eq!(of("ns.sub.example.test"), None, "glue is not an answer");
        let moved = of("moved.example.test").expect("another server");
        assert_eq!(moved.kind, ZoneDiffKind::Differs);
        assert_eq!(moved.live, vec!["ns.new.test"]);
        // The apex NS is missing, `sub` matches, `moved` differs; the glue
        // is in neither count.
        assert_eq!(report.rrsets, 4);
        assert_eq!(report.matching, 1);
        assert!(
            report.notes.iter().any(|n| n.contains("1 RRset")),
            "{:?}",
            report.notes
        );
    }

    /// Regression: the file's `xn--` target and the Unicode form the live
    /// answer is shown in were compared as different names.
    #[test]
    fn internationalized_targets_compare_by_their_ascii_form() {
        assert_eq!(
            canonical(RecordType::MX, "10 mail.münchen.de."),
            canonical(RecordType::MX, "10 mail.xn--mnchen-3ya.de.")
        );
    }

    #[tokio::test]
    async fn live_answers_are_held_against_the_file() {
        use crate::dns::test_support::a_rdata;
        use hickory_resolver::proto::rr::RecordType as WireType;
        let a = |ip: [u8; 4]| MockReply::Answer(vec![a_rdata(ip)]);
        let port = spawn_mock_dns_fn(move |qname, qtype| match (qname, qtype) {
            ("example.test", WireType::A) => a([192, 0, 2, 10]),
            ("ns1.example.test", WireType::A) => a([192, 0, 2, 1]),
            // Differs: the file says .2.
            ("ns2.example.test", WireType::A) => a([192, 0, 2, 99]),
            // Everything else is missing.
            _ => MockReply::NoData,
        })
        .await;
        let checker = ZoneChecker::with_resolver(mock_dns_resolver(port));
        let report = checker.check(ZONE, None, Some("127.0.0.1")).await.unwrap();
        // SOA is left out: A, NS, MX, TXT at the apex + ns1, ns2, mail, www.
        assert_eq!(report.rrsets, 8);
        assert_eq!(report.matching, 2);
        assert!(!report.matches());
        let kind = |name: &str, t: RecordType| {
            report
                .differences
                .iter()
                .find(|d| d.name == name && d.record_type == t)
                .map(|d| d.kind)
        };
        assert_eq!(
            kind("ns2.example.test", RecordType::A),
            Some(ZoneDiffKind::Differs)
        );
        assert_eq!(
            kind("example.test", RecordType::MX),
            Some(ZoneDiffKind::Missing)
        );
        assert_eq!(kind("example.test", RecordType::A), None);
        let ns2 = report
            .differences
            .iter()
            .find(|d| d.name == "ns2.example.test")
            .unwrap();
        assert_eq!(ns2.expected, vec!["192.0.2.2"]);
        assert_eq!(ns2.live, vec!["192.0.2.99"]);
    }
}
