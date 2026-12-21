//! Email / DNS security-posture inspection.
//!
//! Resolves and interprets the DNS-published mail-security policies for a
//! domain — SPF, DMARC, MTA-STS, TLS-RPT, BIMI, and DANE (TLSA) — and returns
//! a per-mechanism verdict with advisory notes. A lax or absent DMARC policy is
//! the single strongest signal that a domain is spoofable, which directly feeds
//! phishing-risk assessment.
//!
//! This mirrors [`crate::caa`]'s tree-walk-plus-advisory shape and reuses the
//! [`DnsResolver`] TXT/MX/TLSA path — no new network protocol. The follow-up
//! lookups the RFCs require (SPF `redirect=`, DMARC's organizational-domain
//! fallback, DANE at the MX hosts) and the MX hosts' own address and alias
//! lookups ([`EmailPosture::mx_issues`]) are DNS-only and bounded. All parsing is
//! pure and unit-tested; only the record fetch is async.
//!
//! Beyond verdicts and notes, the result carries structured signals for
//! machine consumers: [`SpfPolicy::permerror`] (why SPF evaluation fails),
//! [`DmarcPolicy::effective_policy`] (the DMARC policy that actually applies,
//! after `sp=` inheritance) and [`EmailPosture::mx`] (hosts, null MX, absent
//! or unknown).

use std::collections::HashMap;

use serde::{Deserialize, Serialize};

use crate::dns::{DnsResolver, DnsStatus, RecordData, RecordType};
use crate::error::{Result, SeerError};
use crate::validation::{normalize_domain, normalize_host};

/// A coarse enforcement verdict for one posture mechanism, HTTP security
/// header, or cookie. `seer headers` grades on this same scale (exported
/// there as [`crate::headers::HeaderVerdict`]) so both reports read alike.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PostureVerdict {
    /// Not configured / not sent at all.
    Absent,
    /// Configured, but permissive / monitoring-only (offers little protection).
    Weak,
    /// Configured with partial enforcement.
    Moderate,
    /// Configured with full enforcement.
    Strict,
    /// Configured; the mechanism has no weak/strict axis (presence is the signal).
    Present,
    /// The DNS lookup failed (SERVFAIL, timeout, …), so the state is not
    /// known. Posture only: never read it as `Absent` — a transient resolver
    /// error is no evidence that the domain is spoofable.
    Unknown,
}

impl PostureVerdict {
    /// The kebab-case label serde emits, for text renderers and CSV cells.
    pub fn as_str(self) -> &'static str {
        match self {
            PostureVerdict::Absent => "absent",
            PostureVerdict::Weak => "weak",
            PostureVerdict::Moderate => "moderate",
            PostureVerdict::Strict => "strict",
            PostureVerdict::Present => "present",
            PostureVerdict::Unknown => "unknown",
        }
    }
}

/// SPF (Sender Policy Framework) posture.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SpfPolicy {
    pub present: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub record: Option<String>,
    /// The qualifier on the terminal `all` mechanism: `-` (fail), `~`
    /// (softfail), `?` (neutral), `+` (pass — permits anyone).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub all_qualifier: Option<String>,
    pub verdict: PostureVerdict,
    /// Set when SPF evaluation ends in permerror (the record is then useless).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub permerror: Option<SpfPermerror>,
    /// DNS-querying terms (`include`, `a`, `mx`, `ptr`, `exists`,
    /// `redirect`) counted through the records it includes: evaluation
    /// fails past 10 (RFC 7208 §4.6.4). Counting stops once past the
    /// limit, so a value above 10 is a lower bound. `None` when no single
    /// record was read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns_lookups: Option<usize>,
    /// The records the SPF record includes or redirects to, in the order
    /// they were read, each with its own DNS-lookup cost: where
    /// [`dns_lookups`](Self::dns_lookups) is spent.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub includes: Vec<SpfInclude>,
}

/// One record reached through `include:` or `redirect=` while counting an
/// SPF record's DNS lookups.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpfInclude {
    /// The name whose SPF record was read (`_spf.google.com`).
    pub name: String,
    /// The record that named it: `None` for the domain's own record.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub via: Option<String>,
    /// DNS-querying terms in this record alone (its own includes are
    /// separate entries). `None` when the record could not be read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lookups: Option<usize>,
}

/// Why SPF evaluation ends in `permerror` (RFC 7208 §2.6.7): receivers get no
/// SPF result at all, whatever the record says.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SpfPermerror {
    /// More than one `v=spf1` record (RFC 7208 §4.5).
    MultipleRecords,
    /// More than 10 DNS-querying terms (RFC 7208 §4.6.4).
    TooManyLookups,
    /// The `redirect=` target could not be evaluated.
    RedirectFailed,
    /// An `include:` target publishes no SPF record, or several
    /// (RFC 7208 §5.2): evaluation fails for every message that reaches it.
    IncludeFailed,
}

impl SpfPermerror {
    /// Short plain-English cause, for evidence lines.
    pub fn describe(self) -> &'static str {
        match self {
            SpfPermerror::MultipleRecords => "more than one SPF record is published",
            SpfPermerror::TooManyLookups => "SPF needs more than 10 DNS lookups",
            SpfPermerror::RedirectFailed => "the SPF redirect= target could not be evaluated",
            SpfPermerror::IncludeFailed => {
                "an SPF include: target does not publish exactly one SPF record"
            }
        }
    }
}

/// The domain's MX state as the posture lookup saw it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", content = "hosts", rename_all = "kebab-case")]
pub enum MailExchangers {
    /// MX hosts (lowercase, no trailing dot), in preference order.
    Hosts(Vec<String>),
    /// A null MX (RFC 7505): the domain accepts no mail.
    Null,
    /// No MX records: mail falls back to the domain's address (RFC 5321 §5.1).
    Absent,
    /// The MX lookup failed, so the state is not known.
    #[default]
    Unknown,
}

/// DMARC posture.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DmarcPolicy {
    pub present: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub record: Option<String>,
    /// The `p=` policy: `none`, `quarantine`, or `reject`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub policy: Option<String>,
    /// The `sp=` subdomain policy, if set.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subdomain_policy: Option<String>,
    /// The policy receivers apply to this domain: `sp=` when the record is
    /// inherited from the organizational domain and sets one, else `p=`
    /// (RFC 7489 §6.6.3). `None` when no single record applies (none, or
    /// several published). `verdict` grades this value.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub effective_policy: Option<String>,
    /// Aggregate report (`rua=`) destinations.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub aggregate_reports: Vec<String>,
    /// The `pct=` percentage of mail the policy applies to (defaults to 100).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub percent: Option<u8>,
    /// Report destinations (`rua=`, `ruf=`) outside the record's own
    /// organizational domain, and whether each has authorized the reports
    /// (RFC 7489 §7.1). Empty when every destination is in-house.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub external_reports: Vec<ExternalReportDestination>,
    pub verdict: PostureVerdict,
}

/// A DMARC report destination in another organizational domain.
///
/// A receiver sends reports there only when the destination publishes
/// `v=DMARC1` at `<policy domain>._report._dmarc.<destination>` (RFC 7489
/// §7.1); without it the reports are silently dropped.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExternalReportDestination {
    /// The destination's mail domain (lowercase).
    pub domain: String,
    /// `Some(true)` = authorization published, `Some(false)` = not
    /// published, `None` = the lookup failed, so it is not known.
    pub authorized: Option<bool>,
}

/// MTA-STS posture (DNS signal only; enforcement mode lives in the HTTPS
/// policy file and is not fetched here to avoid an outbound SSRF surface).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MtaStsPolicy {
    /// A `v=STSv1` record is published (usable or not).
    pub present: bool,
    /// The record, when exactly one is published.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub record: Option<String>,
    /// The policy `id=` from the TXT record (changes when the policy
    /// updates). `None` when the record has none or it is not valid.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    /// `Present` only for exactly one record with a valid `id=`: senders
    /// treat anything else as no policy (RFC 8461 §3.1), which is `Absent`.
    pub verdict: PostureVerdict,
}

/// SMTP TLS Reporting posture (RFC 8460): where senders report MTA-STS and
/// DANE delivery failures. Without it those failures are silent.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TlsRptPolicy {
    /// A `v=TLSRPTv1` record is published (usable or not).
    pub present: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub record: Option<String>,
    /// Report (`rua=`) destinations.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub report_uris: Vec<String>,
    /// `Present` only for one record with a `rua=` destination: senders
    /// ignore several records, or one without `rua=` (RFC 8460 §3), and
    /// those grade `Absent`.
    pub verdict: PostureVerdict,
}

impl Default for TlsRptPolicy {
    /// Not looked up (a report stored before TLS-RPT was checked).
    fn default() -> Self {
        Self {
            present: false,
            record: None,
            report_uris: Vec::new(),
            verdict: PostureVerdict::Unknown,
        }
    }
}

/// What is wrong with one MX host.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum MxIssueKind {
    /// The host is a CNAME alias, which RFC 2181 §10.3 forbids for an MX
    /// target; some senders refuse to deliver to it.
    Alias,
    /// The host has no A or AAAA record, so nothing can deliver to it.
    Unresolvable,
    /// A lookup for the host failed, so its state is not known.
    LookupFailed,
}

impl MxIssueKind {
    /// Short plain-English description, for notes and evidence lines.
    pub fn describe(self) -> &'static str {
        match self {
            MxIssueKind::Alias => "is a CNAME alias (RFC 2181 §10.3 forbids it for an MX target)",
            MxIssueKind::Unresolvable => "has no A or AAAA record",
            MxIssueKind::LookupFailed => "could not be looked up",
        }
    }
}

/// One MX host with a problem (see [`EmailPosture::mx_issues`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MxIssue {
    /// The MX host (lowercase, no trailing dot).
    pub host: String,
    pub kind: MxIssueKind,
}

/// BIMI posture.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BimiPolicy {
    pub present: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub record: Option<String>,
    /// The `l=` logo URL.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub logo_url: Option<String>,
    /// The `a=` VMC (verified mark certificate) authority URL.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub authority_url: Option<String>,
    pub verdict: PostureVerdict,
}

/// A single DANE TLSA record with the port/protocol scope it was found at.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TlsaRecord {
    /// The owner scope: `_25._tcp.<mx-host>` for SMTP records at an MX host
    /// (RFC 7672), `_25._tcp` for a domain without MX (its implicit MX is the
    /// domain itself), or `_443._tcp` (HTTPS).
    pub scope: String,
    pub cert_usage: u8,
    pub selector: u8,
    pub matching: u8,
    pub cert_data: String,
}

/// DANE (TLSA) posture across the common SMTP and HTTPS scopes.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DanePolicy {
    pub present: bool,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub records: Vec<TlsaRecord>,
    pub verdict: PostureVerdict,
    /// Whether a lookup behind the SMTP scope failed (the MX set, or a
    /// `_25._tcp` TLSA set). `verdict` covers the SMTP and HTTPS scopes
    /// together, so on its own it cannot say whether "no SMTP TLSA record"
    /// was answered or merely not seen.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub smtp_lookup_failed: bool,
}

/// The aggregate email/DNS security posture for a domain.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EmailPosture {
    pub domain: String,
    pub spf: SpfPolicy,
    pub dmarc: DmarcPolicy,
    pub mta_sts: MtaStsPolicy,
    /// SMTP TLS Reporting (`_smtp._tls`).
    #[serde(default)]
    pub tls_rpt: TlsRptPolicy,
    pub bimi: BimiPolicy,
    pub dane: DanePolicy,
    /// MX state, read once for DANE and reused by consumers (the audit's
    /// "receives mail?" questions).
    #[serde(default)]
    pub mx: MailExchangers,
    /// MX hosts that are aliases, resolve to nothing, or could not be
    /// checked (the first five in preference order).
    /// Empty when every checked host is sound.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mx_issues: Vec<MxIssue>,
    /// Human-readable advisory findings (e.g. "domain is spoofable").
    pub notes: Vec<String>,
}

// --- Bounds -----------------------------------------------------------------

/// The SPF DNS-lookup limit (RFC 7208 §4.6.4): evaluation that needs more
/// than this many `include`/`a`/`mx`/`ptr`/`exists`/`redirect` terms is a
/// permerror. It also bounds the `redirect=` hops and `include:` records
/// seer fetches — each one counts toward it. Every fetch is one DNS TXT
/// query — no outbound connection, so no SSRF surface.
const MAX_SPF_LOOKUPS: usize = 10;

/// A record this close to the limit is one provider change from permerror.
pub(crate) const SPF_LOOKUPS_NEAR_LIMIT: usize = 9;

/// Maximum parent names tried when looking for an inherited DMARC record
/// (the walk also never leaves the organizational domain).
const MAX_DMARC_WALK: usize = 7;

/// Maximum MX hosts (in preference order) probed for SMTP DANE records and
/// for their own address and alias records.
const MAX_MX_HOSTS: usize = 5;

// --- Pure parsers -------------------------------------------------------

/// True when `record` begins with the version tag `tag` (ASCII
/// case-insensitive) followed by the end of the record, whitespace, or —
/// for the `k=v;` policy records (`allow_semicolon`) — a `;`. A bare prefix
/// test accepted `v=spf10 …` as SPF.
fn has_version_tag(record: &str, tag: &str, allow_semicolon: bool) -> bool {
    let record = record.trim_start();
    let Some(head) = record.get(..tag.len()) else {
        return false;
    };
    if !head.eq_ignore_ascii_case(tag) {
        return false;
    }
    match record[tag.len()..].chars().next() {
        None => true,
        Some(c) => c.is_whitespace() || (allow_semicolon && c == ';'),
    }
}

/// How many records in a TXT set carry a given version tag.
#[derive(Debug, PartialEq, Eq)]
enum Selection<'a> {
    None,
    One(&'a str),
    /// More than one — SPF evaluation is a permerror (RFC 7208 §4.5), and
    /// DMARC (RFC 7489 §6.6.3), MTA-STS (RFC 8461 §3.1) and TLS-RPT
    /// (RFC 8460 §3) are not applied at all.
    Multiple(usize),
}

fn select<'a>(records: &'a [String], tag: &str, allow_semicolon: bool) -> Selection<'a> {
    let mut matching = records
        .iter()
        .filter(|r| has_version_tag(r, tag, allow_semicolon));
    match (matching.next(), matching.count()) {
        (None, _) => Selection::None,
        (Some(record), 0) => Selection::One(record),
        (Some(_), rest) => Selection::Multiple(rest + 1),
    }
}

fn select_spf(records: &[String]) -> Selection<'_> {
    select(records, "v=spf1", false)
}

fn select_dmarc(records: &[String]) -> Selection<'_> {
    select(records, "v=DMARC1", true)
}

/// Returns the qualifier on the terminal `all` mechanism of an SPF record
/// (`-`, `~`, `?`, or `+`), or `None` if the record has no `all` mechanism.
fn parse_spf_all_qualifier(record: &str) -> Option<String> {
    for token in record.split_whitespace() {
        let t = token.to_ascii_lowercase();
        if t == "all" {
            return Some("+".to_string());
        }
        if let Some(qual) = t.strip_suffix("all") {
            if matches!(qual, "-" | "~" | "?" | "+") {
                return Some(qual.to_string());
            }
        }
    }
    None
}

/// The target of an SPF `redirect=` modifier, if any.
fn parse_spf_redirect(record: &str) -> Option<String> {
    record.split_whitespace().find_map(|token| {
        let (name, value) = token.split_once('=')?;
        name.eq_ignore_ascii_case("redirect")
            .then(|| value.to_string())
    })
}

/// What decides a single SPF record's verdict.
#[derive(Debug, PartialEq, Eq)]
enum SpfTerminal {
    /// The `all` mechanism's qualifier.
    All(String),
    /// No `all`, but a `redirect=` modifier: the target record governs
    /// (RFC 7208 §6.1 — `redirect` is ignored when `all` is present).
    Redirect(String),
    /// Neither: the default result is neutral, i.e. no protection.
    Neither,
}

fn spf_terminal(record: &str) -> SpfTerminal {
    match (parse_spf_all_qualifier(record), parse_spf_redirect(record)) {
        (Some(qualifier), _) => SpfTerminal::All(qualifier),
        (None, Some(target)) => SpfTerminal::Redirect(target),
        (None, None) => SpfTerminal::Neither,
    }
}

/// True when an SPF record can authorize a sender: any mechanism besides
/// `all`, or a `redirect=`, with a pass qualifier.
pub(crate) fn authorizes_senders(record: &str) -> bool {
    record.split_whitespace().skip(1).any(|token| {
        let term = token.strip_prefix('+').unwrap_or(token);
        let name = term.split([':', '/', '=']).next().unwrap_or(term);
        [
            "include", "a", "mx", "ptr", "exists", "ip4", "ip6", "redirect",
        ]
        .iter()
        .any(|m| name.eq_ignore_ascii_case(m))
    })
}

/// The DNS-querying terms of one SPF record (RFC 7208 §4.6.4): how many it
/// has, and the `include:` / effective `redirect=` targets whose records
/// count too.
fn spf_lookup_terms(record: &str) -> (usize, Vec<String>) {
    let mut count = 0;
    let mut targets = Vec::new();
    // The first token is the `v=spf1` version tag.
    for token in record.split_whitespace().skip(1) {
        let term = token.trim_start_matches(['+', '-', '~', '?']);
        if term.contains('=') {
            continue; // a modifier; `redirect=` is handled below
        }
        let name = term.split([':', '/']).next().unwrap_or(term);
        if name.eq_ignore_ascii_case("include") {
            count += 1;
            targets.extend(term.split_once(':').map(|(_, t)| t.to_string()));
        } else if ["a", "mx", "ptr", "exists"]
            .iter()
            .any(|m| name.eq_ignore_ascii_case(m))
        {
            count += 1;
        }
    }
    // `redirect=` is only used (and so only counted) without an `all`.
    if let SpfTerminal::Redirect(target) = spf_terminal(record) {
        count += 1;
        targets.push(target);
    }
    (count, targets)
}

/// Maps an SPF `all` qualifier to a verdict.
fn spf_verdict(all_qualifier: Option<&str>) -> PostureVerdict {
    match all_qualifier {
        Some("-") => PostureVerdict::Strict,
        Some("~") => PostureVerdict::Moderate,
        // "?all" (neutral), "+all" (pass-all), or a record with no `all` term
        // provides effectively no protection.
        Some(_) | None => PostureVerdict::Weak,
    }
}

/// Splits a `k=v; k=v` policy record (DMARC/BIMI/MTA-STS) into a tag map with
/// lowercased keys.
fn parse_tag_value(record: &str) -> HashMap<String, String> {
    record
        .split(';')
        .filter_map(|pair| {
            let (k, v) = pair.split_once('=')?;
            Some((k.trim().to_ascii_lowercase(), v.trim().to_string()))
        })
        .collect()
}

/// Maps a DMARC `p=`/`sp=` policy to a verdict.
fn dmarc_verdict(policy: Option<&str>) -> PostureVerdict {
    match policy.map(|p| p.to_ascii_lowercase()) {
        Some(ref p) if p == "reject" => PostureVerdict::Strict,
        Some(ref p) if p == "quarantine" => PostureVerdict::Moderate,
        // `none`, a missing or an invalid policy: monitoring only.
        _ => PostureVerdict::Weak,
    }
}

/// One enforcement band weaker (a `pct=` below 100 applies the policy to only
/// part of the failing mail; RFC 7489 §6.6.4 gives the rest the next-lower
/// policy).
fn downgrade(verdict: PostureVerdict) -> PostureVerdict {
    match verdict {
        PostureVerdict::Strict => PostureVerdict::Moderate,
        PostureVerdict::Moderate => PostureVerdict::Weak,
        other => other,
    }
}

/// Extracts the TXT record strings from a resolved record set.
fn txt_strings(records: &[crate::dns::DnsRecord]) -> Vec<String> {
    records
        .iter()
        .filter_map(|r| match &r.data {
            RecordData::TXT { text, .. } => Some(text.clone()),
            _ => None,
        })
        .collect()
}

// --- Assemblers (pure given the fetched records) -----------------------

/// A mechanism's policy plus the advisory notes it contributes.
#[derive(Debug)]
struct Assessed<T> {
    policy: T,
    notes: Vec<String>,
}

/// A TXT record set, or the sanitized reason its lookup failed.
type TxtLookup = std::result::Result<Vec<String>, String>;

/// The result of following an SPF `redirect=` chain.
#[derive(Debug)]
enum RedirectOutcome {
    /// The chain ended at `target`, whose record's `all` qualifier (if any)
    /// is the effective one.
    Resolved {
        target: String,
        qualifier: Option<String>,
    },
    /// The chain is a permerror: receivers cannot evaluate it either.
    Failed { target: String, reason: String },
    /// The chain is valid but seer cannot evaluate it (an RFC 7208 §7 macro
    /// in the target, which only a receiver can expand).
    Unevaluated { target: String, reason: String },
    /// A DNS lookup on the chain failed: the effective policy is unknown.
    LookupFailed { target: String, reason: String },
}

/// What SPF evaluation found beyond the apex record itself.
#[derive(Debug, Default)]
struct SpfFollowUp {
    /// The `redirect=` outcome, when the record has one and no `all`.
    redirect: Option<RedirectOutcome>,
    /// DNS-querying terms counted across the record and the records it
    /// includes or redirects to (stops once past [`MAX_SPF_LOOKUPS`]).
    lookups: usize,
    /// The included and redirected records behind that count.
    includes: Vec<SpfInclude>,
    /// Targets whose evaluation is a permerror, as `name (why)`.
    broken: Vec<String>,
    /// Targets seer could not look up, as `name (why)`: `lookups` is then
    /// only a lower bound, and what they publish is unknown.
    unread: Vec<String>,
}

/// What reading one `include:` / `redirect=` target's SPF record gave.
#[derive(Debug)]
enum SpfTarget {
    /// Its one SPF record.
    Record(String),
    /// The name uses macros (RFC 7208 §7), which only a receiver can expand.
    /// Nothing is wrong with the record; the target just adds nothing to the
    /// count beyond its own term.
    Macro,
    /// A permerror for receivers too.
    Broken(String),
    /// Seer could not look it up, so nothing is known about it.
    Unread(String),
}

fn spf_verdict_note(verdict: PostureVerdict) -> Option<String> {
    match verdict {
        PostureVerdict::Weak => Some(
            "SPF does not end in -all/~all — it permits unlisted senders (spoofable).".to_string(),
        ),
        PostureVerdict::Moderate => {
            Some("SPF uses ~all (softfail); -all provides stricter enforcement.".to_string())
        }
        _ => None,
    }
}

/// The SPF policy when the apex TXT lookup itself failed.
fn unknown_spf(reason: &str) -> Assessed<SpfPolicy> {
    Assessed {
        policy: SpfPolicy {
            present: false,
            record: None,
            all_qualifier: None,
            verdict: PostureVerdict::Unknown,
            permerror: None,
            dns_lookups: None,
            includes: Vec::new(),
        },
        notes: vec![format!(
            "SPF lookup failed ({reason}) — SPF posture is unknown, not absent."
        )],
    }
}

/// Assembles the SPF policy from the apex TXT set and what evaluating its
/// record found (see [`assess_spf`]).
fn build_spf(apex_txt: &[String], follow_up: &SpfFollowUp) -> Assessed<SpfPolicy> {
    let record = match select_spf(apex_txt) {
        Selection::None => {
            return Assessed {
                policy: SpfPolicy {
                    present: false,
                    record: None,
                    all_qualifier: None,
                    verdict: PostureVerdict::Absent,
                    permerror: None,
                    dns_lookups: None,
                    includes: Vec::new(),
                },
                notes: vec!["No SPF record — sending sources are undeclared.".to_string()],
            };
        }
        Selection::Multiple(count) => {
            return Assessed {
                policy: SpfPolicy {
                    present: true,
                    record: None,
                    all_qualifier: None,
                    verdict: PostureVerdict::Weak,
                    permerror: Some(SpfPermerror::MultipleRecords),
                    dns_lookups: None,
                    includes: Vec::new(),
                },
                notes: vec![format!(
                    "{count} SPF records are published — SPF evaluation fails with permerror \
                     (RFC 7208 §4.5), so receivers get no SPF result. Merge them into one record."
                )],
            };
        }
        Selection::One(record) => record,
    };

    // A policy whose verdict is decided before its `all` qualifier.
    let settled =
        |verdict: PostureVerdict, permerror: Option<SpfPermerror>, note: String| Assessed {
            policy: SpfPolicy {
                present: true,
                record: Some(record.to_string()),
                all_qualifier: None,
                verdict,
                permerror,
                dns_lookups: Some(follow_up.lookups),
                includes: follow_up.includes.clone(),
            },
            notes: vec![note],
        };

    if follow_up.lookups > MAX_SPF_LOOKUPS {
        return settled(
            PostureVerdict::Weak,
            Some(SpfPermerror::TooManyLookups),
            format!(
                "SPF needs more than {MAX_SPF_LOOKUPS} DNS lookups (include/a/mx/ptr/exists/\
                 redirect, counted through its includes) — evaluation fails with permerror \
                 (RFC 7208 §4.6.4), so receivers get no SPF result. Flatten or trim the record."
            ),
        );
    }

    // A failed redirect is in `broken` too, and is reported as itself below.
    let redirect_failed = matches!(follow_up.redirect, Some(RedirectOutcome::Failed { .. }));
    if !follow_up.broken.is_empty() && !redirect_failed {
        return settled(
            PostureVerdict::Weak,
            Some(SpfPermerror::IncludeFailed),
            format!(
                "SPF includes {} — evaluation fails with permerror (RFC 7208 §5.2) for every \
                 message that reaches it, so receivers get no SPF result. Remove or correct it.",
                follow_up.broken.join(", ")
            ),
        );
    }

    let mut notes = Vec::new();
    let all_qualifier = match (spf_terminal(record), &follow_up.redirect) {
        (SpfTerminal::All(qualifier), _) => Some(qualifier),
        (SpfTerminal::Redirect(_), Some(RedirectOutcome::Resolved { target, qualifier })) => {
            notes.push(format!(
                "SPF delegates to {target} via redirect= — the verdict reflects that record."
            ));
            qualifier.clone()
        }
        (SpfTerminal::Redirect(_), Some(RedirectOutcome::Failed { target, reason })) => {
            return settled(
                PostureVerdict::Weak,
                Some(SpfPermerror::RedirectFailed),
                format!(
                    "SPF redirect={target} could not be evaluated ({reason}) — receivers get \
                     no usable SPF result."
                ),
            );
        }
        (SpfTerminal::Redirect(_), Some(RedirectOutcome::Unevaluated { target, reason })) => {
            return settled(
                PostureVerdict::Unknown,
                None,
                format!(
                    "SPF redirect={target} was not evaluated ({reason}) — the effective SPF \
                     policy is unknown."
                ),
            );
        }
        (SpfTerminal::Redirect(_), Some(RedirectOutcome::LookupFailed { target, reason })) => {
            return settled(
                PostureVerdict::Unknown,
                None,
                format!(
                    "SPF redirect={target} lookup failed ({reason}) — the effective SPF policy \
                     is unknown."
                ),
            );
        }
        (SpfTerminal::Redirect(_), None) | (SpfTerminal::Neither, _) => None,
    };
    let mut verdict = spf_verdict(all_qualifier.as_deref());
    notes.extend(spf_verdict_note(verdict));
    if !follow_up.unread.is_empty() {
        notes.push(format!(
            "SPF lookup failed for {} — whether the record stays within the {MAX_SPF_LOOKUPS} \
             DNS-lookup limit is unknown.",
            follow_up.unread.join(", ")
        ));
        // A record that permits anyone is weak whatever the include holds.
        if verdict != PostureVerdict::Weak {
            verdict = PostureVerdict::Unknown;
        }
    }
    if follow_up.lookups >= SPF_LOOKUPS_NEAR_LIMIT {
        notes.push(format!(
            "SPF uses {} of its {MAX_SPF_LOOKUPS} DNS lookups — one more include, or a \
             provider adding one to theirs, breaks it.",
            follow_up.lookups
        ));
    }
    Assessed {
        policy: SpfPolicy {
            present: true,
            verdict,
            all_qualifier,
            record: Some(record.to_string()),
            permerror: None,
            dns_lookups: Some(follow_up.lookups),
            includes: follow_up.includes.clone(),
        },
        notes,
    }
}

/// Where the applicable DMARC record set was found.
#[derive(Debug)]
struct DmarcSource {
    /// The TXT strings at `_dmarc.<at>`.
    txts: Vec<String>,
    /// The domain whose `_dmarc` name held the records.
    at: String,
    /// True when `at` is a parent of the checked domain.
    inherited: bool,
}

/// The outcome of looking for the DMARC record set that applies.
#[derive(Debug)]
enum DmarcDiscovery {
    Found(DmarcSource),
    /// No DMARC record at the domain or any name up to its organizational
    /// domain.
    NotFound,
    /// A lookup on the way failed, so a record may exist unseen.
    LookupFailed {
        name: String,
        reason: String,
    },
}

fn absent_dmarc() -> DmarcPolicy {
    DmarcPolicy {
        present: false,
        record: None,
        policy: None,
        subdomain_policy: None,
        effective_policy: None,
        aggregate_reports: Vec::new(),
        percent: None,
        external_reports: Vec::new(),
        verdict: PostureVerdict::Absent,
    }
}

/// Assembles the DMARC policy for `domain` from the discovered record set.
fn build_dmarc(domain: &str, discovery: &DmarcDiscovery) -> Assessed<DmarcPolicy> {
    let spoofable =
        || vec!["No DMARC record — the domain is trivially spoofable in phishing.".to_string()];
    let source = match discovery {
        DmarcDiscovery::Found(source) => source,
        DmarcDiscovery::NotFound => {
            return Assessed {
                policy: absent_dmarc(),
                notes: spoofable(),
            }
        }
        DmarcDiscovery::LookupFailed { name, reason } => {
            return Assessed {
                policy: DmarcPolicy {
                    verdict: PostureVerdict::Unknown,
                    ..absent_dmarc()
                },
                notes: vec![format!(
                    "DMARC lookup at {name} failed ({reason}) — DMARC posture is unknown, \
                     not absent."
                )],
            }
        }
    };
    let record = match select_dmarc(&source.txts) {
        Selection::None => {
            return Assessed {
                policy: absent_dmarc(),
                notes: spoofable(),
            };
        }
        Selection::Multiple(count) => {
            return Assessed {
                policy: DmarcPolicy {
                    present: true,
                    ..absent_dmarc()
                },
                notes: vec![format!(
                    "{count} DMARC records at _dmarc.{} — receivers do not apply DMARC at all \
                     when more than one is published (RFC 7489 §6.6.3). Publish exactly one.",
                    source.at
                )],
            };
        }
        Selection::One(record) => record,
    };

    let tags = parse_tag_value(record);
    let policy = tags.get("p").cloned();
    let subdomain_policy = tags.get("sp").cloned();
    let percent: Option<u8> = tags.get("pct").and_then(|p| p.parse().ok());
    let aggregate_reports = tags
        .get("rua")
        .map(|rua| {
            rua.split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect()
        })
        .unwrap_or_default();

    // A subdomain governed by its organizational domain's record gets that
    // record's `sp=` policy, falling back to `p=` (RFC 7489 §6.6.3 / §6.3).
    let (label, effective) = match (&subdomain_policy, source.inherited) {
        (Some(sp), true) => ("sp", Some(sp.as_str())),
        _ => ("p", policy.as_deref()),
    };
    let base = dmarc_verdict(effective);
    let partial_pct = percent.filter(|pct| *pct < 100);
    let verdict = if partial_pct.is_some() {
        downgrade(base)
    } else {
        base
    };

    let mut notes = Vec::new();
    if source.inherited {
        notes.push(format!(
            "No DMARC record at _dmarc.{domain} — it inherits the organizational record at \
             _dmarc.{} (RFC 7489 §6.6.3), whose {label}= policy applies.",
            source.at
        ));
    }
    let effective_lc = effective.map(str::to_ascii_lowercase);
    let effective_policy = effective.map(str::to_string);
    match (base, effective_lc.as_deref()) {
        (PostureVerdict::Moderate, _) => notes.push(format!(
            "DMARC policy is {label}=quarantine — spoofed mail is filtered but not rejected."
        )),
        (PostureVerdict::Weak, Some("none")) => notes.push(format!(
            "DMARC policy is {label}=none (monitoring only) — receivers will not reject spoofed mail."
        )),
        (PostureVerdict::Weak, _) => notes.push(format!(
            "DMARC record has no valid {label}= policy — receivers treat it as monitoring only (p=none)."
        )),
        _ => {}
    }
    if let (Some(pct), Some(value)) = (partial_pct, effective_lc.as_deref()) {
        if base != PostureVerdict::Weak {
            notes.push(format!(
                "DMARC pct={pct} — the {label}={value} policy is applied to only {pct}% of \
                 failing mail (the rest gets the next-weaker treatment), so enforcement is partial."
            ));
        }
    }

    Assessed {
        policy: DmarcPolicy {
            present: true,
            verdict,
            subdomain_policy,
            effective_policy,
            percent,
            external_reports: Vec::new(),
            aggregate_reports,
            policy,
            record: Some(record.to_string()),
        },
        notes,
    }
}

/// Test-only: the DMARC policy [`build_dmarc`] assembles for `domain` from
/// the `txts` found at `_dmarc.<at>` (inherited when `at` is not `domain`).
#[cfg(test)]
pub(crate) fn dmarc_from_records(domain: &str, at: &str, txts: &[&str]) -> DmarcPolicy {
    let source = DmarcSource {
        txts: txts.iter().map(|t| t.to_string()).collect(),
        at: at.to_string(),
        inherited: at != domain,
    };
    build_dmarc(domain, &DmarcDiscovery::Found(source)).policy
}

/// An MTA-STS `id=` is 1–32 letters and digits (RFC 8461 §3.1).
fn valid_mta_sts_id(id: &str) -> bool {
    (1..=32).contains(&id.len()) && id.bytes().all(|b| b.is_ascii_alphanumeric())
}

/// Assembles the MTA-STS policy from the TXT set at `_mta-sts.<domain>`.
/// Senders treat several records, or one without a valid `id=`, as no
/// MTA-STS policy at all (RFC 8461 §3.1).
fn build_mta_sts(txt: &TxtLookup) -> Assessed<MtaStsPolicy> {
    let assessed = |present, record: Option<&str>, id, verdict, note: Option<String>| Assessed {
        policy: MtaStsPolicy {
            present,
            record: record.map(str::to_string),
            id,
            verdict,
        },
        notes: note.into_iter().collect(),
    };
    let Ok(txt) = txt else {
        return assessed(
            false,
            None,
            None,
            PostureVerdict::Unknown,
            Some("MTA-STS lookup failed — its state is unknown.".to_string()),
        );
    };
    match select(txt, "v=STSv1", true) {
        Selection::None => assessed(
            false,
            None,
            None,
            PostureVerdict::Absent,
            Some("MTA-STS is not configured — SMTP is vulnerable to downgrade.".to_string()),
        ),
        Selection::Multiple(count) => assessed(
            true,
            None,
            None,
            PostureVerdict::Absent,
            Some(format!(
                "{count} MTA-STS records — senders assume no MTA-STS policy when more than \
                 one is published (RFC 8461 §3.1). Publish exactly one."
            )),
        ),
        Selection::One(record) => {
            match parse_tag_value(record)
                .remove("id")
                .filter(|id| valid_mta_sts_id(id))
            {
                Some(id) => assessed(true, Some(record), Some(id), PostureVerdict::Present, None),
                None => assessed(
                    true,
                    Some(record),
                    None,
                    PostureVerdict::Absent,
                    Some(
                        "MTA-STS record has no valid id= (1–32 letters and digits) — senders \
                         assume no MTA-STS policy (RFC 8461 §3.1)."
                            .to_string(),
                    ),
                ),
            }
        }
    }
}

/// Assembles the TLS-RPT policy from the TXT set at `_smtp._tls.<domain>`.
/// Senders treat several records, or one without `rua=`, as no TLS-RPT at
/// all (RFC 8460 §3).
fn build_tls_rpt(txt: &TxtLookup) -> Assessed<TlsRptPolicy> {
    let policy = |present, record: Option<&str>, report_uris, verdict| TlsRptPolicy {
        present,
        record: record.map(str::to_string),
        report_uris,
        verdict,
    };
    let Ok(txt) = txt else {
        return Assessed {
            policy: TlsRptPolicy::default(),
            notes: vec!["TLS-RPT lookup failed — its state is unknown.".to_string()],
        };
    };
    match select(txt, "v=TLSRPTv1", true) {
        Selection::None => Assessed {
            policy: policy(false, None, Vec::new(), PostureVerdict::Absent),
            notes: Vec::new(),
        },
        Selection::Multiple(count) => Assessed {
            policy: policy(true, None, Vec::new(), PostureVerdict::Absent),
            notes: vec![format!(
                "{count} TLS-RPT records — senders ignore TLS-RPT when more than one is \
                 published (RFC 8460 §3). Publish exactly one."
            )],
        },
        Selection::One(record) => {
            let report_uris: Vec<String> = parse_tag_value(record)
                .get("rua")
                .map(|rua| {
                    rua.split(',')
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                        .collect()
                })
                .unwrap_or_default();
            if report_uris.is_empty() {
                Assessed {
                    policy: policy(true, Some(record), report_uris, PostureVerdict::Absent),
                    notes: vec![
                        "TLS-RPT record has no rua= destination — senders ignore it (RFC 8460 §3)."
                            .to_string(),
                    ],
                }
            } else {
                Assessed {
                    policy: policy(true, Some(record), report_uris, PostureVerdict::Present),
                    notes: Vec::new(),
                }
            }
        }
    }
}

fn build_bimi(txt: &TxtLookup) -> BimiPolicy {
    let absent = |verdict| BimiPolicy {
        present: false,
        record: None,
        logo_url: None,
        authority_url: None,
        verdict,
    };
    let Ok(txt) = txt else {
        return absent(PostureVerdict::Unknown);
    };
    match txt.iter().find(|t| has_version_tag(t, "v=BIMI1", true)) {
        Some(record) => {
            let tags = parse_tag_value(record);
            BimiPolicy {
                present: true,
                logo_url: tags.get("l").filter(|s| !s.is_empty()).cloned(),
                authority_url: tags.get("a").filter(|s| !s.is_empty()).cloned(),
                record: Some(record.clone()),
                verdict: PostureVerdict::Present,
            }
        }
        None => absent(PostureVerdict::Absent),
    }
}

/// The TLSA record sets DANE looked at, each with its owner scope, and
/// whether any lookup on the way (MX included) failed.
#[derive(Debug, Default)]
struct TlsaSets {
    sets: Vec<(String, Vec<crate::dns::DnsRecord>)>,
    lookup_failed: bool,
    /// A lookup behind the SMTP scope failed (see
    /// [`DanePolicy::smtp_lookup_failed`]).
    smtp_lookup_failed: bool,
}

/// Assembles the DANE policy from the TLSA sets. Records found are
/// `Present` even when another lookup failed; with none found, a failed
/// lookup makes the state `Unknown` rather than `Absent`.
fn build_dane(tlsa: &TlsaSets) -> DanePolicy {
    let mut records = Vec::new();
    for (scope, set) in &tlsa.sets {
        for r in set {
            if let RecordData::TLSA {
                cert_usage,
                selector,
                matching,
                cert_data,
            } = &r.data
            {
                records.push(TlsaRecord {
                    scope: scope.clone(),
                    cert_usage: *cert_usage,
                    selector: *selector,
                    matching: *matching,
                    cert_data: cert_data.clone(),
                });
            }
        }
    }
    let verdict = if !records.is_empty() {
        PostureVerdict::Present
    } else if tlsa.lookup_failed {
        PostureVerdict::Unknown
    } else {
        PostureVerdict::Absent
    };
    DanePolicy {
        present: !records.is_empty(),
        verdict,
        records,
        smtp_lookup_failed: tlsa.smtp_lookup_failed,
    }
}

/// Orders the advisory notes: DMARC, SPF, then the transport mechanisms.
fn build_notes(
    spf: &Assessed<SpfPolicy>,
    dmarc: &Assessed<DmarcPolicy>,
    mta_sts: &Assessed<MtaStsPolicy>,
    tls_rpt: &Assessed<TlsRptPolicy>,
    bimi: &BimiPolicy,
    dane: &DanePolicy,
    mx_issues: &[MxIssue],
) -> Vec<String> {
    let mut notes = dmarc.notes.clone();
    notes.extend(spf.notes.iter().cloned());
    notes.extend(mta_sts.notes.iter().cloned());
    let bimi_note = (bimi.verdict == PostureVerdict::Unknown)
        .then_some("BIMI lookup failed — its state is unknown.");
    let dane_note = match dane.verdict {
        PostureVerdict::Absent => {
            Some("No DANE (TLSA) records — no DNS-based TLS pinning for mail/HTTPS.")
        }
        PostureVerdict::Unknown => Some(
            "DANE (TLSA/MX) lookup failed and no TLSA records were found — DANE state is unknown.",
        ),
        _ => None,
    };
    notes.extend(
        [bimi_note, dane_note]
            .into_iter()
            .flatten()
            .map(str::to_string),
    );
    notes.extend(tls_rpt.notes.iter().cloned());
    // Reporting only matters once there is a policy to report on — one
    // senders apply, not an MTA-STS record they ignore.
    let smtp_dane = dane.records.iter().any(|r| r.scope.starts_with("_25._tcp"));
    if tls_rpt.policy.verdict == PostureVerdict::Absent
        && !tls_rpt.policy.present
        && (mta_sts.policy.verdict == PostureVerdict::Present || smtp_dane)
    {
        notes.push(
            "TLS-RPT is not configured — MTA-STS/DANE delivery failures go unreported.".to_string(),
        );
    }
    notes.extend(
        mx_issues
            .iter()
            .map(|issue| format!("MX host {} {}.", issue.host, issue.kind.describe())),
    );
    notes
}

// --- Network steps (each bounded; DNS only) ------------------------------

/// How many external DMARC report destinations are checked for
/// authorization (one TXT lookup each).
const MAX_REPORT_DESTINATIONS: usize = 5;

/// The mail domain of one DMARC report URI (`mailto:a@host!10m` → `host`),
/// lowercased. `None` for a URI that is not a `mailto:` with a host.
fn report_uri_domain(uri: &str) -> Option<String> {
    let uri = uri.trim();
    let address = uri
        .get(..7)
        .filter(|scheme| scheme.eq_ignore_ascii_case("mailto:"))
        .and_then(|_| uri.get(7..))?;
    // `!<size>` is DMARC's own suffix; `?…` is a mailto header field.
    let address = address.split(['!', '?']).next()?;
    let (_, host) = address.rsplit_once('@')?;
    normalize_host(host).ok()
}

/// The distinct `rua=`/`ruf=` mail domains of `record` that lie outside the
/// organizational domain of `policy_domain`, in record order.
fn external_report_domains(policy_domain: &str, record: &str) -> Vec<String> {
    let org = |name: &str| {
        crate::psl::registrable_domain(name)
            .unwrap_or(name)
            .to_string()
    };
    let own = org(policy_domain);
    let tags = parse_tag_value(record);
    let mut out: Vec<String> = Vec::new();
    for tag in ["rua", "ruf"] {
        let Some(value) = tags.get(tag) else { continue };
        for domain in value.split(',').filter_map(report_uri_domain) {
            if org(&domain) != own && !out.contains(&domain) {
                out.push(domain);
            }
        }
    }
    out
}

/// Asks each external report destination of the DMARC record at
/// `_dmarc.<policy_domain>` whether it accepts the reports (RFC 7489 §7.1):
/// a `v=DMARC1` TXT record at `<policy_domain>._report._dmarc.<destination>`.
/// The first [`MAX_REPORT_DESTINATIONS`] are checked, concurrently.
async fn external_report_destinations(
    dns: Dns<'_>,
    policy_domain: &str,
    record: &str,
) -> Vec<ExternalReportDestination> {
    let checks = external_report_domains(policy_domain, record)
        .into_iter()
        .take(MAX_REPORT_DESTINATIONS)
        .map(|domain| async move {
            let name = format!("{policy_domain}._report._dmarc.{domain}");
            let authorized = dns
                .txt(&name)
                .await
                .ok()
                .map(|txts| txts.iter().any(|t| has_version_tag(t, "v=DMARC1", true)));
            ExternalReportDestination { domain, authorized }
        });
    futures::future::join_all(checks).await
}

/// The resolver plus the caller's nameserver (`None` = the default
/// upstream), so every posture query goes to the same server.
#[derive(Clone, Copy)]
struct Dns<'a> {
    resolver: &'a DnsResolver,
    nameserver: Option<&'a str>,
}

impl Dns<'_> {
    async fn resolve(
        &self,
        name: &str,
        record_type: RecordType,
    ) -> Result<Vec<crate::dns::DnsRecord>> {
        self.resolver
            .resolve(name, record_type, self.nameserver)
            .await
    }

    /// The server's own answer for `name` (status and CNAME chain kept).
    async fn query(
        &self,
        name: &str,
        record_type: RecordType,
    ) -> Result<crate::dns::DnsQueryResult> {
        self.resolver
            .query_unprobed(name, record_type, self.nameserver)
            .await
    }

    async fn txt(&self, name: &str) -> TxtLookup {
        self.resolve(name, RecordType::TXT)
            .await
            .map(|records| txt_strings(&records))
            .map_err(|e| e.sanitized_message())
    }

    /// Reads the SPF record at an `include:` or `redirect=` target.
    async fn spf_record(&self, target: &str) -> SpfTarget {
        if target.contains('%') {
            return SpfTarget::Macro;
        }
        let name = match normalize_host(target) {
            Ok(name) => name,
            Err(e) => return unusable_target(&e),
        };
        match self.txt(&name).await {
            Err(reason) => SpfTarget::Unread(reason),
            Ok(txts) => match select_spf(&txts) {
                Selection::One(record) => SpfTarget::Record(record.to_string()),
                Selection::None => SpfTarget::Broken("no SPF record".to_string()),
                Selection::Multiple(count) => SpfTarget::Broken(format!("{count} SPF records")),
            },
        }
    }
}

/// What a target name that fails normalization means. One outside
/// `SEER_DOMAIN_ALLOWLIST` may not be queried from here, but receivers can
/// read it: that is unknown, not a permerror.
fn unusable_target(error: &SeerError) -> SpfTarget {
    match error {
        SeerError::DomainNotAllowed { .. } => SpfTarget::Unread(error.sanitized_message()),
        _ => SpfTarget::Broken("not a valid domain name".to_string()),
    }
}

/// Follows an SPF `redirect=` chain; each hop counts toward the
/// [`MAX_SPF_LOOKUPS`] limit, so a longer chain is a permerror.
async fn follow_spf_redirect(dns: Dns<'_>, first_target: String) -> RedirectOutcome {
    let mut target = first_target;
    for _ in 0..MAX_SPF_LOOKUPS {
        if target.contains('%') {
            return RedirectOutcome::Unevaluated {
                target,
                reason: "it uses SPF macros, which seer does not expand".to_string(),
            };
        }
        let name = match normalize_host(&target) {
            Ok(name) => name,
            Err(e) => {
                return match unusable_target(&e) {
                    SpfTarget::Unread(reason) => RedirectOutcome::Unevaluated { target, reason },
                    _ => RedirectOutcome::Failed {
                        target,
                        reason: "not a valid domain name — permerror".to_string(),
                    },
                }
            }
        };
        let txts = match dns.txt(&name).await {
            Ok(txts) => txts,
            Err(reason) => {
                return RedirectOutcome::LookupFailed {
                    target: name,
                    reason,
                }
            }
        };
        match select_spf(&txts) {
            Selection::None => {
                return RedirectOutcome::Failed {
                    target: name,
                    reason: "it publishes no SPF record — permerror".to_string(),
                }
            }
            Selection::Multiple(count) => {
                return RedirectOutcome::Failed {
                    target: name,
                    reason: format!("it publishes {count} SPF records — permerror"),
                }
            }
            Selection::One(record) => match spf_terminal(record) {
                SpfTerminal::All(qualifier) => {
                    return RedirectOutcome::Resolved {
                        target: name,
                        qualifier: Some(qualifier),
                    }
                }
                SpfTerminal::Neither => {
                    return RedirectOutcome::Resolved {
                        target: name,
                        qualifier: None,
                    }
                }
                SpfTerminal::Redirect(next) => target = next,
            },
        }
    }
    RedirectOutcome::Failed {
        target,
        reason: format!("the redirect chain exceeds the {MAX_SPF_LOOKUPS} DNS-lookup limit"),
    }
}

/// Counts the DNS-querying terms evaluating `record` needs (RFC 7208
/// §4.6.4), following `include:` and `redirect=` into their records. Stops
/// as soon as the count passes [`MAX_SPF_LOOKUPS`], and fetches at most that
/// many records. A target that cannot be read adds nothing beyond its own
/// term; the result says which ones failed and whether that is the record's
/// fault (`broken`) or only unknown to seer (`unread`, the count is then a
/// lower bound). Its `redirect` is left `None`.
///
/// The targets of one level are fetched concurrently (at most
/// [`MAX_SPF_LOOKUPS`] in flight), so N includes cost one round trip, not
/// N. Every target was counted as a term when it was found, so a record
/// within the limit fetches each of its targets either way, and the verdict
/// (count above the limit or not) is the one a target-by-target walk gives.
async fn count_spf_lookups(dns: Dns<'_>, record: &str) -> SpfFollowUp {
    let (mut count, targets) = spf_lookup_terms(record);
    let mut level: Vec<(String, Option<String>)> = targets.into_iter().map(|t| (t, None)).collect();
    let mut out = SpfFollowUp::default();
    let mut fetched = 0;
    while !level.is_empty() && count <= MAX_SPF_LOOKUPS && fetched < MAX_SPF_LOOKUPS {
        level.truncate(MAX_SPF_LOOKUPS - fetched);
        fetched += level.len();
        let records =
            futures::future::join_all(level.iter().map(|(target, _)| dns.spf_record(target))).await;
        let mut next = Vec::new();
        for ((name, via), included) in level.into_iter().zip(records) {
            let lookups = match included {
                SpfTarget::Record(included) => {
                    let (terms, targets) = spf_lookup_terms(&included);
                    count += terms;
                    next.extend(targets.into_iter().map(|t| (t, Some(name.clone()))));
                    Some(terms)
                }
                SpfTarget::Macro => None,
                SpfTarget::Broken(reason) => {
                    out.broken.push(format!("{name} ({reason})"));
                    None
                }
                SpfTarget::Unread(reason) => {
                    out.unread.push(format!("{name} ({reason})"));
                    None
                }
            };
            out.includes.push(SpfInclude { name, via, lookups });
        }
        level = next;
    }
    out.lookups = count;
    out
}

/// SPF for the apex TXT lookup: follows `redirect=` when the record has no
/// `all` term (RFC 7208 §6.1: the redirected record then governs — grading
/// such a record on its own as "no -all/~all" called well-run delegated
/// setups spoofable), and counts its DNS lookups against the §4.6.4 limit.
async fn assess_spf(dns: Dns<'_>, apex_txt: &TxtLookup) -> Assessed<SpfPolicy> {
    let apex_txt = match apex_txt {
        Ok(txts) => txts,
        Err(reason) => return unknown_spf(reason),
    };
    let mut follow_up = SpfFollowUp::default();
    if let Selection::One(record) = select_spf(apex_txt) {
        let redirect = async {
            match spf_terminal(record) {
                SpfTerminal::Redirect(target) => Some(follow_spf_redirect(dns, target).await),
                _ => None,
            }
        };
        let (redirect, counted) = tokio::join!(redirect, count_spf_lookups(dns, record));
        follow_up = SpfFollowUp {
            redirect,
            ..counted
        };
    }
    build_spf(apex_txt, &follow_up)
}

/// Finds the DMARC record set that applies to `domain`: its own
/// `_dmarc.<domain>`, or — when that has no DMARC record — the nearest parent
/// that has one, walking one label at a time (at most [`MAX_DMARC_WALK`]
/// queries, the last always being the Organizational Domain) but never
/// above the Organizational Domain (RFC 7489 §3.2: the registrable
/// domain under the Public Suffix List). RFC 7489 §6.6.3 falls back to the
/// Organizational Domain itself; the nearest publishing ancestor below it is
/// what the DMARCbis tree walk adds. A query error stops the walk rather than
/// skipping past a record we could not see.
async fn discover_dmarc(dns: Dns<'_>, domain: &str, own: TxtLookup) -> DmarcDiscovery {
    let failed = |name: String, reason: String| DmarcDiscovery::LookupFailed { name, reason };
    let own = match own {
        Ok(own) => own,
        Err(reason) => return failed(format!("_dmarc.{domain}"), reason),
    };
    if select_dmarc(&own) != Selection::None {
        return DmarcDiscovery::Found(DmarcSource {
            txts: own,
            at: domain.to_string(),
            inherited: false,
        });
    }
    // A registrable domain (or a bare suffix) has no organizational parent.
    let Some(org) = crate::psl::registrable_parent(domain) else {
        return DmarcDiscovery::NotFound;
    };
    // Every ancestor from the parent up to the Organizational Domain, nearest
    // first. A name deeper than the cap skips its middle ancestors, never the
    // Organizational Domain: that is the one RFC 7489 §6.6.3 always consults.
    let mut parents: Vec<&str> = Vec::new();
    let mut current = domain;
    while let Some((_, parent)) = current.split_once('.') {
        if parent.len() < org.len() {
            break;
        }
        parents.push(parent);
        current = parent;
    }
    if parents.len() > MAX_DMARC_WALK {
        parents.truncate(MAX_DMARC_WALK - 1);
        parents.push(org);
    }
    for parent in parents {
        let name = format!("_dmarc.{parent}");
        let txts = match dns.txt(&name).await {
            Ok(txts) => txts,
            Err(reason) => return failed(name, reason),
        };
        if select_dmarc(&txts) != Selection::None {
            return DmarcDiscovery::Found(DmarcSource {
                txts,
                at: parent.to_string(),
                inherited: true,
            });
        }
    }
    DmarcDiscovery::NotFound
}

/// Classifies an MX lookup. A single `.` exchange is a null MX (RFC 7505).
fn mail_exchangers(mx: &Result<Vec<crate::dns::DnsRecord>>) -> MailExchangers {
    let Ok(records) = mx else {
        return MailExchangers::Unknown;
    };
    let mut hosts: Vec<(u16, String)> = records
        .iter()
        .filter_map(|r| match &r.data {
            RecordData::MX {
                preference,
                exchange,
            } => Some((
                *preference,
                exchange.trim_end_matches('.').to_ascii_lowercase(),
            )),
            _ => None,
        })
        .collect();
    if hosts.is_empty() {
        return MailExchangers::Absent;
    }
    if hosts.iter().any(|(_, h)| h.is_empty()) {
        return MailExchangers::Null;
    }
    hosts.sort();
    hosts.dedup_by(|a, b| a.1 == b.1);
    MailExchangers::Hosts(hosts.into_iter().map(|(_, h)| h).collect())
}

/// What one address query for an MX host showed.
struct AddressAnswer {
    /// Records of the queried type came back; `None` when the query failed
    /// or the server answered with an error code.
    has_address: Option<bool>,
    /// The answer starts with a CNAME: the host is an alias.
    alias: bool,
}

impl AddressAnswer {
    fn read(result: Result<crate::dns::DnsQueryResult>) -> Self {
        let failed = Self {
            has_address: None,
            alias: false,
        };
        let Ok(answer) = result else {
            return failed;
        };
        // Only NOERROR and NXDOMAIN say anything about the name.
        if !matches!(answer.status, DnsStatus::NoError | DnsStatus::NxDomain) {
            return failed;
        }
        let has_address = answer.records().next().is_some();
        let alias = answer.cname_chain().next().is_some();
        Self {
            has_address: Some(has_address),
            alias,
        }
    }
}

/// Checks the first [`MAX_MX_HOSTS`] MX hosts for the two faults that stop
/// delivery: a host that is a CNAME alias, and one with no address record.
/// All lookups run concurrently; a host is reported once, by its worst
/// fault. A failed lookup is reported as such, never as a fault.
///
/// The alias is read from the address answers' own CNAME chain. Asking for
/// the CNAME type instead is not reliable: Exchange Online's servers answer
/// that query with SERVFAIL for a host that has none.
async fn mx_host_issues(dns: Dns<'_>, mx: &MailExchangers) -> Vec<MxIssue> {
    let MailExchangers::Hosts(hosts) = mx else {
        return Vec::new();
    };
    let checks = hosts.iter().take(MAX_MX_HOSTS).map(|host| async move {
        let (a, aaaa) = tokio::join!(
            Box::pin(dns.query(host, RecordType::A)),
            Box::pin(dns.query(host, RecordType::AAAA)),
        );
        let (a, aaaa) = (AddressAnswer::read(a), AddressAnswer::read(aaaa));
        // Either answer shows the chain; with neither, the alias is unknown.
        let alias = if a.alias || aaaa.alias {
            Some(true)
        } else if a.has_address.is_some() || aaaa.has_address.is_some() {
            Some(false)
        } else {
            None
        };
        let kind = mx_issue_kind(a.has_address, aaaa.has_address, alias)?;
        Some(MxIssue {
            host: host.clone(),
            kind,
        })
    });
    futures::future::join_all(checks)
        .await
        .into_iter()
        .flatten()
        .collect()
}

/// Classifies one MX host from its lookups: `Some(true)` = found (an
/// address of that family, a CNAME at the host), `Some(false)` = answered
/// with none, `None` = not known.
fn mx_issue_kind(a: Option<bool>, aaaa: Option<bool>, cname: Option<bool>) -> Option<MxIssueKind> {
    let has_address = a == Some(true) || aaaa == Some(true);
    if !has_address && a == Some(false) && aaaa == Some(false) {
        Some(MxIssueKind::Unresolvable)
    } else if cname == Some(true) {
        Some(MxIssueKind::Alias)
    } else if !has_address || cname.is_none() {
        Some(MxIssueKind::LookupFailed)
    } else {
        None
    }
}

/// SMTP DANE records per RFC 7672 §2.2: TLSA lives at `_25._tcp.<MX host>`,
/// not at the mail domain. Probes the first [`MAX_MX_HOSTS`] exchanges
/// (preference order) concurrently; a domain with no MX falls back to its
/// implicit MX, the domain itself (RFC 5321 §5.1). A null MX (RFC 7505)
/// accepts no mail, so there is nothing to pin. A failed MX lookup leaves
/// the hosts unknown: nothing is probed and the sets are marked failed.
async fn smtp_tlsa_records(
    dns: Dns<'_>,
    domain: &str,
    mx: Result<Vec<crate::dns::DnsRecord>>,
) -> TlsaSets {
    let Ok(mx) = mx else {
        return TlsaSets {
            sets: Vec::new(),
            lookup_failed: true,
            smtp_lookup_failed: true,
        };
    };
    let mut hosts: Vec<String> = Vec::new();
    for record in &mx {
        if let RecordData::MX { exchange, .. } = &record.data {
            let host = exchange.trim_end_matches('.').to_ascii_lowercase();
            if !hosts.contains(&host) {
                hosts.push(host);
            }
        }
    }
    if hosts.iter().any(|h| h.is_empty()) {
        return TlsaSets::default();
    }

    let owners: Vec<(String, String)> = if hosts.is_empty() {
        vec![("_25._tcp".to_string(), format!("_25._tcp.{domain}"))]
    } else {
        hosts
            .into_iter()
            .take(MAX_MX_HOSTS)
            .map(|host| {
                let owner = format!("_25._tcp.{host}");
                (owner.clone(), owner)
            })
            .collect()
    };
    let results = futures::future::join_all(
        owners
            .iter()
            .map(|(_, owner)| Box::pin(dns.resolve(owner, RecordType::TLSA))),
    )
    .await;
    let mut tlsa = TlsaSets::default();
    for ((scope, _), result) in owners.into_iter().zip(results) {
        match result {
            Ok(set) => tlsa.sets.push((scope, set)),
            Err(_) => {
                tlsa.lookup_failed = true;
                tlsa.smtp_lookup_failed = true;
            }
        }
    }
    tlsa
}

/// Resolves and interprets the email/DNS security posture for `domain`,
/// querying `nameserver` (a nameserver spec as for
/// [`DnsResolver::resolve`]; `None` = the resolver's default upstream).
///
/// Each mechanism degrades independently: a resolver error (SERVFAIL,
/// timeout) for one record set yields that mechanism's
/// [`PostureVerdict::Unknown`] with a "lookup failed" note — never `Absent`,
/// which would call the domain spoofable on a transient failure — rather
/// than failing the whole report. Returns an error only if the domain itself
/// is invalid.
pub async fn lookup_email_posture(
    resolver: &DnsResolver,
    domain: &str,
    nameserver: Option<&str>,
) -> Result<EmailPosture> {
    let domain = normalize_domain(domain)?;
    let dns = Dns {
        resolver,
        nameserver,
    };

    let dmarc_name = format!("_dmarc.{domain}");
    let mta_sts_name = format!("_mta-sts.{domain}");
    let tls_rpt_name = format!("_smtp._tls.{domain}");
    let bimi_name = format!("default._bimi.{domain}");
    let https_tlsa_name = format!("_443._tcp.{domain}");

    // Resolve every independent record set concurrently. Futures are boxed so
    // the combined `join!` frame stays small (avoids the large-future debug
    // stack pressure seen in diff.rs).
    let (apex_txt, dmarc, mta_sts, tls_rpt, bimi, mx, https_tlsa) = tokio::join!(
        Box::pin(dns.txt(&domain)),
        Box::pin(dns.txt(&dmarc_name)),
        Box::pin(dns.txt(&mta_sts_name)),
        Box::pin(dns.txt(&tls_rpt_name)),
        Box::pin(dns.txt(&bimi_name)),
        Box::pin(dns.resolve(&domain, RecordType::MX)),
        Box::pin(dns.resolve(&https_tlsa_name, RecordType::TLSA)),
    );

    let mx_state = mail_exchangers(&mx);

    // Second round: steps that depend on a first-round answer (SPF redirect
    // and lookup count, DMARC inheritance, TLSA at the MX hosts, the MX
    // hosts' own records), again concurrently.
    let (spf, dmarc_discovery, mut tlsa, mx_issues) = tokio::join!(
        Box::pin(assess_spf(dns, &apex_txt)),
        Box::pin(discover_dmarc(dns, &domain, dmarc)),
        Box::pin(smtp_tlsa_records(dns, &domain, mx)),
        Box::pin(mx_host_issues(dns, &mx_state)),
    );
    match https_tlsa {
        Ok(set) => tlsa.sets.push(("_443._tcp".to_string(), set)),
        Err(_) => tlsa.lookup_failed = true,
    }

    let mut dmarc = build_dmarc(&domain, &dmarc_discovery);
    if let (DmarcDiscovery::Found(source), Some(record)) = (&dmarc_discovery, &dmarc.policy.record)
    {
        let external = external_report_destinations(dns, &source.at, record).await;
        dmarc.notes.extend(
            external
                .iter()
                .filter(|d| d.authorized == Some(false))
                .map(|d| {
                    format!(
                        "DMARC reports to {} are not authorized — it publishes no \
                         {}._report._dmarc.{} record, so receivers drop them (RFC 7489 §7.1).",
                        d.domain, source.at, d.domain
                    )
                }),
        );
        dmarc.policy.external_reports = external;
    }
    let mta_sts = build_mta_sts(&mta_sts);
    let tls_rpt = build_tls_rpt(&tls_rpt);
    let bimi = build_bimi(&bimi);
    let dane = build_dane(&tlsa);
    let notes = build_notes(&spf, &dmarc, &mta_sts, &tls_rpt, &bimi, &dane, &mx_issues);

    Ok(EmailPosture {
        domain,
        spf: spf.policy,
        dmarc: dmarc.policy,
        mta_sts: mta_sts.policy,
        tls_rpt: tls_rpt.policy,
        bimi,
        dane,
        mx: mx_state,
        mx_issues,
        notes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn strings(values: &[&str]) -> Vec<String> {
        values.iter().map(|v| v.to_string()).collect()
    }

    fn own_dmarc(domain: &str, txts: &[&str]) -> DmarcDiscovery {
        DmarcDiscovery::Found(DmarcSource {
            txts: strings(txts),
            at: domain.to_string(),
            inherited: false,
        })
    }

    #[test]
    fn spf_qualifier_parsing() {
        assert_eq!(
            parse_spf_all_qualifier("v=spf1 include:_spf.google.com -all"),
            Some("-".to_string())
        );
        assert_eq!(
            parse_spf_all_qualifier("v=spf1 mx ~all"),
            Some("~".to_string())
        );
        assert_eq!(
            parse_spf_all_qualifier("v=spf1 +all"),
            Some("+".to_string())
        );
        assert_eq!(parse_spf_all_qualifier("v=spf1 a mx"), None);
    }

    #[test]
    fn spf_verdict_bands() {
        assert_eq!(spf_verdict(Some("-")), PostureVerdict::Strict);
        assert_eq!(spf_verdict(Some("~")), PostureVerdict::Moderate);
        assert_eq!(spf_verdict(Some("?")), PostureVerdict::Weak);
        assert_eq!(spf_verdict(Some("+")), PostureVerdict::Weak);
        assert_eq!(spf_verdict(None), PostureVerdict::Weak);
    }

    #[test]
    fn verdict_as_str_matches_serde_label() {
        // Text/CSV renderers use as_str(); it must never disagree with JSON.
        for v in [
            PostureVerdict::Absent,
            PostureVerdict::Weak,
            PostureVerdict::Moderate,
            PostureVerdict::Strict,
            PostureVerdict::Present,
        ] {
            assert_eq!(serde_json::to_value(v).unwrap(), v.as_str());
        }
    }

    #[test]
    fn version_tag_must_be_followed_by_a_delimiter() {
        // Regression: a prefix test accepted `v=spf10`.
        assert!(!has_version_tag("v=spf10 -all", "v=spf1", false));
        assert!(has_version_tag("v=spf1 -all", "v=spf1", false));
        assert!(has_version_tag("V=SPF1 -all", "v=spf1", false));
        assert!(has_version_tag("v=spf1", "v=spf1", false));
        assert!(!has_version_tag("v=spf1;-all", "v=spf1", false));
        assert!(has_version_tag("v=DMARC1; p=reject", "v=DMARC1", true));
        assert!(has_version_tag("v=DMARC1;p=reject", "v=DMARC1", true));
        assert!(!has_version_tag("v=DMARC10; p=reject", "v=DMARC1", true));
        assert!(
            !has_version_tag("v=é", "v=spf1", false),
            "no panic on short multibyte"
        );
        assert_eq!(select_spf(&strings(&["v=spf10 -all"])), Selection::None);
    }

    #[test]
    fn multiple_spf_records_are_a_permerror() {
        // RFC 7208 §4.5: two SPF records → permerror, not "the first wins".
        let spf = build_spf(
            &strings(&["v=spf1 -all", "v=spf1 include:x.test ~all"]),
            &SpfFollowUp::default(),
        );
        assert!(spf.policy.present);
        assert_eq!(spf.policy.verdict, PostureVerdict::Weak);
        assert_eq!(spf.policy.all_qualifier, None);
        assert!(
            spf.notes.iter().any(|n| n.contains("permerror")),
            "{:?}",
            spf.notes
        );
    }

    #[test]
    fn multiple_dmarc_records_disable_dmarc() {
        // RFC 7489 §6.6.3: more than one record → DMARC is not applied.
        let source = own_dmarc("x.test", &["v=DMARC1; p=reject", "v=DMARC1; p=none"]);
        let dmarc = build_dmarc("x.test", &source);
        assert!(dmarc.policy.present);
        assert_eq!(dmarc.policy.verdict, PostureVerdict::Absent);
        assert!(
            dmarc.notes[0].contains("2 DMARC records"),
            "{:?}",
            dmarc.notes
        );
    }

    #[test]
    fn dmarc_parsing_and_verdict() {
        let record =
            "v=DMARC1; p=reject; sp=quarantine; rua=mailto:a@x.com,mailto:b@x.com; pct=100";
        let dmarc = build_dmarc("x.com", &own_dmarc("x.com", &[record])).policy;
        assert!(dmarc.present);
        assert_eq!(dmarc.policy.as_deref(), Some("reject"));
        assert_eq!(dmarc.subdomain_policy.as_deref(), Some("quarantine"));
        assert_eq!(dmarc.percent, Some(100));
        assert_eq!(dmarc.aggregate_reports.len(), 2);
        assert_eq!(dmarc.verdict, PostureVerdict::Strict);
    }

    #[test]
    fn dmarc_none_is_weak_and_absent_is_absent() {
        let weak = build_dmarc("x.test", &own_dmarc("x.test", &["v=DMARC1; p=none"]));
        assert_eq!(weak.policy.verdict, PostureVerdict::Weak);
        assert!(weak.notes[0].contains("p=none (monitoring only)"));
        let absent = build_dmarc("x.test", &own_dmarc("x.test", &["v=spf1 -all"]));
        assert!(!absent.policy.present);
        assert_eq!(absent.policy.verdict, PostureVerdict::Absent);
    }

    #[test]
    fn dmarc_partial_pct_downgrades_one_band() {
        // Regression: `pct=` was ignored, so p=reject;pct=0 graded Strict.
        let verdict = |record: &str| {
            let dmarc = build_dmarc("x.test", &own_dmarc("x.test", &[record]));
            (dmarc.policy.verdict, dmarc.notes)
        };
        let (v, notes) = verdict("v=DMARC1; p=reject; pct=0");
        assert_eq!(v, PostureVerdict::Moderate);
        assert!(notes.iter().any(|n| n.contains("pct=0")), "{notes:?}");
        assert_eq!(
            verdict("v=DMARC1; p=quarantine; pct=50").0,
            PostureVerdict::Weak
        );
        assert_eq!(
            verdict("v=DMARC1; p=reject; pct=100").0,
            PostureVerdict::Strict
        );
        assert_eq!(verdict("v=DMARC1; p=none; pct=10").0, PostureVerdict::Weak);
    }

    #[test]
    fn inherited_dmarc_applies_sp_then_p() {
        let inherited = |txt: &str| {
            DmarcDiscovery::Found(DmarcSource {
                txts: strings(&[txt]),
                at: "org.test".to_string(),
                inherited: true,
            })
        };
        let dmarc = build_dmarc("mail.org.test", &inherited("v=DMARC1; p=none; sp=reject"));
        assert_eq!(dmarc.policy.verdict, PostureVerdict::Strict);
        assert_eq!(dmarc.policy.effective_policy.as_deref(), Some("reject"));
        assert!(dmarc.notes[0].contains("inherits"), "{:?}", dmarc.notes);
        assert!(dmarc.notes[0].contains("_dmarc.org.test"));

        let dmarc = build_dmarc("mail.org.test", &inherited("v=DMARC1; p=quarantine"));
        assert_eq!(dmarc.policy.verdict, PostureVerdict::Moderate);
        assert_eq!(dmarc.policy.effective_policy.as_deref(), Some("quarantine"));
    }

    #[test]
    fn spf_permerror_is_structured() {
        let multiple = build_spf(
            &strings(&["v=spf1 -all", "v=spf1 ~all"]),
            &SpfFollowUp::default(),
        );
        assert_eq!(
            multiple.policy.permerror,
            Some(SpfPermerror::MultipleRecords)
        );

        let heavy = build_spf(
            &strings(&["v=spf1 include:a.test -all"]),
            &SpfFollowUp {
                lookups: MAX_SPF_LOOKUPS + 1,
                ..SpfFollowUp::default()
            },
        );
        assert_eq!(heavy.policy.permerror, Some(SpfPermerror::TooManyLookups));

        let fine = build_spf(&strings(&["v=spf1 -all"]), &SpfFollowUp::default());
        assert_eq!(fine.policy.permerror, None);

        let redirect = |outcome| SpfFollowUp {
            redirect: Some(outcome),
            ..SpfFollowUp::default()
        };
        let failed = build_spf(
            &strings(&["v=spf1 redirect=_spf.example.test"]),
            &redirect(RedirectOutcome::Failed {
                target: "_spf.example.test".into(),
                reason: "no SPF record".into(),
            }),
        );
        assert_eq!(failed.policy.permerror, Some(SpfPermerror::RedirectFailed));

        // A failed DNS lookup on the chain is unknown, not a permerror.
        let unknown = build_spf(
            &strings(&["v=spf1 redirect=_spf.example.test"]),
            &redirect(RedirectOutcome::LookupFailed {
                target: "_spf.example.test".into(),
                reason: "timeout".into(),
            }),
        );
        assert_eq!(unknown.policy.verdict, PostureVerdict::Unknown);
        assert_eq!(unknown.policy.permerror, None);
    }

    #[test]
    fn spf_prefers_the_spf_record_among_txt() {
        // The apex TXT set carries a verification token AND the SPF record.
        let txts = strings(&[
            "google-site-verification=abc123",
            "v=spf1 include:_spf.google.com -all",
        ]);
        let spf = build_spf(&txts, &SpfFollowUp::default()).policy;
        assert!(spf.present);
        assert_eq!(spf.all_qualifier.as_deref(), Some("-"));
        assert_eq!(spf.verdict, PostureVerdict::Strict);
    }

    #[test]
    fn spf_redirect_parsing_prefers_all() {
        assert_eq!(
            spf_terminal("v=spf1 redirect=_spf.x.test"),
            SpfTerminal::Redirect("_spf.x.test".to_string())
        );
        assert_eq!(
            spf_terminal("v=spf1 Redirect=_spf.x.test"),
            SpfTerminal::Redirect("_spf.x.test".to_string())
        );
        // RFC 7208 §6.1: redirect is ignored when an `all` is present.
        assert_eq!(
            spf_terminal("v=spf1 redirect=_spf.x.test ~all"),
            SpfTerminal::All("~".to_string())
        );
        assert_eq!(spf_terminal("v=spf1 mx"), SpfTerminal::Neither);
    }

    #[test]
    fn bimi_and_mta_sts_parse_tags() {
        let bimi = build_bimi(&Ok(vec![
            "v=BIMI1; l=https://x.com/logo.svg; a=https://x.com/vmc.pem".into(),
        ]));
        assert!(bimi.present);
        assert_eq!(bimi.logo_url.as_deref(), Some("https://x.com/logo.svg"));
        assert_eq!(bimi.authority_url.as_deref(), Some("https://x.com/vmc.pem"));

        let mta = build_mta_sts(&Ok(vec!["v=STSv1; id=20240101T000000".into()])).policy;
        assert!(mta.present);
        assert_eq!(mta.id.as_deref(), Some("20240101T000000"));
        assert_eq!(mta.verdict, PostureVerdict::Present);
    }

    #[test]
    fn notes_flag_a_spoofable_domain() {
        // No DMARC, no SPF, no MTA-STS, no DANE → several advisory notes.
        let spf = build_spf(&[], &SpfFollowUp::default());
        let dmarc = build_dmarc("x.test", &DmarcDiscovery::NotFound);
        let mta = build_mta_sts(&Ok(Vec::new()));
        let dane = build_dane(&TlsaSets::default());
        let tls_rpt = build_tls_rpt(&Ok(Vec::new()));
        let bimi = build_bimi(&Ok(Vec::new()));
        let notes = build_notes(&spf, &dmarc, &mta, &tls_rpt, &bimi, &dane, &[]);
        assert!(
            !notes.iter().any(|n| n.contains("TLS-RPT")),
            "nothing to report on without MTA-STS or DANE: {notes:?}"
        );
        assert!(notes[0].contains("No DMARC"), "DMARC first: {notes:?}");
        assert!(notes.iter().any(|n| n.contains("No SPF")));
        assert!(notes.iter().any(|n| n.contains("MTA-STS")));
        assert!(notes.iter().any(|n| n.contains("DANE")));
    }

    // --- End to end against the scripted mock DNS fixture ----------------

    use hickory_resolver::proto::op::ResponseCode;
    use hickory_resolver::proto::rr::rdata as wire;
    use hickory_resolver::proto::rr::{Name, RData, RecordType as WireType};

    use crate::dns::test_support::{
        mock_dns_resolver, mock_dns_resolver_default, spawn_mock_dns_fn, MockReply,
    };

    fn txt(value: &str) -> MockReply {
        let txt = wire::TXT::try_new([value.as_bytes()].into_iter()).unwrap();
        MockReply::Answer(vec![RData::TXT(txt)])
    }

    fn mx(preference: u16, exchange: &str) -> RData {
        RData::MX(wire::MX::new(
            preference,
            Name::from_ascii(exchange).unwrap(),
        ))
    }

    fn tlsa() -> MockReply {
        MockReply::Answer(vec![RData::TLSA(wire::TLSA::new(
            wire::tlsa::CertUsage::from(3),
            wire::tlsa::Selector::from(1),
            wire::tlsa::Matching::from(1),
            vec![0xAB, 0xCD],
        ))])
    }

    /// Regression: SMTP DANE was looked up at `_25._tcp.<domain>`, but
    /// RFC 7672 publishes it at `_25._tcp.<MX host>` — a DANE-protected
    /// mail domain read as "no DANE".
    #[tokio::test]
    async fn dane_smtp_is_read_at_the_mx_hosts() {
        let port = spawn_mock_dns_fn(|qname, qtype| match (qname, qtype) {
            ("mail.test", WireType::MX) => {
                MockReply::Answer(vec![mx(20, "mx2.mail.test."), mx(10, "mx1.mail.test.")])
            }
            ("_25._tcp.mx2.mail.test", WireType::TLSA) => tlsa(),
            _ => MockReply::NxDomain,
        })
        .await;
        let posture = lookup_email_posture(&mock_dns_resolver_default(port), "mail.test", None)
            .await
            .unwrap();
        assert!(posture.dane.present, "{:?}", posture.dane);
        assert_eq!(posture.dane.records.len(), 1);
        assert_eq!(posture.dane.records[0].scope, "_25._tcp.mx2.mail.test");
        assert_eq!(
            posture.mx,
            MailExchangers::Hosts(vec!["mx1.mail.test".into(), "mx2.mail.test".into()])
        );
    }

    /// RFC 8461 §3.1: several `v=STSv1` records, or one that is not valid
    /// (no `id=`, or an `id=` outside 1–32 letters and digits), mean the
    /// domain has no MTA-STS policy. Both were graded `present`.
    #[test]
    fn mta_sts_needs_exactly_one_record_with_a_valid_id() {
        let build = |txts: &[&str]| build_mta_sts(&Ok(strings(txts)));

        let ok = build(&["unrelated", "v=STSv1; id=20240101T000000;"]);
        assert_eq!(ok.policy.verdict, PostureVerdict::Present);
        assert_eq!(ok.policy.id.as_deref(), Some("20240101T000000"));
        assert!(ok.notes.is_empty());

        let none = build(&["v=spf1 -all"]);
        assert!(!none.policy.present);
        assert_eq!(none.policy.verdict, PostureVerdict::Absent);
        assert!(none.notes[0].contains("not configured"), "{:?}", none.notes);

        let too_long = format!("v=STSv1; id={}", "a".repeat(33));
        for txts in [
            &["v=STSv1; id=1", "v=STSv1; id=2"][..],
            &["v=STSv1;"],
            &["v=STSv1; id="],
            &["v=STSv1; id=2024-01-01"],
            &[too_long.as_str()],
        ] {
            let ignored = build(txts);
            assert!(ignored.policy.present, "{txts:?}");
            assert_eq!(ignored.policy.verdict, PostureVerdict::Absent, "{txts:?}");
            assert_eq!(ignored.policy.id, None, "{txts:?}");
            assert_eq!(ignored.notes.len(), 1, "{txts:?}");
            assert!(ignored.notes[0].contains("RFC 8461"), "{:?}", ignored.notes);
        }
        // The one record is quoted; of several, none is "the" record.
        let lone = build(&["v=STSv1;"]);
        assert_eq!(lone.policy.record.as_deref(), Some("v=STSv1;"));
        let several = build(&["v=STSv1; id=1", "v=STSv1; id=2"]);
        assert_eq!(several.policy.record, None);

        let failed = build_mta_sts(&Err("timeout".into()));
        assert_eq!(failed.policy.verdict, PostureVerdict::Unknown);
        assert!(failed.notes[0].contains("lookup failed"));

        // An ignored MTA-STS record is no policy for TLS-RPT to report on.
        let notes = build_notes(
            &build_spf(&[], &SpfFollowUp::default()),
            &build_dmarc("x.test", &DmarcDiscovery::NotFound),
            &lone,
            &build_tls_rpt(&Ok(Vec::new())),
            &build_bimi(&Ok(Vec::new())),
            &build_dane(&TlsaSets::default()),
            &[],
        );
        assert!(!notes.iter().any(|n| n.contains("TLS-RPT")), "{notes:?}");
        assert!(
            !notes.iter().any(|n| n.contains("not configured")),
            "{notes:?}"
        );
    }

    #[test]
    fn tls_rpt_needs_exactly_one_record_with_a_destination() {
        let build = |txts: &[&str]| build_tls_rpt(&Ok(strings(txts)));

        let ok = build(&[
            "unrelated",
            "v=TLSRPTv1; rua=mailto:a@x.test, https://r.x.test/v1",
        ]);
        assert_eq!(ok.policy.verdict, PostureVerdict::Present);
        assert_eq!(
            ok.policy.report_uris,
            strings(&["mailto:a@x.test", "https://r.x.test/v1"])
        );
        assert!(ok.notes.is_empty());

        let none = build(&["v=spf1 -all"]);
        assert!(!none.policy.present);
        assert_eq!(none.policy.verdict, PostureVerdict::Absent);

        // Senders ignore both of these (RFC 8460 §3): published, not usable.
        for txts in [
            &["v=TLSRPTv1"][..],
            &[
                "v=TLSRPTv1; rua=mailto:a@x.test",
                "v=TLSRPTv1; rua=mailto:b@x.test",
            ],
        ] {
            let ignored = build(txts);
            assert!(ignored.policy.present, "{txts:?}");
            assert_eq!(ignored.policy.verdict, PostureVerdict::Absent, "{txts:?}");
            assert_eq!(ignored.notes.len(), 1, "{txts:?}");
        }

        let failed = build_tls_rpt(&Err("timeout".into()));
        assert_eq!(failed.policy.verdict, PostureVerdict::Unknown);
    }

    #[test]
    fn mx_issue_classification() {
        use MxIssueKind::*;
        let (found, none, failed) = (Some(true), Some(false), None);
        // A sound host: an address, and answered "no CNAME".
        assert_eq!(mx_issue_kind(found, none, none), None);
        assert_eq!(mx_issue_kind(none, found, none), None);
        // One family failing does not matter once the other has an address.
        assert_eq!(mx_issue_kind(found, failed, none), None);
        assert_eq!(mx_issue_kind(none, none, none), Some(Unresolvable));
        assert_eq!(mx_issue_kind(found, none, found), Some(Alias));
        // A dangling alias is reported by its worse fault.
        assert_eq!(mx_issue_kind(none, none, found), Some(Unresolvable));
        // Unknown is never a fault.
        assert_eq!(mx_issue_kind(failed, none, none), Some(LookupFailed));
        assert_eq!(mx_issue_kind(failed, failed, failed), Some(LookupFailed));
        assert_eq!(mx_issue_kind(found, found, failed), Some(LookupFailed));
    }

    /// TLS-RPT is read at `_smtp._tls`, and each MX host is checked for an
    /// address and for being an alias.
    #[tokio::test]
    async fn tls_rpt_and_mx_host_faults_are_reported() {
        use crate::dns::test_support::{a_rdata, cname_rdata, record};
        let port = spawn_mock_dns_fn(|qname, qtype| match (qname, qtype) {
            ("mail.test", WireType::MX) => MockReply::Answer(vec![
                mx(10, "ok.mail.test."),
                mx(20, "alias.mail.test."),
                mx(30, "gone.mail.test."),
                mx(40, "flaky.mail.test."),
            ]),
            ("_mta-sts.mail.test", WireType::TXT) => txt("v=STSv1; id=1"),
            ("_smtp._tls.mail.test", WireType::TXT) => txt("v=TLSRPTv1; rua=mailto:t@mail.test"),
            ("ok.mail.test", WireType::A) => MockReply::Answer(vec![a_rdata([192, 0, 2, 1])]),
            // As a recursive resolver relays an alias: the chain, then the
            // target's address.
            ("alias.mail.test", WireType::A) => MockReply::Records(vec![
                record("alias.mail.test.", 60, cname_rdata("ok.mail.test.")),
                record("ok.mail.test.", 60, a_rdata([192, 0, 2, 1])),
            ]),
            // Regression: asking for the CNAME type drew SERVFAIL from
            // Exchange Online for a host without one, so a sound host read
            // as "could not be looked up". The type is no longer asked.
            (_, WireType::CNAME) => MockReply::Rcode(ResponseCode::ServFail),
            ("gone.mail.test", _) => MockReply::NxDomain,
            ("flaky.mail.test", _) => MockReply::Rcode(ResponseCode::ServFail),
            _ => MockReply::NoData,
        })
        .await;
        let posture = lookup_email_posture(&mock_dns_resolver_default(port), "mail.test", None)
            .await
            .unwrap();
        assert_eq!(posture.tls_rpt.verdict, PostureVerdict::Present);
        assert_eq!(
            posture.tls_rpt.report_uris,
            strings(&["mailto:t@mail.test"])
        );
        let issue = |host: &str, kind| MxIssue {
            host: host.into(),
            kind,
        };
        assert_eq!(
            posture.mx_issues,
            vec![
                issue("alias.mail.test", MxIssueKind::Alias),
                issue("gone.mail.test", MxIssueKind::Unresolvable),
                issue("flaky.mail.test", MxIssueKind::LookupFailed),
            ]
        );
        assert!(
            posture.notes.iter().any(|n| n.contains("gone.mail.test")),
            "{:?}",
            posture.notes
        );
        assert!(!posture.notes.iter().any(|n| n.contains("TLS-RPT")));
    }

    #[test]
    fn report_uri_domains_are_parsed() {
        assert_eq!(
            report_uri_domain("mailto:a@Reports.Example.NET!10m").as_deref(),
            Some("reports.example.net")
        );
        assert_eq!(
            report_uri_domain(" MAILTO:a@example.org?subject=x").as_deref(),
            Some("example.org")
        );
        assert_eq!(report_uri_domain("https://example.org/report"), None);
        assert_eq!(report_uri_domain("mailto:nobody"), None);
        // Same organizational domain is in-house; duplicates collapse.
        assert_eq!(
            external_report_domains(
                "example.com",
                "v=DMARC1; p=reject; rua=mailto:a@example.com,mailto:b@mail.example.com,\
                 mailto:c@agg.example.net; ruf=mailto:d@agg.example.net,mailto:e@other.org"
            ),
            strings(&["agg.example.net", "other.org"])
        );
    }

    /// RFC 7489 §7.1: a report destination in another organization must
    /// publish `<policy domain>._report._dmarc.<destination>`. Each of the
    /// three states is told apart, and the in-house address is not asked.
    #[tokio::test]
    async fn external_dmarc_report_destinations_are_verified() {
        let port = spawn_mock_dns_fn(|qname, qtype| match (qname, qtype) {
            ("_dmarc.corp.test", WireType::TXT) => txt(
                "v=DMARC1; p=reject; rua=mailto:a@corp.test,mailto:a@yes.example,\
                 mailto:a@no.example!5m; ruf=mailto:a@flaky.example",
            ),
            ("corp.test._report._dmarc.yes.example", WireType::TXT) => txt("v=DMARC1;"),
            ("corp.test._report._dmarc.flaky.example", WireType::TXT) => {
                MockReply::Rcode(ResponseCode::ServFail)
            }
            _ => MockReply::NoData,
        })
        .await;
        let posture = lookup_email_posture(&mock_dns_resolver_default(port), "corp.test", None)
            .await
            .unwrap();
        let dest = |domain: &str, authorized| ExternalReportDestination {
            domain: domain.into(),
            authorized,
        };
        assert_eq!(
            posture.dmarc.external_reports,
            vec![
                dest("yes.example", Some(true)),
                dest("no.example", Some(false)),
                dest("flaky.example", None),
            ]
        );
        let notes: Vec<_> = posture
            .notes
            .iter()
            .filter(|n| n.contains("not authorized"))
            .collect();
        assert_eq!(notes.len(), 1, "{:?}", posture.notes);
        assert!(notes[0].contains("corp.test._report._dmarc.no.example"));
    }

    /// MTA-STS without TLS-RPT draws the advisory; a failed TLS-RPT lookup
    /// is unknown, not absent.
    #[tokio::test]
    async fn missing_and_failed_tls_rpt_are_distinguished() {
        let port = spawn_mock_dns_fn(|qname, qtype| match (qname, qtype) {
            ("_mta-sts.a.test" | "_mta-sts.b.test", WireType::TXT) => txt("v=STSv1; id=1"),
            ("_smtp._tls.b.test", WireType::TXT) => MockReply::Rcode(ResponseCode::ServFail),
            _ => MockReply::NoData,
        })
        .await;
        let resolver = mock_dns_resolver_default(port);
        let a = lookup_email_posture(&resolver, "a.test", None)
            .await
            .unwrap();
        assert_eq!(a.tls_rpt.verdict, PostureVerdict::Absent);
        assert!(a
            .notes
            .iter()
            .any(|n| n.contains("TLS-RPT is not configured")));
        let b = lookup_email_posture(&resolver, "b.test", None)
            .await
            .unwrap();
        assert_eq!(b.tls_rpt.verdict, PostureVerdict::Unknown);
        assert!(b.notes.iter().any(|n| n.contains("TLS-RPT lookup failed")));
    }

    /// A domain with no MX is its own (implicit) MX: TLSA at the domain.
    #[tokio::test]
    async fn dane_smtp_falls_back_to_the_domain_without_mx() {
        let port = spawn_mock_dns_fn(|qname, qtype| match (qname, qtype) {
            ("_25._tcp.nomx.test", WireType::TLSA) => tlsa(),
            _ => MockReply::NoData,
        })
        .await;
        let posture = lookup_email_posture(&mock_dns_resolver_default(port), "nomx.test", None)
            .await
            .unwrap();
        assert_eq!(posture.dane.records.len(), 1, "{:?}", posture.dane);
        assert_eq!(posture.dane.records[0].scope, "_25._tcp");
        assert_eq!(posture.mx, MailExchangers::Absent);
    }

    #[tokio::test]
    async fn null_mx_and_failed_mx_are_distinguished() {
        let port = spawn_mock_dns_fn(|qname, qtype| match (qname, qtype) {
            ("null.test", WireType::MX) => MockReply::Answer(vec![mx(0, ".")]),
            ("broken.test", WireType::MX) => MockReply::Rcode(ResponseCode::ServFail),
            _ => MockReply::NoData,
        })
        .await;
        let resolver = mock_dns_resolver_default(port);
        let null = lookup_email_posture(&resolver, "null.test", None)
            .await
            .unwrap();
        assert_eq!(null.mx, MailExchangers::Null);
        let broken = lookup_email_posture(&resolver, "broken.test", None)
            .await
            .unwrap();
        assert_eq!(broken.mx, MailExchangers::Unknown);
    }

    /// Regression: only `_dmarc.<domain>` was queried, so a subdomain
    /// covered by its organizational domain's record read as "No DMARC".
    #[tokio::test]
    async fn dmarc_is_inherited_from_a_parent() {
        let port = spawn_mock_dns_fn(|qname, qtype| match (qname, qtype) {
            ("_dmarc.org.test", WireType::TXT) => txt("v=DMARC1; p=none; sp=reject"),
            _ => MockReply::NxDomain,
        })
        .await;
        let posture =
            lookup_email_posture(&mock_dns_resolver_default(port), "news.mail.org.test", None)
                .await
                .unwrap();
        assert!(posture.dmarc.present);
        assert_eq!(posture.dmarc.verdict, PostureVerdict::Strict);
        assert!(
            posture
                .notes
                .iter()
                .any(|n| n.contains("inherits") && n.contains("_dmarc.org.test")),
            "{:?}",
            posture.notes
        );
    }

    /// Regression: `v=spf1 redirect=…` (no `all`) was graded Weak /
    /// "spoofable"; per RFC 7208 §6.1 the redirected record governs. Two
    /// hops are followed.
    #[tokio::test]
    async fn spf_redirect_is_followed() {
        let port = spawn_mock_dns_fn(|qname, qtype| match (qname, qtype) {
            ("brand.test", WireType::TXT) => txt("v=spf1 redirect=_spf.brand.test"),
            ("_spf.brand.test", WireType::TXT) => txt("v=spf1 redirect=_spf.esp.test"),
            ("_spf.esp.test", WireType::TXT) => txt("v=spf1 ip4:192.0.2.0/24 -all"),
            ("broken.test", WireType::TXT) => txt("v=spf1 redirect=_spf.nowhere.test"),
            _ => MockReply::NxDomain,
        })
        .await;
        let resolver = mock_dns_resolver_default(port);

        let posture = lookup_email_posture(&resolver, "brand.test", None)
            .await
            .unwrap();
        assert_eq!(
            posture.spf.verdict,
            PostureVerdict::Strict,
            "{:?}",
            posture.notes
        );
        assert_eq!(posture.spf.all_qualifier.as_deref(), Some("-"));
        assert!(posture.notes.iter().any(|n| n.contains("_spf.esp.test")));

        // A redirect to a name with no SPF record is a permerror.
        let posture = lookup_email_posture(&resolver, "broken.test", None)
            .await
            .unwrap();
        assert_eq!(posture.spf.verdict, PostureVerdict::Weak);
        assert!(
            posture.notes.iter().any(|n| n.contains("permerror")),
            "{:?}",
            posture.notes
        );
    }

    #[test]
    fn spf_lookup_terms_count_the_querying_mechanisms() {
        // include, a, mx, ptr, exists count (with any qualifier); ip4/all don't.
        let (count, targets) = spf_lookup_terms(
            "v=spf1 include:_spf.a.test ~include:_spf.b.test a a:x.test/24 MX:y.test \
             ptr exists:%{i}.z.test ip4:192.0.2.1 -all",
        );
        assert_eq!(count, 7);
        assert_eq!(targets, vec!["_spf.a.test", "_spf.b.test"]);
        // redirect= counts only when there is no `all`.
        assert_eq!(
            spf_lookup_terms("v=spf1 redirect=_spf.c.test"),
            (1, vec!["_spf.c.test".to_string()])
        );
        assert_eq!(spf_lookup_terms("v=spf1 redirect=_spf.c.test -all").0, 0);
    }

    #[test]
    fn spf_over_the_lookup_limit_is_a_permerror() {
        let record = strings(&["v=spf1 include:a.test -all"]);
        let at_limit = SpfFollowUp {
            redirect: None,
            lookups: MAX_SPF_LOOKUPS,
            ..SpfFollowUp::default()
        };
        let limit = build_spf(&record, &at_limit);
        assert_eq!(limit.policy.verdict, PostureVerdict::Strict);
        // Still valid, but the count is reported and the margin noted.
        assert_eq!(limit.policy.dns_lookups, Some(MAX_SPF_LOOKUPS));
        assert!(
            limit.notes.iter().any(|n| n.contains("10 of its 10")),
            "{:?}",
            limit.notes
        );
        let roomy = SpfFollowUp {
            redirect: None,
            lookups: 3,
            ..SpfFollowUp::default()
        };
        let roomy = build_spf(&record, &roomy);
        assert_eq!(roomy.policy.dns_lookups, Some(3));
        assert!(roomy.notes.is_empty(), "{:?}", roomy.notes);
        let over = SpfFollowUp {
            redirect: None,
            lookups: MAX_SPF_LOOKUPS + 1,
            ..SpfFollowUp::default()
        };
        let spf = build_spf(&record, &over);
        assert_eq!(spf.policy.verdict, PostureVerdict::Weak);
        assert!(
            spf.notes.iter().any(|n| n.contains("§4.6.4")),
            "{:?}",
            spf.notes
        );
    }

    /// RFC 7208 §4.6.4: the 10-lookup limit counts through includes. A
    /// `-all` record whose includes need 11 lookups is a permerror, not
    /// Strict.
    #[tokio::test]
    async fn spf_lookups_are_counted_through_includes() {
        let port = spawn_mock_dns_fn(|qname, qtype| match (qname, qtype) {
            ("heavy.test", WireType::TXT) => {
                txt("v=spf1 include:_a.heavy.test include:_b.heavy.test -all")
            }
            ("_a.heavy.test", WireType::TXT) => txt("v=spf1 a mx ptr exists:x.test a:y.test ~all"),
            ("_b.heavy.test", WireType::TXT) => txt("v=spf1 mx:m1.test mx:m2.test mx:m3.test ~all"),
            _ => MockReply::NxDomain,
        })
        .await;
        let resolver = mock_dns_resolver_default(port);

        // 2 includes + 5 terms in _a + 3 in _b = 10: at the limit, still valid.
        let posture = lookup_email_posture(&resolver, "heavy.test", None)
            .await
            .unwrap();
        assert_eq!(
            posture.spf.verdict,
            PostureVerdict::Strict,
            "{:?}",
            posture.notes
        );

        let port = spawn_mock_dns_fn(|qname, qtype| match (qname, qtype) {
            ("heavy.test", WireType::TXT) => {
                txt("v=spf1 include:_a.heavy.test include:_b.heavy.test a -all")
            }
            ("_a.heavy.test", WireType::TXT) => txt("v=spf1 a mx ptr exists:x.test a:y.test ~all"),
            ("_b.heavy.test", WireType::TXT) => txt("v=spf1 mx:m1.test mx:m2.test mx:m3.test ~all"),
            _ => MockReply::NxDomain,
        })
        .await;
        let posture = lookup_email_posture(&mock_dns_resolver_default(port), "heavy.test", None)
            .await
            .unwrap();
        assert_eq!(posture.spf.verdict, PostureVerdict::Weak);
        assert!(
            posture.notes.iter().any(|n| n.contains("§4.6.4")),
            "{:?}",
            posture.notes
        );
    }

    /// Regression: with an allowlist set, a target outside it was called a
    /// permerror.
    #[test]
    fn a_target_outside_the_allowlist_is_unknown_not_a_permerror() {
        let refused = SeerError::DomainNotAllowed {
            domain: "_spf.vendor.test".into(),
            tld: "test".into(),
        };
        assert!(matches!(unusable_target(&refused), SpfTarget::Unread(_)));
        let invalid = normalize_host("bad..name").unwrap_err();
        assert!(matches!(unusable_target(&invalid), SpfTarget::Broken(_)));
    }

    /// Regression: a failed or missing `include:` target was skipped, so the
    /// record graded Strict. A failed lookup is unknown; a target without
    /// exactly one SPF record is a permerror (RFC 7208 §5.2); a macro target
    /// is neither.
    #[tokio::test]
    async fn unreadable_includes_never_grade_clean() {
        let port = spawn_mock_dns_fn(|qname, qtype| {
            if qtype != WireType::TXT {
                return MockReply::NxDomain;
            }
            match qname {
                "failed.test" => txt("v=spf1 include:servfail.test -all"),
                "open.test" => txt("v=spf1 include:servfail.test ?all"),
                "missing.test" => txt("v=spf1 include:nowhere.test -all"),
                "nospf.test" => txt("v=spf1 include:plain.test ~all"),
                "macro.test" => txt("v=spf1 include:%{i}._ip.vendor.test -all"),
                "plain.test" => txt("just text"),
                "servfail.test" => MockReply::Rcode(ResponseCode::ServFail),
                _ => MockReply::NxDomain,
            }
        })
        .await;
        let resolver = mock_dns_resolver_default(port);
        for (domain, verdict, permerror) in [
            ("failed.test", PostureVerdict::Unknown, None),
            // Anyone may send, whatever the include holds.
            ("open.test", PostureVerdict::Weak, None),
            (
                "missing.test",
                PostureVerdict::Weak,
                Some(SpfPermerror::IncludeFailed),
            ),
            (
                "nospf.test",
                PostureVerdict::Weak,
                Some(SpfPermerror::IncludeFailed),
            ),
            ("macro.test", PostureVerdict::Strict, None),
        ] {
            let spf = lookup_email_posture(&resolver, domain, None)
                .await
                .unwrap()
                .spf;
            assert_eq!(
                (spf.verdict, spf.permerror),
                (verdict, permerror),
                "{domain}"
            );
        }
    }

    /// Regression: `include:` targets were fetched one at a time, so N
    /// includes cost N round trips. Each level is now fetched at once: every
    /// first-level target is asked before any second-level one (the
    /// one-at-a-time walk went depth-first), and the count is unchanged.
    #[tokio::test]
    async fn spf_includes_are_fetched_a_level_at_a_time() {
        use std::sync::{Arc, Mutex};
        let asked: Arc<Mutex<Vec<String>>> = Arc::default();
        let log = asked.clone();
        let port = spawn_mock_dns_fn(move |qname, qtype| {
            log.lock().unwrap().push(qname.to_string());
            match (qname, qtype) {
                ("_a.wide.test", WireType::TXT) => txt("v=spf1 include:_a2.wide.test ~all"),
                ("_b.wide.test", WireType::TXT) => txt("v=spf1 include:_b2.wide.test ~all"),
                ("_c.wide.test", WireType::TXT) => txt("v=spf1 ip4:192.0.2.1 ~all"),
                (_, WireType::TXT) => txt("v=spf1 a ~all"),
                _ => MockReply::NxDomain,
            }
        })
        .await;
        let resolver = mock_dns_resolver(port);
        let dns = Dns {
            resolver: &resolver,
            nameserver: Some("127.0.0.1"),
        };
        let record = "v=spf1 include:_a.wide.test include:_b.wide.test include:_c.wide.test -all";

        // 3 includes, 2 nested includes, and an `a` in each nested record.
        let SpfFollowUp {
            lookups, includes, ..
        } = count_spf_lookups(dns, record).await;
        assert_eq!(lookups, 7);
        // The tree: each record with the record that named it and its own cost.
        let entry = |name: &str| includes.iter().find(|i| i.name == name).unwrap();
        assert_eq!(includes.len(), 5);
        assert_eq!(entry("_a.wide.test").via, None);
        assert_eq!(entry("_a.wide.test").lookups, Some(1));
        assert_eq!(entry("_c.wide.test").lookups, Some(0));
        assert_eq!(entry("_a2.wide.test").via.as_deref(), Some("_a.wide.test"));
        let asked = asked.lock().unwrap();
        let position = |name: &str| asked.iter().position(|q| q == name).unwrap();
        let last_first = ["_a.wide.test", "_b.wide.test", "_c.wide.test"]
            .map(position)
            .into_iter()
            .max()
            .unwrap();
        let first_second = ["_a2.wide.test", "_b2.wide.test"]
            .map(position)
            .into_iter()
            .min()
            .unwrap();
        assert!(last_first < first_second, "{asked:?}");
    }

    /// Regression: a SERVFAIL on `_dmarc` or the apex TXT read as "No
    /// DMARC/SPF — trivially spoofable". A failed lookup is Unknown.
    #[tokio::test]
    async fn failed_lookups_are_unknown_not_absent() {
        let port = spawn_mock_dns_fn(|_, _| MockReply::Rcode(ResponseCode::ServFail)).await;
        let posture = lookup_email_posture(&mock_dns_resolver_default(port), "down.test", None)
            .await
            .unwrap();
        assert_eq!(posture.spf.verdict, PostureVerdict::Unknown);
        assert_eq!(posture.dmarc.verdict, PostureVerdict::Unknown);
        assert_eq!(posture.mta_sts.verdict, PostureVerdict::Unknown);
        assert_eq!(posture.bimi.verdict, PostureVerdict::Unknown);
        assert_eq!(posture.dane.verdict, PostureVerdict::Unknown);
        assert!(
            !posture.notes.iter().any(|n| n.contains("spoofable")
                || n.contains("No SPF")
                || n.contains("not configured")
                || n.contains("No DANE")),
            "{:?}",
            posture.notes
        );
        assert!(posture
            .notes
            .iter()
            .any(|n| n.contains("SPF lookup failed")));
        assert!(posture.notes.iter().any(|n| n.contains("DMARC lookup")));
    }

    /// RFC 7489 §3.2: the DMARC fallback stops at the Organizational Domain
    /// (the registrable domain), never querying `_dmarc.co.uk`.
    #[tokio::test]
    async fn dmarc_walk_stops_at_the_organizational_domain() {
        let port = spawn_mock_dns_fn(|qname, qtype| match (qname, qtype) {
            ("_dmarc.co.uk", WireType::TXT) => txt("v=DMARC1; p=reject"),
            _ => MockReply::NxDomain,
        })
        .await;
        let posture =
            lookup_email_posture(&mock_dns_resolver_default(port), "mail.example.co.uk", None)
                .await
                .unwrap();
        assert_eq!(posture.dmarc.verdict, PostureVerdict::Absent);

        // The organizational domain itself is still the fallback.
        let port = spawn_mock_dns_fn(|qname, qtype| match (qname, qtype) {
            ("_dmarc.example.co.uk", WireType::TXT) => txt("v=DMARC1; p=reject"),
            _ => MockReply::NxDomain,
        })
        .await;
        let posture = lookup_email_posture(
            &mock_dns_resolver_default(port),
            "a.mail.example.co.uk",
            None,
        )
        .await
        .unwrap();
        assert_eq!(posture.dmarc.verdict, PostureVerdict::Strict);
    }

    /// The caller's nameserver is used for every posture query (it used to
    /// hardcode the default upstream, ignoring `config.nameserver`).
    #[tokio::test]
    async fn posture_queries_the_given_nameserver() {
        let port = spawn_mock_dns_fn(|qname, qtype| match (qname, qtype) {
            ("ns.test", WireType::TXT) => txt("v=spf1 -all"),
            ("_dmarc.ns.test", WireType::TXT) => txt("v=DMARC1; p=reject"),
            _ => MockReply::NxDomain,
        })
        .await;
        // No default-nameserver seam: only the explicit spec reaches the mock.
        let posture = lookup_email_posture(&mock_dns_resolver(port), "ns.test", Some("127.0.0.1"))
            .await
            .unwrap();
        assert_eq!(posture.spf.verdict, PostureVerdict::Strict);
        assert_eq!(posture.dmarc.verdict, PostureVerdict::Strict);
    }

    /// Regression: the walk cap was counted from the left, so a name eight
    /// or more labels below the Organizational Domain never queried it and
    /// its inherited policy read as absent.
    #[tokio::test]
    async fn a_deep_name_still_reaches_the_organizational_dmarc() {
        let port = spawn_mock_dns_fn(|q, t| match (q, t) {
            ("_dmarc.example.com", WireType::TXT) => txt("v=DMARC1; p=reject"),
            _ => MockReply::NxDomain,
        })
        .await;
        let resolver = mock_dns_resolver_default(port);
        for host in ["a.b.example.com", "a.b.c.d.e.f.g.h.i.j.example.com"] {
            let posture = lookup_email_posture(&resolver, host, None).await.unwrap();
            assert_eq!(posture.dmarc.verdict, PostureVerdict::Strict, "{host}");
        }
    }

    /// Regression: a legal `redirect=` with a macro (RFC 7208 §6.1) was
    /// graded a permerror ("receivers get no usable SPF result").
    #[tokio::test]
    async fn a_macro_redirect_is_unknown_not_a_permerror() {
        let port = spawn_mock_dns_fn(|q, t| match (q, t) {
            ("macro.test", WireType::TXT) => txt("v=spf1 redirect=%{d}._spf.esp.test"),
            _ => MockReply::NxDomain,
        })
        .await;
        let posture = lookup_email_posture(&mock_dns_resolver_default(port), "macro.test", None)
            .await
            .unwrap();
        assert_eq!(posture.spf.verdict, PostureVerdict::Unknown);
        assert_eq!(posture.spf.permerror, None);
    }
}
