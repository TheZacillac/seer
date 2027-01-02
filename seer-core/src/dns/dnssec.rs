//! DNSSEC validation reporting.
//!
//! Checks the DNSSEC chain for a domain by querying DS and DNSKEY records
//! and reporting on the validation status. The records are read at the apex
//! of the zone that holds the name (found by an SOA walk), so a host inside
//! a signed zone — `api.cloudflare.com` — reports on `cloudflare.com` rather
//! than as "unsigned".
//!
//! **Bounds:** the whole check runs under one deadline of
//! [`CHECK_BUDGET_TIMEOUTS`] per-query timeouts (30s at the default 5s): the
//! SOA walk gets [`ZONE_WALK_BUDGET_TIMEOUTS`] of them, and a walk still
//! running then fails the check with a timeout rather than evaluate a guessed
//! zone; the concurrent DS and DNSKEY reads get the rest, and one cut off
//! there is reported as a failed query in `issues`.
//!
//! **No verdict without evidence:** when both the DS and the DNSKEY read fail
//! the check fails too, rather than read the empty result as "unsigned".
//!
//! **Checking disabled:** the DNSKEY read (keys and their RRSIGs in one
//! DO+CD transport query) and the SOA walk set CD, because a validating
//! upstream SERVFAILs every name in a zone whose chain is broken; without
//! CD a lapsed signature and a stale DS looked alike, and neither showed
//! its keys. The DS comes from the healthy parent and needs no CD.
//!
//! **The upstream's verdict:** this module verifies no signature, so a zone
//! whose digests match is also asked for its SOA *without* CD, which needs
//! the key set's signature and the zone data's to stand. If the validating
//! upstream SERVFAILs that, or the DNSKEY signature has expired, the zone is
//! "misconfigured": the names in it do not resolve for anyone who validates.

use std::collections::HashMap;
use std::time::Duration;

use hickory_resolver::config::ResolverConfig;
use hickory_resolver::lookup::Lookup;
use hickory_resolver::net::NetError;
use hickory_resolver::proto::dnssec::rdata::{DNSSECRData, DNSKEY, DS};
use hickory_resolver::proto::dnssec::{DigestType, PublicKey};
use hickory_resolver::proto::op::{DnsRequest, Message, ResponseCode};
use hickory_resolver::proto::rr::{Name, RData, Record, RecordType as HickoryRecordType};
use serde::{Deserialize, Serialize};
use tracing::{debug, instrument};

use super::resolver::{fqdn, google_or_pinned, FamilyResolver, RESOLVER_SENDS};
use super::transport::Transport;
use super::DEFAULT_DNS_TIMEOUT;
use crate::error::{Result, SeerError};

/// DNSSEC validation report for a domain.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DnssecReport {
    /// The domain that was checked.
    pub domain: String,
    /// Whether the domain has DNSSEC enabled.
    pub enabled: bool,
    /// Whether DS records exist at the parent zone.
    pub has_ds_records: bool,
    /// Whether DNSKEY records exist at the domain.
    pub has_dnskey_records: bool,
    /// DS records found at the parent zone.
    pub ds_records: Vec<DsInfo>,
    /// DNSKEY records found at the domain.
    pub dnskey_records: Vec<DnskeyInfo>,
    /// Validation issues found.
    pub issues: Vec<String>,
    /// Overall status: "signed", "unsigned", "partial", or "misconfigured".
    ///
    /// "signed" needs one DS validators act on that authenticates a
    /// published DNSKEY — all a validator needs (RFC 4035 §5.2), so a DS
    /// left over from a key rollover (RFC 7583) is an issue, not a failure. "misconfigured" is a
    /// DS set validators would use in which no DS matches a DNSKEY, or such a
    /// DS at the parent with no (or an unobtainable) DNSKEY behind it, or a
    /// matching DS whose DNSKEY signature has expired or whose signatures the
    /// validating upstream rejects — validating resolvers fail the zone.
    /// "partial" is a DNSKEY with no DS
    /// (an island of security), or a DS set validators ignore entirely
    /// (unsupported algorithms or digest types), which leaves the zone
    /// unsigned in their eyes.
    ///
    /// IMPORTANT: this reflects DS↔DNSKEY *digest consistency* (RFC 4509)
    /// observed over plain, unauthenticated DNS, plus the DNSKEY signature's
    /// expiry and the upstream resolver's own verdict. It does NOT verify any
    /// RRSIG signature itself, or a chain of trust to the root anchor. "signed" therefore means "the published DS and DNSKEY are
    /// digest-consistent", NOT "the records are cryptographically
    /// authenticated" — an on-path or spoofing attacker can fabricate a
    /// self-consistent DS+DNSKEY pair. Do not treat this as proof of
    /// authenticity.
    pub status: String,
    /// Whether at least one DS record validators act on (a supported
    /// algorithm and digest type) has a digest matching a published DNSKEY
    /// (RFC 4509 digest consistency) — the link a validator follows — and
    /// neither an expired signature nor the upstream fails the zone. DS
    /// records that match nothing are listed in `issues`. This is NOT
    /// signature / chain-of-trust validation — see the caveat on `status`.
    pub chain_valid: bool,
    /// Machine-readable tier describing the DEPTH of checking that was
    /// performed, so consumers don't over-trust a digest-only "signed" result.
    /// The RESULT of those checks lives in `chain_valid` / `status` / `issues`;
    /// this field says only *what was checked*.
    #[serde(default = "default_authentication_tier")]
    pub authentication_tier: AuthenticationTier,
    /// The zone's NSEC3 parameters, when it publishes an NSEC3PARAM record.
    /// `None` for an NSEC zone, an unsigned one, or a failed read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nsec3: Option<Nsec3Params>,
    /// The validity window of the DNSKEY RRset's signature the chain rests
    /// on: of the signatures by a key a DS record vouches for (of all of
    /// them when none is), the one that expires last, since a validator
    /// needs only one. `None` when no RRSIG was returned or the read failed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<SignatureValidity>,
    /// Signing choices that still validate today but put the zone at risk
    /// (each is also spelled out in `issues`). Only `signature-expired`, which
    /// fails the zone, affects `status`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub weaknesses: Vec<DnssecWeakness>,
}

impl DnssecReport {
    /// Whether a DS record validators act on has a digest matching a
    /// published key, whatever became of the signatures (`chain_valid` also
    /// needs those to stand).
    pub(crate) fn chain_digest_matches(&self) -> bool {
        self.ds_records.iter().any(ds_links)
    }
}

/// A zone's NSEC3 parameters (its NSEC3PARAM record, RFC 5155 §4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Nsec3Params {
    /// Extra hash iterations. RFC 9276 §3.1 asks for 0: more buys no
    /// secrecy, costs every validator CPU, and above a resolver's limit the
    /// zone is treated as unsigned or fails.
    pub iterations: u16,
    /// Salt length in bytes (RFC 9276 asks for none).
    pub salt_length: usize,
}

/// One RRSIG's validity window.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignatureValidity {
    pub inception: jiff::Timestamp,
    pub expiration: jiff::Timestamp,
}

/// A weak signing choice found in a zone (see [`DnssecReport::weaknesses`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DnssecWeakness {
    /// A DS or DNSKEY uses an algorithm RFC 8624 says not to sign with
    /// (RSAMD5, DSA, RSASHA1, GOST). Some validators already treat it as
    /// unsigned.
    DeprecatedAlgorithm,
    /// Every DS validators would use carries a SHA-1 digest.
    Sha1Digest,
    /// NSEC3 with more than zero iterations (RFC 9276 §3.1).
    Nsec3Iterations,
    /// The DNSKEY signature has passed its expiration: validators fail the
    /// zone.
    SignatureExpired,
    /// The DNSKEY signature has under a tenth of its validity left — a
    /// signer that re-signs on schedule never lets it get that low.
    SignatureExpiring,
    /// The zone denies names with plain NSEC records that link one real
    /// name to the next, so anyone can list every name in it (zone
    /// walking). Online signers that answer with a minimal NSEC around the
    /// queried name (RFC 4470, compact denial) are not walkable.
    NsecWalkable,
}

/// The depth of DNSSEC verification performed for a [`DnssecReport`].
///
/// This describes *what was checked*, not whether it passed — the pass/fail
/// result is carried by [`DnssecReport::chain_valid`] and `status`. It exists
/// so a consumer (or an MCP-driven LLM) does not read digest-consistency as
/// full cryptographic authentication.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AuthenticationTier {
    /// No DNSSEC records are published.
    Unsigned,
    /// DS↔DNSKEY digest consistency (RFC 4509) was checked, with the DNSKEY
    /// signature's dates and the validating upstream's answer. No RRSIG
    /// signature was verified here.
    DigestOnly,
}

fn default_authentication_tier() -> AuthenticationTier {
    AuthenticationTier::DigestOnly
}

/// Summary of a DS record.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DsInfo {
    pub key_tag: u16,
    pub algorithm: u8,
    pub digest_type: u8,
    pub digest: String,
    pub algorithm_name: String,
    pub digest_type_name: String,
    /// Whether this DS record's key_tag+algorithm matched a DNSKEY.
    pub matched_key: bool,
    /// Whether the computed digest from the matched DNSKEY equals this DS digest.
    pub digest_verified: bool,
}

/// Summary of a DNSKEY record.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DnskeyInfo {
    pub flags: u16,
    pub protocol: u8,
    pub algorithm: u8,
    /// The RFC 4034 computed key tag.
    pub key_tag: u16,
    pub is_ksk: bool,
    pub is_zsk: bool,
    pub algorithm_name: String,
}

/// Upper bound on names probed while walking up to the enclosing zone apex.
/// A negative answer usually names the apex directly (the SOA in its
/// AUTHORITY section), so the walk rarely takes more than one step.
const MAX_ZONE_WALK: usize = 8;

/// The SOA walk's deadline, in per-query timeouts. Each step is a transport
/// query, which fails over to the next server under a deadline of
/// `resolver::RESOLVER_SENDS` (two) timeouts, so an unanswered step takes
/// two; this covers two such steps — or the whole walk when the upstream
/// answers promptly. Without it a slow upstream held
/// the caller for up to [`MAX_ZONE_WALK`] × 2 timeouts before the records
/// were even asked for.
const ZONE_WALK_BUDGET_TIMEOUTS: u32 = 2 * RESOLVER_SENDS;

/// The whole check's deadline, in per-query timeouts: the walk, then the
/// concurrent DS and DNSKEY reads (two: the DS lookup may be sent twice,
/// the DNSKEY transport query fail over once).
const CHECK_BUDGET_TIMEOUTS: u32 = ZONE_WALK_BUDGET_TIMEOUTS + RESOLVER_SENDS;

/// Where [`DnssecChecker::find_zone_apex`] landed.
#[derive(Debug, PartialEq, Eq)]
enum ZoneApex {
    /// The zone apex that owns (or encloses) the name.
    Found(String),
    /// The name does not exist (NXDOMAIN) — there is no zone to walk to.
    NxDomain,
    /// The apex could not be determined; the reason, when a query failed.
    Unknown(Option<String>),
}

/// Checks DNSSEC configuration for a domain.
pub struct DnssecChecker {
    /// Plain (non-validating) resolver for the DS read; a truncated DS
    /// answer is asked again over TCP of its own servers (see
    /// `FamilyResolver::lookup`).
    resolver: FamilyResolver,
    /// The upstream `resolver` was built from: Google DNS, or a loopback mock
    /// in tests. The SOA walk, the DNSKEY read (one DO+CD transport query,
    /// which repeats a truncated reply over TCP itself, and feeds both the
    /// displayed key list and the digest verification) and the NSEC3 probes
    /// ask these servers directly.
    config: ResolverConfig,
    /// Sends the SOA walk's queries and returns the responses as sent, so
    /// the walk sees a CNAME the name owns (see `find_zone_apex`).
    transport: Transport,
    /// The per-query timeout the resolver was built with.
    timeout: Duration,
}

impl Default for DnssecChecker {
    fn default() -> Self {
        Self::new()
    }
}

/// A failed DS or DNSKEY read: what went wrong, and whether it was the
/// resolver or the check's deadline running out of time.
#[derive(Debug)]
struct ReadFailure {
    detail: String,
    timed_out: bool,
    /// The upstream answered, with an error code: evidence about the zone,
    /// which a read nothing answered is not.
    answered: bool,
}

impl From<&NetError> for ReadFailure {
    fn from(e: &NetError) -> Self {
        Self {
            detail: e.to_string(),
            timed_out: matches!(e, NetError::Timeout),
            answered: false,
        }
    }
}

impl std::fmt::Display for ReadFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.detail)
    }
}

/// A zone's DNSKEY set and the signatures over it, from one answer.
#[derive(Default)]
struct DnskeyRead {
    keys: Vec<(DNSKEY, Option<u16>)>,
    signatures: Vec<(u16, SignatureValidity)>,
}

impl DnssecChecker {
    pub fn new() -> Self {
        Self::with_config(google_or_pinned(None), DEFAULT_DNS_TIMEOUT)
    }

    /// A checker reading through `config`'s servers with `timeout` per query.
    fn with_config(config: ResolverConfig, timeout: Duration) -> Self {
        Self {
            resolver: FamilyResolver::plain(&config, timeout),
            config,
            transport: Transport::new(timeout),
            timeout,
        }
    }

    /// Builds a checker honoring `~/.seer/config.toml` (`timeouts.dns_secs`).
    /// The records are always read through the default upstream, so the
    /// configured nameserver does not apply.
    pub fn from_config(config: &crate::config::SeerConfig) -> Self {
        Self::new().with_timeout(config.dns_timeout())
    }

    /// Sets the per-query timeout.
    pub fn with_timeout(self, timeout: Duration) -> Self {
        Self::with_config(self.config, timeout)
    }

    /// Test-only: point the checker at a loopback mock server.
    #[cfg(test)]
    fn with_upstream(self, ip: std::net::IpAddr, port: u16) -> Self {
        Self::with_config(google_or_pinned(Some((ip, port))), self.timeout)
    }

    /// `zone`'s `wire_type` RRset, asked over TCP too when the answer is too
    /// big for UDP (a DNSKEY set mid-rollover) — see
    /// [`FamilyResolver::lookup`].
    async fn lookup(
        &self,
        zone: &str,
        wire_type: HickoryRecordType,
    ) -> std::result::Result<Lookup, NetError> {
        self.resolver.lookup(&fqdn(zone), wire_type).await
    }

    /// Queries the DS RRset for `zone` (served by the parent zone).
    /// NXDOMAIN/NODATA fold to an empty set; a failed query is an `Err` with
    /// a human-readable reason.
    async fn lookup_ds(&self, zone: &str) -> std::result::Result<Vec<DS>, ReadFailure> {
        match self.lookup(zone, HickoryRecordType::DS).await {
            Ok(lookup) => Ok(lookup
                .answers()
                .iter()
                .filter_map(|record| match &record.data {
                    RData::DNSSEC(DNSSECRData::DS(ds)) => Some(ds.clone()),
                    _ => None,
                })
                .collect()),
            Err(e) if e.is_no_records_found() => Ok(Vec::new()),
            Err(e) => Err(ReadFailure::from(&e)),
        }
    }

    /// Queries the DNSKEY RRset for `zone`, pairing each key with its
    /// RFC 4034 key tag (`None` when the tag cannot be computed), with the
    /// signatures over the set: the signing key's tag and the validity
    /// window of each. This one answer feeds the report's key list, the DS
    /// digest checks and the signature advisories — split over several
    /// queries, a failure of only one turned every DS into "no matching
    /// DNSKEY".
    ///
    /// One transport query with the DO bit (so the RRSIGs come back) and
    /// the CD bit: a validating upstream SERVFAILs the DNSKEY set of a zone
    /// whose chain is broken (a stale DS, a lapsed signature) unless CD is
    /// set, which would hide the very keys and signature that say why. The
    /// transport repeats a truncated reply over TCP (a set mid-rollover). A
    /// SERVFAIL counts only when a second server agrees
    /// ([`agreed_answer`](Self::agreed_answer)).
    async fn lookup_dnskeys(&self, zone: &str) -> std::result::Result<DnskeyRead, ReadFailure> {
        let qname = Name::from_ascii(fqdn(zone)).map_err(|e| ReadFailure {
            detail: format!("invalid name {zone}: {e}"),
            timed_out: false,
            answered: false,
        })?;
        let request = self
            .transport
            .dnssec_request(qname, HickoryRecordType::DNSKEY);
        let message = self.agreed_answer(&request).await?;
        match message.metadata.response_code {
            ResponseCode::NoError => {}
            ResponseCode::NXDomain => return Ok(DnskeyRead::default()),
            code => {
                return Err(ReadFailure {
                    detail: code.to_string(),
                    timed_out: false,
                    answered: true,
                })
            }
        }
        let mut read = DnskeyRead::default();
        for record in &message.answers {
            match &record.data {
                RData::DNSSEC(DNSSECRData::DNSKEY(key)) => {
                    read.keys.push((key.clone(), key.calculate_key_tag().ok()));
                }
                RData::DNSSEC(DNSSECRData::RRSIG(sig))
                    if sig.input().type_covered == HickoryRecordType::DNSKEY =>
                {
                    let at = |serial: u32| jiff::Timestamp::from_second(i64::from(serial)).ok();
                    if let (Some(inception), Some(expiration)) = (
                        at(sig.input().sig_inception.get()),
                        at(sig.input().sig_expiration.get()),
                    ) {
                        read.signatures.push((
                            sig.input().key_tag,
                            SignatureValidity {
                                inception,
                                expiration,
                            },
                        ));
                    }
                }
                _ => {}
            }
        }
        Ok(read)
    }

    /// The zone's NSEC3 parameters. `None` when it publishes no NSEC3PARAM
    /// record or the read failed: unknown, never a fault.
    async fn lookup_nsec3(&self, zone: &str) -> Option<Nsec3Params> {
        let qname = Name::from_ascii(fqdn(zone)).ok()?;
        let request = self
            .transport
            .dnssec_request(qname, HickoryRecordType::NSEC3PARAM);
        let message = self
            .transport
            .query(
                self.config.name_servers(),
                &request,
                self.transport.deadline(),
            )
            .await
            .ok()?;
        message
            .answers
            .iter()
            .find_map(|record| match &record.data {
                RData::DNSSEC(DNSSECRData::NSEC3PARAM(param)) => Some(Nsec3Params {
                    iterations: param.iterations(),
                    salt_length: param.salt().len(),
                }),
                _ => None,
            })
    }

    /// Whether the (validating) upstream SERVFAILs the zone's SOA when CD is
    /// clear: its own verdict on the signatures over the keys and the zone
    /// data, which this module does not verify. A failed read is no verdict,
    /// nor is one server's SERVFAIL ([`agreed_answer`](Self::agreed_answer)).
    async fn upstream_rejects(&self, zone: &str) -> bool {
        let Ok(qname) = Name::from_ascii(fqdn(zone)) else {
            return false;
        };
        let request = self.transport.request(qname, HickoryRecordType::SOA, true);
        self.agreed_answer(&request)
            .await
            .is_ok_and(|m| m.metadata.response_code == ResponseCode::ServFail)
    }

    /// Asks the upstream servers in turn, each once, under one deadline. The
    /// first NOERROR or NXDOMAIN wins; SERVFAIL is the answer only when two
    /// servers give it (or the only one configured), so one server's passing
    /// fault does not condemn a healthy zone. Any other code (REFUSED) is
    /// about the server, not the zone.
    async fn agreed_answer(
        &self,
        request: &DnsRequest,
    ) -> std::result::Result<Message, ReadFailure> {
        let servers = self.config.name_servers();
        let deadline = self.transport.deadline();
        let mut servfails = 0;
        let mut failures = Vec::new();
        let mut timed_out = true;
        for server in servers {
            let asked = std::slice::from_ref(server);
            match self.transport.query(asked, request, deadline).await {
                Ok(m) if m.metadata.response_code == ResponseCode::ServFail => {
                    servfails += 1;
                    if servfails == servers.len().min(2) {
                        return Ok(m);
                    }
                    timed_out = false;
                    failures.push(format!("{}: SERVFAIL", server.ip));
                }
                Ok(m)
                    if matches!(
                        m.metadata.response_code,
                        ResponseCode::NoError | ResponseCode::NXDomain
                    ) =>
                {
                    return Ok(m)
                }
                Ok(m) => {
                    timed_out = false;
                    failures.push(format!("{}: {}", server.ip, m.metadata.response_code));
                }
                Err(e) => {
                    timed_out &= e.all_timed_out();
                    failures.push(e.to_string());
                }
            }
            if tokio::time::Instant::now() >= deadline {
                break;
            }
        }
        Err(ReadFailure {
            detail: failures.join("; "),
            timed_out,
            answered: false,
        })
    }

    /// Whether the zone's denial of a random name can be walked: `Some(true)`
    /// when an NSEC record links two real names, `Some(false)` for any other
    /// denial (NSEC3, or a minimal NSEC around the queried name), `None`
    /// when the read failed. One query with the DO and CD bits.
    async fn lookup_zone_walkable(&self, zone: &str) -> Option<bool> {
        let qname = Name::from_ascii(fqdn(&format!(
            "{}.{zone}",
            crate::dns::query::random_probe_label()
        )))
        .ok()?;
        let request = self
            .transport
            .dnssec_request(qname.clone(), HickoryRecordType::A);
        let message = self
            .transport
            .query(
                self.config.name_servers(),
                &request,
                self.transport.deadline(),
            )
            .await
            .ok()?;
        Some(nsec_is_walkable(&qname, &message.authorities))
    }

    /// Finds the apex of the zone that holds `name`.
    ///
    /// DS lives at a zone cut and DNSKEY at a zone apex, so querying them at
    /// a name inside a zone (`api.cloudflare.com`) finds neither and used to
    /// report a signed zone as "unsigned". Each step asks for the SOA and
    /// reads the response with [`soa_step`]; when it names no apex the walk
    /// moves up one label (bounded by [`MAX_ZONE_WALK`], never above two
    /// labels).
    ///
    /// The queries go through `dns::transport`, not the resolver: hickory's
    /// resolver chases a CNAME and folds a negative outcome into an error
    /// that drops the chain, so a dangling `www` CNAME read as "does not
    /// exist", and a CNAME target's zone SOA was taken for the name's apex.
    /// A transport query also repeats a truncated reply over TCP itself.
    ///
    /// The SOA queries set CD, so a validating upstream answers inside a
    /// zone whose chain is broken instead of SERVFAILing every name in it.
    /// A failed SOA query is still not trusted blindly: the DS RRset is
    /// served by the healthy parent, so a DS answer still identifies the
    /// zone cut. Without one the walk stops rather than guess past the
    /// failure.
    async fn find_zone_apex(&self, name: &str) -> ZoneApex {
        let mut candidate = name;
        for step in 0..MAX_ZONE_WALK {
            let qname = match Name::from_ascii(fqdn(candidate)) {
                Ok(qname) => qname,
                Err(e) => return ZoneApex::Unknown(Some(format!("invalid name {candidate}: {e}"))),
            };
            // CD: a validating upstream SERVFAILs every name in a zone whose
            // chain is broken unless the query says it validates itself.
            let mut request = self.transport.request(qname, HickoryRecordType::SOA, true);
            request.metadata.checking_disabled = true;
            let response = self
                .transport
                .query(
                    self.config.name_servers(),
                    &request,
                    self.transport.deadline(),
                )
                .await;
            let failure = match response {
                Ok(message) => match soa_step(candidate, &message, step == 0) {
                    SoaStep::Apex(apex) => return ZoneApex::Found(apex),
                    SoaStep::NxDomain => return ZoneApex::NxDomain,
                    SoaStep::Up => None,
                    SoaStep::Failed(code) => Some(code.to_string()),
                },
                Err(no_response) => Some(no_response.to_string()),
            };
            if let Some(reason) = failure {
                return match self.lookup_ds(candidate).await {
                    Ok(ds) if !ds.is_empty() => ZoneApex::Found(candidate.to_string()),
                    _ => ZoneApex::Unknown(Some(format!(
                        "SOA query for {candidate} failed: {reason}"
                    ))),
                };
            }
            match candidate.split_once('.') {
                Some((_, parent)) if parent.contains('.') => candidate = parent,
                _ => break,
            }
        }
        ZoneApex::Unknown(None)
    }

    /// Generate a DNSSEC validation report for a domain.
    ///
    /// The DS/DNSKEY checks run at the apex of the zone enclosing `domain`,
    /// found by walking up its labels with SOA queries; when that is not
    /// `domain` itself, the first entry of `issues` names the zone that was
    /// evaluated. `DnssecReport::domain` is always the (normalized) name that
    /// was asked about.
    ///
    /// Bounded by six per-query timeouts overall (`CHECK_BUDGET_TIMEOUTS`):
    /// a walk that has not found the zone within four of them
    /// (`ZONE_WALK_BUDGET_TIMEOUTS`) is a [`SeerError::Timeout`], and a DS or
    /// DNSKEY read the deadline cuts off is a failed query in `issues`.
    ///
    /// When both the DS and the DNSKEY query fail there is nothing to judge,
    /// so the check fails ([`SeerError::Timeout`] if both ran out of time,
    /// else [`SeerError::DnsError`]) rather than report "unsigned".
    #[instrument(skip(self), fields(domain = %domain))]
    pub async fn check(&self, domain: &str) -> Result<DnssecReport> {
        // `normalize_host`, not `normalize_domain`: the zone walk below
        // decides where the records live, so `www.` must not be pre-stripped
        // (a `www` zone cut, however rare, would otherwise be skipped).
        let domain = crate::validation::normalize_host(domain)?;
        // The walk and the DS/DNSKEY reads go straight to the upstream; a
        // special-use name (`.onion`, `.invalid`) must never be sent there
        // (RFC 7686), and has no delegation to check.
        if crate::dns::query::answered_locally(&domain) {
            return Err(SeerError::InvalidInput(format!(
                "{domain} is a special-use name (RFC 6761) that is never sent to DNS servers, \
                 so it has no DNSSEC chain to check"
            )));
        }
        debug!(domain = %domain, "Checking DNSSEC");

        // One deadline for the whole check; the walk must end early enough
        // to leave the DS/DNSKEY reads theirs.
        let started = tokio::time::Instant::now();
        let walk_budget = self.timeout.saturating_mul(ZONE_WALK_BUDGET_TIMEOUTS);
        let budget = self.timeout.saturating_mul(CHECK_BUDGET_TIMEOUTS);
        let apex = tokio::time::timeout_at(started + walk_budget, self.find_zone_apex(&domain))
            .await
            .map_err(|_| {
                // No zone to report on: evaluating a guessed one could read
                // a signed zone as unsigned.
                SeerError::Timeout(format!(
                    "DNSSEC check for {domain} gave up after {walk_budget:?} without finding \
                     the zone that holds it"
                ))
            })?;

        let mut issues = Vec::new();
        let zone = match apex {
            ZoneApex::Found(zone) => {
                if zone != domain {
                    issues.push(format!(
                        "{domain} is not a zone apex \u{2014} DS/DNSKEY were evaluated at its \
                         enclosing zone {zone}"
                    ));
                }
                zone
            }
            ZoneApex::NxDomain => {
                issues.push(format!("{domain} does not exist (NXDOMAIN)"));
                domain.clone()
            }
            ZoneApex::Unknown(reason) => {
                // Fall back to the pre-walk behaviour: the name with `www.`
                // stripped (`www` is virtually never a zone cut).
                let fallback = crate::validation::normalize_domain(&domain)?;
                if let Some(reason) = reason {
                    issues.push(format!(
                        "could not determine the zone enclosing {domain} ({reason}); \
                         evaluated {fallback}"
                    ));
                }
                fallback
            }
        };

        // DS (at the parent) and DNSKEY (at the apex), concurrently, by the
        // check's deadline; one cut off is a failed query.
        let deadline = started + budget;
        let out_of_time = || ReadFailure {
            detail: format!("timed out \u{2014} the check's {budget:?} budget ran out"),
            timed_out: true,
            answered: false,
        };
        // The NSEC3 parameters and the DNSKEY signature ride along: they
        // only add advisories, so a failed or late read is simply `None`.
        let (ds_result, dnskey_result, nsec3, walkable, rejected) = tokio::join!(
            tokio::time::timeout_at(deadline, self.lookup_ds(&zone)),
            tokio::time::timeout_at(deadline, self.lookup_dnskeys(&zone)),
            tokio::time::timeout_at(deadline, self.lookup_nsec3(&zone)),
            tokio::time::timeout_at(deadline, self.lookup_zone_walkable(&zone)),
            tokio::time::timeout_at(deadline, self.upstream_rejects(&zone)),
        );
        let nsec3 = nsec3.ok().flatten();
        let walkable = walkable.ok().flatten() == Some(true);
        let ds_result = ds_result.unwrap_or_else(|_| Err(out_of_time()));
        let dnskey_result = dnskey_result.unwrap_or_else(|_| Err(out_of_time()));
        // With neither record set read there is no evidence either way:
        // "unsigned" would be a verdict on a zone never seen.
        if let (Err(ds), Err(dnskey)) = (&ds_result, &dnskey_result) {
            let detail =
                format!("DNSSEC check for {zone} read neither DS ({ds}) nor DNSKEY ({dnskey})");
            return Err(if ds.timed_out && dnskey.timed_out {
                SeerError::Timeout(detail)
            } else {
                SeerError::DnsError(detail)
            });
        }
        // A failed DS read is never evidence that the parent has no DS, so
        // the chain cannot be judged at all. A DNSKEY read that timed out is
        // likewise no evidence; only an answered failure (a SERVFAIL even
        // with checking disabled) is judged below.
        if let Err(ds) = &ds_result {
            let detail = format!("DNSSEC check for {zone} could not read DS at the parent ({ds})");
            return Err(if ds.timed_out {
                SeerError::Timeout(detail)
            } else {
                SeerError::DnsError(detail)
            });
        }
        if let Err(dnskey) = &dnskey_result {
            if !dnskey.answered {
                let detail = format!("DNSSEC check for {zone} could not read DNSKEY ({dnskey})");
                return Err(if dnskey.timed_out {
                    SeerError::Timeout(detail)
                } else {
                    SeerError::DnsError(detail)
                });
            }
        }
        let ds_records = ds_result.unwrap_or_default();
        let dnskey_query_failed = dnskey_result.is_err();
        let DnskeyRead {
            keys: dnskeys,
            signatures,
        } = dnskey_result.unwrap_or_else(|e| {
            issues.push(format!("DNSKEY query failed: {e}"));
            DnskeyRead::default()
        });

        let has_ds = !ds_records.is_empty();
        let has_dnskey = !dnskeys.is_empty();

        // (key_tag, algorithm) -> candidate DNSKEYs. Multiple DNSKEYs can
        // share a key tag (RFC 4034 §5.1). Keys whose tag cannot be computed
        // cannot be matched.
        let mut dnskey_map: HashMap<(u16, u8), Vec<&DNSKEY>> = HashMap::new();
        for (key, tag) in &dnskeys {
            if let Some(tag) = tag {
                dnskey_map
                    .entry((*tag, u8::from(key.public_key().algorithm())))
                    .or_default()
                    .push(key);
            }
        }

        let dnskey_info: Vec<DnskeyInfo> = dnskeys
            .iter()
            .map(|(key, tag)| {
                let flags = key.flags();
                let algorithm = u8::from(key.public_key().algorithm());
                let is_sep = flags & 0x0001 != 0;
                let is_zone = flags & 0x0100 != 0;
                DnskeyInfo {
                    flags,
                    // Protocol is always 3 for DNSSEC (RFC 4034)
                    protocol: 3,
                    algorithm,
                    key_tag: tag.unwrap_or(0),
                    is_ksk: is_sep && is_zone,
                    is_zsk: is_zone && !is_sep,
                    algorithm_name: algorithm_name(algorithm),
                }
            })
            .collect();

        // Build Name for digest computation (the DNSKEY owner = the apex).
        let zone_name = Name::from_ascii(&zone).unwrap_or_else(|_| {
            Name::from_ascii("invalid.").expect("hardcoded fallback name is valid")
        });

        // Parse DS record info with cross-validation
        let ds_info: Vec<DsInfo> = ds_records
            .iter()
            .map(|ds| {
                let key_tag = ds.key_tag();
                let algorithm = u8::from(ds.algorithm());
                let digest_type = u8::from(ds.digest_type());
                let mut matched_key = false;
                let mut digest_verified = false;

                // Try to match this DS to a DNSKEY (multiple candidates possible
                // due to key tag collisions per RFC 4034 Section 5.1)
                if let Some(candidates) = dnskey_map.get(&(key_tag, algorithm)) {
                    matched_key = true;

                    // Try each candidate DNSKEY until one verifies. Only a
                    // digest type our crypto backend can compute yields a
                    // meaningful verified/mismatch verdict; an unsupported
                    // type (e.g. GOST) is "not evaluated", NOT a mismatch —
                    // flagging it as a mismatch would mark an otherwise-valid
                    // signed zone as misconfigured.
                    match Self::to_hickory_digest_type(digest_type) {
                        Some(hickory_dt) => {
                            digest_verified = candidates.iter().any(|candidate| {
                                candidate
                                    .to_digest(&zone_name, hickory_dt)
                                    .is_ok_and(|computed| computed.as_ref() == ds.digest())
                            });
                            if !digest_verified {
                                issues.push(format!(
                                    "DS record (key_tag={}) digest mismatch \u{2014} registry and DNS keys do not match",
                                    key_tag
                                ));
                            }
                        }
                        None => {
                            issues.push(format!(
                                "DS record (key_tag={}) uses unsupported digest type {} \u{2014} cannot verify",
                                key_tag, digest_type
                            ));
                        }
                    }
                } else if has_dnskey {
                    issues.push(format!(
                        "DS record (key_tag={}) has no matching DNSKEY",
                        key_tag
                    ));
                }

                DsInfo {
                    key_tag,
                    algorithm,
                    digest_type,
                    digest: super::rdata::hex_upper(ds.digest()),
                    algorithm_name: algorithm_name(algorithm),
                    digest_type_name: digest_type_name(digest_type),
                    matched_key,
                    digest_verified,
                }
            })
            .collect();

        // Check for KSK orphans (DNSKEY KSKs with no corresponding DS)
        let ds_key_tags: std::collections::HashSet<u16> =
            ds_info.iter().map(|ds| ds.key_tag).collect();
        for key in &dnskey_info {
            if key.is_ksk && !ds_key_tags.contains(&key.key_tag) {
                issues.push(format!(
                    "DNSKEY (key_tag={}) is a KSK with no corresponding DS record",
                    key.key_tag
                ));
            }
        }

        issues.extend(deprecation_issues(&ds_info, &dnskey_info));

        let (chain_valid, status) = derive_chain_status(&ds_info, has_dnskey);

        // Structural explanations for the non-"signed" verdicts.
        if has_ds && status == "partial" {
            issues.push(
                "DS records exist at the parent, but every one uses an algorithm or digest \
                 type validating resolvers do not support \u{2014} the zone is treated as unsigned"
                    .to_string(),
            );
        } else if has_ds && !has_dnskey {
            issues.push(if dnskey_query_failed {
                "DS records exist at the parent but the DNSKEY query failed, even with \
                 checking disabled \u{2014} validating resolvers are likely failing this zone"
                    .to_string()
            } else {
                "DS records exist at the parent but the zone publishes no DNSKEY \u{2014} \
                 validating resolvers will fail (SERVFAIL) this zone"
                    .to_string()
            });
        }
        if !has_ds && has_dnskey {
            issues.push(
                "DNSKEY records exist but no DS records at parent - DNSSEC chain incomplete"
                    .to_string(),
            );
        }

        // Advisories on a zone that has keys; without any there is nothing
        // signed for them to describe.
        let (nsec3, signature) = if has_dnskey {
            (nsec3, governing_signature(&signatures, &ds_info))
        } else {
            (None, None)
        };
        let mut weaknesses = find_weaknesses(
            &ds_info,
            &dnskey_info,
            nsec3,
            signature,
            jiff::Timestamp::now(),
        );
        if has_dnskey && walkable {
            weaknesses.push(DnssecWeakness::NsecWalkable);
        }
        issues.extend(hygiene_issues(&weaknesses, nsec3, signature));

        // The digests match, but validators fail the zone all the same: its
        // signatures are expired, not yet valid, wrong or missing.
        let expired = weaknesses.contains(&DnssecWeakness::SignatureExpired);
        let (chain_valid, status) = if status == "signed" && (rejected.unwrap_or(false) || expired)
        {
            if !expired {
                issues.push(
                    "the DS matches a published DNSKEY, but a validating resolver rejects the \
                     zone (SERVFAIL) \u{2014} its signatures are expired, not yet valid, wrong \
                     or missing"
                        .to_string(),
                );
            }
            (false, "misconfigured")
        } else {
            (chain_valid, status)
        };

        let enabled = has_ds || has_dnskey;
        let authentication_tier = if enabled {
            AuthenticationTier::DigestOnly
        } else {
            AuthenticationTier::Unsigned
        };

        Ok(DnssecReport {
            domain,
            enabled,
            has_ds_records: has_ds,
            has_dnskey_records: has_dnskey,
            ds_records: ds_info,
            dnskey_records: dnskey_info,
            issues,
            status: status.to_string(),
            chain_valid,
            authentication_tier,
            nsec3,
            signature,
            weaknesses,
        })
    }

    /// Converts a DS digest type number to hickory's DigestType.
    ///
    /// hickory 0.26 made `DigestType` `non_exhaustive` and removed the
    /// fallible `from_u8` constructor in favour of `From<u8>`, which
    /// returns `DigestType::Unknown(_)` for unsupported types. We
    /// preserve the original 0.24 behaviour of refusing to attempt
    /// digest computation for unsupported types.
    fn to_hickory_digest_type(digest_type: u8) -> Option<DigestType> {
        let dt = DigestType::from(digest_type);
        if dt.is_supported() {
            Some(dt)
        } else {
            None
        }
    }
}

/// Derives `(chain_valid, status)` from the DS cross-validation results and
/// whether the zone publishes a DNSKEY RRset. Pure, so the verdict policy is
/// unit-testable without DNS.
///
/// Vocabulary deliberately avoids "secure"/"insecure": we verify only
/// DS<->DNSKEY digest consistency, NOT RRSIG signatures, so we report the
/// observable FACT (the zone is signed / unsigned) rather than a validated
/// security state. See the `status` field doc on [`DnssecReport`].
fn derive_chain_status(ds_info: &[DsInfo], has_dnskey: bool) -> (bool, &'static str) {
    let has_ds = !ds_info.is_empty();

    // One DS that authenticates a DNSKEY is all a validator needs (RFC 4035
    // §5.2): during a double-DS rollover (RFC 7583) the parent lists a DS
    // for a key the zone no longer (or does not yet) publish, and the zone
    // still validates. Unmatched DS records are reported as issues.
    // Only a DS validators act on links (RFC 4035 §5.2): one they ignore
    // leaves the zone unsigned in their eyes, however well its digest matches.
    let chain_valid = has_dnskey && ds_info.iter().any(ds_links);

    let status = match (has_ds, has_dnskey) {
        (true, true) if chain_valid => "signed",
        // A DS the parent publishes tells validating resolvers to expect a
        // signed zone; when none authenticates a DNSKEY (no key behind them,
        // their query failed — a validating upstream SERVFAILs a broken
        // chain — or every digest mismatches) they fail the zone outright.
        // That is a broken zone, not a "partial" one — unless no DS is
        // usable by validators, in which case they treat the zone as
        // unsigned (RFC 4035 §5.2), with or without a DNSKEY.
        (true, _) if ds_info.iter().any(ds_is_validatable) => "misconfigured",
        (true, _) => "partial",
        // An island of security: signed, but no chain from the parent.
        (false, true) => "partial",
        (false, false) => "unsigned",
    };
    (chain_valid, status)
}

/// Whether a validating resolver would act on this DS: its DNSKEY algorithm
/// is one validators implement (RFC 8624 §3.1 MUST/RECOMMENDED/commonly
/// deployed: RSASHA1, RSASHA1-NSEC3-SHA1, RSASHA256, RSASHA512, ECDSA
/// P-256/P-384, Ed25519, Ed448) and its digest type is SHA-1/256/384. A DS
/// failing either is ignored by validators (RFC 4035 §5.2, RFC 6840 §5.2).
fn ds_is_validatable(ds: &DsInfo) -> bool {
    matches!(ds.algorithm, 5 | 7 | 8 | 10 | 13 | 14 | 15 | 16)
        && matches!(ds.digest_type, 1 | 2 | 4)
}

/// Whether `ds` links the parent to a published key for a validator: one
/// it acts on ([`ds_is_validatable`]) whose digest matches that key.
fn ds_links(ds: &DsInfo) -> bool {
    ds_is_validatable(ds) && ds.matched_key && ds.digest_verified
}

/// DNSSEC algorithms that must not (1, 3, 6) or should no longer (5, 7, 12)
/// be used for signing (RFC 8624 §3.1), matching the "(deprecated)" labels
/// from [`algorithm_name`].
fn is_deprecated_algorithm(algorithm: u8) -> bool {
    matches!(algorithm, 1 | 3 | 5 | 6 | 7 | 12)
}

/// Deprecated-algorithm and SHA-1-digest advisories for the published DS and
/// DNSKEY records. Pure.
fn deprecation_issues(ds_info: &[DsInfo], dnskey_info: &[DnskeyInfo]) -> Vec<String> {
    let mut issues = Vec::new();
    for ds in ds_info {
        if is_deprecated_algorithm(ds.algorithm) {
            issues.push(format!(
                "DS record uses deprecated algorithm {} ({})",
                ds.algorithm, ds.algorithm_name
            ));
        }
        if ds.digest_type == 1 {
            issues.push(
                "DS record uses SHA-1 digest (type 1) - consider upgrading to SHA-256 (type 2)"
                    .to_string(),
            );
        }
    }
    for key in dnskey_info {
        if is_deprecated_algorithm(key.algorithm) {
            issues.push(format!(
                "DNSKEY record uses deprecated algorithm {} ({})",
                key.algorithm, key.algorithm_name
            ));
        }
    }
    issues
}

/// The signature the chain of trust rests on (see
/// [`DnssecReport::signature`]). Pure.
fn governing_signature(
    signatures: &[(u16, SignatureValidity)],
    ds: &[DsInfo],
) -> Option<SignatureValidity> {
    let vouched_for = |tag: u16| ds.iter().any(|d| d.key_tag == tag && ds_links(d));
    let latest = |windows: &mut dyn Iterator<Item = SignatureValidity>| {
        windows.max_by_key(|validity| validity.expiration)
    };
    latest(
        &mut signatures
            .iter()
            .filter(|(tag, _)| vouched_for(*tag))
            .map(|(_, validity)| *validity),
    )
    .or_else(|| latest(&mut signatures.iter().map(|(_, validity)| *validity)))
}

/// The weak signing choices in a zone, in a fixed order. Pure.
///
/// A signature is "expiring" with under a tenth of its validity window
/// left. A fixed number of days would misread zones signed on the fly,
/// whose signatures only ever live a day or two; every scheduled signer
/// re-signs with a fifth of the window or more still to run.
fn find_weaknesses(
    ds_info: &[DsInfo],
    dnskey_info: &[DnskeyInfo],
    nsec3: Option<Nsec3Params>,
    signature: Option<SignatureValidity>,
    now: jiff::Timestamp,
) -> Vec<DnssecWeakness> {
    let mut out = Vec::new();
    if ds_info
        .iter()
        .any(|ds| is_deprecated_algorithm(ds.algorithm))
        || dnskey_info
            .iter()
            .any(|key| is_deprecated_algorithm(key.algorithm))
    {
        out.push(DnssecWeakness::DeprecatedAlgorithm);
    }
    let mut usable = ds_info.iter().filter(|ds| ds_is_validatable(ds)).peekable();
    let linked = usable.peek().is_some();
    if linked && usable.all(|ds| ds.digest_type == 1) {
        out.push(DnssecWeakness::Sha1Digest);
    }
    if nsec3.is_some_and(|params| params.iterations > 0) {
        out.push(DnssecWeakness::Nsec3Iterations);
    }
    if let Some(validity) = signature.filter(|_| linked) {
        let window = validity.expiration.as_second() - validity.inception.as_second();
        let left = validity.expiration.as_second() - now.as_second();
        if left <= 0 {
            out.push(DnssecWeakness::SignatureExpired);
        } else if window > 0 && left < window / 10 {
            out.push(DnssecWeakness::SignatureExpiring);
        }
    }
    out
}

/// The `issues` lines for the weaknesses the deprecation advisories do not
/// already word (algorithms and SHA-1 digests are listed per record).
fn hygiene_issues(
    weaknesses: &[DnssecWeakness],
    nsec3: Option<Nsec3Params>,
    signature: Option<SignatureValidity>,
) -> Vec<String> {
    let expiration = signature.map(|validity| validity.expiration.to_string());
    let expiration = expiration.as_deref().unwrap_or("an unknown time");
    weaknesses
        .iter()
        .filter_map(|weakness| match weakness {
            DnssecWeakness::Nsec3Iterations => Some(format!(
                "NSEC3 uses {} extra iterations \u{2014} RFC 9276 asks for 0, and resolvers \
                 treat a zone above their limit as unsigned",
                nsec3.map_or(0, |params| params.iterations)
            )),
            DnssecWeakness::SignatureExpired => Some(format!(
                "the DNSKEY signature expired at {expiration} \u{2014} validating resolvers \
                 fail this zone"
            )),
            DnssecWeakness::SignatureExpiring => Some(format!(
                "the DNSKEY signature expires at {expiration}, with under a tenth of its \
                 validity left \u{2014} the zone is not being re-signed on schedule"
            )),
            DnssecWeakness::NsecWalkable => Some(
                "the zone denies names with plain NSEC records, so every name in it can be \
                 listed (zone walking)"
                    .to_string(),
            ),
            DnssecWeakness::DeprecatedAlgorithm | DnssecWeakness::Sha1Digest => None,
        })
        .collect()
}

/// True when an NSEC record in a denial of `qname` links two real names.
/// A minimal NSEC (RFC 4470 white lies, black lies, RFC 9824 compact
/// denial) is owned by `qname` or names a successor under it
/// (`\000.qname`), so it reveals nothing. Pure.
fn nsec_is_walkable(qname: &Name, authority: &[Record]) -> bool {
    authority.iter().any(|record| match &record.data {
        RData::DNSSEC(DNSSECRData::NSEC(nsec)) => {
            !qname.zone_of(&record.name) && !qname.zone_of(nsec.next_domain_name())
        }
        _ => false,
    })
}

/// The ASCII owner name of a DNS record: lowercase, no trailing root dot.
/// `to_ascii`, not `to_string` — `Display` decodes `xn--` labels to Unicode.
fn normalize_owner(name: &Name) -> String {
    crate::dns::dns_name_key(&name.to_ascii())
}

/// True when `owner` is `name` itself or one of its ancestors (label-wise).
/// Both are lowercase ASCII without a trailing dot.
fn is_self_or_ancestor(owner: &str, name: &str) -> bool {
    !owner.is_empty() && super::in_zone(name, owner)
}

/// What one SOA response says about the walk's `candidate`.
#[derive(Debug, PartialEq, Eq)]
enum SoaStep {
    /// The apex of the zone holding `candidate`.
    Apex(String),
    /// `candidate` does not exist.
    NxDomain,
    /// No apex named here: ask the parent.
    Up,
    /// The query failed with this response code (SERVFAIL, REFUSED, …).
    Failed(ResponseCode),
}

/// Reads an SOA response for `candidate`, exactly as the server sent it.
///
/// A CNAME owned by `candidate` comes first: an alias is never a zone apex
/// (RFC 1034 §3.6.2), and the response code and any SOA beside it describe
/// the chain's target (RFC 6604 §2), so the walk moves up. Otherwise an
/// NXDOMAIN on the name asked about (`first`) means it does not exist; any
/// other non-NOERROR code is a failed query; and an SOA owned by `candidate`
/// or by an ancestor (a negative answer's AUTHORITY section) names the apex.
fn soa_step(candidate: &str, message: &Message, first: bool) -> SoaStep {
    let owns_cname = message
        .answers
        .iter()
        .any(|r| matches!(r.data, RData::CNAME(_)) && normalize_owner(&r.name) == candidate);
    if owns_cname {
        return SoaStep::Up;
    }
    match message.metadata.response_code {
        ResponseCode::NoError => {}
        ResponseCode::NXDomain if first => return SoaStep::NxDomain,
        // An ancestor reported missing would contradict the name below it;
        // its AUTHORITY SOA still names the zone the server answers for.
        ResponseCode::NXDomain => {}
        code => return SoaStep::Failed(code),
    }
    match soa_apex(
        candidate,
        message.answers.iter().chain(&message.authorities),
    ) {
        Some(apex) => SoaStep::Apex(apex),
        None => SoaStep::Up,
    }
}

/// The zone apex named by an SOA among `records`: an SOA owned by `name`
/// itself, or (in a negative answer's AUTHORITY section) by an ancestor of
/// `name`. Anything else — e.g. the SOA of a CNAME target's zone — is ignored.
fn soa_apex<'a>(name: &str, records: impl Iterator<Item = &'a Record>) -> Option<String> {
    records
        .filter(|record| matches!(record.data, RData::SOA(_)))
        .map(|record| normalize_owner(&record.name))
        .find(|owner| is_self_or_ancestor(owner, name))
}

/// Maps a DNSSEC algorithm number to a human-readable name. Numbers come
/// from the IANA "DNSSEC Algorithm Numbers" registry. Algorithm 9 is
/// reserved (not assigned). 7 and 12 are operationally discouraged per
/// RFC 8624; we flag both as deprecated.
fn algorithm_name(algo: u8) -> String {
    match algo {
        1 => "RSA/MD5 (deprecated)".to_string(),
        3 => "DSA/SHA-1 (deprecated)".to_string(),
        5 => "RSA/SHA-1 (deprecated)".to_string(),
        6 => "DSA-NSEC3-SHA1 (deprecated)".to_string(),
        7 => "RSASHA1-NSEC3-SHA1 (deprecated)".to_string(),
        8 => "RSA/SHA-256".to_string(),
        10 => "RSA/SHA-512".to_string(),
        12 => "ECC-GOST (deprecated)".to_string(),
        13 => "ECDSA P-256/SHA-256".to_string(),
        14 => "ECDSA P-384/SHA-384".to_string(),
        15 => "Ed25519".to_string(),
        16 => "Ed448".to_string(),
        _ => format!("Unknown ({})", algo),
    }
}

fn digest_type_name(dtype: u8) -> String {
    match dtype {
        1 => "SHA-1".to_string(),
        2 => "SHA-256".to_string(),
        4 => "SHA-384".to_string(),
        _ => format!("Unknown ({})", dtype),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_algorithm_names() {
        assert_eq!(algorithm_name(8), "RSA/SHA-256");
        assert_eq!(algorithm_name(13), "ECDSA P-256/SHA-256");
        assert_eq!(algorithm_name(15), "Ed25519");
        assert!(algorithm_name(5).contains("deprecated"));
    }

    #[test]
    fn test_digest_type_names() {
        assert_eq!(digest_type_name(1), "SHA-1");
        assert_eq!(digest_type_name(2), "SHA-256");
    }

    #[test]
    fn default_tier_is_digest_only() {
        // Reports deserialized without the field default to digest-only.
        assert_eq!(
            default_authentication_tier(),
            AuthenticationTier::DigestOnly
        );
    }

    #[test]
    fn from_config_applies_dns_timeout() {
        let mut config = crate::config::SeerConfig::default();
        config.timeouts.dns_secs = 9;
        assert_eq!(
            DnssecChecker::from_config(&config).timeout,
            Duration::from_secs(9)
        );
    }

    #[test]
    fn test_report_serialization() {
        let report = DnssecReport {
            domain: "example.com".to_string(),
            enabled: true,
            has_ds_records: true,
            has_dnskey_records: true,
            ds_records: vec![DsInfo {
                key_tag: 12345,
                algorithm: 13,
                digest_type: 2,
                digest: "ABCDEF".to_string(),
                algorithm_name: "ECDSA P-256/SHA-256".to_string(),
                digest_type_name: "SHA-256".to_string(),
                matched_key: true,
                digest_verified: true,
            }],
            dnskey_records: vec![DnskeyInfo {
                flags: 257,
                protocol: 3,
                algorithm: 13,
                key_tag: 12345,
                is_ksk: true,
                is_zsk: false,
                algorithm_name: "ECDSA P-256/SHA-256".to_string(),
            }],
            issues: vec![],
            status: "signed".to_string(),
            chain_valid: true,
            authentication_tier: AuthenticationTier::DigestOnly,
            nsec3: None,
            signature: None,
            weaknesses: vec![],
        };
        let json = serde_json::to_string(&report).unwrap();
        assert!(json.contains("\"enabled\":true"));
        assert!(json.contains("\"chain_valid\":true"));
        assert!(json.contains("\"matched_key\":true"));
        assert!(json.contains("\"digest_verified\":true"));
        assert!(json.contains("\"key_tag\":12345"));
    }

    fn ds(key_tag: u16, algorithm: u8, digest_type: u8, matched: bool, verified: bool) -> DsInfo {
        DsInfo {
            key_tag,
            algorithm,
            digest_type,
            digest: "ABCDEF".to_string(),
            algorithm_name: algorithm_name(algorithm),
            digest_type_name: digest_type_name(digest_type),
            matched_key: matched,
            digest_verified: verified,
        }
    }

    // --- derive_chain_status: the verdict policy, pure --------------------
    //
    // These replace three tests that built a `DnssecReport` with
    // `chain_valid`/`status` already filled in and asserted them back (they
    // could not fail). The derivation is now a pure function under test.

    #[test]
    fn chain_status_signed_when_every_computable_ds_verifies() {
        let all = [ds(12345, 13, 2, true, true), ds(12345, 13, 4, true, true)];
        assert_eq!(derive_chain_status(&all, true), (true, "signed"));
    }

    #[test]
    fn chain_status_misconfigured_when_ds_unmatched() {
        let unmatched = [ds(65000, 13, 2, false, false)];
        assert_eq!(
            derive_chain_status(&unmatched, true),
            (false, "misconfigured")
        );
    }

    #[test]
    fn chain_status_misconfigured_on_digest_mismatch() {
        let mismatch = [ds(12345, 13, 2, true, false)];
        assert_eq!(
            derive_chain_status(&mismatch, true),
            (false, "misconfigured")
        );
    }

    #[test]
    fn chain_status_one_authenticating_ds_is_enough() {
        // Regression: any computable DS that failed made the zone
        // "misconfigured", although validators need only one DS that
        // authenticates a DNSKEY (RFC 4035 §5.2) — the parent's DS set during
        // a double-DS key rollover (RFC 7583) holds one for a key the zone
        // does not publish yet (or any more).
        let rollover = [ds(1, 13, 2, true, true), ds(2, 13, 2, false, false)];
        assert_eq!(derive_chain_status(&rollover, true), (true, "signed"));
        let mixed = [ds(1, 13, 2, true, true), ds(2, 13, 2, true, false)];
        assert_eq!(derive_chain_status(&mixed, true), (true, "signed"));
    }

    #[test]
    fn chain_status_uncomputable_digest_alone_is_partial() {
        // Regression: a DS set whose only digest is one validators do not
        // implement (GOST, type 3) was "misconfigured" beside a DNSKEY but
        // "partial" without one. Validators ignore such a set (RFC 4035
        // §5.2) and treat the zone as unsigned either way.
        let gost_only = [ds(1, 13, 3, true, false)];
        assert_eq!(derive_chain_status(&gost_only, true), (false, "partial"));
        assert_eq!(derive_chain_status(&gost_only, false), (false, "partial"));
        let with_sha256 = [ds(1, 13, 3, true, false), ds(1, 13, 2, true, true)];
        assert_eq!(derive_chain_status(&with_sha256, true), (true, "signed"));
    }

    #[test]
    fn chain_status_ds_without_dnskey_is_misconfigured() {
        // Regression: this was "partial" (yellow), yet validating resolvers
        // SERVFAIL a zone whose parent publishes a DS with no DNSKEY behind
        // it — including when a validating upstream SERVFAILs the DNSKEY
        // query itself, which folds to "no DNSKEY" here.
        let stale = [ds(12345, 13, 2, false, false)];
        assert_eq!(derive_chain_status(&stale, false), (false, "misconfigured"));
    }

    #[test]
    fn chain_status_ds_validators_ignore_stays_partial() {
        // Every DS uses an algorithm (RSAMD5, ECC-GOST, private) or digest
        // type validators don't implement → they treat the zone as unsigned.
        let unusable = [ds(1, 1, 2, false, false), ds(2, 12, 3, false, false)];
        assert_eq!(derive_chain_status(&unusable, false), (false, "partial"));
        let unknown_digest = [ds(3, 13, 99, false, false)];
        assert_eq!(
            derive_chain_status(&unknown_digest, false),
            (false, "partial")
        );
        // Regression (DNS-2, third review): a matching digest does not make
        // such a DS count. DSA and ECC-GOST zones with a verified DS read
        // "signed", though no validator validates them.
        for algorithm in [3, 12] {
            let matched = [ds(1, algorithm, 2, true, true)];
            assert_eq!(derive_chain_status(&matched, true), (false, "partial"));
        }
        // Beside a broken DS validators do act on, the zone fails for them.
        let mixed = [ds(1, 3, 2, true, true), ds(2, 13, 2, true, false)];
        assert_eq!(derive_chain_status(&mixed, true), (false, "misconfigured"));
    }

    #[test]
    fn chain_status_island_and_unsigned() {
        assert_eq!(derive_chain_status(&[], true), (false, "partial"));
        assert_eq!(derive_chain_status(&[], false), (false, "unsigned"));
    }

    #[test]
    fn deprecated_algorithms_include_7_and_12() {
        // Regression: the check was `1|3|5|6` although algorithm_name already
        // labelled 7 (RSASHA1-NSEC3-SHA1) and 12 (ECC-GOST) deprecated.
        let key = |algorithm: u8| DnskeyInfo {
            flags: 257,
            protocol: 3,
            algorithm,
            key_tag: 1,
            is_ksk: true,
            is_zsk: false,
            algorithm_name: algorithm_name(algorithm),
        };
        let issues = deprecation_issues(
            &[
                ds(1, 7, 2, true, true),
                ds(2, 12, 2, true, true),
                ds(3, 13, 2, true, true),
            ],
            &[key(7), key(12), key(8)],
        );
        assert_eq!(
            issues
                .iter()
                .filter(|i| i.contains("deprecated algorithm"))
                .count(),
            4,
            "{issues:?}"
        );
        assert!(issues
            .iter()
            .any(|i| i.starts_with("DS") && i.contains("algorithm 7")));
        assert!(issues
            .iter()
            .any(|i| i.starts_with("DS") && i.contains("algorithm 12")));
        assert!(!issues.iter().any(|i| i.contains("algorithm 13")));
        assert!(!issues.iter().any(|i| i.contains("algorithm 8 ")));
    }

    #[test]
    fn soa_apex_matches_self_or_ancestor_only() {
        assert!(is_self_or_ancestor("example.com", "example.com"));
        assert!(is_self_or_ancestor("example.com", "api.example.com"));
        assert!(!is_self_or_ancestor("ample.com", "api.example.com"));
        assert!(!is_self_or_ancestor("api.example.com", "example.com"));

        let soa = |owner: &str| {
            Record::from_rdata(
                Name::from_ascii(owner).unwrap(),
                300,
                soa_rdata(owner.trim_end_matches('.')),
            )
        };
        let records = [soa("cdn-target.test."), soa("Example.COM.")];
        assert_eq!(
            soa_apex("api.example.com", records.iter()),
            Some("example.com".to_string()),
            "a CNAME target's SOA must be skipped; the enclosing one is found"
        );
        assert_eq!(soa_apex("api.other.test", records.iter()), None);
    }

    // --- Hermetic end-to-end checks against the scripted mock fixture -----

    use hickory_resolver::proto::dnssec::{Algorithm, PublicKeyBuf};
    use hickory_resolver::proto::rr::RecordType as WireType;

    use crate::dns::test_support::{soa_rdata, spawn_mock_dns_fn, MockReply};

    /// A KSK for the tests. Any 32 bytes serve: key tags and DS digests are
    /// computed over the wire form and never checked as a curve point.
    fn test_key() -> DNSKEY {
        DNSKEY::new(
            true,
            true,
            false,
            PublicKeyBuf::new(vec![7u8; 32], Algorithm::ED25519),
        )
    }

    /// The DS the parent of `zone` would publish for `key` (SHA-256).
    fn ds_for(zone: &str, key: &DNSKEY) -> DS {
        let digest = key
            .to_digest(&Name::from_ascii(zone).unwrap(), DigestType::SHA256)
            .unwrap();
        DS::new(
            key.calculate_key_tag().unwrap(),
            Algorithm::ED25519,
            DigestType::SHA256,
            digest.as_ref().to_vec(),
        )
    }

    fn dnskey_rdata(key: DNSKEY) -> RData {
        RData::DNSSEC(DNSSECRData::DNSKEY(key))
    }

    fn ds_rdata(ds: DS) -> RData {
        RData::DNSSEC(DNSSECRData::DS(ds))
    }

    fn mock_checker(port: u16) -> DnssecChecker {
        DnssecChecker::new().with_upstream("127.0.0.1".parse().unwrap(), port)
    }

    /// Regression: DS/DNSKEY were queried at the name itself, so a host
    /// inside a signed zone (api.cloudflare.com) reported "unsigned". The
    /// walk climbs to the SOA owner and reports on that zone.
    #[tokio::test]
    async fn check_evaluates_the_enclosing_zone_of_a_non_apex_name() {
        let port = spawn_mock_dns_fn(|qname, qtype| match (qname, qtype) {
            ("signed.test", WireType::SOA) => MockReply::Answer(vec![soa_rdata("signed.test")]),
            ("signed.test", WireType::DS) => {
                MockReply::Answer(vec![ds_rdata(ds_for("signed.test", &test_key()))])
            }
            ("signed.test", WireType::DNSKEY) => MockReply::Answer(vec![dnskey_rdata(test_key())]),
            // Nothing lives at the name itself.
            _ => MockReply::NoData,
        })
        .await;

        let report = mock_checker(port).check("api.signed.test").await.unwrap();
        assert_eq!(report.domain, "api.signed.test");
        assert_eq!(report.status, "signed", "{report:?}");
        assert!(report.chain_valid);
        assert!(
            report.issues[0].contains("enclosing zone signed.test"),
            "the evaluated zone must be named: {:?}",
            report.issues
        );
        assert_eq!(report.issues.len(), 1, "{:?}", report.issues);
        // One DNSKEY query feeds both the listing and the verification.
        let tag = test_key().calculate_key_tag().unwrap();
        assert_eq!(report.dnskey_records[0].key_tag, tag);
        assert!(report.ds_records[0].matched_key && report.ds_records[0].digest_verified);
    }

    fn at(second: i64) -> jiff::Timestamp {
        jiff::Timestamp::from_second(second).unwrap()
    }

    fn key_info(algorithm: u8) -> DnskeyInfo {
        DnskeyInfo {
            flags: 257,
            protocol: 3,
            algorithm,
            key_tag: 1,
            is_ksk: true,
            is_zsk: false,
            algorithm_name: algorithm_name(algorithm),
        }
    }

    #[test]
    fn weaknesses_are_found_from_the_records() {
        use DnssecWeakness::*;
        let now = at(1_000_000);
        let window = |inception, expiration| {
            Some(SignatureValidity {
                inception: at(inception),
                expiration: at(expiration),
            })
        };
        let find = |ds: &[DsInfo], keys: &[DnskeyInfo], nsec3, signature| {
            find_weaknesses(ds, keys, nsec3, signature, now)
        };
        let sound = [ds(1, 13, 2, true, true)];
        // A modern zone, mid-window, NSEC3 with no iterations: nothing.
        let nsec3 = |iterations| {
            Some(Nsec3Params {
                iterations,
                salt_length: 0,
            })
        };
        assert!(find(
            &sound,
            &[key_info(13)],
            nsec3(0),
            window(900_000, 1_100_000)
        )
        .is_empty());

        assert_eq!(
            find(&sound, &[key_info(5)], None, None),
            vec![DeprecatedAlgorithm]
        );
        // SHA-1 only when no stronger digest is published beside it.
        let sha1 = ds(1, 13, 1, true, true);
        assert_eq!(
            find(std::slice::from_ref(&sha1), &[], None, None),
            vec![Sha1Digest]
        );
        assert!(find(&[sha1, ds(1, 13, 2, true, true)], &[], None, None).is_empty());
        assert_eq!(find(&sound, &[], nsec3(10), None), vec![Nsec3Iterations]);

        // 200 000 s window: expiring below 20 000 s left, expired at 0.
        assert_eq!(
            find(&sound, &[], None, window(810_000, 1_010_000)),
            vec![SignatureExpiring]
        );
        assert!(find(&sound, &[], None, window(830_000, 1_030_000)).is_empty());
        assert_eq!(
            find(&sound, &[], None, window(700_000, 1_000_000)),
            vec![SignatureExpired]
        );
        // Regression: with no DS nothing validates, so a lapsed signature
        // breaks nothing and was still reported as Critical.
        assert!(find(&[], &[key_info(13)], None, window(700_000, 1_000_000)).is_empty());
        // A signature made on the fly lives a day or two and is never
        // "expiring" at its midpoint.
        assert!(find(&sound, &[], None, window(913_600, 1_086_400)).is_empty());
    }

    /// The NSEC3 parameters and the DNSKEY signature's window are read and
    /// reported without changing the chain verdict.
    #[tokio::test]
    async fn check_reports_nsec3_iterations_and_an_expired_signature() {
        use crate::dns::test_support::record;
        use hickory_resolver::proto::dnssec::rdata::{SigInput, NSEC3PARAM, RRSIG};
        use hickory_resolver::proto::dnssec::Nsec3HashAlgorithm;
        use hickory_resolver::proto::rr::SerialNumber;

        let port = spawn_mock_dns_fn(|qname, qtype| match (qname, qtype) {
            ("old.test", WireType::SOA) => MockReply::Answer(vec![soa_rdata("old.test")]),
            ("old.test", WireType::DS) => {
                MockReply::Answer(vec![ds_rdata(ds_for("old.test", &test_key()))])
            }
            ("old.test", WireType::DNSKEY) => {
                let input = SigInput {
                    type_covered: WireType::DNSKEY,
                    algorithm: Algorithm::ED25519,
                    num_labels: 2,
                    original_ttl: 300,
                    sig_expiration: SerialNumber::new(1_600_000_000),
                    sig_inception: SerialNumber::new(1_590_000_000),
                    key_tag: 1,
                    signer_name: Name::from_ascii("old.test.").unwrap(),
                };
                MockReply::Records(vec![
                    record("old.test.", 300, dnskey_rdata(test_key())),
                    record(
                        "old.test.",
                        300,
                        RData::DNSSEC(DNSSECRData::RRSIG(RRSIG::from_sig(input, vec![0; 64]))),
                    ),
                ])
            }
            ("old.test", WireType::NSEC3PARAM) => {
                MockReply::Answer(vec![RData::DNSSEC(DNSSECRData::NSEC3PARAM(
                    NSEC3PARAM::try_new(Nsec3HashAlgorithm::SHA1, false, 150, vec![0xAB, 0xCD])
                        .unwrap(),
                ))])
            }
            _ => MockReply::NoData,
        })
        .await;

        let report = mock_checker(port).check("old.test").await.unwrap();
        assert_eq!(report.status, "misconfigured", "{report:?}");
        assert_eq!(
            report.nsec3,
            Some(Nsec3Params {
                iterations: 150,
                salt_length: 2
            })
        );
        assert_eq!(
            report.signature.map(|s| s.expiration.as_second()),
            Some(1_600_000_000)
        );
        assert_eq!(
            report.weaknesses,
            vec![
                DnssecWeakness::Nsec3Iterations,
                DnssecWeakness::SignatureExpired
            ]
        );
        assert!(report.issues.iter().any(|i| i.contains("150 extra")));
        assert!(report
            .issues
            .iter()
            .any(|i| i.contains("signature expired")));
    }

    #[test]
    fn only_an_nsec_between_two_real_names_is_walkable() {
        use crate::dns::test_support::record;
        use hickory_resolver::proto::dnssec::rdata::NSEC;
        let qname = Name::from_ascii("seer-probe-1.z.test.").unwrap();
        let nsec = |owner: &str, next: Name| {
            record(
                owner,
                300,
                RData::DNSSEC(DNSSECRData::NSEC(NSEC::new(next, [HickoryRecordType::A]))),
            )
        };
        let name = |n: &str| Name::from_ascii(n).unwrap();
        // `\000.qname`, the name right after the queried one.
        let successor = Name::from_labels([&[0u8][..]])
            .unwrap()
            .append_name(&qname)
            .unwrap();
        // Classic NSEC: the predecessor links to the successor.
        assert!(nsec_is_walkable(
            &qname,
            &[nsec("mail.z.test.", name("www.z.test."))]
        ));
        // Black lies / compact denial: owned by the queried name.
        assert!(!nsec_is_walkable(
            &qname,
            &[nsec("seer-probe-1.z.test.", successor.clone())]
        ));
        // White lies (RFC 4470): an epsilon predecessor and `\000.qname`.
        assert!(!nsec_is_walkable(
            &qname,
            &[nsec("seer-probe-0zzz.z.test.", successor)]
        ));
        // No NSEC at all (NSEC3, unsigned).
        assert!(!nsec_is_walkable(&qname, &[]));
    }

    /// The random-name denial is read, and a walkable chain is a weakness of
    /// a signed zone.
    #[tokio::test]
    async fn check_reports_a_walkable_nsec_chain() {
        use crate::dns::test_support::record;
        use hickory_resolver::proto::dnssec::rdata::NSEC;
        let port = spawn_mock_dns_fn(|qname, qtype| match (qname, qtype) {
            ("walk.test", WireType::SOA) => MockReply::Answer(vec![soa_rdata("walk.test")]),
            ("walk.test", WireType::DS) => {
                MockReply::Answer(vec![ds_rdata(ds_for("walk.test", &test_key()))])
            }
            ("walk.test", WireType::DNSKEY) => MockReply::Answer(vec![dnskey_rdata(test_key())]),
            (name, WireType::A) if name.starts_with("seer-probe-") => MockReply::Denial {
                code: ResponseCode::NXDomain,
                authority: vec![record(
                    "mail.walk.test.",
                    300,
                    RData::DNSSEC(DNSSECRData::NSEC(NSEC::new(
                        Name::from_ascii("www.walk.test.").unwrap(),
                        [HickoryRecordType::A],
                    ))),
                )],
            },
            _ => MockReply::NoData,
        })
        .await;
        let report = mock_checker(port).check("walk.test").await.unwrap();
        assert_eq!(report.status, "signed", "{report:?}");
        assert_eq!(report.weaknesses, vec![DnssecWeakness::NsecWalkable]);
        assert!(report.issues.iter().any(|i| i.contains("zone walking")));
    }

    /// Regression: the signature that expires first was reported, though a
    /// validator needs only one good signature by a key the DS vouches for.
    /// A leftover one by another key read as an expired zone.
    #[tokio::test]
    async fn the_signature_reported_is_the_one_the_chain_rests_on() {
        use crate::dns::test_support::record;
        use hickory_resolver::proto::dnssec::rdata::{SigInput, RRSIG};
        use hickory_resolver::proto::rr::SerialNumber;

        let port = spawn_mock_dns_fn(|qname, qtype| match (qname, qtype) {
            ("roll.test", WireType::SOA) => MockReply::Answer(vec![soa_rdata("roll.test")]),
            ("roll.test", WireType::DS) => {
                MockReply::Answer(vec![ds_rdata(ds_for("roll.test", &test_key()))])
            }
            ("roll.test", WireType::DNSKEY) => {
                let linked = test_key().calculate_key_tag().unwrap();
                let sig = |key_tag: u16, inception: u32, expiration: u32| {
                    let input = SigInput {
                        type_covered: WireType::DNSKEY,
                        algorithm: Algorithm::ED25519,
                        num_labels: 2,
                        original_ttl: 300,
                        sig_expiration: SerialNumber::new(expiration),
                        sig_inception: SerialNumber::new(inception),
                        key_tag,
                        signer_name: Name::from_ascii("roll.test.").unwrap(),
                    };
                    record(
                        "roll.test.",
                        300,
                        RData::DNSSEC(DNSSECRData::RRSIG(RRSIG::from_sig(input, vec![0; 64]))),
                    )
                };
                MockReply::Records(vec![
                    record("roll.test.", 300, dnskey_rdata(test_key())),
                    // Another key's, expired and far-off; then the linked
                    // key's own old and current ones.
                    sig(linked.wrapping_add(1), 1_590_000_000, 1_600_000_000),
                    sig(linked.wrapping_add(1), 1_590_000_000, 4_200_000_000),
                    sig(linked, 1_590_000_000, 1_600_000_001),
                    sig(linked, 1_590_000_000, 4_100_000_000),
                ])
            }
            _ => MockReply::NoData,
        })
        .await;

        let report = mock_checker(port).check("roll.test").await.unwrap();
        assert_eq!(
            report.signature.map(|s| s.expiration.as_second()),
            Some(4_100_000_000)
        );
        assert!(report.weaknesses.is_empty(), "{:?}", report.weaknesses);
    }

    /// A negative answer's AUTHORITY-section SOA names the apex in one step.
    /// SERVFAIL on the intermediate name proves the walk never needed it.
    #[tokio::test]
    async fn check_uses_the_negative_answer_soa_to_find_the_apex() {
        let port = spawn_mock_dns_fn(|qname, qtype| match (qname, qtype) {
            ("deep.api.signed.test", WireType::SOA) => MockReply::NoDataWithSoa("signed.test"),
            ("api.signed.test", _) => MockReply::Rcode(ResponseCode::ServFail),
            ("signed.test", WireType::DS) => {
                MockReply::Answer(vec![ds_rdata(ds_for("signed.test", &test_key()))])
            }
            ("signed.test", WireType::DNSKEY) => MockReply::Answer(vec![dnskey_rdata(test_key())]),
            _ => MockReply::NoData,
        })
        .await;

        let report = mock_checker(port)
            .check("deep.api.signed.test")
            .await
            .unwrap();
        assert_eq!(report.status, "signed", "{report:?}");
        assert!(report.issues[0].contains("enclosing zone signed.test"));
    }

    /// Regression (finding: stale DS behind a validating upstream): Google
    /// SERVFAILs every query into a zone whose DS matches no key, DNSKEY
    /// included. That used to read as "partial"; it is "misconfigured". The
    /// SOA SERVFAIL must not derail zone discovery either — the parent still
    /// serves the DS, which identifies the zone cut.
    #[tokio::test]
    async fn check_reports_stale_ds_with_servfailing_dnskey_as_misconfigured() {
        let port = spawn_mock_dns_fn(|qname, qtype| match (qname, qtype) {
            ("broken.test", WireType::DS) => {
                MockReply::Answer(vec![ds_rdata(ds_for("broken.test", &test_key()))])
            }
            ("broken.test", _) => MockReply::Rcode(ResponseCode::ServFail),
            _ => MockReply::NoData,
        })
        .await;

        let report = mock_checker(port).check("broken.test").await.unwrap();
        assert!(report.has_ds_records);
        assert!(!report.has_dnskey_records);
        assert_eq!(report.status, "misconfigured", "{report:?}");
        assert!(!report.chain_valid);
        assert!(
            report
                .issues
                .iter()
                .any(|i| i.contains("DNSKEY query failed")),
            "{:?}",
            report.issues
        );
        assert!(
            !report.issues.iter().any(|i| i.contains("not a zone apex")),
            "{:?}",
            report.issues
        );
    }

    /// Regression (DNS-1, DNS-2): a validating upstream SERVFAILs every name
    /// in a zone whose chain is broken unless the query sets CD. The DNSKEY
    /// set was read without CD, so a lapsed signature read as "DS matches no
    /// DNSKEY" (the wrong fix), a stale DS showed no key list, and a host
    /// inside such a zone got no verdict at all. With CD on the DNSKEY read
    /// and the SOA walk, all three are judged on the zone's real records.
    #[tokio::test]
    async fn a_validating_upstream_still_shows_a_broken_zone_its_keys() {
        use crate::dns::test_support::{record, spawn_mock_dns_cd_fn};
        use hickory_resolver::proto::dnssec::rdata::{SigInput, RRSIG};
        use hickory_resolver::proto::rr::SerialNumber;

        let key_tag = test_key().calculate_key_tag().unwrap();
        let port = spawn_mock_dns_cd_fn(move |qname, qtype, cd| {
            let zone = if qname.ends_with("lapsed.test") {
                "lapsed.test"
            } else {
                "stale.test"
            };
            match (qname, qtype) {
                // The parent is healthy: DS answers without CD.
                (_, WireType::DS) if qname == zone => {
                    let mut ds = ds_for(zone, &test_key());
                    if zone == "stale.test" {
                        ds = DS::new(
                            key_tag.wrapping_add(1),
                            Algorithm::ED25519,
                            DigestType::SHA256,
                            ds.digest().to_vec(),
                        );
                    }
                    MockReply::Answer(vec![ds_rdata(ds)])
                }
                _ if !cd => MockReply::Rcode(ResponseCode::ServFail),
                (_, WireType::SOA) if qname == zone => MockReply::Answer(vec![soa_rdata(zone)]),
                (_, WireType::SOA) => MockReply::NoDataWithSoa("lapsed.test"),
                (_, WireType::DNSKEY) => {
                    let input = SigInput {
                        type_covered: WireType::DNSKEY,
                        algorithm: Algorithm::ED25519,
                        num_labels: 2,
                        original_ttl: 300,
                        sig_expiration: SerialNumber::new(1_600_000_000),
                        sig_inception: SerialNumber::new(1_590_000_000),
                        key_tag,
                        signer_name: Name::from_ascii(format!("{zone}.")).unwrap(),
                    };
                    let owner = format!("{zone}.");
                    MockReply::Records(vec![
                        record(&owner, 300, dnskey_rdata(test_key())),
                        record(
                            &owner,
                            300,
                            RData::DNSSEC(DNSSECRData::RRSIG(RRSIG::from_sig(input, vec![0; 64]))),
                        ),
                    ])
                }
                _ => MockReply::NoData,
            }
        })
        .await;
        let checker = mock_checker(port);
        let started = std::time::Instant::now();

        // A lapsed signer: the DS is fine, the signature has expired.
        for name in ["lapsed.test", "api.lapsed.test"] {
            let report = checker.check(name).await.unwrap();
            assert!(report.has_dnskey_records, "{name}: {report:?}");
            assert_eq!(report.status, "misconfigured", "{name}");
            assert_eq!(report.weaknesses, vec![DnssecWeakness::SignatureExpired]);
        }
        // A stale DS: the keys are listed and the DS named as matching none.
        let report = checker.check("stale.test").await.unwrap();
        assert_eq!(report.status, "misconfigured");
        assert_eq!(report.dnskey_records.len(), 1);
        assert!(
            report
                .issues
                .iter()
                .any(|i| i.contains("has no matching DNSKEY")),
            "{:?}",
            report.issues
        );
        // Each read is answered at once: nothing waits out a timeout.
        assert!(
            started.elapsed() < DEFAULT_DNS_TIMEOUT,
            "{:?}",
            started.elapsed()
        );
    }

    /// Regression: with both DS and DNSKEY failing, the empty record sets
    /// read as "unsigned", so a signed zone behind a flaky upstream got a
    /// `dns.dnssec.unsigned` audit finding instead of an incomplete check.
    #[tokio::test]
    async fn both_queries_failing_is_an_error_not_unsigned() {
        let port = spawn_mock_dns_fn(|qname, qtype| match (qname, qtype) {
            ("signed.test", WireType::SOA) => MockReply::Answer(vec![soa_rdata("signed.test")]),
            ("signed.test", WireType::DS | WireType::DNSKEY) => {
                MockReply::Rcode(ResponseCode::ServFail)
            }
            _ => MockReply::NoData,
        })
        .await;

        let err = mock_checker(port).check("signed.test").await.unwrap_err();
        assert!(matches!(err, SeerError::DnsError(_)), "{err:?}");
        assert!(err.to_string().contains("neither DS"), "{err}");
    }

    /// Both reads cut off by the check's deadline are a timeout, not a
    /// verdict.
    #[tokio::test]
    async fn both_queries_cut_off_by_the_deadline_is_a_timeout() {
        let port = spawn_mock_dns_fn(|qname, qtype| match (qname, qtype) {
            ("signed.test", WireType::SOA) => MockReply::Answer(vec![soa_rdata("signed.test")]),
            (_, WireType::DS | WireType::DNSKEY) => MockReply::NoReply,
            _ => MockReply::NoData,
        })
        .await;

        let err = mock_checker(port)
            .with_timeout(Duration::from_millis(100))
            .check("signed.test")
            .await
            .unwrap_err();
        assert!(matches!(err, SeerError::Timeout(_)), "{err:?}");
    }

    /// Regression: a dangling CNAME (`www` → a removed target in another
    /// zone) makes the recursive resolver answer NXDOMAIN with the CNAME in
    /// ANSWER (RFC 6604 §2: the code is about the chain's last target).
    /// hickory's resolver dropped the chain, so the walk read the name as
    /// nonexistent and graded it unsigned, though its zone is signed.
    #[tokio::test]
    async fn a_dangling_cname_is_not_read_as_a_nonexistent_name() {
        use crate::dns::test_support::{cname_rdata, record};
        let port = spawn_mock_dns_fn(|qname, qtype| match (qname, qtype) {
            ("www.signed.test", _) => MockReply::Negative {
                code: ResponseCode::NXDomain,
                chain: vec![record(
                    "www.signed.test",
                    300,
                    cname_rdata("gone.elsewhere.test"),
                )],
                soa: "elsewhere.test",
            },
            ("signed.test", WireType::SOA) => MockReply::Answer(vec![soa_rdata("signed.test")]),
            ("signed.test", WireType::DS) => {
                MockReply::Answer(vec![ds_rdata(ds_for("signed.test", &test_key()))])
            }
            ("signed.test", WireType::DNSKEY) => MockReply::Answer(vec![dnskey_rdata(test_key())]),
            _ => MockReply::NoData,
        })
        .await;

        let report = mock_checker(port).check("www.signed.test").await.unwrap();
        assert!(
            !report.issues.iter().any(|i| i.contains("does not exist")),
            "www.signed.test owns a CNAME, it exists: {:?}",
            report.issues
        );
        assert_eq!(report.status, "signed", "{report:?}");
    }

    /// Regression: the checker's production upstream is Google's group
    /// (several servers, two asked in parallel, UDP with TCP fallback). A
    /// DNSKEY RRset too big for UDP (RSA keys mid-rollover) hits the
    /// hickory-resolver 0.26.3–0.26.4 truncation race that
    /// `resolver::lookup_with_tcp_fallback` works around; the checker used
    /// to call `lookup` directly, so the DNSKEY read failed and a healthy
    /// signed zone was graded "misconfigured". The checker here reads
    /// through two loopback servers, as production reads through Google's.
    #[tokio::test]
    async fn a_truncated_dnskey_rrset_is_asked_over_tcp() {
        use crate::dns::resolver::single_server_config;
        use crate::dns::test_support::spawn_mock_dns_split;
        use hickory_resolver::config::ResolverConfig;

        let mut config = ResolverConfig::from_parts(None, vec![], vec![]);
        for _ in 0..2 {
            let answer = |qname: &str, qtype| match (qname, qtype) {
                ("signed.test", WireType::SOA) => MockReply::Answer(vec![soa_rdata("signed.test")]),
                ("signed.test", WireType::DS) => {
                    MockReply::Answer(vec![ds_rdata(ds_for("signed.test", &test_key()))])
                }
                ("signed.test", WireType::DNSKEY) => {
                    MockReply::Answer(vec![dnskey_rdata(test_key())])
                }
                _ => MockReply::NoData,
            };
            let port = spawn_mock_dns_split(
                move |qname, qtype| match qtype {
                    // Too big for UDP: only the DNSKEY RRset truncates.
                    WireType::DNSKEY => MockReply::Truncated,
                    _ => answer(qname, qtype),
                },
                answer,
            )
            .await;
            for server in
                single_server_config("127.0.0.1".parse().unwrap(), port, true).name_servers()
            {
                config.add_name_server(server.clone());
            }
        }
        let checker = DnssecChecker::with_config(config, Duration::from_secs(2));

        let report = checker.check("signed.test").await.unwrap();
        assert!(
            !report
                .issues
                .iter()
                .any(|i| i.contains("DNSKEY query failed")),
            "{:?}",
            report.issues
        );
        assert_eq!(report.status, "signed", "{report:?}");
    }

    /// Regression: `cdn.shop.signed.test` lives in its own (delegated,
    /// signed) zone `shop.signed.test` and is a CNAME to `lb.signed.test`.
    /// Its SOA query comes back NOERROR with the CNAME in ANSWER and the
    /// *target's* zone SOA (`signed.test`) in AUTHORITY. That SOA owner is an
    /// ancestor of the queried name, so the walk took it for the name's apex
    /// and evaluated DS/DNSKEY at `signed.test` instead of `shop.signed.test`.
    #[tokio::test]
    async fn a_cname_targets_soa_is_not_taken_for_the_names_apex() {
        use crate::dns::test_support::{cname_rdata, record};
        let port = spawn_mock_dns_fn(|qname, qtype| match (qname, qtype) {
            ("cdn.shop.signed.test", _) => MockReply::Negative {
                code: ResponseCode::NoError,
                chain: vec![record(
                    "cdn.shop.signed.test",
                    300,
                    cname_rdata("lb.signed.test"),
                )],
                soa: "signed.test",
            },
            // hickory chases the CNAME itself: the target's own NODATA,
            // with its zone's SOA, as any recursive resolver returns it.
            ("lb.signed.test", _) => MockReply::NoDataWithSoa("signed.test"),
            ("shop.signed.test", WireType::SOA) => {
                MockReply::Answer(vec![soa_rdata("shop.signed.test")])
            }
            ("shop.signed.test", WireType::DS) => {
                MockReply::Answer(vec![ds_rdata(ds_for("shop.signed.test", &test_key()))])
            }
            ("shop.signed.test", WireType::DNSKEY) => {
                MockReply::Answer(vec![dnskey_rdata(test_key())])
            }
            ("signed.test", WireType::SOA) => MockReply::Answer(vec![soa_rdata("signed.test")]),
            _ => MockReply::NoData,
        })
        .await;

        let report = mock_checker(port)
            .check("cdn.shop.signed.test")
            .await
            .unwrap();
        assert!(
            report.issues[0].contains("enclosing zone shop.signed.test"),
            "evaluated the wrong zone: {:?}",
            report.issues
        );
        assert_eq!(report.status, "signed", "{report:?}");
    }

    #[tokio::test]
    async fn check_reports_nxdomain_names_as_unsigned_without_walking() {
        let port = spawn_mock_dns_fn(|_, _| MockReply::NxDomain).await;
        let report = mock_checker(port).check("nope.signed.test").await.unwrap();
        assert_eq!(report.status, "unsigned");
        assert!(
            report.issues.iter().any(|i| i.contains("does not exist")),
            "{:?}",
            report.issues
        );
    }

    #[tokio::test]
    #[ignore = "live network; run with --ignored or SEER_LIVE_TESTS=1"]
    async fn test_live_dnssec_check_cloudflare() {
        let checker = DnssecChecker::new();
        let report = checker.check("cloudflare.com").await.unwrap();

        // cloudflare.com has DNSSEC enabled
        assert!(report.enabled, "cloudflare.com should have DNSSEC enabled");
        assert!(report.has_ds_records, "should have DS records");
        assert!(report.has_dnskey_records, "should have DNSKEY records");
        assert!(report.chain_valid, "cloudflare.com chain should be valid");
        assert_eq!(report.status, "signed");

        // All DS records should be verified
        for ds in &report.ds_records {
            assert!(ds.matched_key, "DS key_tag={} should match", ds.key_tag);
            assert!(
                ds.digest_verified,
                "DS key_tag={} digest should verify",
                ds.key_tag
            );
        }

        // Should have computed key tags on DNSKEYs
        for key in &report.dnskey_records {
            assert!(key.key_tag > 0, "key_tag should be computed");
        }
    }

    #[tokio::test]
    #[ignore = "live network; run with --ignored or SEER_LIVE_TESTS=1"]
    async fn test_live_dnssec_check_insecure() {
        let checker = DnssecChecker::new();
        // wikipedia.org does not have DNSSEC (no DS or DNSKEY records)
        let report = checker.check("wikipedia.org").await.unwrap();

        assert!(!report.chain_valid);
        assert_eq!(report.status, "unsigned");
    }

    /// Regression: the SOA walk had no overall deadline, so an upstream
    /// slow on every name held the check for ~`MAX_ZONE_WALK` + 1 queries,
    /// and then evaluated a guessed zone. The walk now ends at its budget,
    /// with a timeout rather than a made-up verdict. Here the first server is
    /// black-holed (as Google's IPv6 servers are on a host without IPv6
    /// transit), so every step waits out a timeout before the second answers
    /// NODATA without an SOA.
    #[tokio::test]
    async fn the_zone_walk_is_held_to_its_budget() {
        use std::net::Ipv4Addr;
        use std::sync::{Arc, Mutex};

        use hickory_resolver::config::ResolverConfig;

        use crate::dns::resolver::single_server_config;
        use crate::dns::test_support::{spawn_mock_dns_fn, MockReply};

        let timeout = Duration::from_millis(200);
        let seen: Arc<Mutex<HashMap<String, usize>>> = Arc::default();
        let log = seen.clone();
        let silent = spawn_mock_dns_fn(|_, _| MockReply::NoReply).await;
        let answering = spawn_mock_dns_fn(move |qname, qtype| {
            *log.lock()
                .unwrap()
                .entry(format!("{qname} {qtype}"))
                .or_insert(0) += 1;
            MockReply::NoData
        })
        .await;
        let mut config = ResolverConfig::from_parts(None, vec![], vec![]);
        for port in [silent, answering] {
            for server in
                single_server_config(Ipv4Addr::LOCALHOST.into(), port, false).name_servers()
            {
                config.add_name_server(server.clone());
            }
        }
        let checker = DnssecChecker::with_config(config, timeout);

        let started = std::time::Instant::now();
        let err = checker
            .check("a.b.c.d.e.f.g.h.i.seer.test")
            .await
            .expect_err("the walk runs out of time");
        let elapsed = started.elapsed();
        assert!(matches!(err, SeerError::Timeout(_)), "{err:?}");
        assert!(err.to_string().contains("zone"), "{err}");
        // The walk's budget, with slack — never the whole check's.
        let walk_budget = timeout * ZONE_WALK_BUDGET_TIMEOUTS;
        assert!(elapsed < walk_budget + timeout, "took {elapsed:?}");
        // Neither DS nor DNSKEY was asked for a guessed zone.
        assert!(
            !seen.lock().unwrap().keys().any(|k| k.ends_with(" DNSKEY")),
            "{:?}",
            seen.lock().unwrap().keys()
        );
    }

    /// Regression: one failed read became an empty set and was judged as
    /// absence — a DS timeout read as "no DS at parent" (`partial`), a DNSKEY
    /// timeout as a broken chain (`misconfigured`).
    #[tokio::test]
    async fn one_timed_out_read_gives_no_verdict() {
        for ds_fails in [true, false] {
            let port = spawn_mock_dns_fn(move |q, t| match (q, t) {
                ("signed.test", WireType::SOA) => MockReply::Answer(vec![soa_rdata("signed.test")]),
                ("signed.test", WireType::DS) if ds_fails => MockReply::NoReply,
                ("signed.test", WireType::DS) => {
                    MockReply::Answer(vec![ds_rdata(ds_for("signed.test", &test_key()))])
                }
                ("signed.test", WireType::DNSKEY) if ds_fails => {
                    MockReply::Answer(vec![dnskey_rdata(test_key())])
                }
                ("signed.test", WireType::DNSKEY) => MockReply::NoReply,
                _ => MockReply::NoData,
            })
            .await;
            let result = mock_checker(port)
                .with_timeout(Duration::from_millis(200))
                .check("signed.test")
                .await;
            assert!(
                matches!(result, Err(SeerError::Timeout(_))),
                "ds_fails={ds_fails}: {result:?}"
            );
        }
    }

    /// Regression: the zone-apex walk sent a `.onion` name to the upstream.
    #[tokio::test]
    async fn a_special_use_name_is_never_sent_on_the_wire() {
        let asked = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen = asked.clone();
        let port = spawn_mock_dns_fn(move |name, _| {
            seen.lock().unwrap().push(name.to_string());
            MockReply::NxDomain
        })
        .await;
        let result = mock_checker(port).check("facebookcorewwwi.onion").await;
        assert!(
            asked.lock().unwrap().is_empty(),
            "{:?}",
            asked.lock().unwrap()
        );
        assert!(
            matches!(result, Err(SeerError::InvalidInput(_))),
            "{result:?}"
        );
    }

    /// Regression: read with CD, a zone validators reject (signature expired,
    /// not yet valid, wrong, missing) came out "signed" with exit code 0.
    #[tokio::test]
    async fn a_zone_the_upstream_rejects_is_never_signed() {
        use crate::dns::test_support::{record, spawn_mock_dns_cd_fn};
        use hickory_resolver::proto::dnssec::rdata::{SigInput, RRSIG};
        use hickory_resolver::proto::rr::SerialNumber;
        let tag = test_key().calculate_key_tag().unwrap();
        let now = jiff::Timestamp::now().as_second() as u32;
        let day = 86_400;
        for (case, window) in [
            ("expired", Some((now - 30 * day, now - day))),
            ("not-yet-valid", Some((now + day, now + 30 * day))),
            ("bogus-sig", Some((now - day, now + 30 * day))),
            ("no-rrsig", None),
        ] {
            let port = spawn_mock_dns_cd_fn(move |_, qtype, cd| match qtype {
                WireType::DS => MockReply::Answer(vec![ds_rdata(ds_for("z.test", &test_key()))]),
                _ if !cd => MockReply::Rcode(ResponseCode::ServFail),
                WireType::SOA => MockReply::Answer(vec![soa_rdata("z.test")]),
                WireType::DNSKEY => {
                    let mut rs = vec![record("z.test.", 300, dnskey_rdata(test_key()))];
                    if let Some((from, to)) = window {
                        let input = SigInput {
                            type_covered: WireType::DNSKEY,
                            algorithm: Algorithm::ED25519,
                            num_labels: 2,
                            original_ttl: 300,
                            sig_expiration: SerialNumber::new(to),
                            sig_inception: SerialNumber::new(from),
                            key_tag: tag,
                            signer_name: Name::from_ascii("z.test.").unwrap(),
                        };
                        rs.push(record(
                            "z.test.",
                            300,
                            RData::DNSSEC(DNSSECRData::RRSIG(RRSIG::from_sig(input, vec![0; 64]))),
                        ));
                    }
                    MockReply::Records(rs)
                }
                _ => MockReply::NoData,
            })
            .await;
            let r = mock_checker(port).check("z.test").await.unwrap();
            assert_eq!(r.status, "misconfigured", "{case}: {r:?}");
            assert!(!r.chain_valid, "{case}");
            assert!(!r.issues.is_empty(), "{case}");
        }
    }

    /// One SERVFAIL the next server does not repeat is an upstream fault, not
    /// a verdict: the healthy zone stays "signed".
    #[tokio::test]
    async fn a_passing_servfail_does_not_condemn_a_healthy_zone() {
        use crate::dns::test_support::spawn_mock_dns_cd_fn;
        let healthy = |servfails: bool| {
            move |_: &str, qtype, cd: bool| match qtype {
                WireType::DS => MockReply::Answer(vec![ds_rdata(ds_for("z.test", &test_key()))]),
                _ if servfails && !cd => MockReply::Rcode(ResponseCode::ServFail),
                WireType::SOA => MockReply::Answer(vec![soa_rdata("z.test")]),
                WireType::DNSKEY => MockReply::Answer(vec![dnskey_rdata(test_key())]),
                _ => MockReply::NoData,
            }
        };
        let faulty = spawn_mock_dns_cd_fn(healthy(true)).await;
        let sound = spawn_mock_dns_cd_fn(healthy(false)).await;
        let r = two_servers(faulty, sound).check("z.test").await.unwrap();
        assert_eq!(r.status, "signed", "{r:?}");
        // Regression: a silent second server left the one SERVFAIL standing.
        let silent = spawn_mock_dns_fn(|_, _| MockReply::NoReply).await;
        let r = two_servers(faulty, silent).check("z.test").await.unwrap();
        assert_eq!(r.status, "signed", "{r:?}");
    }

    /// A checker whose upstream is the server on port `a`, then the one on `b`.
    fn two_servers(a: u16, b: u16) -> DnssecChecker {
        let mut checker = mock_checker(a).with_timeout(Duration::from_millis(300));
        for server in mock_checker(b).config.name_servers().to_vec() {
            checker.config.add_name_server(server);
        }
        checker
    }

    /// A sound zone but for its DNSKEY query, which gets `dnskey` (`None`:
    /// the key).
    async fn zone_with_dnskey_reply(dnskey: Option<fn() -> MockReply>) -> u16 {
        spawn_mock_dns_fn(move |_, qtype| match (qtype, dnskey) {
            (WireType::DS, _) => MockReply::Answer(vec![ds_rdata(ds_for("z.test", &test_key()))]),
            (WireType::SOA, _) => MockReply::Answer(vec![soa_rdata("z.test")]),
            (WireType::DNSKEY, Some(reply)) => reply(),
            (WireType::DNSKEY, None) => MockReply::Answer(vec![dnskey_rdata(test_key())]),
            _ => MockReply::NoData,
        })
        .await
    }

    /// Regression: one server's SERVFAIL for the DNSKEY set, or a read no
    /// server answered, made a healthy zone "misconfigured".
    #[tokio::test]
    async fn a_dnskey_read_needs_two_servers_or_an_answer_for_a_verdict() {
        let servfail = || zone_with_dnskey_reply(Some(|| MockReply::Rcode(ResponseCode::ServFail)));
        let sound = zone_with_dnskey_reply(None).await;
        let r = two_servers(servfail().await, sound).check("z.test").await;
        assert_eq!(r.unwrap().status, "signed");
        let r = two_servers(servfail().await, servfail().await)
            .check("z.test")
            .await;
        assert_eq!(r.unwrap().status, "misconfigured");
        // REFUSED is that server's policy, whatever the next one says.
        let refused = || zone_with_dnskey_reply(Some(|| MockReply::Rcode(ResponseCode::Refused)));
        let r = two_servers(refused().await, sound).check("z.test").await;
        assert_eq!(r.unwrap().status, "signed");
        let r = two_servers(servfail().await, refused().await)
            .check("z.test")
            .await;
        assert!(matches!(r, Err(SeerError::DnsError(_))), "{r:?}");
        // Truncated over UDP with nothing listening on TCP, which Windows
        // reports as a timeout rather than a refusal.
        let cut = || zone_with_dnskey_reply(Some(|| MockReply::Truncated));
        let r = two_servers(cut().await, cut().await).check("z.test").await;
        assert!(r.is_err(), "{r:?}");
    }

    /// Regression: only the DNSKEY set was asked for without CD, so a zone
    /// whose other signatures lapsed (ZSK, offline KSK) read as "signed".
    #[tokio::test]
    async fn a_zone_whose_data_signatures_are_rejected_is_misconfigured() {
        use crate::dns::test_support::spawn_mock_dns_cd_fn;
        let port = spawn_mock_dns_cd_fn(|_, qtype, cd| match qtype {
            WireType::DS => MockReply::Answer(vec![ds_rdata(ds_for("z.test", &test_key()))]),
            WireType::DNSKEY => MockReply::Answer(vec![dnskey_rdata(test_key())]),
            _ if !cd => MockReply::Rcode(ResponseCode::ServFail),
            WireType::SOA => MockReply::Answer(vec![soa_rdata("z.test")]),
            _ => MockReply::NoData,
        })
        .await;
        let r = mock_checker(port).check("z.test").await.unwrap();
        assert_eq!(r.status, "misconfigured", "{r:?}");
    }
}
