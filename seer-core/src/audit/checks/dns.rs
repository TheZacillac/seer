//! DNSSEC and NS delegation health. DNSSEC is digest-only
//! (`AuthenticationTier::DigestOnly`): "broken" means a DS set validators
//! would use matches no DNSKEY — validating resolvers then fail the zone.
//!
//! A signed zone's `weaknesses` (deprecated algorithm, SHA-1-only DS,
//! NSEC3 iterations, a walkable NSEC chain, a DNSKEY signature expired or
//! left to run down) are
//! findings of their own, beside the status one.
//!
//! Lame nameservers split on [`LameKind`]: one that answered wrongly
//! (REFUSED, non-authoritative, referral, …) is definitive and High; one
//! that gave no usable response may be dead or may be a lost probe, so it is
//! Medium, not High, so it caps the letter at A rather than C.
//!
//! A nameserver that hands a stranger the zone (AXFR) or resolves for one
//! (open recursion) is Medium; a zone no IPv6-only resolver can reach is
//! Info, as most of the Internet still resolves over IPv4.
//!
//! A random name that resolves (`dns.wildcard`) means a `*` record
//! answers for every name: Low.
//!
//! Two or more nameservers inside one routed network
//! (`DelegationReport::shared_network`) are one point of failure with
//! extra names: Low, since the zone still resolves today.

use futures::future::BoxFuture;

use super::{AuditContext, CheckOutput, CheckSpec};
use crate::audit::finding::{Category, Finding, Severity};
use crate::dns::{
    DelegationReport, DelegationSource, DnsRecord, DnssecReport, DnssecWeakness, LameKind,
};
use crate::psl::registrable_domain;

const D: Category = Category::Dns;
const DNSSEC_CHECK: &str = "dns.dnssec";
const DELEGATION_CHECK: &str = "dns.delegation";
const WILDCARD_CHECK: &str = "dns.wildcard";

pub(crate) const DNSSEC: CheckSpec = CheckSpec {
    checks: &[(DNSSEC_CHECK, D)],
    run: run_dnssec,
    third_party: false,
    opt_in: None,
    active: false,
};
pub(crate) const DELEGATION: CheckSpec = CheckSpec {
    checks: &[(DELEGATION_CHECK, D)],
    run: run_delegation,
    third_party: false,
    opt_in: None,
    active: false,
};

pub(crate) const WILDCARD: CheckSpec = CheckSpec {
    checks: &[(WILDCARD_CHECK, D)],
    run: run_wildcard,
    third_party: false,
    opt_in: None,
    active: false,
};

#[cfg(test)]
pub(crate) const IDS: &[&str] = &[
    "dns.dnssec.broken",
    "dns.dnssec.unsigned",
    "dns.dnssec.partial",
    "dns.dnssec.weak-algorithm",
    "dns.dnssec.sha1-digest",
    "dns.dnssec.nsec3-iterations",
    "dns.dnssec.zone-walkable",
    "dns.dnssec.signature-expired",
    "dns.dnssec.signature-expiring",
    "dns.delegation.lame",
    "dns.delegation.unresponsive",
    "dns.delegation.out-of-sync",
    "dns.ns.single",
    "dns.ns.same-network",
    "dns.ns.open-transfer",
    "dns.ns.open-recursion",
    "dns.ns.no-ipv6",
    "dns.wildcard.present",
];

/// Asks for the A record of a random name under the domain: one that
/// resolves came from a wildcard.
fn run_wildcard<'a>(ctx: &'a AuditContext<'a>) -> BoxFuture<'a, CheckOutput> {
    Box::pin(async move {
        let mut out = CheckOutput::default();
        match ctx.wildcard_probe().await {
            (probe, Ok(records)) => out.ran(
                WILDCARD_CHECK,
                D,
                assess_wildcard(ctx.domain, probe, records),
            ),
            (_, Err(e)) => out.failed(WILDCARD_CHECK, D, e),
        }
        out
    })
}

/// A random name that resolves means a wildcard answers for every name
/// under the domain: Low, as it is often deliberate, but it turns any
/// made-up name into a working phishing host and widens a dangling
/// target's reach to every name. Pure.
pub(crate) fn assess_wildcard(domain: &str, probe: &str, records: &[DnsRecord]) -> Vec<Finding> {
    let mut values: Vec<String> = records.iter().map(|r| r.data.to_string()).collect();
    if values.is_empty() {
        return Vec::new();
    }
    values.truncate(3);
    vec![Finding::new(
        "dns.wildcard.present",
        D,
        Severity::Low,
        domain,
        "A wildcard DNS record answers for every name",
    )
    .evidence(format!("{probe} resolves to {}", values.join(", ")))
    .fix("Remove the *. record unless it is needed, and publish the names in use instead; if it stays, make sure its target can never be claimed by someone else.")]
}

fn run_dnssec<'a>(ctx: &'a AuditContext<'a>) -> BoxFuture<'a, CheckOutput> {
    Box::pin(async move {
        let mut out = CheckOutput::default();
        match ctx.auditor.dnssec.check(ctx.domain).await {
            Ok(r) => out.ran(DNSSEC_CHECK, D, assess_dnssec(ctx.domain, &r)),
            Err(e) => out.failed(DNSSEC_CHECK, D, &e),
        }
        out
    })
}

fn run_delegation<'a>(ctx: &'a AuditContext<'a>) -> BoxFuture<'a, CheckOutput> {
    Box::pin(async move {
        let mut out = CheckOutput::default();
        match ctx.auditor.delegation.check(ctx.domain).await {
            Ok(r) => delegation_output(&mut out, ctx.domain, &r),
            Err(e) => out.failed(DELEGATION_CHECK, D, &e),
        }
        out
    })
}

/// Records the delegation run. Without a finding, a report that read
/// nothing says nothing: no delegation at the parent, or no nameserver that
/// answered for the zone. A name inside its parent's zone has no delegation
/// to check. Pure.
fn delegation_output(out: &mut CheckOutput, domain: &str, r: &DelegationReport) {
    // The registry's record and a resolver's view, with no server probed:
    // too little to grade.
    if r.source == DelegationSource::RegistryRdap {
        out.incomplete(
            DELEGATION_CHECK,
            D,
            "the parent zone's servers could not be reached directly, so no nameserver was probed",
        );
        return;
    }
    let findings = assess_delegation(domain, r);
    if !findings.is_empty() || !r.zone_ns.is_empty() {
        out.ran(DELEGATION_CHECK, D, findings);
    } else if !r.delegated_ns.is_empty() {
        out.incomplete(
            DELEGATION_CHECK,
            D,
            "no delegated nameserver could be probed",
        );
    } else if registrable_domain(domain).is_some_and(|zone| zone != domain) {
        out.not_applicable(DELEGATION_CHECK, D, "the name is not a zone of its own");
    } else {
        out.incomplete(
            DELEGATION_CHECK,
            D,
            "the parent zone returned no delegation",
        );
    }
}

/// Maps a DNSSEC report to findings: one for its fixed `status` code, plus
/// one per entry of `weaknesses`. Pure.
pub(crate) fn assess_dnssec(domain: &str, r: &DnssecReport) -> Vec<Finding> {
    let mut out = status_findings(domain, r);
    out.extend(r.weaknesses.iter().map(|w| weakness_finding(domain, r, *w)));
    out
}

/// A weak signing choice. Only an expired signature breaks resolution
/// today: validators fail the zone as they do a broken DS, so it is
/// Critical too. A deprecated
/// algorithm or a signature about to lapse is one step from that (Medium);
/// the rest are hygiene (Low).
fn weakness_finding(domain: &str, r: &DnssecReport, weakness: DnssecWeakness) -> Finding {
    let new = |id, severity, title: &str| Finding::new(id, D, severity, domain, title);
    let expires = || {
        r.signature
            .map(|s| format!("expires {}", s.expiration))
            .unwrap_or_default()
    };
    match weakness {
        DnssecWeakness::DeprecatedAlgorithm => {
            let mut names: Vec<&str> = r
                .ds_records
                .iter()
                .map(|ds| ds.algorithm_name.as_str())
                .chain(r.dnskey_records.iter().map(|k| k.algorithm_name.as_str()))
                .filter(|name| name.contains("deprecated"))
                .collect();
            names.sort_unstable();
            names.dedup();
            new(
                "dns.dnssec.weak-algorithm",
                Severity::Medium,
                "DNSSEC uses a deprecated signing algorithm",
            )
            .evidence(names.join(", "))
            .fix("Roll the zone's keys to ECDSA P-256 (algorithm 13) or Ed25519 (15); some validators already treat SHA-1 algorithms as unsigned (RFC 8624).")
        }
        DnssecWeakness::Sha1Digest => new(
            "dns.dnssec.sha1-digest",
            Severity::Low,
            "DS records use only SHA-1 digests",
        )
        .fix("Publish a SHA-256 (digest type 2) DS at the registrar."),
        DnssecWeakness::Nsec3Iterations => new(
            "dns.dnssec.nsec3-iterations",
            Severity::Low,
            "NSEC3 uses extra hash iterations",
        )
        .evidence(format!(
            "iterations={}",
            r.nsec3.map_or(0, |params| params.iterations)
        ))
        .fix("Set NSEC3 iterations to 0 with an empty salt (RFC 9276); resolvers treat zones above their limit as unsigned."),
        DnssecWeakness::NsecWalkable => new(
            "dns.dnssec.zone-walkable",
            Severity::Low,
            "DNSSEC denial lets anyone list every name in the zone",
        )
        .evidence("a random name was denied with an NSEC record linking two real names")
        .fix("Sign with NSEC3 (0 iterations, no salt, RFC 9276), or use an online signer with compact denial (RFC 9824), so internal host names stay private."),
        DnssecWeakness::SignatureExpired => new(
            "dns.dnssec.signature-expired",
            Severity::Critical,
            "DNSSEC signature has expired",
        )
        .evidence(expires())
        .fix("Re-sign the zone now: validating resolvers fail every name in it."),
        DnssecWeakness::SignatureExpiring => new(
            "dns.dnssec.signature-expiring",
            Severity::Medium,
            "DNSSEC signature is close to expiry and has not been renewed",
        )
        .evidence(expires())
        .fix("Check the signer: signatures should be refreshed well before they expire."),
    }
}

fn status_findings(domain: &str, r: &DnssecReport) -> Vec<Finding> {
    let new = |id, severity, title: &str| Finding::new(id, D, severity, domain, title);
    match r.status.as_str() {
        // Worded by cause: keys that no DS matches are the registrar's to
        // fix; a DS with no readable key behind it is the zone's signer.
        // Matching digests mean the signatures are at fault, and
        // `signature-expired` already says so for a lapsed one.
        "misconfigured"
            if r.chain_digest_matches()
                && r.weaknesses.contains(&DnssecWeakness::SignatureExpired) =>
        {
            Vec::new()
        }
        "misconfigured" if r.chain_digest_matches() => vec![new(
            "dns.dnssec.broken",
            Severity::Critical,
            "DNSSEC is broken (validating resolvers reject the zone's signatures)",
        )
        .fix("Re-sign the zone and check the signer's clock: its signatures are expired, not yet valid, wrong or missing.")],
        "misconfigured" if r.has_dnskey_records => vec![new(
            "dns.dnssec.broken",
            Severity::Critical,
            "DNSSEC is broken (DS matches no DNSKEY)",
        )
        .fix("Fix the DS at the registrar to match a published DNSKEY, or remove it.")],
        "misconfigured" => vec![new(
            "dns.dnssec.broken",
            Severity::Critical,
            "DNSSEC is broken (the zone serves no DNSKEY for its DS)",
        )
        .fix("Get the zone signed again so its nameservers serve the DNSKEY set, or remove the DS at the registrar.")],
        "unsigned" => vec![new(
            "dns.dnssec.unsigned",
            Severity::Low,
            "Zone is not DNSSEC-signed",
        )
        .fix("Sign the zone and publish its DS at the registrar.")],
        "partial" => vec![new(
            "dns.dnssec.partial",
            Severity::Low,
            "DNSSEC is incomplete (no usable DS)",
        )
        .fix("Publish a DS record with a supported algorithm at the registrar.")],
        _ => Vec::new(),
    }
}

/// Maps a delegation report to findings. Pure.
pub(crate) fn assess_delegation(domain: &str, r: &DelegationReport) -> Vec<Finding> {
    let new = |id, severity, title: &str| Finding::new(id, D, severity, domain, title);
    let hosts = |unresponsive: bool| {
        r.lame
            .iter()
            .filter(|l| (l.kind == LameKind::Unresponsive) == unresponsive)
            .map(|l| l.host.as_str())
            .collect::<Vec<_>>()
    };
    let mut out = Vec::new();
    let answered_wrongly = hosts(false);
    if !answered_wrongly.is_empty() {
        out.push(
            new("dns.delegation.lame", Severity::High, "Lame nameserver delegation")
                .evidence(answered_wrongly.join(", "))
                .subjects(answered_wrongly)
                .fix("Make every delegated nameserver answer authoritatively, or remove it from the delegation."),
        );
    }
    let silent = hosts(true);
    if !silent.is_empty() {
        out.push(
            new(
                "dns.delegation.unresponsive",
                Severity::Medium,
                "Nameserver did not respond",
            )
            .evidence(silent.join(", "))
            .subjects(silent)
            .fix("Check the nameserver is up and reachable on UDP and TCP port 53, or remove it from the delegation."),
        );
    }
    if !r.missing_from_zone.is_empty() || !r.missing_from_parent.is_empty() {
        out.push(
            new(
                "dns.delegation.out-of-sync",
                Severity::Medium,
                "Parent and zone NS sets differ",
            )
            .evidence(
                [
                    ("not in the zone", &r.missing_from_zone),
                    ("not at the parent", &r.missing_from_parent),
                ]
                .iter()
                .filter(|(_, hosts)| !hosts.is_empty())
                .map(|(side, hosts)| format!("{side}: {}", hosts.join(", ")))
                .collect::<Vec<_>>()
                .join("; "),
            )
            .subjects(
                r.missing_from_zone
                    .iter()
                    .chain(&r.missing_from_parent)
                    .cloned(),
            )
            .fix("Make the registrar's NS list and the zone's own NS records identical."),
        );
    }
    if r.delegated_ns.len() == 1 {
        out.push(
            new("dns.ns.single", Severity::Medium, "Only one nameserver")
                .fix("Delegate to at least two nameservers on separate networks."),
        );
    }
    if let Some(network) = r.shared_network() {
        out.push(
            new(
                "dns.ns.same-network",
                Severity::Low,
                "All nameservers are on one network",
            )
            .evidence(network)
            .fix("Host at least one nameserver in a separate network (RFC 2182 §3.1), so one routing or provider failure cannot take the zone offline."),
        );
    }
    if !r.open_zone_transfer.is_empty() {
        out.push(
            new(
                "dns.ns.open-transfer",
                Severity::Medium,
                "Nameserver allows zone transfers to anyone",
            )
            .evidence(r.open_zone_transfer.join(", "))
            .subjects(r.open_zone_transfer.iter().map(String::as_str))
            .fix("Restrict AXFR to your secondary nameservers (by address or TSIG key): an open transfer lists every host in the zone."),
        );
    }
    if !r.open_recursion.is_empty() {
        out.push(
            new(
                "dns.ns.open-recursion",
                Severity::Medium,
                "Authoritative nameserver is an open resolver",
            )
            .evidence(r.open_recursion.join(", "))
            .subjects(r.open_recursion.iter().map(String::as_str))
            .fix("Turn recursion off on the authoritative servers, or limit it to your own networks: open resolvers are used for amplification attacks."),
        );
    }
    if r.ipv6_reachable() == Some(false) {
        out.push(
            new(
                "dns.ns.no-ipv6",
                Severity::Info,
                "No nameserver has an IPv6 address",
            )
            .fix("Give at least one nameserver an AAAA record, so IPv6-only resolvers can reach the zone (RFC 3901)."),
        );
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns::RecordType;

    #[test]
    fn a_random_name_that_resolves_is_a_wildcard() {
        use crate::dns::RecordData;
        let probe = "seer-probe-0123456789.example.com";
        assert!(assess_wildcard("example.com", probe, &[]).is_empty());
        let record = DnsRecord {
            name: probe.into(),
            record_type: RecordType::A,
            ttl: 300,
            data: RecordData::A {
                address: "192.0.2.1".into(),
            },
        };
        let f = assess_wildcard("example.com", probe, &[record]);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].id, "dns.wildcard.present");
        assert_eq!(f[0].severity, Severity::Low);
        assert_eq!(
            f[0].evidence.as_deref(),
            Some("seer-probe-0123456789.example.com resolves to 192.0.2.1")
        );
    }
    use crate::audit::finding::CheckStatus;
    use crate::dns::{AuthenticationTier, LameKind, LameNs, NsAddresses};

    fn dnssec(status: &str) -> DnssecReport {
        DnssecReport {
            domain: "example.com".into(),
            enabled: status != "unsigned",
            has_ds_records: false,
            has_dnskey_records: false,
            ds_records: vec![],
            dnskey_records: vec![],
            issues: vec![],
            status: status.into(),
            chain_valid: status == "signed",
            authentication_tier: AuthenticationTier::DigestOnly,
            nsec3: None,
            signature: None,
            weaknesses: vec![],
        }
    }
    /// A delegation read from the registry probed no server, so it grades
    /// nothing, even when the two sets agree.
    #[test]
    fn a_registry_fallback_delegation_is_incomplete() {
        let mut r = delegation();
        r.source = DelegationSource::RegistryRdap;
        let mut out = CheckOutput::default();
        delegation_output(&mut out, "example.com", &r);
        assert!(out.findings.is_empty(), "{:?}", out.findings);
        assert!(matches!(
            out.runs.remove(0).status,
            CheckStatus::Incomplete { .. }
        ));
    }

    /// Regression: a check that probed nothing was recorded as a clean pass.
    #[test]
    fn a_delegation_that_read_nothing_is_not_clean() {
        let status = |domain: &str, delegated: &[&str]| {
            let mut r = delegation();
            r.zone_ns.clear();
            r.delegated_ns = delegated.iter().map(|s| s.to_string()).collect();
            r.nameserver_addresses.clear();
            let mut out = CheckOutput::default();
            delegation_output(&mut out, domain, &r);
            assert!(out.findings.is_empty(), "{:?}", out.findings);
            out.runs.remove(0).status
        };
        let two = ["ns1.lapsed.net", "ns2.lapsed.net"];
        assert!(matches!(
            status("example.com", &two),
            CheckStatus::Incomplete { .. }
        ));
        assert!(matches!(
            status("example.com", &[]),
            CheckStatus::Incomplete { .. }
        ));
        assert!(matches!(
            status("blog.example.com", &[]),
            CheckStatus::NotApplicable { .. }
        ));
    }

    fn delegation() -> DelegationReport {
        DelegationReport {
            domain: "example.com".into(),
            parent_zone: "com".into(),
            parent_server_queried: vec!["a.gtld-servers.net".into()],
            delegated_ns: vec!["ns1.example.com".into(), "ns2.example.com".into()],
            zone_ns: vec!["ns1.example.com".into(), "ns2.example.com".into()],
            in_sync: true,
            missing_from_zone: vec![],
            missing_from_parent: vec![],
            lame: vec![],
            warnings: vec![],
            nameserver_addresses: vec![
                ns_at("ns1.example.com", "192.0.2.53"),
                NsAddresses {
                    host: "ns2.example.com".into(),
                    addresses: vec![
                        "198.51.100.53".parse().unwrap(),
                        "2001:db8::53".parse().unwrap(),
                    ],
                },
            ],
            open_zone_transfer: vec![],
            open_recursion: vec![],
            source: Default::default(),
        }
    }
    fn ns_at(host: &str, ip: &str) -> NsAddresses {
        NsAddresses {
            host: host.into(),
            addresses: vec![ip.parse().unwrap()],
        }
    }

    #[test]
    fn nameservers_in_one_network_are_low() {
        let mut d = delegation();
        d.nameserver_addresses[1] = ns_at("ns2.example.com", "192.0.2.54");
        let f = assess_delegation("example.com", &d);
        // Both are IPv4-only now, which is its own (Info) finding.
        assert_eq!(ids(&f), vec!["dns.ns.same-network", "dns.ns.no-ipv6"]);
        assert_eq!(f[0].severity, Severity::Low);
        assert_eq!(f[0].evidence.as_deref(), Some("192.0.2.0/24"));
        assert!(IDS.contains(&f[0].id));

        // Addresses not known: no claim either way.
        d.nameserver_addresses.clear();
        assert!(assess_delegation("example.com", &d).is_empty());
    }
    fn ids(f: &[Finding]) -> Vec<&'static str> {
        f.iter().map(|f| f.id).collect()
    }

    #[test]
    fn dnssec_states() {
        assert!(assess_dnssec("example.com", &dnssec("signed")).is_empty());
        // Worded by cause: the registrar's DS, or the zone's missing keys.
        let mut r = dnssec("misconfigured");
        r.has_dnskey_records = true;
        let f = assess_dnssec("example.com", &r);
        assert_eq!(ids(&f), vec!["dns.dnssec.broken"]);
        assert_eq!(f[0].severity, Severity::Critical);
        assert!(f[0].title.contains("DS matches no DNSKEY"));
        r.has_dnskey_records = false;
        let f = assess_dnssec("example.com", &r);
        assert_eq!(f[0].severity, Severity::Critical);
        assert!(f[0].title.contains("serves no DNSKEY"), "{}", f[0].title);
        assert_eq!(
            ids(&assess_dnssec("example.com", &dnssec("unsigned"))),
            vec!["dns.dnssec.unsigned"]
        );
        assert_eq!(
            ids(&assess_dnssec("example.com", &dnssec("partial"))),
            vec!["dns.dnssec.partial"]
        );
    }

    /// A misconfigured zone is worded by cause, and a lapsed signature is
    /// one Critical, not two, unless its DS is wrong as well.
    #[test]
    fn a_rejected_signature_is_told_from_a_wrong_ds() {
        let mut r = dnssec("misconfigured");
        r.has_dnskey_records = true;
        r.ds_records = vec![crate::dns::DsInfo {
            key_tag: 1,
            algorithm: 13,
            algorithm_name: "ECDSAP256SHA256".into(),
            digest_type: 2,
            digest_type_name: "SHA-256".into(),
            digest: "ab".into(),
            matched_key: true,
            digest_verified: true,
        }];
        let f = assess_dnssec("example.com", &r);
        assert_eq!(ids(&f), vec!["dns.dnssec.broken"]);
        assert!(f[0].title.contains("signatures"), "{}", f[0].title);

        r.weaknesses = vec![DnssecWeakness::SignatureExpired];
        let f = assess_dnssec("example.com", &r);
        assert_eq!(ids(&f), vec!["dns.dnssec.signature-expired"]);

        r.ds_records[0].digest_verified = false;
        let f = assess_dnssec("example.com", &r);
        assert_eq!(
            ids(&f),
            vec!["dns.dnssec.broken", "dns.dnssec.signature-expired"]
        );
        assert!(f[0].title.contains("DS matches no DNSKEY"));
    }

    #[test]
    fn dnssec_weaknesses_are_findings_beside_the_status() {
        use crate::dns::{Nsec3Params, SignatureValidity};
        let mut r = dnssec("signed");
        r.nsec3 = Some(Nsec3Params {
            iterations: 20,
            salt_length: 8,
        });
        r.signature = Some(SignatureValidity {
            inception: jiff::Timestamp::from_second(1_590_000_000).unwrap(),
            expiration: jiff::Timestamp::from_second(1_600_000_000).unwrap(),
        });
        r.weaknesses = vec![
            DnssecWeakness::DeprecatedAlgorithm,
            DnssecWeakness::Sha1Digest,
            DnssecWeakness::Nsec3Iterations,
            DnssecWeakness::SignatureExpired,
            DnssecWeakness::SignatureExpiring,
        ];
        let f = assess_dnssec("example.com", &r);
        assert_eq!(
            ids(&f),
            vec![
                "dns.dnssec.weak-algorithm",
                "dns.dnssec.sha1-digest",
                "dns.dnssec.nsec3-iterations",
                "dns.dnssec.signature-expired",
                "dns.dnssec.signature-expiring",
            ]
        );
        assert_eq!(f[2].evidence.as_deref(), Some("iterations=20"));
        // Regression: High, so a lapsed signer (now read with CD, the DS
        // matching) no longer failed the gate though validators fail it.
        assert_eq!(f[3].severity, Severity::Critical);
        assert_eq!(
            f[3].evidence.as_deref(),
            Some("expires 2020-09-13T12:26:40Z")
        );
        assert!(f.iter().all(|f| IDS.contains(&f.id)));
    }

    #[test]
    fn exposed_and_v4_only_nameservers() {
        let mut d = delegation();
        d.open_zone_transfer = vec!["ns1.example.com".into()];
        d.open_recursion = vec!["ns2.example.com".into()];
        let f = assess_delegation("example.com", &d);
        assert_eq!(
            ids(&f),
            vec!["dns.ns.open-transfer", "dns.ns.open-recursion"]
        );
        assert_eq!(f[0].severity, Severity::Medium);
        assert_eq!(f[1].evidence.as_deref(), Some("ns2.example.com"));
        assert_eq!(f[0].subjects, ["ns1.example.com"]);
        assert_eq!(f[1].subjects, ["ns2.example.com"]);

        // Every nameserver known and IPv4-only: Info. One unknown: no claim.
        let mut d = delegation();
        d.nameserver_addresses[1] = ns_at("ns2.example.com", "198.51.100.53");
        let f = assess_delegation("example.com", &d);
        assert_eq!(ids(&f), vec!["dns.ns.no-ipv6"]);
        assert_eq!(f[0].severity, Severity::Info);
        assert!(IDS.contains(&f[0].id));
        d.nameserver_addresses.truncate(1);
        assert!(assess_delegation("example.com", &d).is_empty());
    }

    #[test]
    fn delegation_problems() {
        assert!(assess_delegation("example.com", &delegation()).is_empty());

        let mut d = delegation();
        d.lame = vec![lame("ns2.example.com", LameKind::ErrorRcode)];
        d.missing_from_zone = vec!["ns3.example.com".into()];
        d.missing_from_parent = vec!["ns4.example.com".into()];
        d.in_sync = false;
        let f = assess_delegation("example.com", &d);
        assert_eq!(
            ids(&f),
            vec!["dns.delegation.lame", "dns.delegation.out-of-sync"]
        );
        // Regression: no subjects (a baseline accepted any later mismatch)
        // and no evidence.
        assert_eq!(f[1].subjects, ["ns3.example.com", "ns4.example.com"]);
        assert_eq!(
            f[1].evidence.as_deref(),
            Some("not in the zone: ns3.example.com; not at the parent: ns4.example.com")
        );

        let mut d = delegation();
        d.delegated_ns.truncate(1);
        assert_eq!(
            ids(&assess_delegation("example.com", &d)),
            vec!["dns.ns.single"]
        );
    }

    fn lame(host: &str, kind: LameKind) -> LameNs {
        LameNs {
            host: host.into(),
            kind,
            reason: String::new(),
        }
    }

    /// A server that answered wrongly is definitive (High, caps at C); one
    /// that never answered may be dead or may be packet loss (Medium, no
    /// cap). Each finding names only its own servers.
    #[test]
    fn unresponsive_nameservers_are_medium_not_lame() {
        let mut d = delegation();
        d.in_sync = false;
        d.lame = vec![lame("ns2.example.com", LameKind::Unresponsive)];
        let f = assess_delegation("example.com", &d);
        assert_eq!(ids(&f), vec!["dns.delegation.unresponsive"]);
        assert_eq!(f[0].severity, Severity::Medium);
        assert_eq!(f[0].evidence.as_deref(), Some("ns2.example.com"));
        assert_eq!(f[0].subjects, ["ns2.example.com"]);

        for definitive in [
            LameKind::Nxdomain,
            LameKind::NoNsRecords,
            LameKind::NotAuthoritative,
            LameKind::Referral,
            LameKind::EmptyAnswer,
            LameKind::ErrorRcode,
        ] {
            d.lame = vec![lame("ns1.example.com", definitive)];
            let f = assess_delegation("example.com", &d);
            assert_eq!(ids(&f), vec!["dns.delegation.lame"], "{definitive:?}");
            assert_eq!(f[0].severity, Severity::High);
        }

        d.lame = vec![
            lame("ns1.example.com", LameKind::ErrorRcode),
            lame("ns2.example.com", LameKind::Unresponsive),
        ];
        let f = assess_delegation("example.com", &d);
        assert_eq!(
            ids(&f),
            vec!["dns.delegation.lame", "dns.delegation.unresponsive"]
        );
        assert_eq!(f[0].evidence.as_deref(), Some("ns1.example.com"));
        assert_eq!(f[1].evidence.as_deref(), Some("ns2.example.com"));
        assert!(f.iter().all(|f| IDS.contains(&f.id)));
    }
}
