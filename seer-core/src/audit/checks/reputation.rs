//! Reputation and routing: is the domain or its mail on a DNS blocklist
//! (`email.blocklist`), and are the nameservers' routes covered by RPKI
//! (`dns.rpki`). A list that refuses the query, or an address whose RPKI
//! state could not be read, is unknown — never a finding.

use futures::future::BoxFuture;

use super::{AuditContext, CheckOutput, CheckSpec};
use crate::audit::finding::{Category, Finding, Severity};
use crate::dnsbl::{check_blocklists, BlocklistReport, TargetRole};
use crate::routing::{AddressRole, RoutingReport, RpkiStatus};

const BLOCKLIST_CHECK: &str = "email.blocklist";
const RPKI_CHECK: &str = "dns.rpki";

pub(crate) const BLOCKLIST: CheckSpec = CheckSpec {
    checks: &[(BLOCKLIST_CHECK, Category::Email)],
    run: run_blocklist,
    third_party: true,
    opt_in: false,
    active: false,
};
pub(crate) const RPKI: CheckSpec = CheckSpec {
    checks: &[(RPKI_CHECK, Category::Dns)],
    run: run_rpki,
    third_party: true,
    opt_in: false,
    active: false,
};

#[cfg(test)]
pub(crate) const IDS: &[&str] = &[
    "email.blocklist.mail-listed",
    "email.blocklist.domain-listed",
    "email.blocklist.address-listed",
    "dns.rpki.invalid",
    "dns.rpki.unsigned",
];

fn run_blocklist<'a>(ctx: &'a AuditContext<'a>) -> BoxFuture<'a, CheckOutput> {
    Box::pin(async move {
        let mut out = CheckOutput::default();
        match check_blocklists(&ctx.auditor.dns, ctx.domain, None).await {
            Ok(report) => blocklist_output(&mut out, &report),
            Err(e) => out.failed(BLOCKLIST_CHECK, Category::Email, &e),
        }
        out
    })
}

/// Records the blocklist run: incomplete when no list answered, or when a
/// failed A or MX lookup or the address cap left addresses unasked and
/// nothing was found among the rest. Pure.
fn blocklist_output(out: &mut CheckOutput, report: &BlocklistReport) {
    if report.lists_checked == 0 {
        out.incomplete(BLOCKLIST_CHECK, Category::Email, "no blocklist answered");
        return;
    }
    let findings = assess_blocklists(report);
    if findings.is_empty() && !report.unchecked.is_empty() {
        let reason = if report.unchecked.contains(&TargetRole::Mx) {
            "not every mail host address was checked (a failed lookup or the address cap)"
        } else {
            "not every address of the domain was checked (a failed lookup or the address cap)"
        };
        out.incomplete(BLOCKLIST_CHECK, Category::Email, reason);
    } else {
        out.ran(BLOCKLIST_CHECK, Category::Email, findings);
    }
}

/// One finding per listed target: a listed mail host or the domain itself
/// is Medium (mail gets refused), a listed web address Low. Pure.
pub(crate) fn assess_blocklists(report: &BlocklistReport) -> Vec<Finding> {
    report
        .targets
        .iter()
        .filter_map(|target| {
            let lists: Vec<&str> = report
                .listings
                .iter()
                .filter(|l| l.target == target.value)
                .map(|l| l.list.as_str())
                .collect();
            if lists.is_empty() {
                return None;
            }
            let (id, severity, title) = match target.role {
                TargetRole::Mx => (
                    "email.blocklist.mail-listed",
                    Severity::Medium,
                    "Mail server address is on a blocklist",
                ),
                TargetRole::Domain => (
                    "email.blocklist.domain-listed",
                    Severity::Medium,
                    "Domain is on a blocklist",
                ),
                TargetRole::Web => (
                    "email.blocklist.address-listed",
                    Severity::Low,
                    "Web address is on a blocklist",
                ),
            };
            let host = target.host.as_deref().unwrap_or(&report.domain);
            let evidence = if target.role == TargetRole::Domain {
                lists.join(", ")
            } else {
                format!("{} on {}", target.value, lists.join(", "))
            };
            Some(
                Finding::new(id, Category::Email, severity, host, title)
                    .evidence(evidence)
                    .subjects([target.value.as_str()])
                    .fix("Find and stop the cause of the listing, then ask each list for removal."),
            )
        })
        .collect()
}

fn run_rpki<'a>(ctx: &'a AuditContext<'a>) -> BoxFuture<'a, CheckOutput> {
    Box::pin(async move {
        let mut out = CheckOutput::default();
        match ctx
            .auditor
            .routing
            .check_roles(ctx.domain, &[AddressRole::Ns])
            .await
        {
            Ok(report) => rpki_output(&mut out, &report),
            Err(e) => out.failed(RPKI_CHECK, Category::Dns, &e),
        }
        out
    })
}

/// Records the RPKI run: incomplete when no nameserver address had a
/// readable RPKI state, or when some had none and nothing was found among
/// the rest. A name below the registrable domain that has no nameservers of
/// its own (none found, none failed) has nothing to check. Pure.
fn rpki_output(out: &mut CheckOutput, report: &RoutingReport) {
    if report.addresses.is_empty()
        && report.notes.is_empty()
        && crate::psl::registrable_parent(&report.domain).is_some()
    {
        out.not_applicable(
            RPKI_CHECK,
            Category::Dns,
            "the name is not a zone of its own",
        );
        return;
    }
    if report
        .addresses
        .iter()
        .all(|a| a.rpki == RpkiStatus::Unknown)
    {
        out.incomplete(
            RPKI_CHECK,
            Category::Dns,
            "RPKI validity could not be read for any nameserver address",
        );
        return;
    }
    let findings = assess_rpki(report);
    let unread = report
        .addresses
        .iter()
        .filter(|a| a.rpki == RpkiStatus::Unknown)
        .count();
    if findings.is_empty() && unread > 0 {
        out.incomplete(
            RPKI_CHECK,
            Category::Dns,
            format!("RPKI validity could not be read for {unread} nameserver address(es)"),
        );
    } else {
        out.ran(RPKI_CHECK, Category::Dns, findings);
    }
}

/// A nameserver on an RPKI-invalid route is High (validating networks drop
/// the route, so the zone is unreachable from them); nameservers on routes
/// with no ROA at all are one Info finding. Pure.
pub(crate) fn assess_rpki(report: &RoutingReport) -> Vec<Finding> {
    let describe = |status| {
        report
            .with_rpki(AddressRole::Ns, status)
            .iter()
            .map(|a| match &a.origin {
                Some(o) => format!("{} ({} AS{})", a.address, o.prefix, o.asn),
                None => a.address.to_string(),
            })
            .collect::<Vec<_>>()
            .join(", ")
    };
    let mut findings = Vec::new();
    let invalid = describe(RpkiStatus::Invalid);
    if !invalid.is_empty() {
        let addresses = report
            .with_rpki(AddressRole::Ns, RpkiStatus::Invalid)
            .iter()
            .map(|a| a.address.to_string())
            .collect::<Vec<_>>();
        findings.push(
            Finding::new(
                "dns.rpki.invalid",
                Category::Dns,
                Severity::High,
                &report.domain,
                "Nameserver route is RPKI-invalid",
            )
            .evidence(invalid)
            .subjects(addresses)
            .fix("Have the network operator correct the ROA or the announcement; networks that validate routes drop this one."),
        );
    }
    let unsigned = describe(RpkiStatus::NotFound);
    if !unsigned.is_empty() {
        findings.push(
            Finding::new(
                "dns.rpki.unsigned",
                Category::Dns,
                Severity::Info,
                &report.domain,
                "Nameserver route has no ROA",
            )
            .evidence(unsigned)
            .fix("Ask the network operator to publish a ROA so a hijacked announcement can be rejected."),
        );
    }
    findings
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit::finding::CheckStatus;
    use crate::dnsbl::{BlocklistListing, BlocklistTarget};
    use crate::routing::{RouteOrigin, RoutedAddress};

    fn blocklists(listed: &[&str]) -> BlocklistReport {
        let target = |value: &str, role, host: Option<&str>| BlocklistTarget {
            value: value.into(),
            role,
            host: host.map(str::to_string),
        };
        BlocklistReport {
            domain: "example.com".into(),
            targets: vec![
                target("93.184.216.34", TargetRole::Web, None),
                target("93.184.216.50", TargetRole::Mx, Some("mail.example.com")),
                target("example.com", TargetRole::Domain, None),
            ],
            listings: listed
                .iter()
                .map(|t| BlocklistListing {
                    target: (*t).into(),
                    list: "SpamCop".into(),
                    zone: "bl.spamcop.net".into(),
                    codes: vec!["127.0.0.2".into()],
                })
                .collect(),
            lists_checked: 3,
            unavailable: vec![],
            listed: !listed.is_empty(),
            unchecked: vec![],
            notes: vec![],
        }
    }

    #[test]
    fn listings_map_to_one_finding_per_target() {
        assert!(assess_blocklists(&blocklists(&[])).is_empty());
        // Each names its address, so a second listed IP of one host is new.
        let mx = &assess_blocklists(&blocklists(&["93.184.216.50"]))[0];
        assert_eq!(mx.subjects, ["93.184.216.50"]);
        let got: Vec<(&str, Severity, String)> = assess_blocklists(&blocklists(&[
            "93.184.216.34",
            "93.184.216.50",
            "example.com",
        ]))
        .into_iter()
        .map(|f| (f.id, f.severity, f.host))
        .collect();
        assert_eq!(
            got,
            vec![
                (
                    "email.blocklist.address-listed",
                    Severity::Low,
                    "example.com".to_string()
                ),
                (
                    "email.blocklist.mail-listed",
                    Severity::Medium,
                    "mail.example.com".to_string()
                ),
                (
                    "email.blocklist.domain-listed",
                    Severity::Medium,
                    "example.com".to_string()
                ),
            ]
        );
    }

    #[test]
    fn no_answering_blocklist_is_incomplete_not_clean() {
        let mut out = CheckOutput::default();
        blocklist_output(
            &mut out,
            &BlocklistReport {
                lists_checked: 0,
                ..blocklists(&[])
            },
        );
        assert!(matches!(out.runs[0].status, CheckStatus::Incomplete { .. }));
        assert!(out.findings.is_empty());
    }

    #[test]
    fn unchecked_addresses_are_incomplete_unless_something_was_found() {
        let mut out = CheckOutput::default();
        blocklist_output(
            &mut out,
            &BlocklistReport {
                unchecked: vec![TargetRole::Mx],
                ..blocklists(&[])
            },
        );
        assert!(matches!(out.runs[0].status, CheckStatus::Incomplete { .. }));

        // A listing among the targets that were asked is still a finding.
        let mut out = CheckOutput::default();
        blocklist_output(
            &mut out,
            &BlocklistReport {
                unchecked: vec![TargetRole::Mx],
                ..blocklists(&["example.com"])
            },
        );
        assert_eq!(out.runs[0].status, CheckStatus::Ran);
        assert_eq!(out.findings.len(), 1);
    }

    fn routing(states: &[RpkiStatus]) -> RoutingReport {
        RoutingReport {
            domain: "example.com".into(),
            addresses: states
                .iter()
                .enumerate()
                .map(|(i, rpki)| RoutedAddress {
                    address: format!("93.184.216.{}", i + 1).parse().unwrap(),
                    roles: vec![AddressRole::Ns],
                    hosts: vec![format!("ns{}.example.com", i + 1)],
                    origin: Some(RouteOrigin {
                        asn: 64500,
                        prefix: "93.184.216.0/24".into(),
                        name: None,
                        country: None,
                    }),
                    rpki: *rpki,
                })
                .collect(),
            notes: vec![],
        }
    }

    #[test]
    fn rpki_states_map_to_findings() {
        assert!(assess_rpki(&routing(&[RpkiStatus::Valid, RpkiStatus::Unknown])).is_empty());
        let findings = assess_rpki(&routing(&[
            RpkiStatus::Valid,
            RpkiStatus::Invalid,
            RpkiStatus::NotFound,
        ]));
        assert_eq!(findings[0].subjects, ["93.184.216.2"]);
        let got: Vec<(&str, Severity)> = findings.into_iter().map(|f| (f.id, f.severity)).collect();
        assert_eq!(
            got,
            vec![
                ("dns.rpki.invalid", Severity::High),
                ("dns.rpki.unsigned", Severity::Info)
            ]
        );
    }

    #[test]
    fn unreadable_rpki_is_incomplete_not_clean() {
        let mut out = CheckOutput::default();
        rpki_output(&mut out, &routing(&[RpkiStatus::Unknown]));
        assert!(matches!(out.runs[0].status, CheckStatus::Incomplete { .. }));
        let mut out = CheckOutput::default();
        rpki_output(&mut out, &routing(&[RpkiStatus::Valid]));
        assert!(matches!(out.runs[0].status, CheckStatus::Ran));
        // Some unread: clean is not known, but a finding still stands.
        let mut out = CheckOutput::default();
        rpki_output(
            &mut out,
            &routing(&[RpkiStatus::Valid, RpkiStatus::Unknown]),
        );
        assert!(matches!(out.runs[0].status, CheckStatus::Incomplete { .. }));
        let mut out = CheckOutput::default();
        rpki_output(
            &mut out,
            &routing(&[RpkiStatus::Invalid, RpkiStatus::Unknown]),
        );
        assert_eq!(out.findings.len(), 1);
    }

    /// Regression: a subdomain has no NS records, so its audit could never
    /// be complete.
    #[test]
    fn a_name_without_nameservers_of_its_own_has_no_rpki_check() {
        let status = |domain: &str, notes: Vec<String>| {
            let mut report = routing(&[]);
            report.domain = domain.into();
            report.notes = notes;
            let mut out = CheckOutput::default();
            rpki_output(&mut out, &report);
            out.runs.remove(0).status
        };
        assert!(matches!(
            status("app.example.com", vec![]),
            CheckStatus::NotApplicable { .. }
        ));
        for (domain, notes) in [
            ("app.example.com", vec!["NS lookup failed".to_string()]),
            ("example.com", vec![]),
        ] {
            assert!(
                matches!(status(domain, notes), CheckStatus::Incomplete { .. }),
                "{domain}"
            );
        }
    }
}
