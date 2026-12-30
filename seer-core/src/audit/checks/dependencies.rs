//! The domains the nameservers and mail hosts sit under: one that anyone
//! can register hands over the zone (`dns.ns-domains`) or the mail
//! (`email.mx-domains`). Only a registry's certain "no such name" is a
//! finding; an uncertain lookup is unknown, and so is a role whose NS or MX
//! lookup failed (no hosts read is not "no dependencies").

use futures::future::BoxFuture;

use super::{AuditContext, CheckOutput, CheckSpec};
use crate::audit::finding::{Category, Finding, Severity};
use crate::dependencies::{check_dependencies, DependencyReport, DependencyRole, DependencyState};

const NS_CHECK: &str = "dns.ns-domains";
const MX_CHECK: &str = "email.mx-domains";

pub(crate) const SPEC: CheckSpec = CheckSpec {
    checks: &[(NS_CHECK, Category::Dns), (MX_CHECK, Category::Email)],
    run,
    third_party: false,
    opt_in: false,
    active: false,
};

#[cfg(test)]
pub(crate) const IDS: &[&str] = &["dns.ns.dangling-domain", "email.mx.dangling-domain"];

fn run<'a>(ctx: &'a AuditContext<'a>) -> BoxFuture<'a, CheckOutput> {
    Box::pin(async move {
        match check_dependencies(
            &ctx.auditor.dns,
            &ctx.auditor.delegation,
            &ctx.auditor.lookup,
            ctx.domain,
        )
        .await
        {
            Ok(report) => assess(&report),
            Err(e) => {
                let mut out = CheckOutput::default();
                out.failed(NS_CHECK, Category::Dns, &e);
                out.failed(MX_CHECK, Category::Email, &e);
                out
            }
        }
    })
}

/// One run per role. A role with a registrable dependency has a finding;
/// otherwise it ran clean only if its hosts and every dependency were
/// read, and is incomplete when they were not. Pure.
pub(crate) fn assess(report: &DependencyReport) -> CheckOutput {
    let mut out = CheckOutput::default();
    for (role, check, category) in [
        (DependencyRole::Ns, NS_CHECK, Category::Dns),
        (DependencyRole::Mx, MX_CHECK, Category::Email),
    ] {
        let findings: Vec<Finding> = report
            .available(role)
            .into_iter()
            .map(|d| {
                let (id, severity, title, fix) = match role {
                    DependencyRole::Ns => (
                        "dns.ns.dangling-domain",
                        Severity::Critical,
                        "A nameserver's domain can be registered by anyone",
                        "Remove these nameservers from the delegation and the zone now; whoever registers the domain answers for this zone.",
                    ),
                    DependencyRole::Mx => (
                        "email.mx.dangling-domain",
                        Severity::High,
                        "A mail host's domain can be registered by anyone",
                        "Remove these MX records now; whoever registers the domain receives this domain's mail.",
                    ),
                };
                Finding::new(id, category, severity, &report.domain, title)
                    .evidence(format!("{} ({})", d.domain, d.hosts.join(", ")))
                    .subjects([d.domain.as_str()])
                    .fix(fix)
            })
            .collect();
        let unread = report
            .dependencies
            .iter()
            .any(|d| d.state == DependencyState::Unknown && d.roles.contains(&role));
        if findings.is_empty() && report.unresolved.contains(&role) {
            let reason = match role {
                DependencyRole::Ns => "the NS records could not be looked up",
                DependencyRole::Mx => "the MX records could not be looked up",
            };
            out.incomplete(check, category, reason);
        } else if findings.is_empty() && unread {
            out.incomplete(
                check,
                category,
                "registration could not be read for every domain",
            );
        } else {
            out.ran(check, category, findings);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit::finding::CheckStatus;
    use crate::dependencies::Dependency;

    fn report(deps: &[(&str, &[DependencyRole], DependencyState)]) -> DependencyReport {
        DependencyReport {
            domain: "example.com".into(),
            dependencies: deps
                .iter()
                .map(|(domain, roles, state)| Dependency {
                    domain: (*domain).into(),
                    roles: roles.to_vec(),
                    hosts: vec![format!("ns1.{domain}")],
                    state: *state,
                })
                .collect(),
            unresolved: vec![],
            notes: vec![],
        }
    }

    const NS: DependencyRole = DependencyRole::Ns;
    const MX: DependencyRole = DependencyRole::Mx;

    #[test]
    fn a_registrable_dependency_is_a_finding_for_each_role_it_serves() {
        let out = assess(&report(&[
            ("gone.net", &[NS, MX], DependencyState::Available),
            ("fine.net", &[NS], DependencyState::Registered),
        ]));
        let got: Vec<(&str, Severity)> = out.findings.iter().map(|f| (f.id, f.severity)).collect();
        assert_eq!(
            got,
            [
                ("dns.ns.dangling-domain", Severity::Critical),
                ("email.mx.dangling-domain", Severity::High)
            ]
        );
        assert_eq!(
            out.findings[0].evidence.as_deref(),
            Some("gone.net (ns1.gone.net)")
        );
    }

    /// Regression: a second registrable nameserver domain was the same id and
    /// host with no subjects, so a baseline holding the first accepted it.
    #[test]
    fn a_new_dangling_domain_is_new_to_a_baseline() {
        use crate::audit::{AuditBaseline, AuditReport};
        let audit = |deps: &[(&str, &[DependencyRole], DependencyState)]| {
            AuditReport::assemble(
                "example.com".into(),
                "example.com".into(),
                assess(&report(deps)),
                None,
            )
        };
        let before = audit(&[("gone.net", &[NS], DependencyState::Available)]);
        assert_eq!(before.findings[0].subjects, ["gone.net"]);
        let baseline = AuditBaseline::of(&before);
        let after = audit(&[
            ("gone.net", &[NS], DependencyState::Available),
            ("other.net", &[NS], DependencyState::Available),
        ])
        .with_baseline(&baseline)
        .unwrap();
        assert!(!after.passed);
        assert_eq!(after.baseline.unwrap().new[0].subjects.len(), 1);
    }

    #[test]
    fn an_unread_dependency_is_incomplete_for_its_role_only() {
        let out = assess(&report(&[
            ("maybe.net", &[MX], DependencyState::Unknown),
            ("fine.net", &[NS], DependencyState::Registered),
        ]));
        assert!(out.findings.is_empty());
        assert_eq!(out.runs[0].status, CheckStatus::Ran);
        assert!(matches!(out.runs[1].status, CheckStatus::Incomplete { .. }));
    }

    #[test]
    fn a_failed_host_lookup_is_incomplete_not_clean() {
        let mut r = report(&[("fine.net", &[NS], DependencyState::Registered)]);
        r.unresolved = vec![MX];
        let out = assess(&r);
        assert!(out.findings.is_empty());
        assert_eq!(out.runs[0].status, CheckStatus::Ran);
        assert!(
            matches!(out.runs[1].status, CheckStatus::Incomplete { .. }),
            "{:?}",
            out.runs[1].status
        );
    }

    #[test]
    fn no_outside_dependency_is_a_clean_run() {
        let out = assess(&report(&[]));
        assert!(out.runs.iter().all(|r| r.status == CheckStatus::Ran));
        assert!(out.findings.is_empty());
    }
}
