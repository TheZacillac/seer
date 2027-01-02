//! What the mail hosts answer on port 25 (`email.smtp-tls`): whether each
//! offers `STARTTLS`, and whether what it presents agrees with the MTA-STS
//! policy and TLSA records the domain publishes. A network that blocks
//! port 25 leaves the check incomplete, never clean. An `_mta-sts` record
//! whose policy file senders would refuse (not 200, a redirect, not
//! `text/plain`, not a policy) is a finding: the TXT record alone protects
//! nothing.

use futures::future::BoxFuture;

use super::{AuditContext, CheckOutput, CheckSpec};
use crate::audit::finding::{Category, Finding, Severity};
use crate::error::SeerError;
use crate::posture::MailExchangers;
use crate::smtp::{PolicyFault, SmtpReport, SmtpState};

const CHECK: &str = "email.smtp-tls";

pub(crate) const SPEC: CheckSpec = CheckSpec {
    checks: &[(CHECK, Category::Email)],
    run,
    third_party: false,
    opt_in: None,
    active: false,
};

#[cfg(test)]
pub(crate) const IDS: &[&str] = &[
    "email.smtp.no-starttls",
    "email.smtp.cert-invalid",
    "email.smtp.mta-sts-mx-mismatch",
    "email.smtp.dane-mismatch",
    "email.smtp.mta-sts-policy-unusable",
];

fn run<'a>(ctx: &'a AuditContext<'a>) -> BoxFuture<'a, CheckOutput> {
    Box::pin(async move {
        // The email check's posture, shared: the probe needs only its MX
        // set, `_mta-sts` verdict and TLSA records.
        let failed = |e: &SeerError| {
            let mut out = CheckOutput::default();
            out.failed(CHECK, Category::Email, e);
            out
        };
        let posture = match ctx.email_posture().await {
            Ok(posture) => posture,
            Err(e) => return failed(e),
        };
        if let Some(out) = mx_unknown(&posture.mx) {
            return out;
        }
        match ctx
            .auditor
            .smtp
            .probe_with_posture(ctx.domain, posture)
            .await
        {
            Ok(report) => assess(&report),
            Err(e) => failed(&e),
        }
    })
}

/// A failed MX lookup is not "takes no mail": the check is incomplete.
fn mx_unknown(mx: &MailExchangers) -> Option<CheckOutput> {
    (*mx == MailExchangers::Unknown).then(|| {
        let mut out = CheckOutput::default();
        out.incomplete(CHECK, Category::Email, "the MX lookup failed");
        out
    })
}

/// Findings for the hosts that answered. Senders that honour an enforced
/// MTA-STS policy or a TLSA record refuse a host that fails it, so those
/// faults lose mail; without either, TLS between mail servers is
/// opportunistic and a bad certificate only weakens it. Pure.
pub(crate) fn assess(report: &SmtpReport) -> CheckOutput {
    let mut out = CheckOutput::default();
    if report.hosts.is_empty() {
        out.not_applicable(CHECK, Category::Email, "the domain has no mail hosts");
        return out;
    }
    let enforced = report.mta_sts.as_ref().is_some_and(|p| p.enforced());
    let finding = |id, severity, title: &str| {
        Finding::new(id, Category::Email, severity, &report.domain, title)
    };
    let mut findings = Vec::new();
    let mut policy_unread = false;
    match &report.mta_sts_fault {
        Some(PolicyFault::Unusable { reason }) => findings.push(
            finding(
                "email.smtp.mta-sts-policy-unusable",
                Severity::Medium,
                "The MTA-STS record points to a policy senders cannot use",
            )
            .evidence(reason.clone())
            .fix("Serve an STSv1 policy as text/plain with HTTP 200 and no redirect at https://mta-sts.<domain>/.well-known/mta-sts.txt, or remove the _mta-sts record."),
        ),
        Some(PolicyFault::Unreadable { .. }) => policy_unread = true,
        None => {}
    }
    for host in &report.hosts {
        if host.mta_sts_match == Some(false) {
            let severity = if enforced {
                Severity::High
            } else {
                Severity::Low
            };
            findings.push(
                finding(
                    "email.smtp.mta-sts-mx-mismatch",
                    severity,
                    "A mail host is not named by the MTA-STS policy",
                )
                .evidence(host.host.clone())
                .subjects([host.host.as_str()])
                .fix("Add the host to the policy's mx lines (and change the record's id), or remove the MX record."),
            );
        }
        match host.state {
            SmtpState::NoStarttls => {
                let severity = if enforced {
                    Severity::High
                } else {
                    Severity::Medium
                };
                findings.push(
                    finding(
                        "email.smtp.no-starttls",
                        severity,
                        "A mail host does not offer STARTTLS",
                    )
                    .evidence(host.host.clone())
                    .subjects([host.host.as_str()])
                    .fix(
                        "Turn on STARTTLS on the mail host; without it mail arrives in clear text.",
                    ),
                );
            }
            SmtpState::Starttls => {
                let Some(tls) = &host.tls else { continue };
                // A DANE-EE match authenticates the host whatever its names
                // and dates (RFC 7672 §3.1.1); an enforced MTA-STS policy
                // still needs them.
                let dane_ee = tls.dane_ee_match && !enforced;
                if (!tls.date_valid || !tls.hostname_match) && !dane_ee {
                    let what = if !tls.date_valid {
                        "outside its validity dates"
                    } else {
                        "for another name"
                    };
                    let severity = if enforced {
                        Severity::High
                    } else {
                        Severity::Low
                    };
                    findings.push(
                        finding(
                            "email.smtp.cert-invalid",
                            severity,
                            "A mail host presents a certificate senders cannot verify",
                        )
                        .evidence(format!("{}: certificate is {what}", host.host))
                        .subjects([host.host.as_str()])
                        .fix("Install a current certificate that names the MX host."),
                    );
                }
                if tls.dane_match == Some(false) {
                    findings.push(
                        finding(
                            "email.smtp.dane-mismatch",
                            Severity::High,
                            "A mail host's certificate matches none of its TLSA records",
                        )
                        .evidence(host.host.clone())
                        .subjects([host.host.as_str()])
                        .fix("Publish a TLSA record for the certificate in use (publish the new one before rolling the key next time); DANE-validating senders refuse this host."),
                    );
                }
            }
            SmtpState::Unreachable | SmtpState::Failed => {}
        }
    }
    let unanswered = report
        .hosts
        .iter()
        .filter(|h| matches!(h.state, SmtpState::Unreachable | SmtpState::Failed))
        .count();
    if !findings.is_empty() {
        out.ran(CHECK, Category::Email, findings);
    } else if report.blocked {
        out.incomplete(
            CHECK,
            Category::Email,
            "port 25 could not be reached from here (many networks block it)",
        );
    } else if unanswered > 0 {
        out.incomplete(
            CHECK,
            Category::Email,
            format!("{unanswered} mail host(s) did not answer the probe"),
        );
    } else if policy_unread {
        out.incomplete(
            CHECK,
            Category::Email,
            "the MTA-STS policy file could not be fetched",
        );
    } else {
        out.ran(CHECK, Category::Email, findings);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit::finding::CheckStatus;
    use crate::smtp::{MtaStsFile, SmtpHost, SmtpTls};

    fn host(name: &str, state: SmtpState) -> SmtpHost {
        SmtpHost {
            host: name.to_string(),
            state,
            detail: None,
            banner: None,
            tls: (state == SmtpState::Starttls).then(|| SmtpTls {
                protocol: Some("TLSv1.3".into()),
                subject: format!("CN={name}"),
                issuer: "CN=Example CA".into(),
                valid_until: None,
                days_until_expiry: Some(60),
                date_valid: true,
                hostname_match: true,
                dane_match: None,
                dane_ee_match: false,
            }),
            mta_sts_match: None,
        }
    }

    fn report(hosts: Vec<SmtpHost>) -> SmtpReport {
        let blocked = !hosts.is_empty() && hosts.iter().all(|h| h.state == SmtpState::Unreachable);
        SmtpReport {
            domain: "example.com".into(),
            hosts,
            mta_sts: None,
            mta_sts_fault: None,
            blocked,
            notes: vec![],
        }
    }

    fn enforce() -> Option<MtaStsFile> {
        Some(MtaStsFile {
            mode: "enforce".into(),
            mx: vec!["mx1.example.com".into()],
            max_age: None,
        })
    }

    fn ids(out: &CheckOutput) -> Vec<&'static str> {
        out.findings.iter().map(|f| f.id).collect()
    }

    #[test]
    fn healthy_hosts_run_clean() {
        let out = assess(&report(vec![host("mx1.example.com", SmtpState::Starttls)]));
        assert!(out.findings.is_empty());
        assert!(matches!(out.runs[0].status, CheckStatus::Ran));
    }

    #[test]
    fn a_blocked_port_is_incomplete_never_clean_and_never_a_finding() {
        let out = assess(&report(vec![
            host("mx1.example.com", SmtpState::Unreachable),
            host("mx2.example.com", SmtpState::Unreachable),
        ]));
        assert!(out.findings.is_empty());
        assert!(matches!(out.runs[0].status, CheckStatus::Incomplete { .. }));

        // One host answering cleanly does not vouch for the silent one.
        let out = assess(&report(vec![
            host("mx1.example.com", SmtpState::Starttls),
            host("mx2.example.com", SmtpState::Unreachable),
        ]));
        assert!(matches!(out.runs[0].status, CheckStatus::Incomplete { .. }));
    }

    #[test]
    fn no_mail_hosts_is_not_applicable_but_a_failed_lookup_is_incomplete() {
        let mut none = report(vec![]);
        none.notes
            .push("Null MX: the domain accepts no mail.".into());
        let out = assess(&none);
        assert!(matches!(
            out.runs[0].status,
            CheckStatus::NotApplicable { .. }
        ));

        // Read from the posture's MX state, not a note's wording.
        let out = mx_unknown(&MailExchangers::Unknown).unwrap();
        assert!(matches!(out.runs[0].status, CheckStatus::Incomplete { .. }));
        assert!(mx_unknown(&MailExchangers::Null).is_none());
    }

    /// Regression: an `_mta-sts` record whose policy file was missing,
    /// redirected or not a policy passed the audit with only a note.
    #[test]
    fn an_unusable_policy_is_a_finding_and_an_unread_one_is_incomplete() {
        let mut r = report(vec![host("mx1.example.com", SmtpState::Starttls)]);
        r.mta_sts_fault = Some(PolicyFault::Unusable {
            reason: "HTTP 404".into(),
        });
        let out = assess(&r);
        assert_eq!(ids(&out), ["email.smtp.mta-sts-policy-unusable"]);
        assert_eq!(out.findings[0].severity, Severity::Medium);
        assert_eq!(out.findings[0].evidence.as_deref(), Some("HTTP 404"));
        assert!(matches!(out.runs[0].status, CheckStatus::Ran));

        // The policy fault does not depend on port 25.
        let mut r = report(vec![host("mx1.example.com", SmtpState::Unreachable)]);
        r.mta_sts_fault = Some(PolicyFault::Unusable {
            reason: "HTTP 404".into(),
        });
        assert_eq!(ids(&assess(&r)), ["email.smtp.mta-sts-policy-unusable"]);

        let mut r = report(vec![host("mx1.example.com", SmtpState::Starttls)]);
        r.mta_sts_fault = Some(PolicyFault::Unreadable {
            reason: "timed out".into(),
        });
        let out = assess(&r);
        assert!(out.findings.is_empty());
        assert!(matches!(out.runs[0].status, CheckStatus::Incomplete { .. }));
    }

    #[test]
    fn faults_weigh_more_when_senders_enforce_them() {
        let mut bad_cert = host("mx1.example.com", SmtpState::Starttls);
        bad_cert.tls.as_mut().unwrap().hostname_match = false;
        let plain = host("mx2.example.com", SmtpState::NoStarttls);

        // Opportunistic TLS: weaker, mail still flows.
        let out = assess(&report(vec![bad_cert.clone(), plain.clone()]));
        assert_eq!(
            ids(&out),
            ["email.smtp.cert-invalid", "email.smtp.no-starttls"]
        );
        assert_eq!(out.findings[0].severity, Severity::Low);
        assert_eq!(out.findings[1].severity, Severity::Medium);

        // An enforced policy: senders refuse both hosts, and mx2 is not in
        // the policy at all.
        let mut strict = report(vec![bad_cert, plain]);
        strict.mta_sts = enforce();
        strict.hosts[0].mta_sts_match = Some(true);
        strict.hosts[1].mta_sts_match = Some(false);
        let out = assess(&strict);
        assert_eq!(
            ids(&out),
            [
                "email.smtp.cert-invalid",
                "email.smtp.mta-sts-mx-mismatch",
                "email.smtp.no-starttls"
            ]
        );
        assert!(out.findings.iter().all(|f| f.severity == Severity::High));
        assert!(ids(&out).iter().all(|id| IDS.contains(id)));
    }

    /// Regression: a self-signed or name-mismatched leaf under a matching
    /// DANE-EE record was "a certificate senders cannot verify".
    #[test]
    fn a_dane_ee_match_verifies_the_host_unless_mta_sts_enforces() {
        let mut dane = host("mx1.example.com", SmtpState::Starttls);
        let tls = dane.tls.as_mut().unwrap();
        tls.hostname_match = false;
        tls.dane_match = Some(true);
        tls.dane_ee_match = true;
        assert!(assess(&report(vec![dane.clone()])).findings.is_empty());
        let mut strict = report(vec![dane]);
        strict.mta_sts = enforce();
        strict.hosts[0].mta_sts_match = Some(true);
        assert_eq!(ids(&assess(&strict)), ["email.smtp.cert-invalid"]);
    }

    #[test]
    fn a_tlsa_mismatch_is_a_finding() {
        let mut stale = host("mx1.example.com", SmtpState::Starttls);
        stale.tls.as_mut().unwrap().dane_match = Some(false);
        let out = assess(&report(vec![stale]));
        assert_eq!(ids(&out), ["email.smtp.dane-mismatch"]);
        assert_eq!(out.findings[0].severity, Severity::High);
    }
}
