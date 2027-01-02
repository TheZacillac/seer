//! Email anti-spoofing posture (SPF, DMARC, MX, MTA-STS, TLS-RPT, DANE, BIMI), one
//! check per mechanism so a failed lookup marks only that mechanism
//! incomplete. Reads `posture`'s structured fields (verdict, qualifiers,
//! `permerror`, `mx`), never its notes. DMARC is judged on posture's
//! `effective_policy` (the inherited `sp=` rule lives there only), and a
//! record set receivers ignore (several records) counts as no DMARC.
//! A report destination in another organization that has not authorized
//! the reports (RFC 7489 §7.1) is its own Low finding.
//! TLS-RPT is asked for only where there is something to report on: a
//! domain with MX hosts that publishes MTA-STS or SMTP DANE.

use futures::future::BoxFuture;

use super::{AuditContext, CheckOutput, CheckSpec};
use crate::audit::finding::{Category, Finding, Severity};
use crate::posture::{
    DmarcPolicy, EmailPosture, MailExchangers, MxIssue, MxIssueKind, PostureVerdict, SpfPolicy,
};

const SPF: &str = "email.spf";
const DMARC: &str = "email.dmarc";
const MX: &str = "email.mx";
const MTA_STS: &str = "email.mta-sts";
const TLS_RPT: &str = "email.tls-rpt";
const DANE: &str = "email.dane";
const BIMI: &str = "email.bimi";
const E: Category = Category::Email;

pub(crate) const SPEC: CheckSpec = CheckSpec {
    checks: &[
        (SPF, E),
        (DMARC, E),
        (MX, E),
        (MTA_STS, E),
        (TLS_RPT, E),
        (DANE, E),
        (BIMI, E),
    ],
    run,
    third_party: false,
    opt_in: None,
    active: false,
};

#[cfg(test)]
pub(crate) const IDS: &[&str] = &[
    "email.spf.missing",
    "email.spf.permissive",
    "email.spf.near-lookup-limit",
    "email.spf.invalid",
    "email.dmarc.missing",
    "email.dmarc.policy-none",
    "email.dmarc.partial",
    "email.dmarc.report-unauthorized",
    "email.parked.spoofable",
    "email.mx.unresolvable",
    "email.mx.alias",
    "email.mta-sts.missing",
    "email.tls-rpt.missing",
    "email.dane.missing",
    "email.bimi.missing",
];

fn run<'a>(ctx: &'a AuditContext<'a>) -> BoxFuture<'a, CheckOutput> {
    Box::pin(async move {
        match ctx.email_posture().await {
            Ok(posture) => assess(ctx.domain, posture),
            Err(e) => {
                let mut out = CheckOutput::default();
                for &(check, category) in SPEC.checks {
                    out.failed(check, category, e);
                }
                out
            }
        }
    })
}

/// The DMARC policy that applies to the domain (posture's
/// `effective_policy`: `sp=` for an inherited record), lowercased.
fn dmarc_policy(d: &DmarcPolicy) -> Option<String> {
    d.effective_policy.as_deref().map(str::to_ascii_lowercase)
}

/// `quarantine` with `pct=0` enforces nothing: mail outside `pct` gets the
/// next lower policy, `none` (RFC 7489 §6.6.4). `reject` drops to
/// `quarantine`, which still enforces.
fn enforcing(d: &DmarcPolicy) -> bool {
    d.present
        && match dmarc_policy(d).as_deref() {
            Some("reject") => true,
            Some("quarantine") => d.percent != Some(0),
            _ => false,
        }
}

/// Maps a posture report to per-mechanism runs and findings. Pure.
pub(crate) fn assess(domain: &str, p: &EmailPosture) -> CheckOutput {
    let mut out = CheckOutput::default();

    if p.spf.verdict == PostureVerdict::Unknown {
        out.incomplete(SPF, E, "SPF lookup failed");
    } else {
        out.ran(SPF, E, spf_findings(domain, &p.spf));
    }

    if p.dmarc.verdict == PostureVerdict::Unknown {
        out.incomplete(DMARC, E, "DMARC lookup failed");
    } else {
        out.ran(DMARC, E, dmarc_findings(domain, &p.dmarc));
    }

    let receives_mail = matches!(p.mx, MailExchangers::Hosts(_));
    match &p.mx {
        MailExchangers::Unknown => out.incomplete(MX, E, "MX lookup failed"),
        MailExchangers::Hosts(_) => {
            let findings = mx_findings(domain, &p.mx_issues);
            let unchecked = p
                .mx_issues
                .iter()
                .any(|i| i.kind == MxIssueKind::LookupFailed);
            if findings.is_empty() && unchecked {
                out.incomplete(MX, E, "an MX host lookup failed");
            } else {
                out.ran(MX, E, findings);
            }
        }
        MailExchangers::Null | MailExchangers::Absent => {
            // A domain with no MX may still send mail: one whose SPF names a
            // sender is not parked, and its own SPF and DMARC findings grade it.
            let sends = p
                .spf
                .record
                .as_deref()
                .is_some_and(crate::posture::authorizes_senders);
            let locked = p.spf.all_qualifier.as_deref() == Some("-")
                && dmarc_policy(&p.dmarc).as_deref() == Some("reject");
            let unknown = p.spf.verdict == PostureVerdict::Unknown
                || p.dmarc.verdict == PostureVerdict::Unknown;
            if locked || sends {
                out.ran(MX, E, Vec::new());
            } else if unknown {
                out.incomplete(MX, E, "SPF or DMARC lookup failed");
            } else {
                out.ran(
                    MX,
                    E,
                    vec![Finding::new(
                        "email.parked.spoofable",
                        E,
                        Severity::Medium,
                        domain,
                        "Domain sends no mail but can still be spoofed",
                    )
                    .fix("Publish `v=spf1 -all` and a DMARC `p=reject` record (and a null MX) for non-mail domains.")],
                );
            }
        }
    }

    // MTA-STS and DANE protect inbound mail: only meaningful with MX hosts.
    let smtp_tlsa = p
        .dane
        .records
        .iter()
        .any(|r| r.scope.starts_with("_25._tcp"));
    for (check, verdict, present, evidence, id, severity, title, fix) in [
        (
            MTA_STS,
            p.mta_sts.verdict,
            // Several records, or one without a valid `id=`, are no policy
            // to a sender (RFC 8461 §3.1): only the verdict says "usable".
            p.mta_sts.verdict == PostureVerdict::Present,
            p.mta_sts.record.as_ref(),
            "email.mta-sts.missing",
            Severity::Low,
            "No MTA-STS policy",
            "Publish an MTA-STS policy so senders require TLS to your MX hosts.",
        ),
        (
            DANE,
            // This check is about the SMTP scope alone, while the posture's
            // verdict also covers `_443._tcp`: only a failed SMTP-side
            // lookup leaves the answer unknown.
            if p.dane.smtp_lookup_failed && !smtp_tlsa {
                PostureVerdict::Unknown
            } else {
                PostureVerdict::Absent
            },
            smtp_tlsa,
            None,
            "email.dane.missing",
            Severity::Info,
            "No DANE TLSA records at the MX hosts",
            "Publish TLSA records at _25._tcp.<mx-host> (needs DNSSEC).",
        ),
    ] {
        match &p.mx {
            MailExchangers::Unknown => out.incomplete(check, E, "MX lookup failed"),
            _ if !receives_mail => out.not_applicable(check, E, "domain receives no mail"),
            _ if verdict == PostureVerdict::Unknown => out.incomplete(check, E, "lookup failed"),
            _ if present => out.ran(check, E, Vec::new()),
            _ => {
                let mut f = Finding::new(id, E, severity, domain, title).fix(fix);
                // A published record senders ignore is quoted.
                if let Some(record) = evidence {
                    f = f.evidence(record.clone());
                }
                out.ran(check, E, vec![f]);
            }
        }
    }

    // TLS-RPT reports on MTA-STS and DANE failures, so it is owed only
    // where one of them is published in a form senders apply.
    let reportable = p.mta_sts.verdict == PostureVerdict::Present || smtp_tlsa;
    let policy_unknown =
        p.mta_sts.verdict == PostureVerdict::Unknown || (p.dane.smtp_lookup_failed && !smtp_tlsa);
    match &p.mx {
        MailExchangers::Unknown => out.incomplete(TLS_RPT, E, "MX lookup failed"),
        _ if !receives_mail => out.not_applicable(TLS_RPT, E, "domain receives no mail"),
        _ if p.tls_rpt.verdict == PostureVerdict::Present => out.ran(TLS_RPT, E, Vec::new()),
        _ if p.tls_rpt.verdict == PostureVerdict::Unknown => {
            out.incomplete(TLS_RPT, E, "TLS-RPT lookup failed");
        }
        _ if !reportable && policy_unknown => {
            out.incomplete(TLS_RPT, E, "MTA-STS or DANE lookup failed");
        }
        _ if !reportable => {
            out.not_applicable(TLS_RPT, E, "no MTA-STS or DANE policy to report on");
        }
        _ => {
            let mut f = Finding::new(
                "email.tls-rpt.missing",
                E,
                Severity::Low,
                domain,
                "No usable TLS-RPT record",
            )
            .fix("Publish one `v=TLSRPTv1; rua=mailto:…` TXT record at _smtp._tls so senders report TLS delivery failures.");
            if let Some(record) = &p.tls_rpt.record {
                f = f.evidence(record.clone());
            }
            out.ran(TLS_RPT, E, vec![f]);
        }
    }

    // An unknown input is incomplete, never "not applicable": a failed DMARC
    // lookup is not a non-enforcing policy.
    if p.mx == MailExchangers::Unknown {
        out.incomplete(BIMI, E, "MX lookup failed");
    } else if matches!(p.mx, MailExchangers::Null | MailExchangers::Absent) {
        out.not_applicable(BIMI, E, "domain receives no mail");
    } else if p.dmarc.verdict == PostureVerdict::Unknown {
        out.incomplete(BIMI, E, "DMARC lookup failed");
    } else if !enforcing(&p.dmarc) {
        out.not_applicable(BIMI, E, "BIMI requires an enforcing DMARC policy");
    } else if p.bimi.verdict == PostureVerdict::Unknown {
        out.incomplete(BIMI, E, "BIMI lookup failed");
    } else if p.bimi.present {
        out.ran(BIMI, E, Vec::new());
    } else {
        out.ran(
            BIMI,
            E,
            vec![Finding::new(
                "email.bimi.missing",
                E,
                Severity::Info,
                domain,
                "No BIMI record",
            )
            .fix("Publish a BIMI record to show your logo in supporting inboxes.")],
        );
    }

    out
}

/// Findings for the MX hosts themselves: one per fault kind, naming every
/// host that has it. A failed lookup is never a finding.
fn mx_findings(domain: &str, issues: &[MxIssue]) -> Vec<Finding> {
    let hosts = |kind| {
        issues
            .iter()
            .filter(|i| i.kind == kind)
            .map(|i| i.host.as_str())
            .collect::<Vec<_>>()
    };
    let mut out = Vec::new();
    let unresolvable = hosts(MxIssueKind::Unresolvable);
    if !unresolvable.is_empty() {
        out.push(
            Finding::new(
                "email.mx.unresolvable",
                E,
                Severity::Medium,
                domain,
                "MX host has no address record",
            )
            .evidence(unresolvable.join(", "))
            .subjects(unresolvable)
            .fix("Point the MX record at a host with an A or AAAA record, or remove it."),
        );
    }
    let aliases = hosts(MxIssueKind::Alias);
    if !aliases.is_empty() {
        out.push(
            Finding::new(
                "email.mx.alias",
                E,
                Severity::Low,
                domain,
                "MX host is a CNAME alias",
            )
            .evidence(aliases.join(", "))
            .subjects(aliases)
            .fix("Point the MX record at the canonical host name: RFC 2181 forbids an alias, and some senders refuse it."),
        );
    }
    out
}

fn spf_findings(domain: &str, spf: &SpfPolicy) -> Vec<Finding> {
    if !spf.present {
        return vec![Finding::new(
            "email.spf.missing",
            E,
            Severity::High,
            domain,
            "No SPF record",
        )
        .fix("Publish an SPF record listing your senders and ending in -all.")];
    }
    if let Some(cause) = spf.permerror {
        return vec![Finding::new(
            "email.spf.invalid",
            E,
            Severity::Medium,
            domain,
            "SPF record is invalid (permerror)",
        )
        .evidence(cause.describe())
        .fix("Publish exactly one SPF record within the 10-lookup limit, whose includes each name a domain that publishes one.")];
    }
    match spf.all_qualifier.as_deref() {
        Some("-" | "~") => match spf.dns_lookups {
            Some(n) if n >= crate::posture::SPF_LOOKUPS_NEAR_LIMIT => vec![Finding::new(
                "email.spf.near-lookup-limit",
                E,
                Severity::Low,
                domain,
                "SPF is at its DNS lookup limit",
            )
            .evidence(format!("{n} of 10 lookups"))
            .fix("Remove unused includes or flatten the record; one more lookup makes SPF fail for every message.")],
            _ => Vec::new(),
        },
        _ => {
            let mut f = Finding::new(
                "email.spf.permissive",
                E,
                Severity::High,
                domain,
                "SPF allows any sender",
            )
            .fix("End the SPF record in -all (or ~all while testing).");
            if let Some(record) = &spf.record {
                f = f.evidence(record.clone());
            }
            vec![f]
        }
    }
}

/// The policy findings, plus one for report destinations that have not
/// authorized the reports. A destination whose lookup failed is not known,
/// so it is never a finding.
fn dmarc_findings(domain: &str, d: &DmarcPolicy) -> Vec<Finding> {
    let mut out = dmarc_policy_findings(domain, d);
    let unauthorized: Vec<&str> = d
        .external_reports
        .iter()
        .filter(|r| r.authorized == Some(false))
        .map(|r| r.domain.as_str())
        .collect();
    if !unauthorized.is_empty() {
        out.push(
            Finding::new(
                "email.dmarc.report-unauthorized",
                E,
                Severity::Low,
                domain,
                "DMARC reports go to a domain that has not authorized them",
            )
            .evidence(unauthorized.join(", "))
            .subjects(unauthorized)
            .fix("Have the report receiver publish `v=DMARC1` at <your-domain>._report._dmarc.<their-domain> (RFC 7489 §7.1), or send reports to an address in your own domain."),
        );
    }
    out
}

fn dmarc_policy_findings(domain: &str, d: &DmarcPolicy) -> Vec<Finding> {
    // Present but `Absent`: several records, so receivers apply none
    // (RFC 7489 §6.6.3).
    if d.present && d.verdict == PostureVerdict::Absent {
        return vec![Finding::new(
            "email.dmarc.missing",
            E,
            Severity::High,
            domain,
            "Multiple DMARC records, so none applies",
        )
        .fix("Publish exactly one _dmarc record.")];
    }
    if !d.present {
        return vec![Finding::new(
            "email.dmarc.missing",
            E,
            Severity::High,
            domain,
            "No DMARC record",
        )
        .fix("Publish _dmarc with p=none and rua= reporting, then move to quarantine or reject.")];
    }
    let with_record = |f: Finding| match &d.record {
        Some(r) => f.evidence(r.clone()),
        None => f,
    };
    if !enforcing(d) {
        let (title, fix) = if d.percent == Some(0) {
            (
                "DMARC enforces nothing (pct=0)",
                "Remove pct=0, then move the DMARC policy to reject.",
            )
        } else {
            (
                "DMARC only monitors (policy none)",
                "Move the DMARC policy to quarantine, then reject.",
            )
        };
        return vec![with_record(
            Finding::new(
                "email.dmarc.policy-none",
                E,
                Severity::Medium,
                domain,
                title,
            )
            .fix(fix),
        )];
    }
    let partial_pct = d.percent.is_some_and(|pct| pct < 100);
    let weak_sp = d
        .subdomain_policy
        .as_deref()
        .is_some_and(|sp| sp.eq_ignore_ascii_case("none"));
    if partial_pct || weak_sp {
        return vec![with_record(
            Finding::new(
                "email.dmarc.partial",
                E,
                Severity::Low,
                domain,
                "DMARC enforcement is partial",
            )
            .fix("Use pct=100 and an enforcing sp= so every message and subdomain is covered."),
        )];
    }
    Vec::new()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit::finding::CheckStatus;
    use crate::posture::{
        BimiPolicy, DanePolicy, MtaStsPolicy, SpfPermerror, TlsRptPolicy, TlsaRecord,
    };

    /// A fully hardened mail domain: no findings.
    fn hardened() -> EmailPosture {
        EmailPosture {
            domain: "example.com".into(),
            spf: SpfPolicy {
                present: true,
                record: Some("v=spf1 -all".into()),
                all_qualifier: Some("-".into()),
                verdict: PostureVerdict::Strict,
                permerror: None,
                dns_lookups: None,
                includes: Vec::new(),
            },
            dmarc: DmarcPolicy {
                present: true,
                record: Some("v=DMARC1; p=reject".into()),
                policy: Some("reject".into()),
                subdomain_policy: None,
                effective_policy: Some("reject".into()),
                aggregate_reports: vec![],
                percent: None,
                external_reports: vec![],
                verdict: PostureVerdict::Strict,
            },
            mta_sts: MtaStsPolicy {
                present: true,
                record: Some("v=STSv1; id=1".into()),
                id: Some("1".into()),
                verdict: PostureVerdict::Present,
            },
            tls_rpt: TlsRptPolicy {
                present: true,
                record: Some("v=TLSRPTv1; rua=mailto:tls@example.com".into()),
                report_uris: vec!["mailto:tls@example.com".into()],
                verdict: PostureVerdict::Present,
            },
            bimi: BimiPolicy {
                present: true,
                record: Some("v=BIMI1".into()),
                logo_url: None,
                authority_url: None,
                verdict: PostureVerdict::Present,
            },
            dane: DanePolicy {
                present: true,
                records: vec![TlsaRecord {
                    scope: "_25._tcp.mx.example.com".into(),
                    cert_usage: 3,
                    selector: 1,
                    matching: 1,
                    cert_data: "ab".into(),
                }],
                verdict: PostureVerdict::Present,
                smtp_lookup_failed: false,
            },
            mx: MailExchangers::Hosts(vec!["mx.example.com".into()]),
            mx_issues: vec![],
            notes: vec![],
        }
    }

    fn status(out: &CheckOutput, check: &str) -> CheckStatus {
        let run = out.runs.iter().find(|r| r.check == check);
        run.unwrap_or_else(|| panic!("{check} did not run"))
            .status
            .clone()
    }

    #[test]
    fn tls_rpt_is_owed_only_where_there_is_a_policy_to_report_on() {
        let absent = TlsRptPolicy {
            verdict: PostureVerdict::Absent,
            ..TlsRptPolicy::default()
        };

        // MTA-STS and DANE published, no TLS-RPT: a Low finding.
        let mut p = hardened();
        p.tls_rpt = absent.clone();
        let out = assess("example.com", &p);
        assert_eq!(ids(&out), vec!["email.tls-rpt.missing"]);
        assert_eq!(out.findings[0].severity, Severity::Low);

        // A record senders ignore (no rua=) is the same finding, quoted.
        p.tls_rpt.present = true;
        p.tls_rpt.record = Some("v=TLSRPTv1".into());
        let out = assess("example.com", &p);
        assert_eq!(ids(&out), vec!["email.tls-rpt.missing"]);
        assert_eq!(out.findings[0].evidence.as_deref(), Some("v=TLSRPTv1"));

        // Neither policy: nothing to report on.
        let mut p = hardened();
        p.tls_rpt = absent.clone();
        p.mta_sts.present = false;
        p.mta_sts.verdict = PostureVerdict::Absent;
        p.dane.records.clear();
        p.dane.present = false;
        let out = assess("example.com", &p);
        assert!(!ids(&out).contains(&"email.tls-rpt.missing"));
        assert!(matches!(
            status(&out, TLS_RPT),
            CheckStatus::NotApplicable { .. }
        ));

        // ... unless that is only because a lookup failed.
        p.mta_sts.verdict = PostureVerdict::Unknown;
        assert!(matches!(
            status(&assess("example.com", &p), TLS_RPT),
            CheckStatus::Incomplete { .. }
        ));

        // A failed TLS-RPT lookup is unknown, never missing.
        let mut p = hardened();
        p.tls_rpt = TlsRptPolicy::default();
        let out = assess("example.com", &p);
        assert!(out.findings.is_empty());
        assert!(matches!(
            status(&out, TLS_RPT),
            CheckStatus::Incomplete { .. }
        ));

        // No mail, no TLS-RPT question.
        let mut p = hardened();
        p.tls_rpt = absent;
        p.mx = MailExchangers::Null;
        assert!(matches!(
            status(&assess("example.com", &p), TLS_RPT),
            CheckStatus::NotApplicable { .. }
        ));
    }

    #[test]
    fn mx_host_faults_are_findings_and_failed_lookups_are_not() {
        let issue = |host: &str, kind| MxIssue {
            host: host.into(),
            kind,
        };
        let mut p = hardened();
        p.mx_issues = vec![
            issue("mx1.example.com", MxIssueKind::Unresolvable),
            issue("mx2.example.com", MxIssueKind::Alias),
            issue("mx3.example.com", MxIssueKind::Unresolvable),
            issue("mx4.example.com", MxIssueKind::LookupFailed),
        ];
        let out = assess("example.com", &p);
        assert_eq!(ids(&out), vec!["email.mx.unresolvable", "email.mx.alias"]);
        assert_eq!(
            out.findings[0].evidence.as_deref(),
            Some("mx1.example.com, mx3.example.com")
        );
        assert_eq!(out.findings[0].severity, Severity::Medium);
        assert_eq!(out.findings[1].severity, Severity::Low);
        assert_eq!(status(&out, MX), CheckStatus::Ran);
        assert!(out.findings.iter().all(|f| IDS.contains(&f.id)));

        // Only a failed lookup: the check did not finish, and found nothing.
        p.mx_issues = vec![issue("mx4.example.com", MxIssueKind::LookupFailed)];
        let out = assess("example.com", &p);
        assert!(out.findings.is_empty());
        assert!(matches!(status(&out, MX), CheckStatus::Incomplete { .. }));
    }

    fn ids(out: &CheckOutput) -> Vec<&'static str> {
        out.findings.iter().map(|f| f.id).collect()
    }

    #[test]
    fn hardened_domain_is_clean_and_every_check_ran() {
        let out = assess("example.com", &hardened());
        assert!(out.findings.is_empty(), "{:?}", out.findings);
        assert_eq!(out.runs.len(), 7);
        assert!(out.runs.iter().all(|r| r.status == CheckStatus::Ran));
    }

    #[test]
    fn missing_spf_and_dmarc_are_high() {
        let mut p = hardened();
        p.spf.present = false;
        p.spf.verdict = PostureVerdict::Absent;
        p.spf.all_qualifier = None;
        p.dmarc.present = false;
        p.dmarc.policy = None;
        p.dmarc.verdict = PostureVerdict::Absent;
        let out = assess("example.com", &p);
        let ids = ids(&out);
        assert!(ids.contains(&"email.spf.missing"));
        assert!(ids.contains(&"email.dmarc.missing"));
        assert!(
            out.findings.iter().all(|f| f.severity == Severity::High),
            "{:?}",
            out.findings
        );
    }

    #[test]
    fn permissive_and_permerror_spf() {
        let mut p = hardened();
        p.spf.all_qualifier = Some("+".into());
        p.spf.verdict = PostureVerdict::Weak;
        assert_eq!(
            ids(&assess("example.com", &p)),
            vec!["email.spf.permissive"]
        );

        let mut p = hardened();
        p.spf.permerror = Some(SpfPermerror::MultipleRecords);
        p.spf.all_qualifier = None;
        assert_eq!(ids(&assess("example.com", &p)), vec!["email.spf.invalid"]);

        // A valid record at the edge of the lookup limit is worth a note.
        let mut p = hardened();
        p.spf.dns_lookups = Some(8);
        assert!(ids(&assess("example.com", &p)).is_empty());
        p.spf.dns_lookups = Some(9);
        assert_eq!(
            ids(&assess("example.com", &p)),
            vec!["email.spf.near-lookup-limit"]
        );
    }

    #[test]
    fn dmarc_none_and_partial() {
        let mut p = hardened();
        p.dmarc.policy = Some("none".into());
        p.dmarc.effective_policy = Some("none".into());
        p.dmarc.verdict = PostureVerdict::Weak;
        // BIMI needs an enforcing DMARC: not applicable now, so no BIMI finding.
        assert_eq!(
            ids(&assess("example.com", &p)),
            vec!["email.dmarc.policy-none"]
        );

        let mut p = hardened();
        p.dmarc.percent = Some(50);
        assert_eq!(ids(&assess("example.com", &p)), vec!["email.dmarc.partial"]);

        // Regression: `quarantine; pct=0` applies `none` to all mail
        // (RFC 7489 §6.6.4), but was graded as partial. `reject` stays so.
        let mut p = hardened();
        p.dmarc.percent = Some(0);
        assert_eq!(ids(&assess("example.com", &p)), vec!["email.dmarc.partial"]);
        p.dmarc.policy = Some("quarantine".into());
        p.dmarc.effective_policy = Some("quarantine".into());
        assert_eq!(
            ids(&assess("example.com", &p)),
            vec!["email.dmarc.policy-none"]
        );
    }

    /// Only a destination known to lack the authorization record is a
    /// finding; a failed lookup is not.
    #[test]
    fn unauthorized_report_destinations_are_low() {
        use crate::posture::ExternalReportDestination;
        let dest = |domain: &str, authorized| ExternalReportDestination {
            domain: domain.into(),
            authorized,
        };
        let mut p = hardened();
        p.dmarc.external_reports = vec![
            dest("ok.example.net", Some(true)),
            dest("unknown.example.net", None),
        ];
        assert!(ids(&assess("example.com", &p)).is_empty());

        p.dmarc
            .external_reports
            .push(dest("reports.example.org", Some(false)));
        let out = assess("example.com", &p);
        assert_eq!(ids(&out), vec!["email.dmarc.report-unauthorized"]);
        assert_eq!(out.findings[0].severity, Severity::Low);
        assert_eq!(
            out.findings[0].evidence.as_deref(),
            Some("reports.example.org")
        );
        assert_eq!(out.findings[0].subjects, ["reports.example.org"]);
        assert!(IDS.contains(&out.findings[0].id));
    }

    #[test]
    fn a_failed_mechanism_is_incomplete_not_a_finding() {
        let mut p = hardened();
        p.dmarc.present = false;
        p.dmarc.verdict = PostureVerdict::Unknown;
        let out = assess("example.com", &p);
        assert!(!ids(&out).contains(&"email.dmarc.missing"));
        assert!(out.runs.iter().any(
            |r| r.check == "email.dmarc" && matches!(r.status, CheckStatus::Incomplete { .. })
        ));
    }

    /// Regression: a domain that only sends mail has no MX either, and was
    /// told to publish `v=spf1 -all`.
    #[test]
    fn a_send_only_domain_is_not_parked() {
        let mut p = hardened();
        p.mx = MailExchangers::Absent;
        p.dmarc.effective_policy = Some("quarantine".into());
        for (record, parked) in [
            ("v=spf1 include:amazonses.com -all", false),
            ("v=spf1 +ip4:192.0.2.1 -all", false),
            ("v=spf1 redirect=_spf.example.net", false),
            ("v=spf1 -all", true),
            ("v=spf1 -include:blocked.example ~all", true),
        ] {
            p.spf.record = Some(record.into());
            let found = ids(&assess("example.com", &p));
            assert_eq!(
                found.contains(&"email.parked.spoofable"),
                parked,
                "{record}"
            );
        }
    }

    #[test]
    fn a_parked_domain_must_lock_down_spf_and_dmarc() {
        let mut p = hardened();
        p.mx = MailExchangers::Absent;
        p.spf.all_qualifier = Some("~".into());
        let out = assess("example.com", &p);
        assert_eq!(ids(&out), vec!["email.parked.spoofable"]);
        // MTA-STS and DANE do not apply without mail.
        assert!(out
            .runs
            .iter()
            .any(|r| r.check == "email.mta-sts"
                && matches!(r.status, CheckStatus::NotApplicable { .. })));

        let mut p = hardened();
        p.mx = MailExchangers::Null;
        assert!(ids(&assess("example.com", &p)).is_empty());
    }

    #[test]
    fn bimi_does_not_apply_without_mail() {
        // Enforcing DMARC, no BIMI record, but the domain receives no mail.
        for mx in [MailExchangers::Null, MailExchangers::Absent] {
            let mut p = hardened();
            p.mx = mx;
            p.bimi.present = false;
            p.bimi.verdict = PostureVerdict::Absent;
            let out = assess("example.com", &p);
            assert!(!ids(&out).contains(&"email.bimi.missing"), "{:?}", p.mx);
            assert!(out.runs.iter().any(|r| r.check == "email.bimi"
                && r.status
                    == CheckStatus::NotApplicable {
                        reason: "domain receives no mail".into()
                    }));
        }
    }

    /// BIMI depends on the MX hosts and an enforcing DMARC policy: when
    /// either lookup failed, BIMI is incomplete, not "not applicable" and
    /// not graded.
    #[test]
    fn bimi_is_incomplete_when_its_inputs_are_unknown() {
        let bimi = |out: &CheckOutput| {
            out.runs
                .iter()
                .find(|r| r.check == "email.bimi")
                .map(|r| r.status.clone())
        };
        let mut p = hardened();
        p.dmarc.present = false;
        p.dmarc.verdict = PostureVerdict::Unknown;
        assert!(matches!(
            bimi(&assess("example.com", &p)),
            Some(CheckStatus::Incomplete { .. })
        ));

        let mut p = hardened();
        p.mx = MailExchangers::Unknown;
        p.bimi.present = false;
        p.bimi.verdict = PostureVerdict::Absent;
        let out = assess("example.com", &p);
        assert!(!ids(&out).contains(&"email.bimi.missing"));
        assert!(matches!(bimi(&out), Some(CheckStatus::Incomplete { .. })));
    }

    /// A published MTA-STS record senders ignore (RFC 8461 §3.1: several
    /// records, or no valid `id=`) is the missing-policy finding, quoted —
    /// not a clean check — and leaves TLS-RPT with nothing to report on.
    #[test]
    fn an_unusable_mta_sts_record_is_no_policy() {
        let mut p = hardened();
        p.mta_sts = MtaStsPolicy {
            present: true,
            record: Some("v=STSv1;".into()),
            id: None,
            verdict: PostureVerdict::Absent,
        };
        p.dane.records.clear();
        p.dane.present = false;
        p.tls_rpt = TlsRptPolicy {
            verdict: PostureVerdict::Absent,
            ..TlsRptPolicy::default()
        };
        let out = assess("example.com", &p);
        let mta = out
            .findings
            .iter()
            .find(|f| f.id == "email.mta-sts.missing")
            .expect("an ignored record is a missing policy");
        assert_eq!(mta.evidence.as_deref(), Some("v=STSv1;"));
        assert!(!ids(&out).contains(&"email.tls-rpt.missing"));
        assert!(matches!(
            status(&out, TLS_RPT),
            CheckStatus::NotApplicable { .. }
        ));
    }

    #[test]
    fn mail_hardening_gaps_are_low_or_info() {
        let mut p = hardened();
        p.mta_sts.present = false;
        p.mta_sts.verdict = PostureVerdict::Absent;
        p.dane.present = false;
        p.dane.records.clear();
        p.dane.verdict = PostureVerdict::Absent;
        p.bimi.present = false;
        p.bimi.verdict = PostureVerdict::Absent;
        let out = assess("example.com", &p);
        assert_eq!(
            ids(&out),
            vec![
                "email.mta-sts.missing",
                "email.dane.missing",
                "email.bimi.missing"
            ]
        );
        assert!(out.findings.iter().all(|f| IDS.contains(&f.id)));
    }

    fn with_dmarc(domain: &str, at: &str, txts: &[&str]) -> EmailPosture {
        let mut p = hardened();
        p.domain = domain.into();
        p.dmarc = crate::posture::dmarc_from_records(domain, at, txts);
        p
    }

    /// Regression: the audit graded raw `p=`, so a subdomain inheriting
    /// `p=none; sp=reject` was reported as monitoring-only although posture
    /// grades it Strict.
    #[test]
    fn inherited_enforcing_sp_is_not_policy_none() {
        let p = with_dmarc(
            "mail.org.test",
            "org.test",
            &["v=DMARC1; p=none; sp=reject"],
        );
        assert_eq!(p.dmarc.verdict, PostureVerdict::Strict);
        let out = assess("mail.org.test", &p);
        assert!(out.findings.is_empty(), "{:?}", out.findings);
        // Enforcing, so BIMI applies (and is present).
        assert!(out
            .runs
            .iter()
            .any(|r| r.check == "email.bimi" && r.status == CheckStatus::Ran));

        // A parked subdomain under the same record is locked down too.
        let mut parked = p.clone();
        parked.mx = MailExchangers::Absent;
        assert!(ids(&assess("mail.org.test", &parked)).is_empty());
    }

    /// Regression: `p=reject; sp=none` inherited by a subdomain leaves it
    /// unenforced, which the audit missed.
    #[test]
    fn inherited_sp_none_is_policy_none() {
        let p = with_dmarc(
            "mail.org.test",
            "org.test",
            &["v=DMARC1; p=reject; sp=none"],
        );
        assert_eq!(p.dmarc.verdict, PostureVerdict::Weak);
        let out = assess("mail.org.test", &p);
        assert_eq!(ids(&out), vec!["email.dmarc.policy-none"]);
        assert_eq!(out.findings[0].severity, Severity::Medium);

        let mut parked = p.clone();
        parked.mx = MailExchangers::Absent;
        assert_eq!(
            ids(&assess("mail.org.test", &parked)),
            vec!["email.dmarc.policy-none", "email.parked.spoofable"]
        );
    }

    /// The domain's own `p=reject; sp=none`: enforced here, partial for
    /// subdomains.
    #[test]
    fn own_sp_none_is_partial() {
        let p = with_dmarc(
            "example.com",
            "example.com",
            &["v=DMARC1; p=reject; sp=none"],
        );
        assert_eq!(ids(&assess("example.com", &p)), vec!["email.dmarc.partial"]);
    }

    /// Regression: two DMARC records mean receivers apply none (RFC 7489
    /// §6.6.3), but the audit reported a Medium policy-none.
    #[test]
    fn multiple_dmarc_records_are_missing() {
        let p = with_dmarc(
            "example.com",
            "example.com",
            &["v=DMARC1; p=reject", "v=DMARC1; p=none"],
        );
        assert!(p.dmarc.present);
        assert_eq!(p.dmarc.verdict, PostureVerdict::Absent);
        let out = assess("example.com", &p);
        assert_eq!(ids(&out), vec!["email.dmarc.missing"]);
        assert_eq!(out.findings[0].severity, Severity::High);
    }

    /// Regression: the DANE check read one verdict for the SMTP and HTTPS
    /// scopes together, so a failed `_25._tcp` lookup beside an HTTPS TLSA
    /// record became a "missing" finding, and a failed HTTPS lookup made a
    /// cleanly answered SMTP question incomplete.
    #[tokio::test]
    async fn dane_is_judged_on_the_smtp_scope_alone() {
        use crate::dns::test_support::{mock_dns_resolver_default, spawn_mock_dns_fn, MockReply};
        use hickory_resolver::proto::op::ResponseCode;
        use hickory_resolver::proto::rr::rdata as wire;
        use hickory_resolver::proto::rr::{Name, RData, RecordType as WireType};

        let tlsa = || {
            MockReply::Answer(vec![RData::TLSA(wire::TLSA::new(
                wire::tlsa::CertUsage::from(3),
                wire::tlsa::Selector::from(1),
                wire::tlsa::Matching::from(1),
                vec![0xAB; 32],
            ))])
        };
        let mx = || {
            MockReply::Answer(vec![RData::MX(wire::MX::new(
                10,
                Name::from_ascii("mx.m.test.").unwrap(),
            ))])
        };
        use crate::posture::lookup_email_posture;
        let lookup = |port| async move {
            lookup_email_posture(&mock_dns_resolver_default(port), "m.test", None)
                .await
                .unwrap()
        };
        let ran = |out: &CheckOutput| {
            let run = out.runs.iter().find(|r| r.check == DANE).unwrap();
            run.status == CheckStatus::Ran
        };

        // SMTP lookup fails, HTTPS has a record: unknown, not "missing".
        let port = spawn_mock_dns_fn(move |q, t| match (q, t) {
            ("m.test", WireType::MX) => mx(),
            ("_25._tcp.mx.m.test", WireType::TLSA) => MockReply::Rcode(ResponseCode::ServFail),
            ("_443._tcp.m.test", WireType::TLSA) => tlsa(),
            _ => MockReply::NoData,
        })
        .await;
        let p = lookup(port).await;
        let out = assess("m.test", &p);
        assert!(!ran(&out), "{:?}", out.runs);
        assert!(!out.findings.iter().any(|f| f.id == "email.dane.missing"));

        // HTTPS lookup fails, SMTP answers "none": a real finding.
        let port = spawn_mock_dns_fn(move |q, t| match (q, t) {
            ("m.test", WireType::MX) => mx(),
            ("_443._tcp.m.test", WireType::TLSA) => MockReply::Rcode(ResponseCode::ServFail),
            _ => MockReply::NoData,
        })
        .await;
        let p = lookup(port).await;
        let out = assess("m.test", &p);
        assert!(ran(&out), "{:?}", out.runs);
        assert!(out.findings.iter().any(|f| f.id == "email.dane.missing"));
    }
}
