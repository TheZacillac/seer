//! Certificates in the CT logs from a CA the domain's CAA policy does not
//! allow (`tls.ct-issuers`). Opt-in and third-party: it asks crt.sh, which
//! is often slower than the audit's deadline for a large domain.
//!
//! Only certificates issued in the last [`RECENT_DAYS`] days count: CAA is
//! checked at issuance, so an older certificate may predate the policy.
//! The policy read is the domain's own (`lookup_caa` climbs from it); a
//! subdomain with a CAA set of its own can allow a CA the domain does not,
//! which is why the finding is Low and names the certificates.

use futures::future::BoxFuture;
use jiff::{Timestamp, ToSpan};

use super::{listed, AuditContext, CheckOutput, CheckSpec};
use crate::audit::finding::{Category, Finding, Severity};
use crate::caa::{classify_issuer_for_names, lookup_caa, CaaPolicy, IssuerCaaMatch};
use crate::subdomains::IssuanceReport;

const T: Category = Category::Tls;
pub(crate) const CHECK: &str = "tls.ct-issuers";

pub(crate) const SPEC: CheckSpec = CheckSpec {
    checks: &[(CHECK, T)],
    run,
    third_party: true,
    opt_in: Some("Certificates crt.sh logged in the last 30 days from a CA the CAA record does not allow (slow on large domains)"),
    active: false,
};

#[cfg(test)]
pub(crate) const IDS: &[&str] = &["tls.ct.issuer-not-in-caa"];

/// How far back a certificate's issuance counts.
const RECENT_DAYS: i64 = 30;

/// Certificates listed in the evidence before the rest are counted.
const MAX_LISTED: usize = 3;

fn run<'a>(ctx: &'a AuditContext<'a>) -> BoxFuture<'a, CheckOutput> {
    Box::pin(async move {
        let mut out = CheckOutput::default();
        let (policy, issued) = tokio::join!(
            lookup_caa(&ctx.auditor.dns, ctx.domain, None),
            ctx.auditor.ct.issuances(ctx.domain)
        );
        match (policy, issued) {
            (Ok(policy), _) if policy.lookup_failed => {
                out.incomplete(CHECK, T, "CAA lookup failed");
            }
            (Ok(policy), _) if !policy.has_policy => {
                out.not_applicable(CHECK, T, "no CAA policy: any CA may issue");
            }
            (Ok(policy), Ok(issued)) => {
                out.ran(
                    CHECK,
                    T,
                    assess(ctx.domain, &policy, &issued, Timestamp::now()),
                );
            }
            (Err(e), _) | (_, Err(e)) => out.failed(CHECK, T, &e),
        }
        out
    })
}

/// Recent certificates whose issuer the CAA policy does not list. Pure.
pub(crate) fn assess(
    domain: &str,
    policy: &CaaPolicy,
    issued: &IssuanceReport,
    now: Timestamp,
) -> Vec<Finding> {
    let since = now.checked_sub((RECENT_DAYS * 24).hours()).unwrap_or(now);
    let strays: Vec<_> = issued
        .certificates
        .iter()
        .filter(|c| c.not_before.is_some_and(|t| t >= since))
        .filter(|c| {
            let wildcard = c.names.iter().any(|n| n.starts_with("*."));
            let plain = c.names.iter().any(|n| !n.starts_with("*.")) || !wildcard;
            classify_issuer_for_names(&c.issuer, policy, wildcard, plain)
                == IssuerCaaMatch::Mismatch
        })
        .collect();
    if strays.is_empty() {
        return Vec::new();
    }
    // The issuer is the subject: certificates renew, the CA is what matters.
    let mut issuers: Vec<&str> = strays.iter().map(|c| c.issuer.as_str()).collect();
    issuers.sort_unstable();
    issuers.dedup();
    let strays: Vec<String> = strays
        .iter()
        .map(|c| format!("{} by {}", c.names.join(" "), c.issuer))
        .collect();
    let evidence = listed(&strays, MAX_LISTED, "; ");
    vec![Finding::new(
        "tls.ct.issuer-not-in-caa",
        T,
        Severity::Low,
        domain,
        "A recent certificate came from a CA the CAA policy does not allow",
    )
    .evidence(evidence)
    .subjects(issuers)
    .fix("Check who requested it: revoke it if nobody did, or add the CA to CAA if it is yours.")]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::caa::CaaRecord;
    use crate::subdomains::Issuance;

    fn policy() -> CaaPolicy {
        CaaPolicy::from_records(
            vec![CaaRecord {
                flags: 0,
                tag: "issue".into(),
                value: "letsencrypt.org".into(),
            }],
            "example.com".into(),
        )
    }

    fn cert(issuer: &str, days_ago: i64, now: Timestamp) -> Issuance {
        Issuance {
            serial: "01".into(),
            issuer: issuer.into(),
            names: vec!["www.example.com".into()],
            not_before: now.checked_sub((days_ago * 24).hours()).ok(),
            not_after: None,
        }
    }

    #[test]
    fn only_a_recent_certificate_from_an_unlisted_ca_is_a_finding() {
        let now = Timestamp::from_second(1_800_000_000).unwrap();
        let report = |certificates| IssuanceReport {
            domain: "example.com".into(),
            source: "test".into(),
            certificates,
        };
        let le = "C=US, O=Let's Encrypt, CN=R11";
        let other = "C=US, O=Other Trust Inc, CN=Other CA";
        assert!(assess(
            "example.com",
            &policy(),
            &report(vec![cert(le, 1, now)]),
            now
        )
        .is_empty());
        // Older than the window: may predate the policy.
        assert!(assess(
            "example.com",
            &policy(),
            &report(vec![cert(other, 60, now)]),
            now
        )
        .is_empty());
        let f = assess(
            "example.com",
            &policy(),
            &report(vec![cert(le, 2, now), cert(other, 3, now)]),
            now,
        );
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].id, "tls.ct.issuer-not-in-caa");
        assert_eq!(f[0].severity, Severity::Low);
        assert_eq!(
            f[0].evidence.as_deref(),
            Some("www.example.com by C=US, O=Other Trust Inc, CN=Other CA")
        );
        // Regression: no subjects, so a baseline accepted a certificate
        // from any other CA too.
        assert_eq!(f[0].subjects, [other]);
    }
}
