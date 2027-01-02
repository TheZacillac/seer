//! Whether the live certificate has been revoked (`tls.revocation`), from
//! a stapled OCSP response, the CA's OCSP responder or its CRL (see
//! [`crate::revocation`]). Its own handshake, so the certificate check's
//! report is not held up by a CRL download. Third-party: it asks the CA.
//!
//! A revoked certificate is Critical: clients that check refuse it, and a
//! CA revokes for key compromise or mis-issuance. A status nothing could
//! verify is incomplete, never a pass; a self-issued leaf has no CA to ask,
//! and an estate host with no HTTPS listener has no certificate.

use futures::future::BoxFuture;

use super::{AuditContext, CheckOutput, CheckSpec};
use crate::audit::finding::{Category, Finding, Severity};
use crate::revocation::{check_presented, is_self_issued, RevocationStatus};

const T: Category = Category::Tls;
const CHECK: &str = "tls.revocation";

pub(crate) const SPEC: CheckSpec = CheckSpec {
    checks: &[(CHECK, T)],
    run,
    third_party: true,
    opt_in: None,
    active: false,
};

#[cfg(test)]
pub(crate) const IDS: &[&str] = &["tls.cert.revoked"];

fn run<'a>(ctx: &'a AuditContext<'a>) -> BoxFuture<'a, CheckOutput> {
    Box::pin(async move {
        let mut out = CheckOutput::default();
        let presented = match ctx.auditor.ssl.presented(ctx.host).await {
            Ok(p) => p,
            Err(e) => {
                out.inspection_failed(SPEC.checks, &e, ctx.no_https_listener().await);
                return out;
            }
        };
        if is_self_issued(&presented.leaf) {
            out.not_applicable(CHECK, T, "the certificate is self-issued");
            return out;
        }
        let timeout = ctx.auditor.ssl.timeout();
        let status = check_presented(&ctx.auditor.fetcher(), &presented, timeout).await;
        output(&mut out, ctx.host, status);
        out
    })
}

/// Maps a verdict to the run. Pure.
fn output(out: &mut CheckOutput, host: &str, status: RevocationStatus) {
    match status {
        RevocationStatus::Good { .. } => out.ran(CHECK, T, Vec::new()),
        RevocationStatus::Revoked { source, reason } => {
            let mut evidence = format!("{} says revoked", source.label());
            if let Some(reason) = reason {
                evidence.push_str(&format!(" ({reason})"));
            }
            out.ran(
                CHECK,
                T,
                vec![Finding::new(
                    "tls.cert.revoked",
                    T,
                    Severity::Critical,
                    host,
                    "Certificate has been revoked by its CA",
                )
                .evidence(evidence)
                .fix("Install a newly issued certificate now; if the key was compromised, generate a new key too.")],
            );
        }
        RevocationStatus::Unknown { reason } => {
            out.incomplete(CHECK, T, format!("revocation status unknown: {reason}"));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit::finding::CheckStatus;
    use crate::revocation::RevocationSource;

    #[test]
    fn revoked_is_critical_and_unknown_is_incomplete() {
        let mut out = CheckOutput::default();
        output(
            &mut out,
            "example.com",
            RevocationStatus::Revoked {
                source: RevocationSource::Crl,
                reason: Some("keyCompromise".into()),
            },
        );
        assert_eq!(out.findings[0].id, "tls.cert.revoked");
        assert_eq!(out.findings[0].severity, Severity::Critical);
        assert_eq!(
            out.findings[0].evidence.as_deref(),
            Some("the CRL says revoked (keyCompromise)")
        );

        let mut out = CheckOutput::default();
        output(
            &mut out,
            "example.com",
            RevocationStatus::Good {
                source: RevocationSource::Ocsp,
            },
        );
        assert!(out.findings.is_empty());
        assert_eq!(out.runs[0].status, CheckStatus::Ran);

        let mut out = CheckOutput::default();
        output(
            &mut out,
            "example.com",
            RevocationStatus::Unknown {
                reason: "no CRL".into(),
            },
        );
        assert!(out.findings.is_empty());
        assert!(matches!(out.runs[0].status, CheckStatus::Incomplete { .. }));
    }
}
