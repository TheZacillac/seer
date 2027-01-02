//! What the origin serves over HTTP(S): security headers and cookies, the
//! port-80 → HTTPS upgrade, and `security.txt`. Three independent fetches,
//! so three specs (one slow origin cannot take the others' results with it).
//! A fourth spec reads the host's HTTPS DNS record (RFC 9460), which lets a
//! browser skip the plain-HTTP hop and learn of HTTP/3 and ECH before it
//! connects; having none is Info.
//!
//! A failed HTTPS connection to the host itself (refused, remote
//! unreachable, TLS handshake failure) is a finding — the site is not
//! reachable over HTTPS — reported by the `web.headers` check (on an estate
//! host below the domain it only means nothing serves HTTPS there, so the
//! check is not applicable); any other
//! fetch failure (a timeout, no route from this host, or a redirect target
//! that fails after the host answered) is unknown (incomplete).

use futures::future::BoxFuture;

use super::{AuditContext, CheckOutput, CheckSpec};
use crate::audit::finding::{Category, Finding, Severity};
use crate::dns::{DnsRecord, RecordData, RecordType};
use crate::error::SeerError;
use crate::headers::{build_report, CookieFinding, HeaderReport, HeaderVerdict};
use crate::http::SendError;
use crate::https_upgrade::{self, HttpsUpgradeReport};
use crate::security_txt::{self, SecurityTxtIssue, SecurityTxtReport};

const W: Category = Category::Web;
const HEADERS_CHECK: &str = "web.headers";
const UPGRADE_CHECK: &str = "web.upgrade";
const SECURITY_TXT_CHECK: &str = "web.security-txt";
const HTTPS_RECORD_CHECK: &str = "web.https-record";

pub(crate) const HEADERS: CheckSpec = CheckSpec {
    checks: &[(HEADERS_CHECK, W)],
    run: run_headers,
    third_party: false,
    opt_in: None,
    active: false,
};
pub(crate) const UPGRADE: CheckSpec = CheckSpec {
    checks: &[(UPGRADE_CHECK, W)],
    run: run_upgrade,
    third_party: false,
    opt_in: None,
    active: false,
};
pub(crate) const SECURITY_TXT: CheckSpec = CheckSpec {
    checks: &[(SECURITY_TXT_CHECK, W)],
    run: run_security_txt,
    third_party: false,
    opt_in: None,
    active: false,
};

pub(crate) const HTTPS_RECORD: CheckSpec = CheckSpec {
    checks: &[(HTTPS_RECORD_CHECK, W)],
    run: run_https_record,
    third_party: false,
    opt_in: None,
    active: false,
};

#[cfg(test)]
pub(crate) const IDS: &[&str] = &[
    "web.https-record.missing",
    "web.https.unreachable",
    "web.hsts.missing",
    "web.hsts.weak",
    "web.csp.missing",
    "web.csp.weak",
    "web.frame.missing",
    "web.frame.weak",
    "web.nosniff.missing",
    "web.nosniff.weak",
    "web.cookie.insecure",
    "web.cookie.flags",
    "web.disclosure.banner",
    "web.upgrade.missing",
    "web.security-txt.missing",
    "web.security-txt.expired",
];

fn run_https_record<'a>(ctx: &'a AuditContext<'a>) -> BoxFuture<'a, CheckOutput> {
    Box::pin(async move {
        let mut out = CheckOutput::default();
        match ctx
            .auditor
            .dns
            .resolve(ctx.host, RecordType::HTTPS, None)
            .await
        {
            Ok(records) => out.ran(
                HTTPS_RECORD_CHECK,
                W,
                assess_https_record(ctx.host, &records),
            ),
            Err(e) => out.failed(HTTPS_RECORD_CHECK, W, &e),
        }
        out
    })
}

/// No HTTPS record at the host is an Info finding. Pure.
pub(crate) fn assess_https_record(host: &str, records: &[DnsRecord]) -> Vec<Finding> {
    if records
        .iter()
        .any(|r| matches!(r.data, RecordData::HTTPS { .. }))
    {
        return Vec::new();
    }
    vec![Finding::new(
        "web.https-record.missing",
        W,
        Severity::Info,
        host,
        "No HTTPS DNS record",
    )
    .fix("Publish an HTTPS record (RFC 9460) so browsers connect over HTTPS at once and can learn of HTTP/3 and ECH from DNS.")]
}

fn run_headers<'a>(ctx: &'a AuditContext<'a>) -> BoxFuture<'a, CheckOutput> {
    Box::pin(async move {
        let fetched = ctx
            .home_page()
            .await
            .as_ref()
            .map(|(head, _)| build_report(ctx.host.to_string(), head));
        headers_output(ctx.host, fetched, ctx.below_domain)
    })
}

/// Maps the header fetch's outcome to the `web.headers` run. A refused
/// connection is a High on the audited domain, but on an estate host
/// (`below_domain`: a mail or VPN host named in CT) it only means nothing
/// serves HTTPS there. Pure.
fn headers_output(
    host: &str,
    fetched: Result<HeaderReport, &SendError>,
    below_domain: bool,
) -> CheckOutput {
    let mut out = CheckOutput::default();
    match fetched {
        Ok(report) => out.ran(HEADERS_CHECK, W, assess_headers(host, &report)),
        Err(SendError::Connect(_)) if below_domain => {
            out.not_applicable(HEADERS_CHECK, W, "no HTTPS listener");
        }
        Err(SendError::Connect(e)) => {
            tracing::debug!(host, error = %e, "audit: HTTPS connect failed");
            out.ran(HEADERS_CHECK, W, vec![unreachable(host, e)]);
        }
        Err(SendError::Other(e)) => out.failed(HEADERS_CHECK, W, e),
    }
    out
}

fn run_upgrade<'a>(ctx: &'a AuditContext<'a>) -> BoxFuture<'a, CheckOutput> {
    Box::pin(async move {
        let mut out = CheckOutput::default();
        match https_upgrade::check_with(&ctx.auditor.fetcher(), ctx.host).await {
            Ok(r) if !r.listening => {
                out.not_applicable(UPGRADE_CHECK, W, "nothing listens on port 80");
            }
            Ok(r) => out.ran(UPGRADE_CHECK, W, assess_upgrade(ctx.host, &r)),
            Err(e) => out.failed(UPGRADE_CHECK, W, &e),
        }
        out
    })
}

fn run_security_txt<'a>(ctx: &'a AuditContext<'a>) -> BoxFuture<'a, CheckOutput> {
    Box::pin(async move {
        let url = format!("https://{}/.well-known/security.txt", ctx.host);
        let fetched =
            security_txt::fetch_url(&ctx.auditor.fetcher(), &url, jiff::Timestamp::now()).await;
        security_txt_output(ctx.host, fetched)
    })
}

/// Maps the security.txt fetch's outcome to the `web.security-txt` run. Pure.
fn security_txt_output(host: &str, fetched: Result<SecurityTxtReport, SendError>) -> CheckOutput {
    let mut out = CheckOutput::default();
    match fetched {
        Ok(r) => out.ran(SECURITY_TXT_CHECK, W, assess_security_txt(host, &r)),
        Err(SendError::Connect(_)) => {
            out.not_applicable(SECURITY_TXT_CHECK, W, "no HTTPS listener");
        }
        Err(SendError::Other(e)) => out.failed(SECURITY_TXT_CHECK, W, &e),
    }
    out
}

/// The finding for a failed HTTPS connection; the evidence is the error's
/// sanitized category, never its raw detail.
pub(crate) fn unreachable(host: &str, error: &SeerError) -> Finding {
    Finding::new(
        "web.https.unreachable",
        W,
        Severity::High,
        host,
        "HTTPS connection failed (refused, unreachable, or TLS handshake failure)",
    )
    .evidence(error.sanitized_message())
    .fix("Serve the site over HTTPS on port 443 with a valid certificate and TLS 1.2+.")
}

fn verdict_of(r: &HeaderReport, name: &str) -> Option<HeaderVerdict> {
    r.headers
        .iter()
        .find(|h| h.header == name)
        .map(|h| h.verdict)
}

/// Maps a header report to findings. Pure.
pub(crate) fn assess_headers(host: &str, r: &HeaderReport) -> Vec<Finding> {
    let mut out = Vec::new();
    let new = |id, severity, title: &str| Finding::new(id, W, severity, host, title);

    match verdict_of(r, "strict-transport-security") {
        Some(HeaderVerdict::Absent) => out.push(
            new("web.hsts.missing", Severity::Medium, "No HSTS header")
                .fix("Send Strict-Transport-Security: max-age=31536000; includeSubDomains."),
        ),
        Some(HeaderVerdict::Weak | HeaderVerdict::Moderate) => out.push(
            new("web.hsts.weak", Severity::Low, "HSTS is weak")
                .fix("Use max-age of at least one year and includeSubDomains."),
        ),
        _ => {}
    }
    match verdict_of(r, "content-security-policy") {
        Some(HeaderVerdict::Absent) => out.push(
            new(
                "web.csp.missing",
                Severity::Medium,
                "No Content-Security-Policy",
            )
            .fix("Add a Content-Security-Policy restricting script sources."),
        ),
        Some(HeaderVerdict::Weak | HeaderVerdict::Moderate) => out.push(
            new(
                "web.csp.weak",
                Severity::Low,
                "Content-Security-Policy is weak or report-only",
            )
            .fix("Remove unsafe-inline/unsafe-eval and enforce the policy."),
        ),
        _ => {}
    }
    match verdict_of(r, "x-frame-options") {
        Some(HeaderVerdict::Absent) => out.push(
            new("web.frame.missing", Severity::Low, "No framing protection")
                .fix("Send X-Frame-Options: DENY or CSP frame-ancestors 'none'."),
        ),
        // CSP frame-ancestors admitting any origin, ALLOW-FROM, or an
        // invalid value: the page is still frameable.
        Some(HeaderVerdict::Weak | HeaderVerdict::Moderate) => out.push(
            new(
                "web.frame.weak",
                Severity::Low,
                "Framing protection is ineffective",
            )
            .fix("Send X-Frame-Options: DENY or SAMEORIGIN, and restrict CSP frame-ancestors to listed origins (or 'none')."),
        ),
        _ => {}
    }
    match verdict_of(r, "x-content-type-options") {
        Some(HeaderVerdict::Absent) => out.push(
            new(
                "web.nosniff.missing",
                Severity::Low,
                "No X-Content-Type-Options: nosniff",
            )
            .fix("Send X-Content-Type-Options: nosniff."),
        ),
        Some(HeaderVerdict::Weak | HeaderVerdict::Moderate) => out.push(
            new(
                "web.nosniff.weak",
                Severity::Low,
                "X-Content-Type-Options has an invalid value",
            )
            .fix("Send X-Content-Type-Options: nosniff (the only valid value)."),
        ),
        _ => {}
    }

    // A cookie without Secure can be read off a plain-HTTP request; that
    // matters most for a session cookie, and HttpOnly and SameSite only do
    // anything for one (analytics cookies are set and read by scripts).
    let insecure: Vec<&CookieFinding> = r.cookies.iter().filter(|c| !c.secure).collect();
    if !insecure.is_empty() {
        let severity = if insecure.iter().any(|c| is_session_cookie(&c.name)) {
            Severity::Medium
        } else {
            Severity::Low
        };
        let names: Vec<&str> = insecure.iter().map(|c| c.name.as_str()).collect();
        out.push(
            new("web.cookie.insecure", severity, "Cookie set without Secure")
                .evidence(names.join(", "))
                .subjects(stable_cookie_subjects(&names))
                .fix("Set the Secure flag on every cookie."),
        );
    }
    let loose: Vec<&str> = r
        .cookies
        .iter()
        .filter(|c| {
            // A CSRF cookie is read by the page's script for the
            // double-submit check, so HttpOnly would break it.
            let needs_http_only = !is_csrf_cookie(&c.name);
            is_session_cookie(&c.name)
                && ((needs_http_only && !c.http_only) || c.same_site.is_none())
        })
        .map(|c| c.name.as_str())
        .collect();
    if !loose.is_empty() {
        out.push(
            new(
                "web.cookie.flags",
                Severity::Low,
                "Session cookie missing HttpOnly or SameSite",
            )
            .evidence(loose.join(", "))
            .subjects(stable_cookie_subjects(&loose))
            .fix("Set HttpOnly and SameSite=Lax (or Strict) on session cookies (CSRF cookies need SameSite only)."),
        );
    }
    let versioned: Vec<_> = r.disclosures.iter().filter(|d| d.versioned).collect();
    let banners: Vec<String> = versioned
        .iter()
        .map(|d| format!("{}: {}", d.header, d.value))
        .collect();
    if !banners.is_empty() {
        out.push(
            new(
                "web.disclosure.banner",
                Severity::Low,
                "Server discloses software versions",
            )
            .evidence(banners.join("; "))
            // The header, not its value: a version bump is not a new finding.
            .subjects(versioned.iter().map(|d| d.header.clone()))
            .fix("Remove version numbers from Server / X-Powered-By headers."),
        );
    }
    out
}

/// Maps an upgrade report (listening on port 80) to findings. Pure.
pub(crate) fn assess_upgrade(host: &str, r: &HttpsUpgradeReport) -> Vec<Finding> {
    if r.upgraded {
        return Vec::new();
    }
    let evidence = if r.cross_domain {
        format!(
            "redirects to another domain: {}",
            r.chain.last().map_or("", String::as_str)
        )
    } else {
        "served over plain HTTP".to_string()
    };
    vec![Finding::new(
        "web.upgrade.missing",
        W,
        Severity::Medium,
        host,
        "HTTP does not redirect to HTTPS",
    )
    .evidence(evidence)
    .fix("Redirect every http:// request to https:// on the same host (301).")]
}

/// Maps a security.txt report to findings. Pure.
pub(crate) fn assess_security_txt(host: &str, r: &SecurityTxtReport) -> Vec<Finding> {
    if !r.is_valid() {
        let evidence = r
            .issues
            .iter()
            .map(|i| match i {
                SecurityTxtIssue::NotFound => "not found",
                SecurityTxtIssue::NotPlainText => "served HTML, not text/plain",
                SecurityTxtIssue::MissingContact => "missing Contact",
                SecurityTxtIssue::MissingExpires => "missing Expires",
                SecurityTxtIssue::InvalidExpires => "invalid Expires",
                SecurityTxtIssue::MultipleExpires => "more than one Expires",
            })
            .collect::<Vec<_>>()
            .join(", ");
        return vec![Finding::new(
            "web.security-txt.missing",
            W,
            Severity::Low,
            host,
            "No valid security.txt",
        )
        .evidence(evidence)
        .fix("Publish /.well-known/security.txt with Contact and Expires (RFC 9116).")];
    }
    if r.expired {
        return vec![Finding::new(
            "web.security-txt.expired",
            W,
            Severity::Low,
            host,
            "security.txt has expired",
        )
        .fix("Update the Expires field (keep it under a year ahead).")];
    }
    Vec::new()
}

/// Name fragments (lowercase, sorted) that mark a cookie as a session or
/// login cookie: the ones whose theft or cross-site use matters. A
/// cookie matching none (analytics, preferences) is held only to Secure.
const SESSION_COOKIE_HINTS: &[&str] = &[
    "auth", "csrf", "jwt", "login", "sess", "sid", "token", "xsrf",
];

/// The baseline subjects for a cookie finding: the names that stay the same
/// between visits. IIS's `ASPSESSIONID…` suffix is random, so it is cut; a
/// name with a digit (`incap_ses_123_456`, `TS01ab…`) or longer than 32
/// characters likely carries a per-visit part and is left out, so it never
/// makes the finding "new". A cookie left out is still covered by the id.
fn stable_cookie_subjects(names: &[&str]) -> Vec<String> {
    const ASP: &str = "ASPSESSIONID";
    let mut out: Vec<String> = names
        .iter()
        .filter_map(|name| {
            if name
                .get(..ASP.len())
                .is_some_and(|head| head.eq_ignore_ascii_case(ASP))
            {
                Some(ASP.to_string())
            } else if name.len() > 32 || name.bytes().any(|b| b.is_ascii_digit()) {
                None
            } else {
                Some((*name).to_string())
            }
        })
        .collect();
    out.sort();
    out.dedup();
    out
}

/// Whether a cookie's name looks like a session or login cookie.
fn is_session_cookie(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    SESSION_COOKIE_HINTS.iter().any(|hint| name.contains(hint))
}

/// Whether a cookie's name marks it as a CSRF token (`XSRF-TOKEN`,
/// `csrftoken`): one the page's own script must be able to read.
fn is_csrf_cookie(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    name.contains("csrf") || name.contains("xsrf")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Regression: a mail or VPN host under the domain, named in CT, got a
    /// High `web.https.unreachable` in the estate and was capped at C.
    #[test]
    fn a_refused_connection_is_high_only_on_the_audited_domain() {
        let refused = || SendError::Connect(SeerError::Timeout("connection refused".into()));
        let domain = headers_output("example.com", Err(&refused()), false);
        assert_eq!(domain.findings[0].id, "web.https.unreachable");
        assert_eq!(domain.findings[0].severity, Severity::High);
        let host = headers_output("smtp.example.com", Err(&refused()), true);
        assert!(host.findings.is_empty());
        assert!(matches!(
            host.runs[0].status,
            crate::audit::CheckStatus::NotApplicable { .. }
        ));
    }

    #[test]
    fn a_missing_https_record_is_info() {
        let f = assess_https_record("www.example.com", &[]);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].id, "web.https-record.missing");
        assert_eq!(f[0].severity, Severity::Info);
        assert!(IDS.contains(&f[0].id));

        let record = DnsRecord {
            name: "www.example.com".into(),
            record_type: RecordType::HTTPS,
            ttl: 300,
            data: RecordData::HTTPS {
                priority: 1,
                target: ".".into(),
                params: vec![],
            },
        };
        assert!(assess_https_record("www.example.com", &[record]).is_empty());
    }
    use crate::headers::{CookieFinding, Disclosure, HeaderFinding};

    fn header(name: &str, verdict: HeaderVerdict) -> HeaderFinding {
        HeaderFinding {
            header: name.into(),
            present: verdict != HeaderVerdict::Absent,
            value: None,
            verdict,
            note: None,
        }
    }
    fn report(headers: Vec<HeaderFinding>) -> HeaderReport {
        HeaderReport {
            domain: "example.com".into(),
            url: "https://example.com/".into(),
            status: 200,
            redirects: 0,
            grade: "A".into(),
            score: 90,
            headers,
            cookies: vec![],
            disclosures: vec![],
            notes: vec![],
            hsts_preload: None,
        }
    }
    fn strict_all() -> Vec<HeaderFinding> {
        [
            "strict-transport-security",
            "content-security-policy",
            "x-frame-options",
            "x-content-type-options",
        ]
        .iter()
        .map(|h| header(h, HeaderVerdict::Strict))
        .collect()
    }
    fn ids(f: &[Finding]) -> Vec<&'static str> {
        f.iter().map(|f| f.id).collect()
    }

    #[test]
    fn hardened_headers_are_clean() {
        assert!(assess_headers("example.com", &report(strict_all())).is_empty());
    }

    #[test]
    fn missing_and_weak_headers() {
        let r = report(vec![
            header("strict-transport-security", HeaderVerdict::Absent),
            header("content-security-policy", HeaderVerdict::Weak),
            header("x-frame-options", HeaderVerdict::Absent),
            header("x-content-type-options", HeaderVerdict::Absent),
        ]);
        let f = assess_headers("example.com", &r);
        assert_eq!(
            ids(&f),
            vec![
                "web.hsts.missing",
                "web.csp.weak",
                "web.frame.missing",
                "web.nosniff.missing"
            ]
        );
        assert_eq!(f[0].severity, Severity::Medium);
        assert_eq!(f[1].severity, Severity::Low);
    }

    #[test]
    fn cookies_and_banners() {
        let mut r = report(strict_all());
        r.cookies = vec![
            CookieFinding {
                name: "sid".into(),
                secure: false,
                http_only: true,
                same_site: Some("Lax".into()),
                verdict: HeaderVerdict::Weak,
                issues: vec![],
            },
            CookieFinding {
                name: "sid_pref".into(),
                secure: true,
                http_only: false,
                same_site: None,
                verdict: HeaderVerdict::Weak,
                issues: vec![],
            },
        ];
        r.disclosures = vec![Disclosure {
            header: "server".into(),
            value: "nginx/1.25.3".into(),
            versioned: true,
        }];
        let f = assess_headers("example.com", &r);
        assert_eq!(
            ids(&f),
            vec![
                "web.cookie.insecure",
                "web.cookie.flags",
                "web.disclosure.banner"
            ]
        );
        assert_eq!(f[0].evidence.as_deref(), Some("sid"));
        assert_eq!(f[0].severity, Severity::Medium);
        assert_eq!(f[1].evidence.as_deref(), Some("sid_pref"));
        // Baseline subjects: stable names, never the banner's version.
        assert_eq!(f[0].subjects, ["sid"]);
        assert_eq!(f[1].subjects, ["sid_pref"]);
        assert_eq!(f[2].subjects, ["server"]);
    }

    /// Regression: analytics and preference cookies (`_ga`, `GeoIP`) were
    /// held to the session-cookie flags, and one without Secure was a
    /// Medium finding.
    #[test]
    fn non_session_cookies_are_held_only_to_secure() {
        let cookie = |name: &str, secure: bool| CookieFinding {
            name: name.into(),
            secure,
            http_only: false,
            same_site: None,
            verdict: HeaderVerdict::Weak,
            issues: vec![],
        };
        let mut r = report(strict_all());
        r.cookies = vec![cookie("_ga", false), cookie("GeoIP", true)];
        let f = assess_headers("example.com", &r);
        assert_eq!(ids(&f), vec!["web.cookie.insecure"]);
        assert_eq!(f[0].severity, Severity::Low);
        assert_eq!(f[0].evidence.as_deref(), Some("_ga"));

        r.cookies = vec![cookie("_ga", true), cookie("PHPSESSID", true)];
        let f = assess_headers("example.com", &r);
        assert_eq!(ids(&f), vec!["web.cookie.flags"]);
        assert_eq!(f[0].evidence.as_deref(), Some("PHPSESSID"));
    }

    /// Regression: `XSRF-TOKEN` (Laravel, Angular) and `csrftoken` (Django)
    /// were told to set HttpOnly, which breaks the double-submit check that
    /// reads them from script.
    #[test]
    fn csrf_cookies_are_not_held_to_http_only() {
        let cookie = |name: &str, same_site: Option<&str>| CookieFinding {
            name: name.into(),
            secure: true,
            http_only: false,
            same_site: same_site.map(Into::into),
            verdict: HeaderVerdict::Weak,
            issues: vec![],
        };
        let mut r = report(strict_all());
        r.cookies = vec![
            cookie("XSRF-TOKEN", Some("Lax")),
            cookie("csrftoken", Some("Lax")),
        ];
        assert!(assess_headers("example.com", &r).is_empty());

        // SameSite still applies to them.
        r.cookies = vec![cookie("XSRF-TOKEN", None)];
        let f = assess_headers("example.com", &r);
        assert_eq!(ids(&f), vec!["web.cookie.flags"]);
        assert_eq!(f[0].evidence.as_deref(), Some("XSRF-TOKEN"));
    }

    /// Regression: cookie findings had no subjects, so a baseline accepted a
    /// new insecure session cookie silently; per-visit names must not churn.
    #[test]
    fn cookie_subjects_keep_stable_names_only() {
        assert_eq!(
            stable_cookie_subjects(&[
                "auth_token",
                "ASPSESSIONIDQCRBRSDA",
                "ASPSESSIONIDSATBQCTB",
                "incap_ses_123_456",
                "TS01ab23cd",
                "a_very_long_cookie_name_that_is_surely_random",
                "ASPSESSIONé",
            ]),
            ["ASPSESSIONID", "ASPSESSIONé", "auth_token"]
        );
        assert!(stable_cookie_subjects(&["TS01ab23cd"]).is_empty());
    }

    #[test]
    fn session_cookie_hints_are_sorted_and_lowercase() {
        let mut sorted = SESSION_COOKIE_HINTS.to_vec();
        sorted.sort_unstable();
        assert_eq!(sorted, SESSION_COOKIE_HINTS);
        assert!(SESSION_COOKIE_HINTS
            .iter()
            .all(|h| *h == h.to_ascii_lowercase()));
        for name in [
            "JSESSIONID",
            "connect.sid",
            "_gh_sess",
            "XSRF-TOKEN",
            "auth_token",
        ] {
            assert!(is_session_cookie(name), "{name}");
        }
        for name in ["_ga", "_gid", "GeoIP", "theme", "_octo"] {
            assert!(!is_session_cookie(name), "{name}");
        }
    }

    #[test]
    fn connect_failure_reports_https_connection_failed() {
        let error = SeerError::CertificateError("unknown issuer from 192.0.2.1".into());
        let f = unreachable("example.com", &error);
        assert_eq!(f.id, "web.https.unreachable");
        assert_eq!(f.severity, Severity::High);
        assert!(f.title.contains("HTTPS connection"), "{}", f.title);
        // The sanitized category, never the raw detail.
        assert_eq!(f.evidence, Some(error.sanitized_message()));
    }

    #[test]
    fn upgrade_findings() {
        let ok = HttpsUpgradeReport {
            host: "example.com".into(),
            listening: true,
            chain: vec!["http://example.com/".into(), "https://example.com/".into()],
            upgraded: true,
            first_hop_https: true,
            cross_domain: false,
        };
        assert!(assess_upgrade("example.com", &ok).is_empty());
        let plain = HttpsUpgradeReport {
            upgraded: false,
            first_hop_https: false,
            chain: vec!["http://example.com/".into()],
            ..ok.clone()
        };
        assert_eq!(
            ids(&assess_upgrade("example.com", &plain)),
            vec!["web.upgrade.missing"]
        );
    }

    #[test]
    fn security_txt_findings() {
        let base = SecurityTxtReport {
            url: "https://example.com/.well-known/security.txt".into(),
            found: true,
            contact: vec!["mailto:a@example.com".into()],
            expires: None,
            expired: false,
            signed: false,
            issues: vec![],
        };
        assert!(assess_security_txt("example.com", &base).is_empty());
        let missing = SecurityTxtReport {
            found: false,
            issues: vec![SecurityTxtIssue::NotFound],
            ..base.clone()
        };
        assert_eq!(
            ids(&assess_security_txt("example.com", &missing)),
            vec!["web.security-txt.missing"]
        );
        let invalid = SecurityTxtReport {
            issues: vec![SecurityTxtIssue::MissingContact],
            ..base.clone()
        };
        assert_eq!(
            ids(&assess_security_txt("example.com", &invalid)),
            vec!["web.security-txt.missing"]
        );
        let expired = SecurityTxtReport {
            expired: true,
            ..base
        };
        assert_eq!(
            ids(&assess_security_txt("example.com", &expired)),
            vec!["web.security-txt.expired"]
        );
    }

    #[test]
    fn every_emitted_id_is_declared() {
        let r = report(vec![
            header("strict-transport-security", HeaderVerdict::Absent),
            header("content-security-policy", HeaderVerdict::Absent),
        ]);
        let mut all = assess_headers("example.com", &r);
        all.push(unreachable(
            "example.com",
            &SeerError::HttpError("refused".into()),
        ));
        assert!(all.iter().all(|f| IDS.contains(&f.id)));
    }

    /// Regression: a Weak framing or nosniff verdict produced no finding
    /// (only Absent did), unlike HSTS and CSP. Graded from real responses.
    #[test]
    fn weak_framing_and_nosniff_are_findings() {
        use crate::headers::build_report;
        use crate::http::ResponseHead;
        let response = |headers: &[(&str, &str)]| ResponseHead {
            final_url: "https://example.com/".into(),
            status: 200,
            headers: headers
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
            redirects: 0,
            own_hsts: None,
        };
        let graded = |headers: &[(&str, &str)]| {
            let r = build_report("example.com".into(), &response(headers));
            ids(&assess_headers("example.com", &r))
        };

        // frame-ancestors * overrides a valid XFO: still frameable.
        let any_origin = graded(&[
            ("content-security-policy", "frame-ancestors *"),
            ("x-frame-options", "DENY"),
            ("x-content-type-options", "nosniff"),
        ]);
        assert!(any_origin.contains(&"web.frame.weak"), "{any_origin:?}");
        assert!(!any_origin.contains(&"web.frame.missing"));

        let allow_from = graded(&[
            ("x-frame-options", "ALLOW-FROM https://x.example"),
            ("x-content-type-options", "nosniff"),
        ]);
        assert!(allow_from.contains(&"web.frame.weak"), "{allow_from:?}");

        let misspelled = graded(&[
            ("x-frame-options", "DENY"),
            ("x-content-type-options", "no-sniff"),
        ]);
        assert!(misspelled.contains(&"web.nosniff.weak"), "{misspelled:?}");
        assert!(!misspelled.contains(&"web.frame.weak"));
        for id in any_origin.iter().chain(&allow_from).chain(&misspelled) {
            assert!(IDS.contains(id), "{id} undeclared");
        }

        // Valid values: neither finding.
        let valid = graded(&[
            ("x-frame-options", "SAMEORIGIN"),
            ("x-content-type-options", "nosniff"),
        ]);
        assert!(
            !valid
                .iter()
                .any(|id| id.starts_with("web.frame") || id.starts_with("web.nosniff")),
            "{valid:?}"
        );
    }

    /// Regression: a redirect target that refused the connection made the
    /// audit report the host itself unreachable over HTTPS (High) and
    /// security.txt not applicable. Both are unknown: incomplete.
    #[tokio::test]
    async fn a_failed_redirect_target_is_incomplete_not_unreachable() {
        use crate::audit::finding::CheckStatus;
        use crate::http::{GuardedFetcher, CLOSED_PORT_TEST_TIMEOUT};
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let port = {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
            listener.local_addr().expect("local addr").port()
        };
        let server = MockServer::start().await;
        Mock::given(wiremock::matchers::method("GET"))
            .respond_with(
                ResponseTemplate::new(302)
                    .insert_header("location", format!("http://127.0.0.1:{port}/")),
            )
            .mount(&server)
            .await;
        let fetcher = GuardedFetcher::new()
            .with_timeout(CLOSED_PORT_TEST_TIMEOUT)
            .allowing_private_hosts();
        let incomplete = |out: &CheckOutput| {
            assert!(out.findings.is_empty(), "{:?}", out.findings);
            assert!(
                matches!(out.runs[0].status, CheckStatus::Incomplete { .. }),
                "{:?}",
                out.runs[0].status
            );
        };

        let head = fetcher
            .get_head_traced(&format!("{}/", server.uri()))
            .await
            .result
            .map(|h| build_report("example.com".into(), &h));
        incomplete(&headers_output(
            "example.com",
            head.as_ref().cloned(),
            false,
        ));

        let txt = security_txt::fetch_url(
            &fetcher,
            &format!("{}/.well-known/security.txt", server.uri()),
            jiff::Timestamp::now(),
        )
        .await;
        incomplete(&security_txt_output("example.com", txt));
    }
}
