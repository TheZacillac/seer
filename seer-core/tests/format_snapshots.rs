//! Snapshot tests for the human and markdown formatters.
//!
//! These pin the rendered output of the main response types so formatting
//! regressions show up as snapshot diffs instead of going unnoticed (the
//! formatters previously had no test coverage at all).
//!
//! Determinism notes:
//! - `colored::control::set_override(true)` forces ANSI on regardless of tty,
//!   so the human snapshots capture the real styled output everywhere
//!   (matching the precedent in `output/human/diff.rs` tests).
//! - The whois/rdap formatters render "days until expiry" relative to
//!   `Timestamp::now()`; fixtures use far-future expiries (stable color bucket for
//!   decades) and an insta filter redacts the changing day count.

// Integration-test target: helper fns here run outside `#[test]` bodies, so
// clippy's `allow-unwrap-in-tests` doesn't reach them; unwrap is as idiomatic
// here as in unit tests.
#![allow(clippy::unwrap_used)]

use seer_core::audit::{
    AuditReport, BaselineDiff, Category, CategoryGrade, CategoryState, CheckRun, CheckStatus,
    Finding, FindingKey, OverallGrade, ScoreGain, Severity,
};
use seer_core::availability::AvailabilityResult;
use seer_core::caa::{CaaPolicy, CaaRecord, ISSUANCE_TIME_NOTE};
use seer_core::confusables::{ConfusableReport, RegisteredLookalike};
use seer_core::diff::{DnsDiff, DomainDiff, RegistrationDiff, SslDiff};
use seer_core::dns::{
    DelegationReport, DelegationSource, DnsComparison, DnsNameservers, DnsQueryResult, DnsRecord,
    DnsStatus, DnsTrace, DnssecReport, FollowIteration, FollowResult, LameKind, LameNs,
    PropagationResult, RecordData, RecordType, ServerResult, SvcParam, TraceHop, WildcardProbe,
};
use seer_core::dnsbl::{
    BlocklistListing, BlocklistReport, BlocklistTarget, TargetRole, UnavailableBlocklist,
};
use seer_core::domain_info::DomainInfo;
use seer_core::drift::{DriftReport, FieldChange};
use seer_core::grade::Letter;
use seer_core::headers::{CookieFinding, Disclosure, HeaderFinding, HeaderReport, HeaderVerdict};
use seer_core::lookup::LookupResult;
use seer_core::output::{get_formatter, OutputFormat, OutputFormatter};
use seer_core::posture::{
    BimiPolicy, DanePolicy, DmarcPolicy, EmailPosture, MailExchangers, MtaStsPolicy,
    PostureVerdict, SpfPolicy, TlsRptPolicy, TlsaRecord,
};
use seer_core::rdap::RdapResponse;
use seer_core::routing::{AddressRole, RouteOrigin, RoutedAddress, RoutingReport, RpkiStatus};
use seer_core::ssl::{CertDetail, CertWarning, CertWarningKind, CertWarningSeverity, SslReport};
use seer_core::status::{
    CertificateInfo, DnsResolution, DomainExpiration, PlainHttp, StatusError, StatusResponse,
};
use seer_core::subdomains::{
    ClassifiedSubdomain, SubdomainClassification, SubdomainResult, SubdomainStatus,
};
use seer_core::takeover::{TakeoverFinding, TakeoverReport, TakeoverVerdict};
use seer_core::tld::TldInfo;
use seer_core::watchlist::{WatchAudit, WatchFinding, WatchReport, WatchResult};
use seer_core::whois::WhoisResponse;

fn human() -> Box<dyn OutputFormatter> {
    colored::control::set_override(true);
    get_formatter(OutputFormat::Human)
}

fn markdown() -> Box<dyn OutputFormatter> {
    colored::control::set_override(true);
    get_formatter(OutputFormat::Markdown)
}

fn json() -> Box<dyn OutputFormatter> {
    get_formatter(OutputFormat::Json)
}

fn yaml() -> Box<dyn OutputFormatter> {
    get_formatter(OutputFormat::Yaml)
}

/// Redact now()-relative day counts so snapshots don't expire.
macro_rules! snap {
    ($value:expr) => {
        insta::with_settings!({filters => vec![(r"\b\d+ days?\b", "[N] days")]}, {
            insta::assert_snapshot!($value);
        });
    };
}

/// Declares one snapshot test per `name => formatter.method(fixture);` row.
/// insta names each baseline after the test fn
/// (`snapshots/format_snapshots__<name>.snap`), so a row must never be
/// renamed without renaming its `.snap` file too.
macro_rules! snapshot_tests {
    ($($name:ident => $fmt:ident.$method:ident($fixture:expr);)+) => {
        $(
            #[test]
            fn $name() {
                snap!($fmt().$method(&$fixture));
            }
        )+
    };
}

fn fixture_whois() -> WhoisResponse {
    WhoisResponse::parse(
        "example.com",
        "whois.verisign-grs.com",
        "Domain Name: EXAMPLE.COM\n\
         Registrar: Mock Registrar Inc.\n\
         Registrar WHOIS Server: whois.mock-registrar.example\n\
         Creation Date: 2010-03-15T04:00:00Z\n\
         Updated Date: 2024-02-01T09:30:00Z\n\
         Registry Expiry Date: 2099-03-15T04:00:00Z\n\
         Registrant Organization: Example Holdings LLC\n\
         Registrant Country: US\n\
         Name Server: NS1.EXAMPLE.COM\n\
         Name Server: NS2.EXAMPLE.COM\n\
         Domain Status: clientTransferProhibited https://icann.org/epp#clientTransferProhibited\n\
         DNSSEC: signedDelegation\n",
    )
}

fn fixture_rdap() -> RdapResponse {
    serde_json::from_str(
        r#"{
            "objectClassName": "domain",
            "handle": "2336799_DOMAIN_COM-VRSN",
            "ldhName": "EXAMPLE.COM",
            "status": ["client transfer prohibited", "server delete prohibited"],
            "events": [
                {"eventAction": "registration", "eventDate": "2010-03-15T04:00:00Z"},
                {"eventAction": "last changed", "eventDate": "2024-02-01T09:30:00Z"},
                {"eventAction": "expiration", "eventDate": "2099-03-15T04:00:00Z"}
            ],
            "nameservers": [
                {"objectClassName": "nameserver", "ldhName": "NS1.EXAMPLE.COM"},
                {"objectClassName": "nameserver", "ldhName": "NS2.EXAMPLE.COM"}
            ],
            "entities": [
                {
                    "objectClassName": "entity",
                    "handle": "MOCK-REGISTRAR",
                    "roles": ["registrar"],
                    "vcardArray": ["vcard", [["fn", {}, "text", "Mock Registrar Inc."]]]
                }
            ]
        }"#,
    )
    .expect("fixture RDAP JSON must deserialize")
}

fn fixture_dns_records() -> Vec<DnsRecord> {
    vec![
        DnsRecord {
            name: "example.com".into(),
            record_type: RecordType::A,
            ttl: 3600,
            data: RecordData::A {
                address: "93.184.216.34".into(),
            },
        },
        DnsRecord {
            name: "example.com".into(),
            record_type: RecordType::MX,
            ttl: 1800,
            data: RecordData::MX {
                preference: 10,
                exchange: "mail.example.com".into(),
            },
        },
        DnsRecord {
            name: "www.example.com".into(),
            record_type: RecordType::CNAME,
            ttl: 300,
            data: RecordData::CNAME {
                target: "example.com".into(),
            },
        },
    ]
}

fn fixture_status() -> StatusResponse {
    StatusResponse {
        domain: "example.com".into(),
        http_status: Some(200),
        http_status_text: Some("OK".into()),
        title: Some("Example Domain".into()),
        final_url: None,
        plain_http: None,
        certificate: None,
        domain_expiration: Some(DomainExpiration {
            expiration_date: "2099-03-15T04:00:00Z".parse().unwrap(),
            days_until_expiry: 26_660,
            registrar: Some("Mock Registrar Inc.".into()),
        }),
        dns_resolution: None,
        caa: None,
        errors: Vec::new(),
    }
}

/// An already-expired domain (negative days remaining). Exercises the
/// expired-rendering path that previously printed "(-N days!)".
fn fixture_status_expired() -> StatusResponse {
    StatusResponse {
        domain: "expired.example".into(),
        http_status: Some(200),
        http_status_text: Some("OK".into()),
        title: None,
        final_url: None,
        plain_http: None,
        certificate: None,
        domain_expiration: Some(DomainExpiration {
            expiration_date: "2020-01-01T00:00:00Z".parse().unwrap(),
            days_until_expiry: -45,
            registrar: Some("Mock Registrar Inc.".into()),
        }),
        dns_resolution: None,
        caa: None,
        errors: Vec::new(),
    }
}

/// A date-valid certificate that does not match the queried hostname
/// (`is_valid` is date-range only, so it still reads "Valid").
fn fixture_status_hostname_mismatch() -> StatusResponse {
    StatusResponse {
        certificate: Some(CertificateInfo {
            issuer: "CN=Mock CA".into(),
            subject: "CN=other.example".into(),
            valid_from: "2025-01-01T00:00:00Z".parse().unwrap(),
            valid_until: "2099-01-01T00:00:00Z".parse().unwrap(),
            days_until_expiry: 26_000,
            is_valid: true,
            hostname_verified: false,
        }),
        ..fixture_status()
    }
}

/// adobe.com: HTTPS redirects to www, whose edge refuses automated clients,
/// and plain HTTP upgrades to HTTPS. The 403 must not read as "down".
fn fixture_status_refused() -> StatusResponse {
    StatusResponse {
        http_status: Some(403),
        http_status_text: Some("Forbidden".into()),
        title: None,
        final_url: Some("https://www.example.com/".into()),
        plain_http: Some(PlainHttp {
            status: 301,
            status_text: "Moved Permanently".into(),
            location: Some("https://example.com/".into()),
        }),
        ..fixture_status()
    }
}

/// Every probe failed, each with its recorded cause. The "ssl" message
/// carries terminal and Markdown injection to pin the sanitizers.
fn fixture_status_errors() -> StatusResponse {
    let error = |check: &str, message: &str| StatusError {
        check: check.into(),
        message: message.into(),
    };
    StatusResponse {
        domain: "down.example".into(),
        http_status: None,
        http_status_text: None,
        title: None,
        // HTTPS failed and plain HTTP redirected; the target is hostile too.
        final_url: None,
        plain_http: Some(PlainHttp {
            status: 301,
            status_text: "Moved Permanently".into(),
            location: Some("http://elsewhere.example/`**x**\u{1b}[31m".into()),
        }),
        certificate: None,
        domain_expiration: None,
        dns_resolution: None,
        caa: None,
        errors: vec![
            error("http", "Operation timed out"),
            error(
                "ssl",
                "Certificate validation failed\n- **forged**: \u{1b}[31mrow*",
            ),
            error("dns", "DNS resolution failed"),
        ],
    }
}

/// A failed sub-check used to render as a missing HTTP row and a fixed
/// "HTTPS may not be configured" guess; the recorded cause was JSON-only.
#[test]
fn status_reports_the_recorded_cause_of_each_failed_check() {
    for f in [human(), markdown()] {
        let out = f.format_status(&fixture_status_errors());
        assert!(out.contains("Check failed: Operation timed out"), "{out}");
        assert!(
            out.contains("Check failed: Certificate validation failed"),
            "{out}"
        );
        assert!(out.contains("Check failed: DNS resolution failed"), "{out}");
        assert!(out.contains("HTTP"), "{out}");
        assert!(out.contains("Moved Permanently"), "{out}");
        assert!(!out.contains("may not be configured"), "{out}");
        // The hostile message cannot start a row of its own or color one.
        assert!(!out.contains("\n- **forged**"), "{out}");
        assert!(!out.contains("\u{1b}[31m"), "{out}");

        // No recorded cause: the guess and the bare wording stay.
        let out = f.format_status(&StatusResponse {
            http_status: None,
            ..fixture_status()
        });
        assert!(
            out.contains("Not available (HTTPS may not be configured)"),
            "{out}"
        );
        // No HTTPS row: the only mention is the certificate's guess.
        assert!(
            !out.lines()
                .any(|l| l.contains("HTTPS") && !l.contains("may not be configured")),
            "{out}"
        );
        assert!(!out.contains("Check failed:"), "{out}");
    }
}

#[test]
fn human_status_expired_domain_says_expired() {
    let out = human().format_status(&fixture_status_expired());
    assert!(
        out.contains("expired"),
        "human output should say 'expired': {out}"
    );
    assert!(
        !out.contains("(-"),
        "must not render a negative day count like (-45 days!): {out}"
    );
}

#[test]
fn markdown_status_expired_domain_says_expired() {
    let out = markdown().format_status(&fixture_status_expired());
    assert!(
        out.contains("expired"),
        "markdown output should say 'expired': {out}"
    );
    assert!(
        !out.contains("(-"),
        "must not render a negative day count: {out}"
    );
}

snapshot_tests! {
    human_whois_snapshot => human.format_whois(fixture_whois());
    markdown_whois_snapshot => markdown.format_whois(fixture_whois());
    human_rdap_snapshot => human.format_rdap(fixture_rdap());
    markdown_rdap_snapshot => markdown.format_rdap(fixture_rdap());
    human_dns_snapshot => human.format_dns(fixture_dns_records());
    markdown_dns_snapshot => markdown.format_dns(fixture_dns_records());
}

/// A single A record. Used to assert the uniform-type header path.
fn fixture_uniform_a_records() -> Vec<DnsRecord> {
    vec![DnsRecord {
        name: "example.com".into(),
        record_type: RecordType::A,
        ttl: 60,
        data: RecordData::A {
            address: "1.2.3.4".into(),
        },
    }]
}

#[test]
fn human_dns_header_labels_mixed_record_types_as_any() {
    // Regression: the header was derived from records[0].record_type, so an
    // ANY query (which returns A + AAAA + MX + ...) was mislabeled "DNS A
    // Records". A mixed result set must not be labeled by whichever type
    // happened to come back first.
    let out = human().format_dns(&fixture_dns_records()); // A + MX + CNAME
    assert!(
        out.contains("DNS ANY Records"),
        "mixed-type header should say ANY, got:\n{out}"
    );
    assert!(
        !out.contains("DNS A Records"),
        "mixed-type header must not be labeled by the first record type:\n{out}"
    );
}

#[test]
fn human_dns_header_uses_single_type_for_uniform_records() {
    let out = human().format_dns(&fixture_uniform_a_records());
    assert!(out.contains("DNS A Records"), "got:\n{out}");
}

#[test]
fn markdown_dns_header_labels_mixed_record_types_as_any() {
    let out = markdown().format_dns(&fixture_dns_records());
    assert!(out.contains("DNS ANY Records"), "got:\n{out}");
    assert!(!out.contains("DNS A Records"), "got:\n{out}");
}

snapshot_tests! {
    human_status_snapshot => human.format_status(fixture_status());
    markdown_status_snapshot => markdown.format_status(fixture_status());
    // Markdown used to show only "- **Status**: Valid" for a mismatched cert,
    // while the human formatter warned; the hostname check must be visible.
    markdown_status_hostname_mismatch_snapshot =>
        markdown.format_status(fixture_status_hostname_mismatch());
    // One expiry wording in both formats: "expired N days ago" (never a
    // negative count) and a red "expires in N days" inside 30 days.
    human_status_errors_snapshot => human.format_status(fixture_status_errors());
    human_status_refused_snapshot => human.format_status(fixture_status_refused());
    markdown_status_refused_snapshot => markdown.format_status(fixture_status_refused());
    markdown_status_errors_snapshot => markdown.format_status(fixture_status_errors());
    human_status_expired_snapshot => human.format_status(fixture_status_expired());
    markdown_status_expired_snapshot => markdown.format_status(fixture_status_expired());
    human_status_expiring_soon_snapshot => human.format_status(fixture_status_expiring_soon());
    markdown_status_expiring_soon_snapshot =>
        markdown.format_status(fixture_status_expiring_soon());
}

/// A certificate that expired days ago on a registration expiring within 30
/// days: both urgent bands of the expiry wording.
fn fixture_status_expiring_soon() -> StatusResponse {
    StatusResponse {
        certificate: Some(CertificateInfo {
            issuer: "CN=Mock CA".into(),
            subject: "CN=example.com".into(),
            valid_from: "2025-01-01T00:00:00Z".parse().unwrap(),
            valid_until: "2026-01-01T00:00:00Z".parse().unwrap(),
            days_until_expiry: -3,
            is_valid: false,
            hostname_verified: true,
        }),
        domain_expiration: Some(DomainExpiration {
            expiration_date: "2026-10-10T00:00:00Z".parse().unwrap(),
            days_until_expiry: 12,
            registrar: None,
        }),
        ..fixture_status()
    }
}

/// A subdomain baseline diff with additions, removals, and unchanged names.
/// The fixed `baseline_recorded_at` keeps the snapshot deterministic.
fn fixture_subdomain_baseline_diff() -> seer_core::subdomains::SubdomainBaselineDiff {
    seer_core::subdomains::SubdomainBaselineDiff {
        domain: "example.com".into(),
        baseline_recorded_at: Some("2026-06-01T12:00:00Z".parse().unwrap()),
        added: vec!["api.example.com".into(), "staging.example.com".into()],
        removed: vec!["old.example.com".into()],
        unchanged_count: 12,
        baseline_missing: false,
        baseline_truncated: false,
    }
}

/// First run: no stored baseline to compare against.
fn fixture_subdomain_baseline_diff_missing() -> seer_core::subdomains::SubdomainBaselineDiff {
    seer_core::subdomains::SubdomainBaselineDiff {
        domain: "example.com".into(),
        baseline_recorded_at: None,
        added: Vec::new(),
        removed: Vec::new(),
        unchanged_count: 0,
        baseline_missing: true,
        baseline_truncated: false,
    }
}

/// Email posture with a spread of verdicts (strict SPF, moderate DMARC,
/// absent MTA-STS, present BIMI/DANE) plus advisory notes, exercising the
/// detail-suffix paths (`-all`, `p=quarantine`, TLSA count).
fn fixture_posture() -> EmailPosture {
    EmailPosture {
        domain: "example.com".into(),
        spf: SpfPolicy {
            present: true,
            record: Some("v=spf1 include:_spf.example.com -all".into()),
            all_qualifier: Some("-".into()),
            verdict: PostureVerdict::Strict,
            permerror: None,
            dns_lookups: Some(4),
            includes: vec![
                seer_core::posture::SpfInclude {
                    name: "_spf.google.com".into(),
                    via: None,
                    lookups: Some(3),
                },
                seer_core::posture::SpfInclude {
                    name: "_netblocks.google.com".into(),
                    via: Some("_spf.google.com".into()),
                    lookups: Some(0),
                },
                seer_core::posture::SpfInclude {
                    name: "gone.example.net".into(),
                    via: None,
                    lookups: None,
                },
            ],
        },
        dmarc: DmarcPolicy {
            present: true,
            record: Some("v=DMARC1; p=quarantine; pct=50; rua=mailto:dmarc@example.com".into()),
            policy: Some("quarantine".into()),
            subdomain_policy: None,
            effective_policy: Some("quarantine".into()),
            aggregate_reports: vec!["mailto:dmarc@example.com".into()],
            percent: Some(50),
            external_reports: vec![],
            verdict: PostureVerdict::Moderate,
        },
        mta_sts: MtaStsPolicy {
            present: false,
            record: None,
            id: None,
            verdict: PostureVerdict::Absent,
        },
        tls_rpt: TlsRptPolicy {
            present: true,
            record: Some("v=TLSRPTv1; rua=mailto:tls@example.com".into()),
            report_uris: vec!["mailto:tls@example.com".into()],
            verdict: PostureVerdict::Present,
        },
        bimi: BimiPolicy {
            present: true,
            record: Some("v=BIMI1; l=https://example.com/logo.svg".into()),
            logo_url: Some("https://example.com/logo.svg".into()),
            authority_url: None,
            verdict: PostureVerdict::Present,
        },
        dane: DanePolicy {
            present: true,
            records: vec![TlsaRecord {
                scope: "_25._tcp".into(),
                cert_usage: 3,
                selector: 1,
                matching: 1,
                cert_data: "ABCDEF0123".into(),
            }],
            verdict: PostureVerdict::Present,
            smtp_lookup_failed: false,
        },
        mx: MailExchangers::Hosts(vec!["mx.example.com".into()]),
        mx_issues: vec![],
        notes: vec![
            "DMARC pct=50 applies the policy to only half of spoofed mail".into(),
            "MTA-STS is not configured".into(),
        ],
    }
}

snapshot_tests! {
    human_posture_snapshot => human.format_posture(fixture_posture());
    markdown_posture_snapshot => markdown.format_posture(fixture_posture());
}

/// Registered look-alikes with both fully-populated and sparse (no
/// registrar/creation date) entries.
fn fixture_confusables() -> ConfusableReport {
    ConfusableReport {
        domain: "example.com".into(),
        candidates_generated: 42,
        candidates_checked: 42,
        registered: vec![
            RegisteredLookalike {
                domain: "examp1e.com".into(),
                technique: "homoglyph".into(),
                registrar: Some("Mock Registrar Inc.".into()),
                creation_date: Some("2025-11-02T00:00:00Z".parse().unwrap()),
                nameservers: vec!["ns1.parking.example".into()],
            },
            RegisteredLookalike {
                domain: "exampel.com".into(),
                technique: "transposition".into(),
                registrar: None,
                creation_date: None,
                nameservers: Vec::new(),
            },
        ],
        lookups_failed: 0,
    }
}

/// A scan two of whose registry lookups failed.
fn fixture_confusables_with_failures() -> ConfusableReport {
    ConfusableReport {
        lookups_failed: 2,
        ..fixture_confusables()
    }
}

snapshot_tests! {
    human_confusables_failures_snapshot =>
        human.format_confusables(fixture_confusables_with_failures());
    markdown_confusables_failures_snapshot =>
        markdown.format_confusables(fixture_confusables_with_failures());
    human_confusables_snapshot => human.format_confusables(fixture_confusables());
    markdown_confusables_snapshot => markdown.format_confusables(fixture_confusables());
}

/// Classified subdomains covering all three statuses, a dangling-CNAME
/// takeover risk, a wildcard-detected banner, and a skipped-names notice.
fn fixture_subdomain_classification() -> SubdomainClassification {
    SubdomainClassification {
        domain: "example.com".into(),
        wildcard_detected: true,
        subdomains: vec![
            ClassifiedSubdomain {
                name: "www.example.com".into(),
                status: SubdomainStatus::Live,
                addresses: vec!["93.184.216.34".into()],
                cname: None,
                takeover_risk: None,
            },
            ClassifiedSubdomain {
                name: "docs.example.com".into(),
                status: SubdomainStatus::Dead,
                addresses: Vec::new(),
                cname: Some("example.github.io.".into()),
                takeover_risk: Some("GitHub Pages".into()),
            },
            ClassifiedSubdomain {
                name: "random.example.com".into(),
                status: SubdomainStatus::Wildcard,
                addresses: vec!["203.0.113.9".into()],
                cname: None,
                takeover_risk: None,
            },
        ],
        names_skipped: 3,
    }
}

snapshot_tests! {
    human_subdomain_classification_snapshot =>
        human.format_subdomain_classification(fixture_subdomain_classification());
    markdown_subdomain_classification_snapshot =>
        markdown.format_subdomain_classification(fixture_subdomain_classification());
}

/// A CAA policy exercising the PR #101 extensions: iodef incident-reporting
/// contacts and a wildcard-broader-than-named issuance note (mirrors what
/// `CaaPolicy::from_records` derives for these records).
fn fixture_caa_policy() -> CaaPolicy {
    CaaPolicy {
        records: vec![
            CaaRecord {
                flags: 0,
                tag: "issue".into(),
                value: "letsencrypt.org".into(),
            },
            CaaRecord {
                flags: 0,
                tag: "issuewild".into(),
                value: "pki.goog".into(),
            },
            CaaRecord {
                flags: 128,
                tag: "iodef".into(),
                value: "mailto:security@example.com".into(),
            },
        ],
        effective_domain: Some("example.com".into()),
        has_policy: true,
        issuer_match: None,
        iodef: vec!["mailto:security@example.com".into()],
        wildcard_note: Some(
            "issuewild permits CA(s) not allowed by issue (pki.goog) — wildcard issuance is \
             broader than named issuance"
                .into(),
        ),
        lookup_failed: false,
        note: ISSUANCE_TIME_NOTE.to_string(),
    }
}

snapshot_tests! {
    human_caa_snapshot => human.format_caa(fixture_caa_policy());
    markdown_caa_snapshot => markdown.format_caa(fixture_caa_policy());
}

/// A date-valid but troubled leaf certificate whose warnings mirror what
/// `derive_cert_warnings` produces for these fields: weak RSA key, deprecated
/// SHA-1 signature, self-signed (subject == issuer), hostname mismatch.
/// `days_until_expiry` is a fixed struct field, so the output is stable.
fn fixture_ssl_report_with_warnings() -> SslReport {
    SslReport {
        domain: "example.com".into(),
        chain: vec![CertDetail {
            subject: "CN=example.com".into(),
            issuer: "CN=example.com".into(),
            valid_from: "2025-01-01T00:00:00Z".parse().unwrap(),
            valid_until: "2027-01-01T00:00:00Z".parse().unwrap(),
            serial_number: "04:AB:CD:EF".into(),
            signature_algorithm: Some("SHA1-RSA".into()),
            is_ca: false,
            key_type: Some("RSA".into()),
            key_bits: Some(1024),
        }],
        protocol_version: Some("TLSv1.3".into()),
        san_names: vec!["example.com".into(), "www.example.com".into()],
        is_valid: true,
        hostname_verified: false,
        days_until_expiry: 180,
        caa: None,
        warnings: vec![
            CertWarning {
                severity: CertWarningSeverity::Critical,
                kind: CertWarningKind::WeakKey,
                message: "RSA key size 1024 is below the 2048-bit minimum".into(),
            },
            CertWarning {
                severity: CertWarningSeverity::Critical,
                kind: CertWarningKind::DeprecatedSignature,
                message: "Certificate uses deprecated signature algorithm: SHA1-RSA".into(),
            },
            CertWarning {
                severity: CertWarningSeverity::Warning,
                kind: CertWarningKind::SelfSigned,
                message: "Certificate is self-signed (issuer equals subject)".into(),
            },
            CertWarning {
                severity: CertWarningSeverity::Critical,
                kind: CertWarningKind::HostnameMismatch,
                message: "Certificate does not match the requested hostname".into(),
            },
        ],
        legacy_tls: seer_core::LegacyTls {
            tls1_0: Some(true),
            tls1_1: Some(true),
        },
        weak_cipher: seer_core::WeakCipher {
            accepted: Some(true),
            suite: Some("TLS_RSA_WITH_3DES_EDE_CBC_SHA".into()),
        },
        ocsp_stapled: false,
    }
}

snapshot_tests! {
    human_ssl_warnings_snapshot => human.format_ssl(fixture_ssl_report_with_warnings());
    markdown_ssl_snapshot => markdown.format_ssl(fixture_ssl_report_with_warnings());
}

/// A healthy delegation: parent and zone agree on the NS set, nothing lame.
fn fixture_delegation_healthy() -> DelegationReport {
    DelegationReport {
        domain: "example.com".into(),
        parent_zone: "com".into(),
        parent_server_queried: vec!["a.gtld-servers.net".into(), "b.gtld-servers.net".into()],
        delegated_ns: vec!["ns1.example.com".into(), "ns2.example.com".into()],
        zone_ns: vec!["ns1.example.com".into(), "ns2.example.com".into()],
        in_sync: true,
        missing_from_zone: Vec::new(),
        missing_from_parent: Vec::new(),
        lame: Vec::new(),
        warnings: Vec::new(),
        nameserver_addresses: Vec::new(),
        open_zone_transfer: vec![],
        open_recursion: vec![],
        source: Default::default(),
    }
}

/// A broken delegation exercising every problem section: a set mismatch in
/// both directions, a lame (refusing) server, and a warning.
fn fixture_delegation_broken() -> DelegationReport {
    DelegationReport {
        domain: "example.com".into(),
        parent_zone: "com".into(),
        parent_server_queried: vec!["a.gtld-servers.net".into()],
        delegated_ns: vec!["ns-old.example.net".into(), "ns1.example.com".into()],
        zone_ns: vec!["ns1.example.com".into(), "ns2.example.com".into()],
        in_sync: false,
        missing_from_zone: vec!["ns-old.example.net".into()],
        missing_from_parent: vec!["ns2.example.com".into()],
        lame: vec![LameNs {
            host: "ns-old.example.net".into(),
            kind: LameKind::ErrorRcode,
            reason: "refused the query (REFUSED)".into(),
        }],
        warnings: vec!["skipped parent server b.gtld-servers.net: could not resolve".into()],
        nameserver_addresses: Vec::new(),
        open_zone_transfer: vec![],
        open_recursion: vec![],
        source: Default::default(),
    }
}

/// No parent server answered: the registry's RDAP record and the resolver's
/// view, with no server probed.
fn fixture_delegation_registry() -> DelegationReport {
    DelegationReport {
        parent_server_queried: vec![],
        warnings: vec!["no parent-zone (com) nameserver answered".into()],
        source: DelegationSource::RegistryRdap,
        ..fixture_delegation_healthy()
    }
}

snapshot_tests! {
    human_delegation_registry_snapshot => human.format_delegation(fixture_delegation_registry());
    markdown_delegation_registry_snapshot =>
        markdown.format_delegation(fixture_delegation_registry());
    human_delegation_healthy_snapshot => human.format_delegation(fixture_delegation_healthy());
    markdown_delegation_healthy_snapshot =>
        markdown.format_delegation(fixture_delegation_healthy());
    human_delegation_broken_snapshot => human.format_delegation(fixture_delegation_broken());
    markdown_delegation_broken_snapshot => markdown.format_delegation(fixture_delegation_broken());
    human_subdomain_baseline_diff_snapshot =>
        human.format_subdomain_baseline_diff(fixture_subdomain_baseline_diff());
    markdown_subdomain_baseline_diff_snapshot =>
        markdown.format_subdomain_baseline_diff(fixture_subdomain_baseline_diff());
    human_subdomain_baseline_diff_missing_snapshot =>
        human.format_subdomain_baseline_diff(fixture_subdomain_baseline_diff_missing());
    markdown_subdomain_baseline_diff_missing_snapshot =>
        markdown.format_subdomain_baseline_diff(fixture_subdomain_baseline_diff_missing());
}

// --- Registration contacts, lookup, and merged domain info -----------------

/// WHOIS with every contact block populated (registrant details, admin,
/// tech) on top of [`fixture_whois`].
fn fixture_whois_with_contacts() -> WhoisResponse {
    let mut w = fixture_whois();
    w.registrant = Some("Jane Registrant".into());
    w.organization = Some("Example Holdings LLC".into());
    w.registrant_email = Some("owner@example.com".into());
    w.registrant_phone = Some("+1.5555550100".into());
    w.registrant_address = Some("1 Main St, Springfield".into());
    w.admin_name = Some("Alex Admin".into());
    w.admin_organization = Some("Example Holdings LLC".into());
    w.admin_email = Some("admin@example.com".into());
    w.admin_phone = Some("+1.5555550101".into());
    w.tech_name = Some("Terry Tech".into());
    w.tech_email = Some("tech@example.com".into());
    w
}

/// RDAP with registrant/admin/tech/billing entities and a registrar carrying
/// the IANA ID, URL, and abuse contact. Admin and tech carry no postal
/// address, so every formatter renders the same field set for them.
fn fixture_rdap_with_contacts() -> RdapResponse {
    serde_json::from_value(serde_json::json!({
        "objectClassName": "domain",
        "handle": "2336799_DOMAIN_COM-VRSN",
        "ldhName": "EXAMPLE.COM",
        "status": ["client transfer prohibited"],
        "events": [
            {"eventAction": "registration", "eventDate": "2010-03-15T04:00:00Z"},
            {"eventAction": "last changed", "eventDate": "2024-02-01T09:30:00Z"},
            {"eventAction": "expiration", "eventDate": "2099-03-15T04:00:00Z"}
        ],
        "nameservers": [{"objectClassName": "nameserver", "ldhName": "NS1.EXAMPLE.COM"}],
        "secureDNS": {"delegationSigned": true},
        "links": [{"rel": "self", "href": "https://rdap.example/domain/EXAMPLE.COM"}],
        "entities": [
            {
                "objectClassName": "entity",
                "roles": ["registrar"],
                "publicIds": [{"type": "IANA Registrar ID", "identifier": "9999"}],
                "links": [{"rel": "about", "href": "https://registrar.example"}],
                "vcardArray": ["vcard", [["fn", {}, "text", "Mock Registrar Inc."]]],
                "entities": [{
                    "objectClassName": "entity",
                    "roles": ["abuse"],
                    "vcardArray": ["vcard", [
                        ["email", {}, "text", "abuse@registrar.example"],
                        ["tel", {}, "uri", "tel:+1.5555550199"]
                    ]]
                }]
            },
            {
                "objectClassName": "entity",
                "roles": ["registrant"],
                "vcardArray": ["vcard", [
                    ["fn", {}, "text", "Jane Registrant"],
                    ["org", {}, "text", "Example Holdings LLC"],
                    ["email", {}, "text", "owner@example.com"],
                    ["adr", {}, "text", ["", "", "1 Main St", "Springfield", "", "", "US"]]
                ]]
            },
            {
                "objectClassName": "entity",
                "roles": ["administrative"],
                "vcardArray": ["vcard", [
                    ["fn", {}, "text", "Alex Admin"],
                    ["org", {}, "text", "Example Holdings LLC"],
                    ["email", {}, "text", "admin@example.com"],
                    ["tel", {}, "text", "+1.5555550101"]
                ]]
            },
            {
                "objectClassName": "entity",
                "roles": ["technical"],
                "vcardArray": ["vcard", [
                    ["fn", {}, "text", "Terry Tech"],
                    ["email", {}, "text", "tech@example.com"]
                ]]
            },
            {
                "objectClassName": "entity",
                "roles": ["billing"],
                "vcardArray": ["vcard", [
                    ["fn", {}, "text", "Bill Billing"],
                    ["adr", {}, "text", ["", "", "2 Side St", "Shelbyville", "", "", "US"]]
                ]]
            }
        ]
    }))
    .expect("fixture RDAP JSON must deserialize")
}

/// An IP-network RDAP object (start/end address, country).
fn fixture_rdap_ip_network() -> RdapResponse {
    serde_json::from_value(serde_json::json!({
        "objectClassName": "ip network",
        "handle": "NET-192-0-2-0-1",
        "name": "TEST-NET-1",
        "startAddress": "192.0.2.0",
        "endAddress": "192.0.2.255",
        "country": "US"
    }))
    .expect("fixture RDAP JSON must deserialize")
}

/// An autnum RDAP object.
fn fixture_rdap_autnum() -> RdapResponse {
    serde_json::from_value(serde_json::json!({
        "objectClassName": "autnum",
        "handle": "AS64496",
        "name": "EXAMPLE-AS",
        "startAutnum": 64496,
        "endAutnum": 64511
    }))
    .expect("fixture RDAP JSON must deserialize")
}

/// RDAP answered but carried only the registrar, so every contact comes
/// from the WHOIS fallback.
fn fixture_lookup_rdap_with_whois_fallback() -> LookupResult {
    LookupResult::Rdap {
        data: Box::new(fixture_rdap()),
        whois_fallback: Some(fixture_whois_with_contacts()),
    }
}

fn fixture_lookup_rdap_with_contacts() -> LookupResult {
    LookupResult::Rdap {
        data: Box::new(fixture_rdap_with_contacts()),
        whois_fallback: None,
    }
}

fn fixture_lookup_whois() -> LookupResult {
    LookupResult::Whois {
        data: fixture_whois_with_contacts(),
        rdap_error: Some("RDAP bootstrap has no entry for this TLD".into()),
        rdap_fallback: None,
        dns_nameservers: None,
    }
}

/// A WHOIS-only lookup whose registry WHOIS lags the DNS delegation: one
/// delegated host is missing from WHOIS and one WHOIS host is not delegated
/// (the `.tg` case).
fn fixture_lookup_whois_dns_differs() -> LookupResult {
    let data = fixture_whois_with_contacts();
    let mut delegated: Vec<String> = data.nameservers.iter().skip(1).cloned().collect();
    delegated.push("ns9.example-dns.net".into());
    LookupResult::Whois {
        dns_nameservers: Some(DnsNameservers::compare(&data.nameservers, delegated)),
        data,
        rdap_error: Some("RDAP bootstrap has no entry for this TLD".into()),
        rdap_fallback: None,
    }
}

fn fixture_lookup_whois_dns_in_sync() -> LookupResult {
    let data = fixture_whois_with_contacts();
    LookupResult::Whois {
        dns_nameservers: Some(DnsNameservers::compare(
            &data.nameservers,
            data.nameservers.clone(),
        )),
        data,
        rdap_error: Some("RDAP bootstrap has no entry for this TLD".into()),
        rdap_fallback: None,
    }
}

/// A WHOIS-only lookup whose registry WHOIS publishes no nameservers: the
/// delegation is shown, but not as a mismatch.
fn fixture_lookup_whois_lists_no_ns() -> LookupResult {
    let mut data = fixture_whois_with_contacts();
    let delegated = std::mem::take(&mut data.nameservers);
    LookupResult::Whois {
        dns_nameservers: Some(DnsNameservers::compare(&data.nameservers, delegated)),
        data,
        rdap_error: Some("RDAP bootstrap has no entry for this TLD".into()),
        rdap_fallback: None,
    }
}

fn fixture_availability() -> AvailabilityResult {
    AvailabilityResult {
        domain: "example.com".into(),
        available: false,
        confidence: "medium".into(),
        method: "whois".into(),
        details: Some("WHOIS returned registration data".into()),
        block: None,
    }
}

/// A name under a BSA GlobalBlock+ block: unregistered, yet not available.
fn fixture_availability_blocked() -> AvailabilityResult {
    AvailabilityResult {
        domain: "brand.work".into(),
        available: false,
        confidence: "high".into(),
        method: "whois".into(),
        details: Some(
            "Blocked by BSA GlobalBlock+: not registered, and not available for registration"
                .into(),
        ),
        block: Some(seer_core::RegistryBlock {
            program: seer_core::BlockProgram::GlobalBlockPlus,
            source: "whois".into(),
        }),
    }
}

/// A check that could not tell: the registry refused the query. Not
/// available, and not known to be registered either.
fn fixture_availability_inconclusive() -> AvailabilityResult {
    AvailabilityResult {
        domain: "refused.example".into(),
        available: false,
        confidence: "none".into(),
        method: "inconclusive".into(),
        details: Some("The registry refused the query".into()),
        block: None,
    }
}

/// An unregistered-looking name the registry did not confirm (DNS NXDOMAIN).
fn fixture_availability_likely_available() -> AvailabilityResult {
    AvailabilityResult {
        domain: "maybe.example".into(),
        available: true,
        confidence: "medium".into(),
        method: "dns_nxdomain".into(),
        details: None,
        block: None,
    }
}

/// `avail` and `lookup` render one `AvailabilityResult`; both must print the
/// same verdict word for it. `avail` used to say "TAKEN" for anything not
/// available, an inconclusive check included.
#[test]
fn availability_and_lookup_print_the_same_verdict() {
    for (fixture, word) in [
        (fixture_availability(), "LIKELY REGISTERED"),
        (fixture_availability_inconclusive(), "UNKNOWN"),
        (fixture_availability_likely_available(), "MAY BE AVAILABLE"),
        (fixture_availability_blocked(), "BLOCKED"),
    ] {
        let lookup = LookupResult::Available {
            data: Box::new(fixture.clone()),
            rdap_error: String::new(),
            whois_error: String::new(),
            whois_data: None,
        };
        for f in [human(), markdown()] {
            let avail = f.format_availability(&fixture);
            assert!(avail.contains(word), "avail should say {word}:\n{avail}");
            assert!(!avail.contains("TAKEN"), "got:\n{avail}");
            let lookup = f.format_lookup(&lookup);
            assert!(lookup.contains(word), "lookup should say {word}:\n{lookup}");
        }
    }
}

snapshot_tests! {
    human_availability_blocked_snapshot => human.format_availability(fixture_availability_blocked());
    markdown_availability_blocked_snapshot => markdown.format_availability(fixture_availability_blocked());
    human_availability_inconclusive_snapshot =>
        human.format_availability(fixture_availability_inconclusive());
    markdown_availability_inconclusive_snapshot =>
        markdown.format_availability(fixture_availability_inconclusive());
    human_availability_likely_available_snapshot =>
        human.format_availability(fixture_availability_likely_available());
    markdown_availability_likely_available_snapshot =>
        markdown.format_availability(fixture_availability_likely_available());
}

fn fixture_lookup_available() -> LookupResult {
    LookupResult::Available {
        data: Box::new(fixture_availability()),
        rdap_error: "RDAP server returned 503".into(),
        whois_error: String::new(),
        whois_data: Some(fixture_whois()),
    }
}

/// Merged RDAP + WHOIS view. The now()-relative lifecycle counts are pinned
/// (markdown renders them without a "days" suffix the filter could redact).
fn fixture_domain_info() -> DomainInfo {
    let mut info = DomainInfo::from_sources(
        "example.com",
        Some(&fixture_rdap_with_contacts()),
        Some(&fixture_whois_with_contacts()),
    );
    info.days_until_expiration = Some(26_660);
    info.domain_age_days = Some(5_800);
    info
}

/// [`DomainInfo`] built from a lookup result, with the now()-relative counts
/// pinned like [`fixture_domain_info`]'s: the `[N] days` filter can't reach a
/// count behind an ANSI code or in a bare table cell.
fn fixture_domain_info_from(result: &LookupResult) -> DomainInfo {
    let mut info = DomainInfo::from_lookup_result(result);
    info.days_until_expiration = Some(26_660);
    info.domain_age_days = Some(5_800);
    info
}

snapshot_tests! {
    human_whois_contacts_snapshot => human.format_whois(fixture_whois_with_contacts());
    markdown_whois_contacts_snapshot => markdown.format_whois(fixture_whois_with_contacts());
    human_rdap_contacts_snapshot => human.format_rdap(fixture_rdap_with_contacts());
    markdown_rdap_contacts_snapshot => markdown.format_rdap(fixture_rdap_with_contacts());
    human_rdap_ip_network_snapshot => human.format_rdap(fixture_rdap_ip_network());
    markdown_rdap_ip_network_snapshot => markdown.format_rdap(fixture_rdap_ip_network());
    human_rdap_autnum_snapshot => human.format_rdap(fixture_rdap_autnum());
    markdown_rdap_autnum_snapshot => markdown.format_rdap(fixture_rdap_autnum());
    human_lookup_rdap_fallback_snapshot =>
        human.format_lookup(fixture_lookup_rdap_with_whois_fallback());
    markdown_lookup_rdap_fallback_snapshot =>
        markdown.format_lookup(fixture_lookup_rdap_with_whois_fallback());
    human_lookup_rdap_contacts_snapshot => human.format_lookup(fixture_lookup_rdap_with_contacts());
    markdown_lookup_rdap_contacts_snapshot =>
        markdown.format_lookup(fixture_lookup_rdap_with_contacts());
    human_lookup_whois_snapshot => human.format_lookup(fixture_lookup_whois());
    markdown_lookup_whois_snapshot => markdown.format_lookup(fixture_lookup_whois());
    // WHOIS-only lookups carry the live DNS delegation: the full list and
    // both differences when WHOIS lags, one line when they agree.
    human_lookup_whois_dns_differs_snapshot => human.format_lookup(fixture_lookup_whois_dns_differs());
    markdown_lookup_whois_dns_differs_snapshot => markdown.format_lookup(fixture_lookup_whois_dns_differs());
    human_lookup_whois_dns_in_sync_snapshot => human.format_lookup(fixture_lookup_whois_dns_in_sync());
    human_lookup_whois_lists_no_ns_snapshot => human.format_lookup(fixture_lookup_whois_lists_no_ns());
    markdown_lookup_whois_lists_no_ns_snapshot => markdown.format_lookup(fixture_lookup_whois_lists_no_ns());
    human_domain_info_dns_differs_snapshot =>
        human.format_domain_info(fixture_domain_info_from(&fixture_lookup_whois_dns_differs()));
    markdown_domain_info_dns_differs_snapshot =>
        markdown.format_domain_info(fixture_domain_info_from(&fixture_lookup_whois_dns_differs()));
    human_lookup_available_snapshot => human.format_lookup(fixture_lookup_available());
    markdown_lookup_available_snapshot => markdown.format_lookup(fixture_lookup_available());
    human_availability_snapshot => human.format_availability(fixture_availability());
    markdown_availability_snapshot => markdown.format_availability(fixture_availability());
    human_domain_info_snapshot => human.format_domain_info(fixture_domain_info());
    markdown_domain_info_snapshot => markdown.format_domain_info(fixture_domain_info());
    json_lookup_rdap_fallback_snapshot =>
        json.format_lookup(fixture_lookup_rdap_with_whois_fallback());
    yaml_lookup_rdap_fallback_snapshot =>
        yaml.format_lookup(fixture_lookup_rdap_with_whois_fallback());
}

// --- DNS, TLD, and watch reports ----------------------------------------

fn a_record(name: &str, address: &str) -> DnsRecord {
    DnsRecord {
        name: name.into(),
        record_type: RecordType::A,
        ttl: 300,
        data: RecordData::A {
            address: address.into(),
        },
    }
}

fn fixture_tld() -> TldInfo {
    TldInfo {
        tld: "com".into(),
        whois_server: Some("whois.verisign-grs.com".into()),
        rdap_url: Some("https://rdap.verisign.com/com/v1/".into()),
        registry_url: Some("https://www.verisign.com".into()),
        tld_type: "generic".into(),
    }
}

/// A TLD with no known servers (the "not available" branches).
fn fixture_tld_sparse() -> TldInfo {
    TldInfo {
        tld: "example".into(),
        whois_server: None,
        rdap_url: None,
        registry_url: None,
        tld_type: "reserved".into(),
    }
}

fn fixture_subdomains() -> SubdomainResult {
    SubdomainResult {
        domain: "example.com".into(),
        subdomains: vec!["api.example.com".into(), "www.example.com".into()],
        source: "crt.sh".into(),
        count: 2,
        truncated: false,
    }
}

/// A certspotter run that hit its page cap.
fn fixture_subdomains_truncated() -> SubdomainResult {
    SubdomainResult {
        source: "certspotter".into(),
        truncated: true,
        ..fixture_subdomains()
    }
}

fn fixture_watch() -> WatchReport {
    WatchReport {
        checked_at: "2026-06-01T12:00:00Z".parse().unwrap(),
        results: vec![
            WatchResult {
                domain: "example.com".into(),
                ssl_days_remaining: Some(80),
                domain_days_remaining: Some(400),
                registrar: Some("Mock Registrar Inc.".into()),
                http_status: Some(200),
                issues: Vec::new(),
                audit: None,
                certificates: None,
            },
            WatchResult {
                domain: "expiring.example".into(),
                ssl_days_remaining: Some(5),
                domain_days_remaining: None,
                registrar: None,
                http_status: None,
                issues: vec!["SSL certificate expires in 5 days".into()],
                audit: None,
                certificates: None,
            },
        ],
        total: 2,
        warnings: 1,
        critical: 0,
    }
}

/// A watch that also ran the audit: one domain with a new finding, one on
/// its first audited run.
fn fixture_watch_audited() -> WatchReport {
    let mut report = fixture_watch();
    report.results[0].audit = Some(WatchAudit {
        grade: Some(Letter::B),
        complete: true,
        had_baseline: true,
        new: vec![WatchFinding {
            id: "web.hsts.missing".into(),
            severity: Severity::Medium,
            host: "example.com".into(),
            title: "No HSTS header".into(),
        }],
        resolved: 2,
        trend: Vec::new(),
    });
    report.results[0]
        .issues
        .push("New audit finding (medium): No HSTS header [web.hsts.missing]".into());
    report.results[1].audit = Some(WatchAudit {
        grade: None,
        complete: false,
        had_baseline: false,
        new: vec![],
        resolved: 0,
        trend: Vec::new(),
    });
    report
}

snapshot_tests! {
    human_watch_audited_snapshot => human.format_watch(fixture_watch_audited());
    markdown_watch_audited_snapshot => markdown.format_watch(fixture_watch_audited());
}

fn fixture_dnssec() -> DnssecReport {
    serde_json::from_value(serde_json::json!({
        "domain": "example.com",
        "enabled": true,
        "has_ds_records": true,
        "has_dnskey_records": true,
        "ds_records": [
            {"key_tag": 370, "algorithm": 13, "digest_type": 2, "digest": "ABCD",
             "algorithm_name": "ECDSAP256SHA256", "digest_type_name": "SHA-256",
             "matched_key": true, "digest_verified": true},
            {"key_tag": 999, "algorithm": 8, "digest_type": 2, "digest": "EF01",
             "algorithm_name": "RSASHA256", "digest_type_name": "SHA-256",
             "matched_key": false, "digest_verified": false}
        ],
        "dnskey_records": [
            {"flags": 257, "protocol": 3, "algorithm": 13, "key_tag": 370,
             "is_ksk": true, "is_zsk": false, "algorithm_name": "ECDSAP256SHA256"},
            {"flags": 256, "protocol": 3, "algorithm": 13, "key_tag": 12345,
             "is_ksk": false, "is_zsk": true, "algorithm_name": "ECDSAP256SHA256"}
        ],
        "issues": ["DS key tag 999 matches no published DNSKEY"],
        "status": "misconfigured",
        "chain_valid": false,
        "authentication_tier": "digest-only"
    }))
    .expect("fixture DNSSEC JSON must deserialize")
}

fn fixture_dns_comparison() -> DnsComparison {
    DnsComparison {
        domain: "example.com".into(),
        record_type: RecordType::A,
        server_a: ServerResult {
            nameserver: "8.8.8.8".into(),
            status: Some(DnsStatus::NoError),
            cname_chain: vec![DnsRecord {
                name: "example.com".into(),
                record_type: RecordType::CNAME,
                ttl: 300,
                data: RecordData::CNAME {
                    target: "edge.cdn.test.".into(),
                },
            }],
            records: vec![a_record("edge.cdn.test", "192.0.2.1")],
            error: None,
        },
        server_b: ServerResult {
            nameserver: "1.1.1.1".into(),
            status: None,
            cname_chain: Vec::new(),
            records: Vec::new(),
            error: Some("query timed out".into()),
        },
        matches: false,
        only_in_a: vec!["192.0.2.1".into()],
        only_in_b: Vec::new(),
        common: Vec::new(),
    }
}

fn fixture_follow_iteration() -> FollowIteration {
    FollowIteration {
        iteration: 2,
        total_iterations: 3,
        timestamp: "2026-06-01T12:00:30Z".parse().unwrap(),
        records: vec![a_record("example.com", "192.0.2.2")],
        changed: true,
        added: vec!["192.0.2.2".into()],
        removed: vec!["192.0.2.1".into()],
        error: None,
        failed_types: vec![],
    }
}

/// An ANY round in which TXT got no answer: no change, and a note says so.
fn fixture_follow_any_iteration() -> FollowIteration {
    FollowIteration {
        changed: false,
        added: Vec::new(),
        removed: Vec::new(),
        failed_types: vec![RecordType::TXT],
        ..fixture_follow_iteration()
    }
}

fn fixture_follow() -> FollowResult {
    let first = FollowIteration {
        iteration: 1,
        timestamp: "2026-06-01T12:00:00Z".parse().unwrap(),
        records: vec![a_record("example.com", "192.0.2.1")],
        changed: false,
        added: Vec::new(),
        removed: Vec::new(),
        ..fixture_follow_iteration()
    };
    FollowResult {
        domain: "example.com".into(),
        record_type: RecordType::A,
        nameserver: None,
        iterations_requested: 3,
        interval_secs: 30,
        iterations: vec![first, fixture_follow_iteration()],
        interrupted: true,
        total_changes: 1,
        started_at: "2026-06-01T12:00:00Z".parse().unwrap(),
        ended_at: "2026-06-01T12:01:05Z".parse().unwrap(),
    }
}

/// Two regions, one unreachable server, and one divergent answer.
fn fixture_propagation() -> PropagationResult {
    let record = |ip: &str| serde_json::to_value(a_record("example.com", ip)).unwrap();
    serde_json::from_value(serde_json::json!({
        "domain": "example.com",
        "record_type": "A",
        "servers_checked": 3,
        "servers_responding": 2,
        "propagation_percentage": 50.0,
        "results": [
            {"server": {"name": "Google", "ip": "8.8.8.8", "location": "North America",
                        "provider": "Google"},
             "records": [record("192.0.2.1")], "response_time_ms": 12, "success": true,
             "error": null},
            {"server": {"name": "Quad9", "ip": "9.9.9.9", "location": "Europe",
                        "provider": "Quad9"},
             "records": [record("192.0.2.9")], "response_time_ms": 30, "success": true,
             "error": null},
            {"server": {"name": "Yandex", "ip": "77.88.8.8", "location": "Europe",
                        "provider": "Yandex"},
             "records": [], "response_time_ms": 5000, "success": false,
             "error": "timeout"}
        ],
        "consensus_values": [{"type": "A", "value": "192.0.2.1"}],
        "inconsistencies": [{"type": "A", "server_name": "Quad9", "server_ip": "9.9.9.9",
                             "values": ["192.0.2.9"], "consensus": ["192.0.2.1"]}],
        "unreachable_servers": [{"name": "Yandex", "ip": "77.88.8.8", "error": "timeout"}],
        "dnssec_validated": false
    }))
    .expect("fixture propagation JSON must deserialize")
}

snapshot_tests! {
    human_tld_snapshot => human.format_tld(fixture_tld());
    markdown_tld_snapshot => markdown.format_tld(fixture_tld());
    human_tld_sparse_snapshot => human.format_tld(fixture_tld_sparse());
    markdown_tld_sparse_snapshot => markdown.format_tld(fixture_tld_sparse());
    human_subdomains_snapshot => human.format_subdomains(fixture_subdomains());
    markdown_subdomains_snapshot => markdown.format_subdomains(fixture_subdomains());
    human_subdomains_truncated_snapshot => human.format_subdomains(fixture_subdomains_truncated());
    markdown_subdomains_truncated_snapshot => markdown.format_subdomains(fixture_subdomains_truncated());
    human_watch_snapshot => human.format_watch(fixture_watch());
    markdown_watch_snapshot => markdown.format_watch(fixture_watch());
    human_dnssec_snapshot => human.format_dnssec(fixture_dnssec());
    markdown_dnssec_snapshot => markdown.format_dnssec(fixture_dnssec());
    human_dns_comparison_snapshot => human.format_dns_comparison(fixture_dns_comparison());
    markdown_dns_comparison_snapshot => markdown.format_dns_comparison(fixture_dns_comparison());
    human_follow_iteration_snapshot => human.format_follow_iteration(fixture_follow_iteration());
    markdown_follow_iteration_snapshot =>
        markdown.format_follow_iteration(fixture_follow_iteration());
    human_follow_any_iteration_snapshot =>
        human.format_follow_iteration(fixture_follow_any_iteration());
    markdown_follow_any_iteration_snapshot =>
        markdown.format_follow_iteration(fixture_follow_any_iteration());
    human_follow_snapshot => human.format_follow(fixture_follow());
    markdown_follow_snapshot => markdown.format_follow(fixture_follow());
    human_propagation_snapshot => human.format_propagation(fixture_propagation());
    markdown_propagation_snapshot => markdown.format_propagation(fixture_propagation());
}

// --- dig-style query results and traces ---------------------------------

fn cname_record(name: &str, ttl: u32, target: &str) -> DnsRecord {
    DnsRecord {
        name: name.into(),
        record_type: RecordType::CNAME,
        ttl,
        data: RecordData::CNAME {
            target: target.into(),
        },
    }
}

/// The SOA a negative answer carries in AUTHORITY, owned by the zone apex.
fn soa_record(zone: &str) -> DnsRecord {
    DnsRecord {
        name: zone.into(),
        record_type: RecordType::SOA,
        ttl: 900,
        data: RecordData::SOA {
            mname: format!("ns1.{zone}."),
            rname: format!("hostmaster.{zone}."),
            serial: 2026092801,
            refresh: 7200,
            retry: 3600,
            expire: 1209600,
            minimum: 900,
        },
    }
}

/// A query result for `name`/`record_type` with no answers and a recursive
/// server's header flags; each fixture fills in what its case needs.
fn dig_result(name: &str, record_type: RecordType, status: DnsStatus) -> DnsQueryResult {
    DnsQueryResult {
        name: name.into(),
        record_type,
        server: None,
        answered_locally: false,
        status,
        flags: dig_flags(),
        answers: Vec::new(),
        failed_types: Vec::new(),
        authority: Vec::new(),
        wildcard: None,
        query_time_ms: 12,
    }
}

fn dig_flags() -> Vec<String> {
    vec!["qr".into(), "rd".into(), "ra".into()]
}

/// A two-hop CNAME chain ending in two A records, each under its real owner
/// (TTLs of different widths exercise the column alignment), from a custom
/// server; the wildcard probe ran and found no wildcard, so no note.
fn fixture_dig_cname_chain() -> DnsQueryResult {
    DnsQueryResult {
        server: Some("1.1.1.1".into()),
        answers: vec![
            cname_record("www.seer.test", 3600, "shop.seer.test."),
            cname_record("shop.seer.test", 300, "edge.cdn.test."),
            a_record("edge.cdn.test", "192.0.2.7"),
            a_record("edge.cdn.test", "192.0.2.8"),
        ],
        wildcard: Some(WildcardProbe {
            probe_name: "seer-probe-3f9a1c2e7b.seer.test".into(),
            present: false,
            matches_answer: false,
        }),
        ..dig_result("www.seer.test", RecordType::A, DnsStatus::NoError)
    }
}

/// The name does not exist; the zone's SOA came back in AUTHORITY.
fn fixture_dig_nxdomain() -> DnsQueryResult {
    DnsQueryResult {
        failed_types: Vec::new(),
        authority: vec![soa_record("seer.test")],
        query_time_ms: 31,
        ..dig_result("gone.seer.test", RecordType::A, DnsStatus::NxDomain)
    }
}

/// The name exists but has no AAAA records (NOERROR, empty answer).
fn fixture_dig_nodata() -> DnsQueryResult {
    DnsQueryResult {
        failed_types: Vec::new(),
        authority: vec![soa_record("seer.test")],
        ..dig_result("www.seer.test", RecordType::AAAA, DnsStatus::NoError)
    }
}

/// A dangling CNAME: the recursive server followed `www → shop → gone` and
/// answered NXDOMAIN beside the chain, with the target zone's SOA (RFC 6604
/// §2), so the missing name is the last target, not the queried one.
fn fixture_dig_dangling_cname() -> DnsQueryResult {
    DnsQueryResult {
        answers: vec![
            cname_record("www.seer.test", 3600, "shop.seer.test."),
            cname_record("shop.seer.test", 300, "gone.cdn.test."),
        ],
        failed_types: Vec::new(),
        authority: vec![soa_record("cdn.test")],
        query_time_ms: 27,
        ..dig_result("www.seer.test", RecordType::A, DnsStatus::NxDomain)
    }
}

/// NODATA behind a CNAME: the target exists but has no AAAA records.
fn fixture_dig_nodata_behind_cname() -> DnsQueryResult {
    DnsQueryResult {
        answers: vec![cname_record("www.seer.test", 300, "edge.cdn.test.")],
        failed_types: Vec::new(),
        authority: vec![soa_record("cdn.test")],
        ..dig_result("www.seer.test", RecordType::AAAA, DnsStatus::NoError)
    }
}

/// An answer equal to the one a random sibling gets: likely synthesized
/// from `*.seer.test`.
fn fixture_dig_wildcard_matched() -> DnsQueryResult {
    DnsQueryResult {
        answers: vec![a_record("promo.seer.test", "192.0.2.80")],
        wildcard: Some(WildcardProbe {
            probe_name: "seer-probe-3f9a1c2e7b.seer.test".into(),
            present: true,
            matches_answer: true,
        }),
        query_time_ms: 9,
        ..dig_result("promo.seer.test", RecordType::A, DnsStatus::NoError)
    }
}

/// The server failed to answer at all.
fn fixture_dig_servfail() -> DnsQueryResult {
    DnsQueryResult {
        server: Some("tls://dns.quad9.net".into()),
        query_time_ms: 48,
        ..dig_result("broken.seer.test", RecordType::A, DnsStatus::ServFail)
    }
}

/// A referral from a server that serves only the parent zone: no answer,
/// the AA and RA flags clear, the child zone's NS records in AUTHORITY and
/// no SOA — which does not say whether the name exists.
fn fixture_dig_referral() -> DnsQueryResult {
    let ns = |host: &str| DnsRecord {
        name: "child.seer.test".into(),
        record_type: RecordType::NS,
        ttl: 172800,
        data: RecordData::NS {
            nameserver: host.into(),
        },
    };
    DnsQueryResult {
        server: Some("ns1.seer.test".into()),
        flags: vec!["qr".into(), "rd".into()],
        failed_types: Vec::new(),
        authority: vec![ns("ns1.child.seer.test."), ns("ns2.child.seer.test.")],
        query_time_ms: 14,
        ..dig_result("www.child.seer.test", RecordType::A, DnsStatus::NoError)
    }
}

/// A special-use name the resolver answered itself: no server, no flags.
fn fixture_dig_local() -> DnsQueryResult {
    DnsQueryResult {
        answered_locally: true,
        flags: Vec::new(),
        answers: vec![DnsRecord {
            name: "1.0.0.127.in-addr.arpa".into(),
            record_type: RecordType::PTR,
            ttl: 86400,
            data: RecordData::PTR {
                target: "localhost.".into(),
            },
        }],
        query_time_ms: 0,
        ..dig_result(
            "1.0.0.127.in-addr.arpa",
            RecordType::PTR,
            DnsStatus::NoError,
        )
    }
}

/// A ServiceMode HTTPS record with every common SvcParam; a wildcard answers
/// the sibling too, but with different data.
fn fixture_dig_https() -> DnsQueryResult {
    let param = |key: &str, value: &str| SvcParam {
        key: key.into(),
        value: value.into(),
    };
    DnsQueryResult {
        answers: vec![DnsRecord {
            name: "www.seer.test".into(),
            record_type: RecordType::HTTPS,
            ttl: 300,
            data: RecordData::HTTPS {
                priority: 1,
                target: ".".into(),
                params: vec![
                    param("alpn", "h3,h2"),
                    param("port", "8443"),
                    param("ipv4hint", "192.0.2.1,192.0.2.2"),
                    param("ech", "AAH+"),
                    param("ipv6hint", "2001:db8::1"),
                ],
            },
        }],
        wildcard: Some(WildcardProbe {
            probe_name: "seer-probe-3f9a1c2e7b.seer.test".into(),
            present: true,
            matches_answer: false,
        }),
        ..dig_result("www.seer.test", RecordType::HTTPS, DnsStatus::NoError)
    }
}

/// A trace hop that referred onward to `zone` (not authoritative, no
/// answer).
fn referral_hop(zone: &str, server: &str, address: &str, to: &str, ns: &[&str]) -> TraceHop {
    TraceHop {
        zone: zone.into(),
        server: server.into(),
        address: address.into(),
        query_time_ms: 21,
        status: DnsStatus::NoError,
        authoritative: false,
        referral_zone: Some(to.into()),
        referral: ns.iter().map(|&n| n.into()).collect(),
        answers: Vec::new(),
        failed_servers: Vec::new(),
    }
}

/// Root → com. → example.com., the last answering authoritatively; one
/// `com.` server timed out before another answered.
fn fixture_dns_trace() -> DnsTrace {
    let answer = vec![a_record("www.example.com", "93.184.216.34")];
    let mut com = referral_hop(
        "com.",
        "a.gtld-servers.net.",
        "192.5.6.30",
        "example.com.",
        &["a.iana-servers.net.", "b.iana-servers.net."],
    );
    com.query_time_ms = 30;
    com.failed_servers = vec!["b.gtld-servers.net. (192.33.14.30): timed out".into()];
    DnsTrace {
        name: "www.example.com".into(),
        record_type: RecordType::A,
        hops: vec![
            referral_hop(
                ".",
                "a.root-servers.net.",
                "198.41.0.4",
                "com.",
                &["a.gtld-servers.net.", "b.gtld-servers.net."],
            ),
            com,
            TraceHop {
                zone: "example.com.".into(),
                server: "a.iana-servers.net.".into(),
                address: "199.43.135.53".into(),
                query_time_ms: 88,
                status: DnsStatus::NoError,
                authoritative: true,
                referral_zone: None,
                referral: Vec::new(),
                answers: answer.clone(),
                failed_servers: Vec::new(),
            },
        ],
        status: DnsStatus::NoError,
        answers: answer,
        error: None,
    }
}

/// Every server of the last zone failed: one timed out, the other answered
/// SERVFAIL (the final hop), so the walk stopped with an error.
fn fixture_dns_trace_error() -> DnsTrace {
    DnsTrace {
        name: "www.broken.test".into(),
        record_type: RecordType::A,
        hops: vec![
            referral_hop(
                ".",
                "a.root-servers.net.",
                "198.41.0.4",
                "test.",
                &["ns1.nic.test."],
            ),
            referral_hop(
                "test.",
                "ns1.nic.test.",
                "192.0.2.10",
                "broken.test.",
                &["ns1.broken.test.", "ns2.broken.test."],
            ),
            TraceHop {
                zone: "broken.test.".into(),
                server: "ns2.broken.test.".into(),
                address: "192.0.2.54".into(),
                query_time_ms: 7,
                status: DnsStatus::ServFail,
                authoritative: false,
                referral_zone: None,
                referral: Vec::new(),
                answers: Vec::new(),
                failed_servers: vec!["ns1.broken.test. (192.0.2.53): timed out".into()],
            },
        ],
        status: DnsStatus::ServFail,
        answers: Vec::new(),
        error: Some(
            "no nameserver for broken.test. gave a usable response: ns1.broken.test. \
             (192.0.2.53): timed out; ns2.broken.test. (192.0.2.54): SERVFAIL"
                .into(),
        ),
    }
}

/// A dangling in-zone CNAME: the authoritative server followed
/// `www → gone` itself and answered NXDOMAIN beside the CNAME (RFC 6604
/// §2), so the missing name is the target, not the queried one.
fn fixture_dns_trace_dangling_cname() -> DnsTrace {
    let answer = vec![cname_record("www.seer.test", 300, "gone.seer.test.")];
    DnsTrace {
        name: "www.seer.test".into(),
        record_type: RecordType::A,
        hops: vec![
            referral_hop(
                ".",
                "a.root-servers.net.",
                "198.41.0.4",
                "seer.test.",
                &["ns1.seer.test."],
            ),
            TraceHop {
                zone: "seer.test.".into(),
                server: "ns1.seer.test.".into(),
                address: "192.0.2.53".into(),
                query_time_ms: 9,
                status: DnsStatus::NxDomain,
                authoritative: true,
                referral_zone: None,
                referral: Vec::new(),
                answers: answer.clone(),
                failed_servers: Vec::new(),
            },
        ],
        status: DnsStatus::NxDomain,
        answers: answer,
        error: None,
    }
}

snapshot_tests! {
    human_dig_cname_chain_snapshot => human.format_dig(fixture_dig_cname_chain());
    markdown_dig_cname_chain_snapshot => markdown.format_dig(fixture_dig_cname_chain());
    human_dig_nxdomain_snapshot => human.format_dig(fixture_dig_nxdomain());
    markdown_dig_nxdomain_snapshot => markdown.format_dig(fixture_dig_nxdomain());
    human_dig_nodata_snapshot => human.format_dig(fixture_dig_nodata());
    markdown_dig_nodata_snapshot => markdown.format_dig(fixture_dig_nodata());
    human_dig_dangling_cname_snapshot => human.format_dig(fixture_dig_dangling_cname());
    markdown_dig_dangling_cname_snapshot => markdown.format_dig(fixture_dig_dangling_cname());
    human_dig_nodata_behind_cname_snapshot =>
        human.format_dig(fixture_dig_nodata_behind_cname());
    markdown_dig_nodata_behind_cname_snapshot =>
        markdown.format_dig(fixture_dig_nodata_behind_cname());
    human_dig_wildcard_matched_snapshot => human.format_dig(fixture_dig_wildcard_matched());
    markdown_dig_wildcard_matched_snapshot =>
        markdown.format_dig(fixture_dig_wildcard_matched());
    human_dig_servfail_snapshot => human.format_dig(fixture_dig_servfail());
    markdown_dig_servfail_snapshot => markdown.format_dig(fixture_dig_servfail());
    human_dig_https_snapshot => human.format_dig(fixture_dig_https());
    markdown_dig_https_snapshot => markdown.format_dig(fixture_dig_https());
    human_dig_referral_snapshot => human.format_dig(fixture_dig_referral());
    markdown_dig_referral_snapshot => markdown.format_dig(fixture_dig_referral());
    human_dig_local_snapshot => human.format_dig(fixture_dig_local());
    markdown_dig_local_snapshot => markdown.format_dig(fixture_dig_local());
    human_dns_trace_snapshot => human.format_dns_trace(fixture_dns_trace());
    markdown_dns_trace_snapshot => markdown.format_dns_trace(fixture_dns_trace());
    human_dns_trace_error_snapshot => human.format_dns_trace(fixture_dns_trace_error());
    markdown_dns_trace_error_snapshot => markdown.format_dns_trace(fixture_dns_trace_error());
    human_dns_trace_dangling_cname_snapshot =>
        human.format_dns_trace(fixture_dns_trace_dangling_cname());
    markdown_dns_trace_dangling_cname_snapshot =>
        markdown.format_dns_trace(fixture_dns_trace_dangling_cname());
}

// --- Status, security, and comparison reports ---------------------------

/// Every status section populated: certificate, CAA, registration, DNS.
fn fixture_status_full() -> StatusResponse {
    StatusResponse {
        certificate: Some(CertificateInfo {
            issuer: "CN=Mock CA".into(),
            subject: "CN=example.com".into(),
            valid_from: "2025-01-01T00:00:00Z".parse().unwrap(),
            valid_until: "2099-01-01T00:00:00Z".parse().unwrap(),
            days_until_expiry: 26_000,
            is_valid: true,
            hostname_verified: true,
        }),
        dns_resolution: Some(DnsResolution {
            a_records: vec!["192.0.2.1".into()],
            aaaa_records: vec!["2001:db8::1".into()],
            cname_target: Some("edge.example.net".into()),
            nameservers: vec!["ns1.example.com".into()],
            resolves: true,
        }),
        caa: Some(fixture_caa_policy()),
        ..fixture_status()
    }
}

fn fixture_headers() -> HeaderReport {
    HeaderReport {
        domain: "example.com".into(),
        url: "https://www.example.com/".into(),
        status: 200,
        redirects: 1,
        grade: "C".into(),
        score: 55,
        headers: vec![
            HeaderFinding {
                header: "strict-transport-security".into(),
                present: true,
                value: Some("max-age=31536000".into()),
                verdict: HeaderVerdict::Moderate,
                note: None,
            },
            HeaderFinding {
                header: "content-security-policy".into(),
                present: false,
                value: None,
                verdict: HeaderVerdict::Absent,
                note: Some("add a CSP".into()),
            },
        ],
        cookies: vec![CookieFinding {
            name: "session".into(),
            secure: true,
            http_only: false,
            same_site: None,
            verdict: HeaderVerdict::Weak,
            issues: vec!["missing HttpOnly".into(), "missing SameSite".into()],
        }],
        disclosures: vec![Disclosure {
            header: "server".into(),
            value: "nginx/1.25.3".into(),
            versioned: true,
        }],
        notes: vec!["Content-Security-Policy is missing".into()],
        hsts_preload: None,
    }
}

fn fixture_takeover() -> TakeoverReport {
    TakeoverReport {
        domain: "example.com".into(),
        hosts_checked: 12,
        hosts_skipped: 3,
        vulnerable: 1,
        potential: 1,
        inconclusive: 0,
        findings: vec![
            TakeoverFinding {
                host: "docs.example.com".into(),
                verdict: TakeoverVerdict::Vulnerable,
                provider: Some("GitHub Pages".into()),
                cname: Some("example.github.io".into()),
                addresses: Vec::new(),
                evidence: Some("There isn't a GitHub Pages site here.".into()),
                http_status: Some(404),
                probe_note: None,
            },
            TakeoverFinding {
                host: "shop.example.com".into(),
                verdict: TakeoverVerdict::Potential,
                provider: Some("Shopify".into()),
                cname: Some("shops.myshopify.com".into()),
                addresses: Vec::new(),
                evidence: None,
                http_status: None,
                probe_note: Some("HTTP probe failed: connection refused".into()),
            },
        ],
        notes: vec!["3 hosts exceeded the scan cap".into()],
    }
}

fn fixture_drift() -> DriftReport {
    DriftReport {
        domain: "example.com".into(),
        changes: vec![
            FieldChange {
                field: "registrar".into(),
                old: Some("Old Registrar".into()),
                new: Some("New Registrar".into()),
            },
            FieldChange {
                field: "nameservers".into(),
                old: None,
                new: Some("ns1.example.com".into()),
            },
        ],
        inconclusive: None,
    }
}

fn fixture_domain_diff() -> DomainDiff {
    DomainDiff {
        domain_a: "example.com".into(),
        domain_b: "example.net".into(),
        registration: RegistrationDiff {
            registrar: (
                Some("Mock Registrar Inc.".into()),
                Some("Other Registrar".into()),
            ),
            organization: (None, Some("Example Org".into())),
            created: (Some("2010-03-15".into()), Some("2010-03-15".into())),
            expires: (Some("2099-03-15".into()), None),
        },
        dns: DnsDiff {
            a_records: (vec!["192.0.2.1".into()], vec!["192.0.2.2".into()]),
            nameservers: (
                vec!["ns1.example.com".into(), "ns2.example.com".into()],
                vec!["ns2.example.com".into(), "ns1.example.com".into()],
            ),
            resolves: (Some(true), Some(true)),
        },
        ssl: SslDiff {
            issuer: (Some("Mock CA".into()), Some("Mock CA".into())),
            valid_until: (Some("2099-01-01".into()), Some("2098-01-01".into())),
            days_remaining: (Some(26_000), None),
            is_valid: (Some(true), None),
        },
        errors: Vec::new(),
    }
}

/// A capped, incomplete audit with findings at every severity, one finding on
/// another host, remote text in evidence, and a failed gate.
fn fixture_audit() -> AuditReport {
    let f = |id,
             category,
             severity,
             host: &str,
             title: &str,
             evidence: Option<&str>,
             fix: Option<&str>| Finding {
        id,
        category,
        severity,
        host: host.into(),
        title: title.into(),
        evidence: evidence.map(Into::into),
        remediation: fix.map(Into::into),
        subjects: Vec::new(),
    };
    let grade = |category, score: Option<u32>, state, (checks_ran, checks_total)| CategoryGrade {
        category,
        state,
        score,
        letter: score.map(Letter::from_score),
        checks_ran,
        checks_total,
    };
    AuditReport {
        domain: "example.com".into(),
        host: "example.com".into(),
        overall: Some(OverallGrade {
            score: 72,
            letter: Letter::F,
            capped_by: Some(Severity::Critical),
            capped_incomplete: false,
        }),
        categories: vec![
            grade(Category::Email, Some(65), CategoryState::Graded, (6, 9)),
            grade(Category::Web, Some(77), CategoryState::Graded, (3, 3)),
            grade(Category::Tls, Some(97), CategoryState::Graded, (4, 4)),
            grade(Category::Dns, None, CategoryState::Incomplete, (0, 4)),
            grade(Category::Takeover, Some(40), CategoryState::Graded, (1, 1)),
            grade(
                Category::Registration,
                Some(100),
                CategoryState::Graded,
                (1, 1),
            ),
        ],
        top_fixes: vec![
            ScoreGain {
                id: "takeover.cname.vulnerable",
                category: Category::Takeover,
                severity: Severity::Critical,
                host: "www.example.com".into(),
                title: "Subdomain can be taken over".into(),
                points: 11,
                letter: Letter::C,
            },
            ScoreGain {
                id: "email.dmarc.missing",
                category: Category::Email,
                severity: Severity::High,
                host: "example.com".into(),
                title: "No DMARC record".into(),
                points: 5,
                letter: Letter::F,
            },
        ],
        findings: vec![
            f(
                "takeover.cname.vulnerable",
                Category::Takeover,
                Severity::Critical,
                "www.example.com",
                "Subdomain can be taken over",
                Some("GitHub Pages · x.github.io"),
                Some("Remove the CNAME."),
            ),
            f(
                "email.dmarc.missing",
                Category::Email,
                Severity::High,
                "example.com",
                "No DMARC record",
                None,
                Some("Publish _dmarc."),
            ),
            f(
                "web.hsts.missing",
                Category::Web,
                Severity::Medium,
                "example.com",
                "No HSTS header",
                None,
                Some("Send HSTS."),
            ),
            f(
                "web.disclosure.banner",
                Category::Web,
                Severity::Low,
                "example.com",
                "Server discloses software versions",
                Some("server: evil\u{1b}[31m|row\nsplit"),
                None,
            ),
            f(
                "tls.caa.missing",
                Category::Tls,
                Severity::Low,
                "example.com",
                "No CAA policy",
                None,
                None,
            ),
            f(
                "email.dkim.none-found",
                Category::Email,
                Severity::Info,
                "example.com",
                "No DKIM key found at common selectors",
                Some("probed 19 common selectors"),
                None,
            ),
        ],
        runs: vec![
            CheckRun {
                check: "dns.dnssec",
                category: Category::Dns,
                status: CheckStatus::Incomplete {
                    reason: "DNS resolution failed".into(),
                },
            },
            CheckRun {
                check: "web.upgrade",
                category: Category::Web,
                status: CheckStatus::NotApplicable {
                    reason: "nothing listens on port 80".into(),
                },
            },
            CheckRun {
                check: "web.exposure",
                category: Category::Web,
                status: CheckStatus::NotApplicable {
                    reason: seer_core::audit::OPT_IN.into(),
                },
            },
            CheckRun {
                check: "dns.guess",
                category: Category::Dns,
                status: CheckStatus::NotApplicable {
                    reason: seer_core::audit::OPT_IN.into(),
                },
            },
            CheckRun {
                check: "registration",
                category: Category::Registration,
                status: CheckStatus::Ran,
            },
        ],
        complete: false,
        fail_under: Some(Letter::B),
        passed: false,
        baseline: None,
    }
}

/// The audit run with `--baseline` alone: one new finding, one resolved,
/// and a failed gate.
fn fixture_audit_baseline() -> AuditReport {
    let key = |id: &str| FindingKey {
        id: id.into(),
        host: "example.com".into(),
        ..FindingKey::default()
    };
    AuditReport {
        fail_under: None,
        passed: false,
        baseline: Some(BaselineDiff {
            recorded_at: "2026-05-01T09:00:00Z".parse().unwrap(),
            new: vec![key("tls.caa.missing")],
            resolved: vec![key("web.headers.csp-missing")],
            unchanged: 5,
            any_subject: 2,
            older_rules: 1,
        }),
        ..fixture_audit()
    }
}

/// With `--baseline` the gate's verdict was absent from markdown and carried
/// by color alone in the human report. The counts do not determine it (a new
/// Info finding passes), so it must be stated in words.
#[test]
fn audit_baseline_gate_states_its_verdict_in_words() {
    let plain = seer_core::output::HumanFormatter::new().without_colors();
    let failed = fixture_audit_baseline();
    let passed = AuditReport {
        passed: true,
        ..fixture_audit_baseline()
    };
    let gate = |out: &str| {
        out.lines()
            .find(|l| l.contains("Gate"))
            .unwrap_or_else(|| panic!("no Gate row:\n{out}"))
            .to_string()
    };
    for (report, word) in [(&failed, "failed"), (&passed, "passed")] {
        for out in [plain.format_audit(report), markdown().format_audit(report)] {
            let row = gate(&out);
            assert!(row.contains("no new finding above info"), "{row}");
            assert!(row.ends_with(word), "{row}");
        }
    }

    // Both gates set: one row, one verdict.
    let both = AuditReport {
        fail_under: Some(Letter::B),
        ..fixture_audit_baseline()
    };
    let out = markdown().format_audit(&both);
    assert_eq!(
        gate(&out),
        "- **Gate**: fail under B, no new finding above info — failed"
    );
    // No gate at all: no row.
    let none = AuditReport {
        fail_under: None,
        ..fixture_audit()
    };
    assert!(!markdown().format_audit(&none).contains("Gate"));
}

/// An incomplete audit held at A says why, beside any severity cap.
#[test]
fn audit_states_every_cap_on_its_letter() {
    let plain = seer_core::output::HumanFormatter::new().without_colors();
    let held = AuditReport {
        overall: Some(OverallGrade {
            score: 97,
            letter: Letter::A,
            capped_by: Some(Severity::Medium),
            capped_incomplete: true,
        }),
        ..fixture_audit()
    };
    for out in [plain.format_audit(&held), markdown().format_audit(&held)] {
        assert!(
            out.contains("capped by a medium finding; held at A: some checks did not finish"),
            "{out}"
        );
    }
}

snapshot_tests! {
    human_audit_baseline_snapshot => human.format_audit(fixture_audit_baseline());
    markdown_audit_baseline_snapshot => markdown.format_audit(fixture_audit_baseline());
    human_status_full_snapshot => human.format_status(fixture_status_full());
    markdown_status_full_snapshot => markdown.format_status(fixture_status_full());
    human_headers_snapshot => human.format_headers(fixture_headers());
    markdown_headers_snapshot => markdown.format_headers(fixture_headers());
    human_takeover_snapshot => human.format_takeover(fixture_takeover());
    markdown_takeover_snapshot => markdown.format_takeover(fixture_takeover());
    human_drift_snapshot => human.format_drift(fixture_drift());
    markdown_drift_snapshot => markdown.format_drift(fixture_drift());
    human_domain_diff_snapshot => human.format_diff(fixture_domain_diff());
    markdown_domain_diff_snapshot => markdown.format_diff(fixture_domain_diff());
    human_audit_snapshot => human.format_audit(fixture_audit());
    markdown_audit_snapshot => markdown.format_audit(fixture_audit());
}

/// One listed mail address, one clean web address, the domain itself, a
/// blocklist that refused the query, and a note.
fn fixture_blocklists() -> BlocklistReport {
    BlocklistReport {
        domain: "example.com".into(),
        targets: vec![
            BlocklistTarget {
                value: "93.184.216.34".into(),
                role: TargetRole::Web,
                host: None,
            },
            BlocklistTarget {
                value: "93.184.216.50".into(),
                role: TargetRole::Mx,
                host: Some("mail.example.com".into()),
            },
            BlocklistTarget {
                value: "example.com".into(),
                role: TargetRole::Domain,
                host: None,
            },
        ],
        listings: vec![BlocklistListing {
            target: "93.184.216.50".into(),
            list: "SpamCop".into(),
            zone: "bl.spamcop.net".into(),
            codes: vec!["127.0.0.2".into()],
        }],
        lists_checked: 9,
        unavailable: vec![UnavailableBlocklist {
            list: "URIBL".into(),
            zone: "multi.uribl.com".into(),
            reason: "query refused (public resolver or rate limit)".into(),
        }],
        listed: true,
        unchecked: vec![],
        notes: vec!["2 more addresses were not checked".into()],
    }
}

/// Web, mail and nameserver addresses across the RPKI states, one of them
/// with no origin found.
fn fixture_routing() -> RoutingReport {
    let origin = |asn, prefix: &str, name: &str| {
        Some(RouteOrigin {
            asn,
            prefix: prefix.into(),
            name: Some(name.into()),
            country: Some("US".into()),
        })
    };
    RoutingReport {
        domain: "example.com".into(),
        addresses: vec![
            RoutedAddress {
                address: "93.184.216.34".parse().unwrap(),
                roles: vec![AddressRole::Web],
                hosts: vec!["example.com".into()],
                origin: origin(15133, "93.184.216.0/24", "EDGECAST, US"),
                rpki: RpkiStatus::Valid,
            },
            RoutedAddress {
                address: "93.184.220.9".parse().unwrap(),
                roles: vec![AddressRole::Mx, AddressRole::Ns],
                hosts: vec!["mail.example.com".into(), "ns1.example.com".into()],
                origin: origin(64500, "93.184.220.0/22", "EXAMPLE-NET"),
                rpki: RpkiStatus::Invalid,
            },
            RoutedAddress {
                address: "2606:2800:220:1::1".parse().unwrap(),
                roles: vec![AddressRole::Ns],
                hosts: vec!["ns2.example.com".into()],
                origin: origin(15133, "2606:2800:220::/48", "EDGECAST, US"),
                rpki: RpkiStatus::NotFound,
            },
            RoutedAddress {
                address: "9.9.9.9".parse().unwrap(),
                roles: vec![AddressRole::Ns],
                hosts: vec!["ns3.example.com".into()],
                origin: None,
                rpki: RpkiStatus::Unknown,
            },
        ],
        notes: vec!["RPKI validity could not be checked for 1 address".into()],
    }
}

snapshot_tests! {
    human_blocklists_snapshot => human.format_blocklists(fixture_blocklists());
    markdown_blocklists_snapshot => markdown.format_blocklists(fixture_blocklists());
    human_routing_snapshot => human.format_routing(fixture_routing());
    markdown_routing_snapshot => markdown.format_routing(fixture_routing());
}

fn fixture_estate() -> seer_core::EstateReport {
    use seer_core::{AuditSummary, EstateFinding, SummaryFinding};
    let summary =
        |host: &str, grade: Option<(Letter, u32)>, high: usize, complete: bool| AuditSummary {
            domain: host.into(),
            grade: grade.map(|(l, _)| l),
            score: grade.map(|(_, s)| s),
            passed: high == 0,
            complete,
            critical: 0,
            high,
            medium: 1,
            low: 0,
            info: 0,
            findings: vec![SummaryFinding {
                id: "web.csp.missing".into(),
                severity: Severity::Medium,
                title: "No Content-Security-Policy".into(),
                host: host.into(),
            }],
        };
    seer_core::EstateReport {
        domain: "example.com".into(),
        worst: Some(Letter::D),
        apex: summary("example.com", Some((Letter::A, 93)), 0, true),
        hosts: vec![
            summary("old.example.com", Some((Letter::D, 61)), 1, true),
            summary("www.example.com", Some((Letter::B, 84)), 0, false),
            summary("quiet.example.com", None, 0, false),
        ],
        hosts_found: 41,
        hosts_live: 30,
        truncated: true,
        findings: vec![
            EstateFinding {
                id: "tls.cert.expired".into(),
                severity: Severity::High,
                title: "Certificate has expired".into(),
                hosts: vec!["old.example.com".into()],
            },
            EstateFinding {
                id: "web.csp.missing".into(),
                severity: Severity::Medium,
                title: "No Content-Security-Policy".into(),
                hosts: vec!["example.com".into(), "www.example.com".into()],
            },
        ],
        complete: false,
        passed: false,
        notes: vec![
            "30 live hosts; the first 3 were audited (raise the limit to cover more).".into(),
        ],
    }
}

snapshot_tests! {
    human_estate_snapshot => human.format_estate(fixture_estate());
    markdown_estate_snapshot => markdown.format_estate(fixture_estate());
}

// --- Intelligence and operations reports -----------------------------------

fn fixture_abuse() -> seer_core::AbuseReport {
    use seer_core::{AbuseContact, AbuseRole};
    seer_core::AbuseReport {
        domain: "shop.example.com".into(),
        registrable_domain: "example.com".into(),
        contacts: vec![
            AbuseContact {
                roles: vec![AbuseRole::Registrar],
                name: Some("Example Registrar, Inc.".into()),
                email: Some("abuse@registrar.example".into()),
                phone: Some("+1.5550100".into()),
                found_via: None,
                handle: None,
            },
            AbuseContact {
                roles: vec![AbuseRole::Hosting, AbuseRole::Mail],
                name: Some("EXAMPLE-NET".into()),
                email: Some("abuse@net.example".into()),
                phone: None,
                found_via: Some("shop.example.com 192.0.2.10".into()),
                handle: Some("NET-192-0-2-0-1".into()),
            },
            AbuseContact {
                roles: vec![AbuseRole::Dns],
                name: Some("DNS|HOST".into()),
                email: None,
                phone: None,
                found_via: Some("ns1.dns.example 198.51.100.1".into()),
                handle: Some("NET-198-51-100-0-1".into()),
            },
        ],
        notes: vec!["The network holding 2001:db8::1 could not be looked up (timeout).".into()],
    }
}

fn fixture_parked() -> seer_core::ParkedReport {
    seer_core::ParkedReport {
        domain: "idle.example".into(),
        site_use: seer_core::SiteUse::ForSale,
        evidence: vec![
            "The web address redirects to Sedo (sedo.com).".into(),
            "Nameserver ns1.sedoparking.com belongs to Sedo.".into(),
        ],
        nameservers: vec!["ns1.sedoparking.com".into(), "ns2.sedoparking.com".into()],
        final_url: Some("https://sedo.com/search/details/?domain=idle.example".into()),
        status: Some(200),
        title: Some("idle.example is for sale".into()),
    }
}

fn fixture_stack() -> seer_core::StackReport {
    use seer_core::{StackEntry, StackLayer};
    seer_core::StackReport {
        domain: "example.com".into(),
        layers: vec![
            StackEntry {
                layer: StackLayer::Dns,
                providers: vec!["Cloudflare".into(), "NS1".into()],
                hosts: vec!["ada.ns.cloudflare.com".into(), "dns1.p01.nsone.net".into()],
                network: Some("AS13335 CLOUDFLARENET, US".into()),
            },
            StackEntry {
                layer: StackLayer::Mail,
                providers: vec!["Google Workspace".into()],
                hosts: vec!["aspmx.l.google.com".into()],
                network: Some("AS15169 GOOGLE, US".into()),
            },
            StackEntry {
                layer: StackLayer::Web,
                providers: vec![],
                hosts: vec!["example.com".into()],
                network: Some("AS64500 EXAMPLE-NET".into()),
            },
        ],
        notes: vec![],
    }
}

fn fixture_sweep() -> seer_core::SweepReport {
    use seer_core::{SweepEntry, SweepState};
    let entry = |tld: &str, state| SweepEntry {
        domain: format!("example.{tld}"),
        tld: tld.into(),
        state,
        registrar: None,
        organization: None,
        created: None,
        expires: None,
        nameservers: vec![],
        detail: None,
    };
    seer_core::SweepReport {
        label: "example".into(),
        entries: vec![
            SweepEntry {
                registrar: Some("Example Registrar, Inc.".into()),
                organization: Some("Example Corp".into()),
                expires: Some("2031-08-13T04:00:00Z".parse().unwrap()),
                ..entry("com", SweepState::Registered)
            },
            entry("dev", SweepState::Available),
            SweepEntry {
                detail: Some("likely registered".into()),
                ..entry("co.uk", SweepState::Unknown)
            },
        ],
        registered: 1,
        available: 1,
        unknown: 1,
        notes: vec!["example.bad tld is not a valid domain name; skipped.".into()],
    }
}

fn fixture_portfolio() -> seer_core::PortfolioReport {
    use seer_core::PortfolioDomain;
    let domain = |name: &str| PortfolioDomain {
        domain: name.into(),
        registered: true,
        registrar: Some("Example Registrar, Inc.".into()),
        expires: None,
        days_left: None,
        dns_providers: vec!["cloudflare.com".into()],
        locked: Some(true),
        dnssec: Some(false),
        error: None,
    };
    let rows = vec![
        PortfolioDomain {
            locked: Some(false),
            ..domain("no-date.example")
        },
        PortfolioDomain {
            registered: false,
            registrar: None,
            dns_providers: vec![],
            locked: None,
            dnssec: None,
            ..domain("free.example")
        },
        PortfolioDomain {
            error: Some("WHOIS timed out".into()),
            ..domain("slow.example")
        },
    ];
    seer_core::PortfolioReport {
        summary: seer_core::portfolio::summarize(&rows),
        domains: rows,
        notes: vec!["\"not a domain\" is not a valid domain name; skipped.".into()],
    }
}

fn fixture_evidence() -> seer_core::EvidenceBundle {
    seer_core::EvidenceBundle {
        domain: "shop.example.com".into(),
        registrable_domain: "example.com".into(),
        captured_at: "2026-03-01T12:00:00Z".parse().unwrap(),
        seer_version: "1.0.0".into(),
        registration: None,
        dns: vec![],
        certificate: None,
        http: Some(seer_core::HttpCapture {
            url: "https://shop.example.com/".into(),
            final_url: "https://shop.example.com/login".into(),
            status: 200,
            redirects: 1,
            headers: vec![("server".into(), "nginx".into())],
            title: Some("Sign in | Shop".into()),
            body_sha256: "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad".into(),
            body_bytes: 5120,
        }),
        errors: vec!["Certificate: connection timed out".into()],
        sha256: String::new(),
    }
    .seal()
    .unwrap()
}

fn fixture_zone_check() -> seer_core::ZoneCheckReport {
    use seer_core::{RecordType, ZoneDiffKind, ZoneDifference};
    seer_core::ZoneCheckReport {
        origin: "example.com".into(),
        nameserver: Some("ns1.new-provider.example".into()),
        rrsets: 12,
        matching: 9,
        differences: vec![
            ZoneDifference {
                name: "example.com".into(),
                record_type: RecordType::MX,
                kind: ZoneDiffKind::Missing,
                expected: vec!["10 mail.example.com".into()],
                live: vec![],
                detail: None,
            },
            ZoneDifference {
                name: "www.example.com".into(),
                record_type: RecordType::A,
                kind: ZoneDiffKind::Differs,
                expected: vec!["192.0.2.10".into()],
                live: vec!["192.0.2.99".into(), "192.0.2.100".into()],
                detail: None,
            },
            ZoneDifference {
                name: "api.example.com".into(),
                record_type: RecordType::TXT,
                kind: ZoneDiffKind::Failed,
                expected: vec!["\"v=spf1 -all\"".into()],
                live: vec![],
                detail: Some("DNS query timed out".into()),
            },
        ],
        lint: vec!["both.example.com has a CNAME beside other records; a CNAME must stand alone (RFC 1034 §3.6.2).".into()],
        notes: vec!["2 record(s) of types Seer does not model were not compared.".into()],
    }
}

fn fixture_mail_reports() -> seer_core::MailReportSummary {
    use seer_core::mailreport::{summarize, DmarcSource, TlsRptFailure, TlsRptPolicyResult};
    use seer_core::{DmarcAggregate, MailReport, MailReportFile, TlsReport};
    let source = |ip: &str, count, pass| DmarcSource {
        source_ip: ip.into(),
        count,
        disposition: "none".into(),
        dkim_aligned: pass,
        spf_aligned: false,
        header_from: Some("example.com".into()),
        dkim: vec![],
        spf: vec![],
    };
    let mut files = vec![
        MailReportFile {
            file: "google.com!example.com!1700000000!1700086399.xml.gz".into(),
            report: Some(MailReport::Dmarc(DmarcAggregate {
                org: "google.com".into(),
                report_id: "123".into(),
                begin: None,
                end: None,
                domain: "example.com".into(),
                policy: Some("reject".into()),
                messages: 57,
                passing: 40,
                failing: 17,
                sources: vec![
                    source("198.51.100.3", 12, false),
                    source("203.0.113.7", 5, false),
                    source("192.0.2.10", 40, true),
                ],
            })),
            error: None,
        },
        MailReportFile {
            file: "tls.json".into(),
            report: Some(MailReport::TlsRpt(TlsReport {
                org: "Example Mail".into(),
                report_id: "tls-1".into(),
                begin: None,
                end: None,
                successful: 100,
                failed: 5,
                policies: vec![TlsRptPolicyResult {
                    policy_type: "sts".into(),
                    policy_domain: "example.com".into(),
                    successful: 100,
                    failed: 5,
                    failures: vec![TlsRptFailure {
                        result_type: "certificate-expired".into(),
                        count: 5,
                        sending_mta_ip: None,
                        receiving_mx: Some("mx.example.com".into()),
                    }],
                }],
            })),
            error: None,
        },
        MailReportFile {
            file: "notes.txt".into(),
            report: None,
            error: Some("not a DMARC aggregate report (XML) or an SMTP TLS report (JSON)".into()),
        },
    ];
    // The same DMARC report again, as a second `rua=` mailbox delivers it.
    files.push(MailReportFile {
        file: "copy.xml".into(),
        ..files[0].clone()
    });
    summarize(files)
}

fn fixture_doctor() -> seer_core::doctor::DoctorReport {
    use seer_core::doctor::{CheckStatus, DoctorCheck, DoctorReport};
    let check = |name: &str, status, detail: &str, latency_ms| DoctorCheck {
        name: name.into(),
        status,
        detail: detail.into(),
        latency_ms,
    };
    DoctorReport::from_checks(vec![
        check(
            "config",
            CheckStatus::Pass,
            "~/.seer/config.toml loaded",
            None,
        ),
        check("dns", CheckStatus::Pass, "resolved example.com", Some(12)),
        check(
            "whois",
            CheckStatus::Warn,
            "slow answer from whois.verisign-grs.com",
            Some(2400),
        ),
        check(
            "rdap-bootstrap",
            CheckStatus::Fail,
            "timed out | resolver",
            Some(15000),
        ),
    ])
}

fn fixture_service() -> seer_core::ServiceReport {
    seer_core::ServiceReport {
        domain: "example.com".into(),
        bindings: vec![
            seer_core::ServiceBinding {
                priority: 1,
                target: ".".into(),
                alpn: vec!["h3".into(), "h2".into()],
                port: None,
                ech: true,
                ipv4_hints: vec!["192.0.2.1".into()],
                ipv6_hints: vec!["2001:db8::1".into()],
            },
            seer_core::ServiceBinding {
                priority: 2,
                target: "backup.example.net".into(),
                alpn: vec!["h2".into()],
                port: Some(8443),
                ech: false,
                ipv4_hints: vec![],
                ipv6_hints: vec![],
            },
        ],
        alt_svc: Some("h3=\":443\"; ma=86400".into()),
        http3_in_dns: true,
        http3_in_alt_svc: true,
        ech: true,
        notes: vec![],
    }
}

snapshot_tests! {
    human_abuse_snapshot => human.format_abuse(fixture_abuse());
    markdown_abuse_snapshot => markdown.format_abuse(fixture_abuse());
    human_parked_snapshot => human.format_parked(fixture_parked());
    markdown_parked_snapshot => markdown.format_parked(fixture_parked());
    human_stack_snapshot => human.format_stack(fixture_stack());
    markdown_stack_snapshot => markdown.format_stack(fixture_stack());
    human_sweep_snapshot => human.format_sweep(fixture_sweep());
    markdown_sweep_snapshot => markdown.format_sweep(fixture_sweep());
    human_portfolio_snapshot => human.format_portfolio(fixture_portfolio());
    markdown_portfolio_snapshot => markdown.format_portfolio(fixture_portfolio());
    human_evidence_snapshot => human.format_evidence(fixture_evidence());
    markdown_evidence_snapshot => markdown.format_evidence(fixture_evidence());
    human_evidence_edited_snapshot => human.format_evidence(seer_core::EvidenceBundle {
        domain: "edited.example.com".into(),
        ..fixture_evidence()
    });
    human_zone_check_snapshot => human.format_zone_check(fixture_zone_check());
    markdown_zone_check_snapshot => markdown.format_zone_check(fixture_zone_check());
    human_mail_reports_snapshot => human.format_mail_reports(fixture_mail_reports());
    markdown_mail_reports_snapshot => markdown.format_mail_reports(fixture_mail_reports());
    human_service_snapshot => human.format_service(fixture_service());
    markdown_service_snapshot => markdown.format_service(fixture_service());
    human_doctor_snapshot => human.format_doctor(fixture_doctor());
    markdown_doctor_snapshot => markdown.format_doctor(fixture_doctor());
}
