//! Seer's core library: every lookup, probe and check behind the `seer`
//! CLI, the Python bindings and both HTTP servers — WHOIS, RDAP, DNS
//! (dig, trace, propagation, DNSSEC, delegation), TLS, HTTP status and
//! headers, email posture, subdomain takeover and the graded security
//! [`audit`].
//!
//! Each area has a client built with `new()` or `from_config()` (timeouts
//! from [`SeerConfig`]) whose async methods return serializable result
//! types; failures are [`SeerError`]. Every outbound connection passes
//! the SSRF guards in [`net`].
//!
//! The default `cli` feature adds the CLI-only modules (formatters,
//! history, watchlist, logging, …); build with `default-features = false`
//! for the library alone.
//!
//! ```no_run
//! use seer_core::{SmartLookup, DnsResolver, RecordType, StatusClient};
//!
//! #[tokio::main]
//! async fn main() -> seer_core::Result<()> {
//!     // Smart lookup (RDAP and WHOIS raced; RDAP preferred)
//!     let lookup = SmartLookup::new();
//!     let result = lookup.lookup("example.com").await?;
//!     println!("registrar: {:?}", result.registrar());
//!
//!     // DNS resolution
//!     let resolver = DnsResolver::new();
//!     let records = resolver.resolve("example.com", RecordType::MX, None).await?;
//!     for record in records {
//!         println!("{}: {}", record.record_type, record.data);
//!     }
//!
//!     // The whole response, as dig reports it: status, flags, CNAME chain, ...
//!     let answer = resolver.query("www.example.com", RecordType::A, None).await?;
//!     println!("{} with {} answers", answer.status, answer.answers.len());
//!
//!     // Domain status check: HTTPS after redirects, plain HTTP beside it
//!     let client = StatusClient::new();
//!     let status = client.check("example.com").await?;
//!     println!("HTTPS: {:?} at {:?}", status.http_status, status.final_url);
//!     println!("HTTP: {:?}", status.plain_http.map(|p| p.status));
//!
//!     Ok(())
//! }
//! ```

/// Declares lazily compiled `static` regexes, one `NAME = r"pattern";` per
/// entry (doc comments and a visibility may precede each). Patterns are
/// literals, so an invalid one panics on first use — which every parser's
/// tests exercise.
macro_rules! static_regex {
    ($($(#[$meta:meta])* $vis:vis $name:ident = $re:literal;)+) => {
        $(
            $(#[$meta])*
            $vis static $name: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
                regex::Regex::new($re).expect(concat!("invalid regex ", stringify!($name)))
            });
        )+
    };
}

pub mod abuse;
pub mod audit;
pub mod availability;
pub mod block;
pub mod bulk;
pub mod caa;
pub mod cache;
#[cfg(feature = "cli")]
pub mod colors;
pub mod config;
pub mod confusables;
pub mod contract;
mod dates;
pub mod dependencies;
pub mod diff;
pub mod dkim;
pub mod dns;
pub mod dnsbl;
#[cfg(feature = "cli")]
pub mod doctor;
pub mod domain_info;
#[cfg(feature = "cli")]
pub mod drift;
pub mod error;
pub mod evidence;
#[cfg(feature = "cli")]
mod fsutil;
pub mod grade;
pub mod headers;
#[cfg(feature = "cli")]
pub mod history;
mod http;
pub mod https_upgrade;
mod legacy_tls;
#[cfg(feature = "cli")]
pub mod logging;
pub mod lookup;
pub mod mailreport;
pub mod net;
#[cfg(feature = "cli")]
pub mod output;
pub mod parked;
pub mod portfolio;
pub mod posture;
mod psl;
pub mod rdap;
pub mod retry;
pub mod revocation;
pub mod routing;
pub mod security_txt;
pub mod smtp;
pub mod ssl;
pub mod stack;
pub mod status;
pub mod subdomains;
pub mod svcb;
pub mod sweep;
pub mod takeover;
pub mod tld;
mod tls;
pub mod validation;
#[cfg(feature = "cli")]
pub mod watchlist;
#[cfg(feature = "cli")]
pub mod webhook;
pub mod whois;
pub mod zone;

pub use audit::{
    AuditBaseline, AuditOptions, AuditReport, AuditSummary, Auditor, EstateFinding, EstateOptions,
    EstateReport, SummaryFinding,
};
pub use availability::{AvailabilityChecker, AvailabilityResult};
pub use block::{BlockProgram, RegistryBlock};
pub use cache::TtlCache;
pub use config::{BannerMode, LoggingConfig, SeerConfig};
pub use error::{ErrorCategory, Result, SeerError};
pub use retry::{is_retryable, RetryExecutor, RetryPolicy};
pub use validation::normalize_domain;

pub use dependencies::{
    check_dependencies, Dependency, DependencyReport, DependencyRole, DependencyState,
};
pub use dns::{
    AuthenticationTier, DnsComparator, DnsComparison, DnsFollower, DnsNameservers, DnsQueryResult,
    DnsRecord, DnsResolver, DnsStatus, DnsTrace, DnsTracer, DnssecChecker, DnssecReport,
    DnssecWeakness, FailedType, FollowConfig, FollowIteration, FollowResult, Nsec3Params,
    PropagationResult, RecordType, SignatureValidity, TraceHop, WildcardProbe,
    MAX_FOLLOW_INTERVAL_SECS, MAX_FOLLOW_ITERATIONS,
};
pub use dnsbl::{
    check_blocklists, Blocklist, BlocklistKind, BlocklistListing, BlocklistReport, BlocklistTarget,
    TargetRole, UnavailableBlocklist, BLOCKLISTS,
};
pub use lookup::{LookupProgressCallback, LookupResult, SmartLookup};
pub use rdap::{RdapClient, RdapResponse};
pub use status::{
    CertificateInfo, DnsResolution, DomainExpiration, PlainHttp, StatusClient, StatusResponse,
};
pub use tld::{all_tlds, lookup_tld, lookup_tld_with, unknown_tld, TldInfo};
pub use whois::{WhoisClient, WhoisResponse};

pub use abuse::{AbuseContact, AbuseLookup, AbuseReport, AbuseRole};
pub use bulk::{BulkExecutor, BulkOperation, BulkResult};
pub use caa::{CaaPolicy, CaaRecord, IssuerCaaMatch};
pub use confusables::{
    find_confusables, generate_candidates, ConfusableCandidate, ConfusableReport,
    RegisteredLookalike,
};
pub use diff::{DiffCheck, DomainDiff, DomainDiffer};
pub use domain_info::{
    describe_epp_status, DomainInfo, DomainInfoSource, ExpiryStatus, StatusDescription,
};
#[cfg(feature = "cli")]
pub use drift::{DriftReport, FieldChange};
pub use evidence::{EvidenceBundle, EvidenceCollector, HttpCapture};
#[cfg(feature = "cli")]
pub use fsutil::{defer_store_notices, take_store_notices};
pub use headers::{
    audit_headers, CookieFinding, Disclosure, HeaderFinding, HeaderReport, HeaderVerdict,
    DEFAULT_HEADER_TIMEOUT,
};
#[cfg(feature = "cli")]
pub use history::{HistoryEntry, LookupHistory};
pub use legacy_tls::{LegacyTls, WeakCipher};
pub use mailreport::{
    parse_mail_report, DmarcAggregate, MailReport, MailReportFile, MailReportSummary, TlsReport,
};
#[cfg(feature = "cli")]
pub use output::{OutputFormat, OutputFormatter};
pub use parked::{ParkedReport, ParkingChecker, SiteUse};
pub use portfolio::{
    portfolio, portfolio_domains, PortfolioDomain, PortfolioReport, PortfolioSummary,
};
pub use posture::{
    lookup_email_posture, BimiPolicy, DanePolicy, DmarcPolicy, EmailPosture,
    ExternalReportDestination, MailExchangers, MtaStsPolicy, MxIssue, MxIssueKind, PostureVerdict,
    SpfInclude, SpfPermerror, SpfPolicy, TlsRptPolicy,
};
pub use routing::{
    AddressRole, RouteOrigin, RoutedAddress, RoutingChecker, RoutingReport, RpkiStatus,
};
pub use smtp::{MtaStsFile, PolicyFault, SmtpHost, SmtpProber, SmtpReport, SmtpState, SmtpTls};
pub use ssl::{
    CertDetail, CertWarning, CertWarningKind, CertWarningSeverity, SslChecker, SslReport,
};
pub use stack::{StackChecker, StackEntry, StackLayer, StackReport};
pub use subdomains::{
    classify_subdomains, ClassifiedSubdomain, Issuance, IssuanceReport, SubdomainClassification,
    SubdomainEnumerator, SubdomainResult, SubdomainStatus,
};
#[cfg(feature = "cli")]
pub use subdomains::{SubdomainBaseline, SubdomainBaselineDiff, SubdomainBaselines};
pub use svcb::{ServiceBinding, ServiceChecker, ServiceReport};
pub use sweep::{sweep, SweepEntry, SweepReport, SweepState, DEFAULT_TLDS};
pub use takeover::{
    scan_takeover, TakeoverFinding, TakeoverReport, TakeoverVerdict, DEFAULT_TAKEOVER_TIMEOUT,
};
#[cfg(feature = "cli")]
pub use watchlist::{
    audit_watchlist, check_watchlist_with, check_watchlist_with_config,
    recheck_watchlist_with_config, watch_certificates, AuditBaselines, CertBaselines, GradePoint,
    SeenCertificates, WatchAudit, WatchCertificates, WatchFinding, WatchReport, WatchResult,
    Watchlist,
};
pub use zone::{parse_zone, ZoneCheckReport, ZoneChecker, ZoneDiffKind, ZoneDifference};
