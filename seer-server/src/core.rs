//! The seam between the handlers and seer-core.
//!
//! Every lookup a handler starts goes through [`Core`], one method per
//! core call, so a test can stand a recorder in its place and assert what
//! a route asked core for — the name as the caller spelled it, the record
//! type, the nameserver, the fan-out width — without touching the network.
//! Before this the arguments were covered by live tests only, and a
//! handler passing the wrong one would have passed CI.
//!
//! [`Clients`] is the one production implementation; it forwards each
//! method to the client it owns and adds nothing. Keep it that way: a
//! handler does the edge checks and builds the cache key, core does the
//! work, and this file only joins the two. The two-step fan-outs
//! (enumerate, then classify or scan) live here as one method each, so
//! the pair of calls cannot be split by a handler.
//!
//! The methods return boxed futures so the trait can be used as
//! `Arc<dyn Core>`: [`AppState`](crate::state::AppState) then needs no
//! type parameter, and the fake is chosen at run time.

use std::future::Future;
use std::pin::Pin;
use std::time::{Duration, Instant};

use seer_core::dns::DelegationReport;
use seer_core::{
    AbuseReport, AuditOptions, AuditReport, AvailabilityResult, BlocklistReport, CaaPolicy,
    ConfusableReport, DnsComparison, DnsQueryResult, DnsTrace, DnssecReport, DomainDiff,
    EmailPosture, HeaderReport, LookupResult, ParkedReport, PropagationResult, RdapResponse,
    RecordType, RoutingReport, ServiceReport, SslReport, StackReport, StatusResponse,
    SubdomainClassification, SubdomainResult, TakeoverReport, TldInfo, WhoisResponse,
};

use crate::state::Clients;

/// One core call in flight.
pub type Work<'a, T> = Pin<Box<dyn Future<Output = seer_core::Result<T>> + Send + 'a>>;

/// Every seer-core call the routes make. Names are passed as the caller
/// spelled them: core normalizes.
pub trait Core: Send + Sync {
    /// RDAP-first, WHOIS-fallback registration lookup.
    fn lookup<'a>(&'a self, domain: &'a str) -> Work<'a, LookupResult>;
    /// WHOIS only.
    fn whois<'a>(&'a self, domain: &'a str) -> Work<'a, WhoisResponse>;
    /// RDAP for a domain.
    fn rdap_domain<'a>(&'a self, domain: &'a str) -> Work<'a, RdapResponse>;
    /// RDAP for an IP address.
    fn rdap_ip<'a>(&'a self, ip: &'a str) -> Work<'a, RdapResponse>;
    /// RDAP for an AS number.
    fn rdap_asn(&self, asn: u32) -> Work<'_, RdapResponse>;
    /// Registration availability.
    fn availability<'a>(&'a self, domain: &'a str) -> Work<'a, AvailabilityResult>;
    /// One TLD's WHOIS server, RDAP endpoint and registry.
    fn tld_info<'a>(&'a self, tld: &'a str) -> Work<'a, TldInfo>;

    /// One DNS query; `nameserver` is `None` for the default upstream.
    fn dig<'a>(
        &'a self,
        domain: &'a str,
        record_type: RecordType,
        nameserver: Option<&'a str>,
    ) -> Work<'a, DnsQueryResult>;
    /// DNSSEC chain check.
    fn dnssec<'a>(&'a self, domain: &'a str) -> Work<'a, DnssecReport>;
    /// Parent-versus-child NS delegation check.
    fn delegation<'a>(&'a self, domain: &'a str) -> Work<'a, DelegationReport>;
    /// One query fanned out to public resolvers.
    fn propagation<'a>(
        &'a self,
        domain: &'a str,
        record_type: RecordType,
    ) -> Work<'a, PropagationResult>;
    /// The walk from the root servers down.
    fn trace<'a>(&'a self, domain: &'a str, record_type: RecordType) -> Work<'a, DnsTrace>;
    /// One query asked of two named servers.
    fn compare<'a>(
        &'a self,
        domain: &'a str,
        record_type: RecordType,
        server_a: &'a str,
        server_b: &'a str,
    ) -> Work<'a, DnsComparison>;

    /// TLS certificate inspection.
    fn ssl<'a>(&'a self, domain: &'a str) -> Work<'a, SslReport>;
    /// HTTP status, title, certificate and expiry.
    fn status<'a>(&'a self, domain: &'a str) -> Work<'a, StatusResponse>;

    /// Subdomains from Certificate Transparency logs, read by `ct_by`.
    fn subdomains<'a>(&'a self, domain: &'a str, ct_by: Instant) -> Work<'a, SubdomainResult>;
    /// [`subdomains`](Self::subdomains), each name resolved and classified
    /// `concurrency` at a time.
    fn subdomains_resolved<'a>(
        &'a self,
        domain: &'a str,
        concurrency: usize,
        ct_by: Instant,
    ) -> Work<'a, SubdomainClassification>;
    /// Registration, DNS and TLS of two domains side by side.
    fn diff<'a>(&'a self, domain_a: &'a str, domain_b: &'a str) -> Work<'a, DomainDiff>;
    /// CAA policy.
    fn caa<'a>(&'a self, domain: &'a str) -> Work<'a, CaaPolicy>;
    /// DNS blocklist check.
    fn blocklist<'a>(&'a self, domain: &'a str) -> Work<'a, BlocklistReport>;
    /// Origin AS and RPKI validity of the domain's addresses.
    fn routing<'a>(&'a self, domain: &'a str) -> Work<'a, RoutingReport>;
    /// Email posture (SPF, DMARC, MTA-STS, BIMI, DANE).
    fn posture<'a>(&'a self, domain: &'a str) -> Work<'a, EmailPosture>;
    /// HTTP security headers.
    fn headers<'a>(&'a self, domain: &'a str) -> Work<'a, HeaderReport>;
    /// The graded security audit. The route never sets `allow_active`.
    fn audit<'a>(&'a self, domain: &'a str, options: AuditOptions) -> Work<'a, AuditReport>;
    /// Takeover exposure of the domain's subdomains (read from the CT logs
    /// by `ct_by`), scanned `concurrency` at a time.
    fn takeover<'a>(
        &'a self,
        domain: &'a str,
        concurrency: usize,
        ct_by: Instant,
    ) -> Work<'a, TakeoverReport>;
    /// Registered look-alike domains, checked `concurrency` at a time.
    fn confusables<'a>(&'a self, domain: &'a str, concurrency: usize)
        -> Work<'a, ConfusableReport>;
    /// Who to report the domain to: registrar and network abuse contacts.
    fn abuse<'a>(&'a self, domain: &'a str) -> Work<'a, AbuseReport>;
    /// For sale, parked, redirecting or live.
    fn parked<'a>(&'a self, domain: &'a str) -> Work<'a, ParkedReport>;
    /// The DNS, mail and web providers.
    fn stack<'a>(&'a self, domain: &'a str) -> Work<'a, StackReport>;
    /// HTTPS (SVCB) records and `Alt-Svc`: HTTP/3 and ECH.
    fn svcb<'a>(&'a self, domain: &'a str) -> Work<'a, ServiceReport>;

    /// Deadline for an audit request: the audit timeout plus a grace.
    fn audit_deadline(&self) -> Duration;
}

impl Core for Clients {
    fn lookup<'a>(&'a self, domain: &'a str) -> Work<'a, LookupResult> {
        Box::pin(self.lookup.lookup(domain))
    }

    fn whois<'a>(&'a self, domain: &'a str) -> Work<'a, WhoisResponse> {
        Box::pin(self.whois.lookup(domain))
    }

    fn rdap_domain<'a>(&'a self, domain: &'a str) -> Work<'a, RdapResponse> {
        Box::pin(self.rdap.lookup_domain(domain))
    }

    fn rdap_ip<'a>(&'a self, ip: &'a str) -> Work<'a, RdapResponse> {
        Box::pin(self.rdap.lookup_ip(ip))
    }

    fn rdap_asn(&self, asn: u32) -> Work<'_, RdapResponse> {
        Box::pin(self.rdap.lookup_asn(asn))
    }

    fn availability<'a>(&'a self, domain: &'a str) -> Work<'a, AvailabilityResult> {
        Box::pin(self.availability.check(domain))
    }

    fn tld_info<'a>(&'a self, tld: &'a str) -> Work<'a, TldInfo> {
        Box::pin(async move { Ok(seer_core::lookup_tld_with(tld, &self.rdap).await) })
    }

    fn dig<'a>(
        &'a self,
        domain: &'a str,
        record_type: RecordType,
        nameserver: Option<&'a str>,
    ) -> Work<'a, DnsQueryResult> {
        Box::pin(self.dns.query(domain, record_type, nameserver))
    }

    fn dnssec<'a>(&'a self, domain: &'a str) -> Work<'a, DnssecReport> {
        Box::pin(self.dnssec.check(domain))
    }

    fn delegation<'a>(&'a self, domain: &'a str) -> Work<'a, DelegationReport> {
        Box::pin(self.delegation.check(domain))
    }

    fn propagation<'a>(
        &'a self,
        domain: &'a str,
        record_type: RecordType,
    ) -> Work<'a, PropagationResult> {
        Box::pin(self.propagation.check(domain, record_type))
    }

    fn trace<'a>(&'a self, domain: &'a str, record_type: RecordType) -> Work<'a, DnsTrace> {
        Box::pin(self.tracer.trace(domain, record_type))
    }

    fn compare<'a>(
        &'a self,
        domain: &'a str,
        record_type: RecordType,
        server_a: &'a str,
        server_b: &'a str,
    ) -> Work<'a, DnsComparison> {
        Box::pin(
            self.comparator
                .compare(domain, record_type, server_a, server_b),
        )
    }

    fn ssl<'a>(&'a self, domain: &'a str) -> Work<'a, SslReport> {
        Box::pin(self.ssl.check(domain))
    }

    fn status<'a>(&'a self, domain: &'a str) -> Work<'a, StatusResponse> {
        Box::pin(self.status.check(domain))
    }

    fn subdomains<'a>(&'a self, domain: &'a str, ct_by: Instant) -> Work<'a, SubdomainResult> {
        Box::pin(self.subdomains.enumerate_by(domain, ct_by))
    }

    fn subdomains_resolved<'a>(
        &'a self,
        domain: &'a str,
        concurrency: usize,
        ct_by: Instant,
    ) -> Work<'a, SubdomainClassification> {
        Box::pin(async move {
            let found = self.subdomains.enumerate_by(domain, ct_by).await?;
            Ok(seer_core::classify_subdomains(
                &self.dns,
                &found.domain,
                found.subdomains,
                concurrency,
            )
            .await)
        })
    }

    fn diff<'a>(&'a self, domain_a: &'a str, domain_b: &'a str) -> Work<'a, DomainDiff> {
        Box::pin(self.differ.diff(domain_a, domain_b))
    }

    fn caa<'a>(&'a self, domain: &'a str) -> Work<'a, CaaPolicy> {
        Box::pin(seer_core::caa::lookup_caa(&self.dns, domain, None))
    }

    fn blocklist<'a>(&'a self, domain: &'a str) -> Work<'a, BlocklistReport> {
        Box::pin(seer_core::check_blocklists(&self.dns, domain, None))
    }

    fn routing<'a>(&'a self, domain: &'a str) -> Work<'a, RoutingReport> {
        Box::pin(self.routing.check(domain))
    }

    fn posture<'a>(&'a self, domain: &'a str) -> Work<'a, EmailPosture> {
        Box::pin(seer_core::lookup_email_posture(&self.dns, domain, None))
    }

    fn headers<'a>(&'a self, domain: &'a str) -> Work<'a, HeaderReport> {
        Box::pin(seer_core::audit_headers(domain, self.http_timeout))
    }

    fn audit<'a>(&'a self, domain: &'a str, options: AuditOptions) -> Work<'a, AuditReport> {
        Box::pin(self.auditor.audit(domain, options))
    }

    fn takeover<'a>(
        &'a self,
        domain: &'a str,
        concurrency: usize,
        ct_by: Instant,
    ) -> Work<'a, TakeoverReport> {
        Box::pin(async move {
            let found = self.subdomains.enumerate_by(domain, ct_by).await?;
            seer_core::scan_takeover(
                &self.dns,
                &found.domain,
                found.subdomains,
                concurrency,
                self.http_timeout,
            )
            .await
        })
    }

    fn confusables<'a>(
        &'a self,
        domain: &'a str,
        concurrency: usize,
    ) -> Work<'a, ConfusableReport> {
        Box::pin(seer_core::find_confusables(
            &self.lookup,
            domain,
            concurrency,
        ))
    }

    fn abuse<'a>(&'a self, domain: &'a str) -> Work<'a, AbuseReport> {
        Box::pin(self.abuse.lookup(domain))
    }

    fn parked<'a>(&'a self, domain: &'a str) -> Work<'a, ParkedReport> {
        Box::pin(self.parked.check(domain))
    }

    fn stack<'a>(&'a self, domain: &'a str) -> Work<'a, StackReport> {
        Box::pin(self.stack.check(domain))
    }

    fn svcb<'a>(&'a self, domain: &'a str) -> Work<'a, ServiceReport> {
        Box::pin(self.service.check(domain))
    }

    fn audit_deadline(&self) -> Duration {
        self.audit_deadline
    }
}

/// A [`Core`] that records each call and answers none.
#[cfg(test)]
pub(crate) mod recording {
    use std::sync::{Arc, Mutex};

    use seer_core::SeerError;

    use super::*;

    /// The CT window a route passed, in whole seconds from now: a handler
    /// that passed `Instant::now()` or the full request deadline shows.
    fn window(ct_by: Instant) -> String {
        let left = ct_by.saturating_duration_since(Instant::now());
        format!("{}s", left.as_secs_f64().round())
    }

    /// Records every call as one line (`<method> <arguments>`) and fails
    /// it with a timeout, so a test sees exactly what a route asked core
    /// for and nothing is sent anywhere.
    #[derive(Default)]
    pub(crate) struct RecordingCore {
        calls: Mutex<Vec<String>>,
    }

    impl RecordingCore {
        pub(crate) fn new() -> Arc<Self> {
            Arc::new(Self::default())
        }

        /// The calls so far, oldest first; clears the record.
        pub(crate) fn take(&self) -> Vec<String> {
            std::mem::take(&mut *self.calls.lock().unwrap())
        }

        /// Records `call` when the returned future is polled: a call a
        /// handler built and never ran must not count.
        fn record<T: Send + 'static>(&self, call: String) -> Work<'_, T> {
            Box::pin(async move {
                self.calls.lock().unwrap().push(call);
                Err(SeerError::Timeout("recorded, not run".to_string()))
            })
        }
    }

    impl Core for RecordingCore {
        fn lookup<'a>(&'a self, domain: &'a str) -> Work<'a, LookupResult> {
            self.record(format!("lookup {domain}"))
        }

        fn whois<'a>(&'a self, domain: &'a str) -> Work<'a, WhoisResponse> {
            self.record(format!("whois {domain}"))
        }

        fn rdap_domain<'a>(&'a self, domain: &'a str) -> Work<'a, RdapResponse> {
            self.record(format!("rdap_domain {domain}"))
        }

        fn rdap_ip<'a>(&'a self, ip: &'a str) -> Work<'a, RdapResponse> {
            self.record(format!("rdap_ip {ip}"))
        }

        fn rdap_asn(&self, asn: u32) -> Work<'_, RdapResponse> {
            self.record(format!("rdap_asn {asn}"))
        }

        fn availability<'a>(&'a self, domain: &'a str) -> Work<'a, AvailabilityResult> {
            self.record(format!("availability {domain}"))
        }

        fn tld_info<'a>(&'a self, tld: &'a str) -> Work<'a, TldInfo> {
            self.record(format!("tld_info {tld}"))
        }

        fn dig<'a>(
            &'a self,
            domain: &'a str,
            record_type: RecordType,
            nameserver: Option<&'a str>,
        ) -> Work<'a, DnsQueryResult> {
            let nameserver = nameserver.unwrap_or("default");
            self.record(format!("dig {domain} {record_type} @{nameserver}"))
        }

        fn dnssec<'a>(&'a self, domain: &'a str) -> Work<'a, DnssecReport> {
            self.record(format!("dnssec {domain}"))
        }

        fn delegation<'a>(&'a self, domain: &'a str) -> Work<'a, DelegationReport> {
            self.record(format!("delegation {domain}"))
        }

        fn propagation<'a>(
            &'a self,
            domain: &'a str,
            record_type: RecordType,
        ) -> Work<'a, PropagationResult> {
            self.record(format!("propagation {domain} {record_type}"))
        }

        fn trace<'a>(&'a self, domain: &'a str, record_type: RecordType) -> Work<'a, DnsTrace> {
            self.record(format!("trace {domain} {record_type}"))
        }

        fn compare<'a>(
            &'a self,
            domain: &'a str,
            record_type: RecordType,
            server_a: &'a str,
            server_b: &'a str,
        ) -> Work<'a, DnsComparison> {
            self.record(format!(
                "compare {domain} {record_type} @{server_a} @{server_b}"
            ))
        }

        fn ssl<'a>(&'a self, domain: &'a str) -> Work<'a, SslReport> {
            self.record(format!("ssl {domain}"))
        }

        fn status<'a>(&'a self, domain: &'a str) -> Work<'a, StatusResponse> {
            self.record(format!("status {domain}"))
        }

        fn subdomains<'a>(&'a self, domain: &'a str, ct_by: Instant) -> Work<'a, SubdomainResult> {
            self.record(format!("subdomains {domain} ct={}", window(ct_by)))
        }

        fn subdomains_resolved<'a>(
            &'a self,
            domain: &'a str,
            concurrency: usize,
            ct_by: Instant,
        ) -> Work<'a, SubdomainClassification> {
            self.record(format!(
                "subdomains_resolved {domain} x{concurrency} ct={}",
                window(ct_by)
            ))
        }

        fn diff<'a>(&'a self, domain_a: &'a str, domain_b: &'a str) -> Work<'a, DomainDiff> {
            self.record(format!("diff {domain_a} {domain_b}"))
        }

        fn caa<'a>(&'a self, domain: &'a str) -> Work<'a, CaaPolicy> {
            self.record(format!("caa {domain}"))
        }

        fn blocklist<'a>(&'a self, domain: &'a str) -> Work<'a, BlocklistReport> {
            self.record(format!("blocklist {domain}"))
        }

        fn routing<'a>(&'a self, domain: &'a str) -> Work<'a, RoutingReport> {
            self.record(format!("routing {domain}"))
        }

        fn posture<'a>(&'a self, domain: &'a str) -> Work<'a, EmailPosture> {
            self.record(format!("posture {domain}"))
        }

        fn headers<'a>(&'a self, domain: &'a str) -> Work<'a, HeaderReport> {
            self.record(format!("headers {domain}"))
        }

        fn audit<'a>(&'a self, domain: &'a str, options: AuditOptions) -> Work<'a, AuditReport> {
            let AuditOptions {
                only,
                skip,
                no_third_party,
                with,
                allow_active,
                fail_under,
            } = options;
            self.record(format!(
                "audit {domain} only={only:?} skip={skip:?} no_third_party={no_third_party} \
                 with={with:?} allow_active={allow_active} fail_under={fail_under:?}"
            ))
        }

        fn takeover<'a>(
            &'a self,
            domain: &'a str,
            concurrency: usize,
            ct_by: Instant,
        ) -> Work<'a, TakeoverReport> {
            self.record(format!(
                "takeover {domain} x{concurrency} ct={}",
                window(ct_by)
            ))
        }

        fn confusables<'a>(
            &'a self,
            domain: &'a str,
            concurrency: usize,
        ) -> Work<'a, ConfusableReport> {
            self.record(format!("confusables {domain} x{concurrency}"))
        }

        fn abuse<'a>(&'a self, domain: &'a str) -> Work<'a, AbuseReport> {
            self.record(format!("abuse {domain}"))
        }

        fn parked<'a>(&'a self, domain: &'a str) -> Work<'a, ParkedReport> {
            self.record(format!("parked {domain}"))
        }

        fn stack<'a>(&'a self, domain: &'a str) -> Work<'a, StackReport> {
            self.record(format!("stack {domain}"))
        }

        fn svcb<'a>(&'a self, domain: &'a str) -> Work<'a, ServiceReport> {
            self.record(format!("svcb {domain}"))
        }

        fn audit_deadline(&self) -> Duration {
            Duration::from_secs(5)
        }
    }
}
