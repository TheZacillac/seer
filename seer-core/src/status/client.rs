//! Domain health checking (HTTP status, SSL, expiration, DNS resolution).
//!
//! Retry boundary (deliberate): checks here are single-attempt, unlike the
//! WHOIS/RDAP clients. This module's job is to OBSERVE a domain's health at a
//! point in time — automatic retries would mask exactly the flakiness a
//! health probe exists to surface. Callers that want tolerance to transient
//! failures (e.g. watch mode) own that policy at their layer.

use std::time::Duration;

use futures::FutureExt;
use jiff::Timestamp;
use tracing::{debug, instrument};

use super::types::{CertificateInfo, DnsResolution, DomainExpiration, PlainHttp, StatusResponse};
use crate::caa::{self, CaaPolicy};
use crate::dns::{DnsResolver, RecordData, RecordType};
use crate::error::{Result, SeerError};
use crate::http::GuardedFetcher;
use crate::lookup::{LookupResult, SmartLookup};
use crate::validation::normalize_host;

/// Default timeout for HTTP and TLS operations (10 seconds).
/// Balances responsiveness with allowing slow servers to respond.
const DEFAULT_TIMEOUT: Duration = Duration::from_secs(10);

/// Budget for the plain-HTTP side probe, capped below the HTTP timeout. It
/// is a side signal whose failure is simply left out, and `check` waits for
/// every sub-check: a port 80 that drops packets on an HTTPS-only host must
/// not hold each check for the full HTTP timeout. A fixed bound, not a
/// tunable; a port 80 slower than this reads as no answer.
const PLAIN_HTTP_BUDGET: Duration = Duration::from_secs(3);

static_regex! {
    /// Pre-compiled regex for extracting HTML title.
    TITLE_REGEX = r"(?i)<title[^>]*>([^<]+)</title>";
}

/// Client for checking domain status (HTTP, SSL, expiration)
#[derive(Debug, Clone)]
pub struct StatusClient {
    timeout: Duration,
    /// Cached DNS resolver reused across status checks.
    dns_resolver: DnsResolver,
    /// Reusable SmartLookup for domain expiration checks.
    smart_lookup: SmartLookup,
}

impl Default for StatusClient {
    fn default() -> Self {
        Self::new()
    }
}

impl StatusClient {
    /// Creates a new StatusClient with default settings.
    pub fn new() -> Self {
        Self {
            timeout: DEFAULT_TIMEOUT,
            dns_resolver: DnsResolver::new(),
            smart_lookup: SmartLookup::new(),
        }
    }

    /// Builds a client honoring `~/.seer/config.toml` settings.
    ///
    /// Reads `timeouts.http_secs` (clamped to 1–120s by
    /// [`crate::config::SeerConfig::load`]) for the HTTP/TLS probes, plus
    /// `timeouts.dns_secs`, `timeouts.whois_secs`, and `timeouts.rdap_secs`
    /// for the internal DNS resolver and expiration lookup — matching the
    /// [`crate::availability::AvailabilityChecker::from_config`] precedent of
    /// per-protocol timeouts on every sub-client.
    pub fn from_config(config: &crate::config::SeerConfig) -> Self {
        Self {
            timeout: config.http_timeout(),
            dns_resolver: DnsResolver::from_config(config),
            smart_lookup: SmartLookup::from_config(config),
        }
    }

    /// Sets the timeout for HTTP and TLS operations.
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Checks the status of a domain (HTTP, SSL, expiration, DNS).
    #[instrument(skip(self), fields(domain = %domain))]
    pub async fn check(&self, domain: &str) -> Result<StatusResponse> {
        // Normalize domain format (doesn't require DNS resolution). The exact
        // host is kept — `www.example.com` can serve a different site and
        // certificate than the apex; the expiration lookup reduces it to its
        // registrable domain (see `registration_name`).
        let domain = normalize_host(domain)?;
        debug!("Checking status for domain: {}", domain);

        let mut response = StatusResponse::new(domain.clone());

        // Fetch HTTPS status, plain HTTP (under its own short budget, see
        // `PLAIN_HTTP_BUDGET`), SSL cert info, domain expiration, DNS
        // resolution, and CAA policy concurrently. HTTP and SSL checks
        // include SSRF protection internally; CAA never fails the request
        // (a resolver error yields an empty policy).
        //
        // Each sub-check is boxed. Inline, their futures made this one 65 KB
        // (the registration lookup alone is 45 KB), and a future's bytes
        // are carried by every caller up the stack: a debug build
        // overflowed a 2 MiB Tokio worker stack and aborted the process.
        // On the heap they cost this future six pointers. `boxed()` also
        // erases each type, so a caller's `Send` proof stops here.
        let (http_result, plain_result, cert_result, expiry_result, dns_result, caa_policy) = tokio::join!(
            self.fetch_http_info(&domain).boxed(),
            self.fetch_plain_http(&domain).boxed(),
            self.fetch_certificate_info(&domain).boxed(),
            self.fetch_domain_expiration(&domain).boxed(),
            self.fetch_dns_resolution(&domain).boxed(),
            caa::lookup_caa(&self.dns_resolver, &domain, None).boxed(),
        );

        // Apply HTTP info
        match http_result {
            Ok(info) => {
                response.http_status = Some(info.status);
                response.http_status_text = Some(info.status_text);
                response.title = info.title;
                response.final_url = info.final_url;
            }
            Err(e) => response.errors.push(sub_check_error("http", &e)),
        }
        // Plain HTTP is asked every time, so the two schemes can be told
        // apart. Its failure is left out: no `http://` answer is common
        // (HTTPS-only sites), and the HTTPS row already says whether the
        // site could be reached.
        response.plain_http = plain_result.ok();

        // Apply certificate info and tag the CAA policy with the issuer
        // comparison if a cert was retrieved.
        // `domain` is already normalized, so `lookup_caa` cannot fail here.
        let mut caa_policy: CaaPolicy = caa_policy.unwrap_or_else(|_| CaaPolicy::empty());
        match cert_result {
            Ok((cert_info, (wildcard, plain))) => {
                caa_policy.issuer_match = Some(caa::classify_issuer_for_names(
                    &cert_info.issuer,
                    &caa_policy,
                    wildcard,
                    plain,
                ));
                response.certificate = Some(cert_info);
            }
            Err(e) => response.errors.push(sub_check_error("ssl", &e)),
        }
        // CAA does not cover an IP address.
        response.caa = caa::applies_to(&domain).then_some(caa_policy);

        // A registration that could not be read is reported: with no date
        // and no word, an expiry coming up would pass unnoticed.
        match expiry_result {
            Ok(expiration) => response.domain_expiration = expiration,
            Err(e) => response.errors.push(sub_check_error("registration", &e)),
        }
        // DNS adds an error when nothing resolved and a lookup failed: that
        // is "could not tell", which must not read as "does not resolve".
        match dns_result {
            Ok(dns) => response.dns_resolution = Some(dns),
            Err(e) => response.errors.push(sub_check_error("dns", &e)),
        }

        Ok(response)
    }

    /// The certificate and DNS sub-checks of [`check`](Self::check) alone,
    /// for `diff`: it shows nothing else of a status, and does its own
    /// registration lookup. `domain` must already be normalized.
    pub(crate) async fn check_certificate_and_dns(&self, domain: &str) -> StatusResponse {
        let mut response = StatusResponse::new(domain.to_string());
        let (cert_result, dns_result) = tokio::join!(
            self.fetch_certificate_info(domain).boxed(),
            self.fetch_dns_resolution(domain).boxed(),
        );
        match cert_result {
            Ok((cert_info, _)) => response.certificate = Some(cert_info),
            Err(e) => response.errors.push(sub_check_error("ssl", &e)),
        }
        match dns_result {
            Ok(dns) => response.dns_resolution = Some(dns),
            Err(e) => response.errors.push(sub_check_error("dns", &e)),
        }
        response
    }

    /// Fetches the HTTP status code and page title of `https://{domain}/`.
    ///
    /// Goes through [`GuardedFetcher`], the SSRF-guarded GET shared with
    /// `headers`/`takeover`: redirects are followed manually with the guard
    /// re-run and the validated IPs pinned at every hop (DNS-rebinding
    /// defense), and the body read is capped and timeout-bounded.
    ///
    /// # Security Note
    /// This path uses reqwest's default (validating) TLS configuration — a
    /// bad certificate surfaces as a typed `SeerError::HttpError` and the
    /// status check reports it as a failed "http" sub-check instead of
    /// silently returning attacker-controlled body content as "successful".
    /// The SSL inspection path in `ssl.rs` (and `fetch_certificate_info`
    /// below) intentionally relaxes verification because inspecting an
    /// invalid cert is the whole point of that code; this path MUST NOT.
    ///
    /// The page title is remote content and should be treated as untrusted.
    async fn fetch_http_info(&self, domain: &str) -> Result<HttpsInfo> {
        let fetcher = GuardedFetcher::new().with_timeout(self.timeout);
        http_info(&fetcher, &format!("https://{domain}/")).await
    }

    /// Fetches what `http://{domain}/` answers, without following a
    /// redirect (see [`plain_http_info`]).
    async fn fetch_plain_http(&self, domain: &str) -> Result<PlainHttp> {
        plain_http_info(
            &plain_http_fetcher(self.timeout),
            &format!("http://{domain}/"),
        )
        .await
    }

    /// Fetches the leaf certificate's details via the inspection handshake
    /// ([`crate::tls::inspect`]), and whether it names a wildcard and a
    /// plain name (for the CAA comparison). No answer on port 443 is an
    /// [`SeerError::SslError`]: no certificate was seen to call invalid.
    ///
    /// # Security Note
    /// The handshake accepts any presented chain so invalid certificates can
    /// be inspected. Chain trust is not verified, so the data retrieved
    /// (issuer, subject, dates) may come from a MITM's own certificate.
    async fn fetch_certificate_info(
        &self,
        domain: &str,
    ) -> Result<(CertificateInfo, (bool, bool))> {
        // SSRF protection: resolve and reject reserved IPs before connecting.
        // Use crate::net::resolve_public_host so we get the Hickory fallback
        // when the OS resolver is broken (corporate Macs, Tailscale split-DNS,
        // etc.) — the same path every other outbound-connect uses. The
        // handshake connects to exactly these addresses (no DNS rebinding).
        let socket_addrs = crate::net::resolve_public_host(domain, 443)
            .await
            .map_err(|e| SeerError::SslError(e.to_string()))?;

        let presented =
            crate::tls::inspect(domain, &socket_addrs, self.timeout, SeerError::SslError).await?;
        parse_certificate_der(&presented.leaf, domain)
    }

    /// Fetches the registration's expiration via WHOIS/RDAP; `None` when the
    /// host has no registrable domain or the registry publishes no date.
    async fn fetch_domain_expiration(&self, domain: &str) -> Result<Option<DomainExpiration>> {
        match registration_name(domain) {
            Some(name) => expiration_of(self.smart_lookup.lookup(name).await?),
            None => Ok(None),
        }
    }

    /// Fetches DNS root record resolution (A, AAAA, CNAME, NS). A failed
    /// query contributes no records rather than an error.
    async fn fetch_dns_resolution(&self, domain: &str) -> Result<DnsResolution> {
        let resolver = &self.dns_resolver;

        // Query all record types concurrently
        let (a_result, aaaa_result, cname_result, ns_result) = tokio::join!(
            resolver.resolve(domain, RecordType::A, None),
            resolver.resolve(domain, RecordType::AAAA, None),
            resolver.resolve(domain, RecordType::CNAME, None),
            resolver.resolve(domain, RecordType::NS, None)
        );

        // A failed A/AAAA/CNAME lookup, kept for the "nothing resolved" case
        // below (`resolve` answers NXDOMAIN/NODATA with an empty `Ok`).
        let mut failure: Option<SeerError> = None;
        let mut records = |result: Result<Vec<crate::dns::DnsRecord>>| {
            result.unwrap_or_else(|e| {
                failure.get_or_insert(e);
                Vec::new()
            })
        };
        let (a_result, aaaa_result, cname_result) = (
            records(a_result),
            records(aaaa_result),
            records(cname_result),
        );

        // Each query answers only its own type, so the A|AAAA accessor splits
        // the two lists exactly.
        let addresses = |result: Vec<crate::dns::DnsRecord>| -> Vec<String> {
            result
                .iter()
                .filter_map(|r| r.data.address().map(str::to_string))
                .collect()
        };
        let a_records = addresses(a_result);
        let aaaa_records = addresses(aaaa_result);

        // Extract CNAME target (trim trailing dot)
        let cname_target: Option<String> = cname_result.into_iter().find_map(|r| {
            if let RecordData::CNAME { target } = r.data {
                Some(target.trim_end_matches('.').to_string())
            } else {
                None
            }
        });

        // Extract NS records (trim trailing dots)
        let nameservers: Vec<String> = ns_result
            .unwrap_or_default()
            .into_iter()
            .filter_map(|r| {
                if let RecordData::NS { nameserver } = r.data {
                    Some(nameserver.trim_end_matches('.').to_string())
                } else {
                    None
                }
            })
            .collect();

        // Domain resolves if it has A/AAAA records or a CNAME
        let resolves = !a_records.is_empty() || !aaaa_records.is_empty() || cname_target.is_some();

        // Nothing resolved and a lookup failed: unknown, not "does not
        // resolve". (An address from any lookup settles it the other way.)
        if let (false, Some(e)) = (resolves, failure) {
            return Err(e);
        }

        Ok(DnsResolution {
            a_records,
            aaaa_records,
            cname_target,
            nameservers,
            resolves,
        })
    }
}

/// The expiration a registration lookup found: `None` when the registry
/// publishes no date (several country registries do not), an error when no
/// registry could be read, so the registration's state is unknown. Pure.
fn expiration_of(result: LookupResult) -> Result<Option<DomainExpiration>> {
    if let LookupResult::Available { data, .. } = &result {
        if data.verdict() == "unknown" {
            return Err(SeerError::Other(
                "the registration could not be read".to_string(),
            ));
        }
    }
    let (expiration_date, registrar) = result.expiration_info();
    Ok(expiration_date.map(|expiration_date| DomainExpiration {
        expiration_date,
        days_until_expiry: crate::dates::days_until(expiration_date, Timestamp::now()),
        registrar,
    }))
}

/// A failed sub-check as the response reports it: the sanitized message
/// (the response reaches REST/MCP/Python consumers), with the full error
/// logged instead.
fn sub_check_error(check: &str, e: &SeerError) -> super::types::StatusError {
    debug!(check, error = %e, "status sub-check failed");
    super::types::StatusError {
        check: check.to_string(),
        message: e.sanitized_message(),
    }
}

/// The name whose registration expiry a status check reports: the
/// registrable domain of `host` (`google.com` for `mail.google.com`) — a
/// registry holds no object for a host below it. `None` for an IP literal
/// or a bare public suffix.
fn registration_name(host: &str) -> Option<&str> {
    if host.parse::<std::net::IpAddr>().is_ok() {
        return None;
    }
    crate::psl::registrable_domain(host)
}

/// What the HTTPS request answered.
#[derive(Debug, PartialEq)]
struct HttpsInfo {
    status: u16,
    status_text: String,
    title: Option<String>,
    /// Where the redirects ended, when there were any.
    final_url: Option<String>,
}

/// GETs `url` and returns its final status, reason phrase, page title and,
/// after a redirect, the URL that answered.
///
/// The body is read only for a 2xx `text/html` response, where it feeds the
/// title; any other final response reports its status straight from the
/// headers. A body that stalls or errors only costs the title, so it cannot
/// fail the sub-check.
async fn http_info(fetcher: &GuardedFetcher, url: &str) -> Result<HttpsInfo> {
    let (response, hops) = fetcher.send(url).await?;
    let status = response.status();
    let final_url = (hops > 0).then(|| response.url().to_string());
    let is_html = response
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(is_html_type);
    let title = if status.is_success() && is_html {
        match fetcher.read_body(response).await {
            Ok(body) => extract_title(&body),
            Err(e) => {
                debug!(error = %e, "status page body unreadable; reporting no title");
                None
            }
        }
    } else {
        None
    };
    Ok(HttpsInfo {
        status: status.as_u16(),
        status_text: status.canonical_reason().unwrap_or("Unknown").to_string(),
        title,
        final_url,
    })
}

/// The fetcher for the plain-HTTP side probe: no redirects, and at most
/// [`PLAIN_HTTP_BUDGET`] of the HTTP timeout.
fn plain_http_fetcher(timeout: Duration) -> GuardedFetcher {
    GuardedFetcher::new()
        .with_timeout(timeout.min(PLAIN_HTTP_BUDGET))
        .without_redirects()
}

/// GETs `url` with `fetcher` (built without redirects) and reports the
/// status, with the `Location` of a redirect. The body is never read. Not
/// following the redirect keeps the status the domain's own: where it
/// points is another site, and its answer would be misread as this one's.
async fn plain_http_info(fetcher: &GuardedFetcher, url: &str) -> Result<PlainHttp> {
    let (response, _) = fetcher.send(url).await?;
    let status = response.status();
    let location = status
        .is_redirection()
        .then(|| response.headers().get(reqwest::header::LOCATION))
        .flatten()
        .map(|v| {
            String::from_utf8_lossy(v.as_bytes())
                .chars()
                .filter(|c| !c.is_control())
                .collect::<String>()
        })
        .filter(|v| !v.is_empty());
    Ok(PlainHttp {
        status: status.as_u16(),
        status_text: status.canonical_reason().unwrap_or("Unknown").to_string(),
        location,
    })
}

/// Extracts the title from HTML content.
///
/// Strips ASCII control characters (NUL, ESC, etc.) at extraction time so
/// the value is safe for every downstream sink — JSON (which would happily
/// encode `\u0000` and pass it to an LLM via the MCP server), the human
/// formatter (which sanitises again at render time), and the bulk-CSV
/// writer. Without the strip, a crafted `<title>Foo\x00Bar</title>` reaches
/// the LLM context window.
/// Whether a `Content-Type` is HTML; media types are case-insensitive
/// (RFC 9110 §8.3.1).
fn is_html_type(content_type: &str) -> bool {
    content_type.to_ascii_lowercase().contains("text/html")
}

fn extract_title(html: &str) -> Option<String> {
    TITLE_REGEX
        .captures(html)
        .and_then(|caps| caps.get(1))
        .map(|m| {
            // Strip ALL control characters. A raw `\n` or `\t` inside a
            // `<title>` element is meaningless HTML whitespace (browsers
            // collapse it to a single space); preserving them would
            // produce multi-line JSON field values and break CSV column
            // alignment downstream. Entities are decoded after (they never
            // decode to a control character).
            let text: String = m.as_str().chars().filter(|c| !c.is_control()).collect();
            crate::whois::decode_html_entities(&text).trim().to_string()
        })
        .filter(|s| !s.is_empty())
}

/// Parses certificate information from DER-encoded certificate using
/// x509-parser, plus whether the certificate names a wildcard and a plain
/// name ([`crate::tls::cert_name_kinds`]).
fn parse_certificate_der(der: &[u8], domain: &str) -> Result<(CertificateInfo, (bool, bool))> {
    use x509_parser::prelude::*;

    let (_, cert) = X509Certificate::from_der(der)
        .map_err(|e| SeerError::CertificateError(format!("failed to parse certificate: {}", e)))?;

    // Extract issuer — combine CN and O when both exist. Intermediate CA
    // certs commonly have a short CN like "E7" or "R3"; without the
    // organization the human-readable name is unhelpful and the CAA
    // comparison cannot match the CA's well-known name.
    let issuer = format_issuer_name(cert.issuer()).unwrap_or_else(|| "Unknown Issuer".to_string());

    // Extract subject - prefer CN, fall back to O (Organization)
    let subject =
        extract_name_from_x509(cert.subject()).unwrap_or_else(|| "Unknown Subject".to_string());

    let (valid_from, valid_until) = crate::tls::validity_window(&cert)
        .ok_or_else(|| SeerError::CertificateError("invalid certificate timestamp".to_string()))?;

    let now = Timestamp::now();
    let days_until_expiry = crate::dates::days_until(valid_until, now);
    let is_valid = now >= valid_from && now <= valid_until;

    // Hostname verification is performed manually because the inspection
    // handshake accepts any presented chain to allow cert inspection on
    // mildly-broken sites. Without this check any cert — even one issued for
    // an unrelated domain — would be accepted. The rule is shared with
    // `ssl.rs`, so `seer status` and `seer ssl` cannot disagree.
    let hostname_verified = crate::tls::cert_matches_host(&cert, domain);

    let info = CertificateInfo {
        issuer,
        subject,
        valid_from,
        valid_until,
        days_until_expiry,
        is_valid,
        hostname_verified,
    };
    Ok((info, crate::tls::cert_name_kinds(&cert)))
}

/// Builds a human-readable issuer label, combining Organization and Common
/// Name when both exist. Used for the cert's issuer rather than the bare
/// CN so users see "Let's Encrypt (E7)" rather than "E7".
fn format_issuer_name(name: &x509_parser::prelude::X509Name) -> Option<String> {
    use x509_parser::oid_registry;
    let cn = extract_oid_value(name, &oid_registry::OID_X509_COMMON_NAME);
    let org = extract_oid_value(name, &oid_registry::OID_X509_ORGANIZATION_NAME);
    match (org, cn) {
        (Some(o), Some(c)) if o != c => Some(format!("{} ({})", o, c)),
        (Some(o), _) => Some(o),
        (None, Some(c)) => Some(c),
        (None, None) => None,
    }
}

/// Pulls the first attribute matching `oid` out of an X.509 name.
fn extract_oid_value(
    name: &x509_parser::prelude::X509Name,
    oid: &x509_parser::der_parser::oid::Oid<'static>,
) -> Option<String> {
    for rdn in name.iter() {
        for attr in rdn.iter() {
            if attr.attr_type() == oid {
                if let Some(s) = extract_attr_string(attr.attr_value()) {
                    return Some(s);
                }
            }
        }
    }
    None
}

/// Extracts the Common Name, falling back to the Organization.
fn extract_name_from_x509(name: &x509_parser::prelude::X509Name) -> Option<String> {
    use x509_parser::oid_registry;
    extract_oid_value(name, &oid_registry::OID_X509_COMMON_NAME)
        .or_else(|| extract_oid_value(name, &oid_registry::OID_X509_ORGANIZATION_NAME))
}

/// Extracts a string from an ASN.1 attribute value, handling different encodings.
fn extract_attr_string(value: &x509_parser::der_parser::asn1_rs::Any) -> Option<String> {
    // Try as_str() first (handles PrintableString, IA5String, etc.)
    if let Ok(s) = value.as_str() {
        return Some(s.to_string());
    }

    // Try UTF8String explicitly
    if let Ok(utf8) = value.as_utf8string() {
        return Some(utf8.string().to_string());
    }

    // Try raw bytes as UTF-8
    if let Ok(s) = std::str::from_utf8(value.data) {
        return Some(s.to_string());
    }

    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_check_future_stays_small() {
        // `check` runs six sub-checks at once. Held inline, their futures
        // made this one 65 KB, and every caller up the stack carried those
        // bytes too: on a 2 MiB Tokio worker thread a debug build overflowed
        // its stack and aborted the process (seer-server's `/status`). Each
        // sub-check is boxed, so this future is a handful of pointers.
        let client = StatusClient::new();
        let size = size_of_val(&client.check("example.com"));
        assert!(size <= 4096, "check future grew to {size} bytes");
    }

    #[test]
    fn from_config_applies_http_timeout() {
        let mut config = crate::config::SeerConfig::default();
        config.timeouts.http_secs = 55;
        let client = StatusClient::from_config(&config);
        assert_eq!(client.timeout, Duration::from_secs(55));
    }

    /// A/AAAA/CNAME/NS extraction over the full resolve path, against the
    /// loopback DNS fixture.
    #[tokio::test]
    async fn dns_resolution_splits_address_families() {
        use crate::dns::test_support::{mock_dns_resolver_default, spawn_mock_dns, MockMode};

        let port = spawn_mock_dns(MockMode::Zone).await;
        let client = StatusClient {
            dns_resolver: mock_dns_resolver_default(port),
            ..StatusClient::new()
        };
        let dns = client.fetch_dns_resolution("seer.test").await.unwrap();
        assert_eq!(dns.a_records, ["192.0.2.1", "192.0.2.2"]);
        assert_eq!(dns.aaaa_records, ["2001:db8::1"]);
        assert_eq!(dns.cname_target, None);
        assert_eq!(dns.nameservers, ["ns1.seer.test"]);
        assert!(dns.resolves);
    }

    /// Regression: every lookup error was folded into empty records, so a
    /// resolver outage read as a definite "does not resolve" — which the
    /// watchlist counts as critical.
    #[tokio::test]
    async fn a_failed_resolver_is_an_error_not_does_not_resolve() {
        use crate::dns::test_support::{mock_dns_resolver_default, spawn_mock_dns_fn, MockReply};
        use hickory_resolver::proto::op::ResponseCode;

        let client_for = |port| StatusClient {
            dns_resolver: mock_dns_resolver_default(port),
            ..StatusClient::new()
        };
        let port = spawn_mock_dns_fn(|_, _| MockReply::Rcode(ResponseCode::ServFail)).await;
        assert!(client_for(port)
            .fetch_dns_resolution("seer.test")
            .await
            .is_err());

        // A real negative answer is still "does not resolve".
        let port = spawn_mock_dns_fn(|_, _| MockReply::NxDomain).await;
        let dns = client_for(port)
            .fetch_dns_resolution("seer.test")
            .await
            .unwrap();
        assert!(!dns.resolves);
    }

    /// Regression: `diff` ran the whole status check per side, so each side
    /// also cost a second registration lookup, two HTTP requests and the CAA
    /// walk. The literal is refused by the SSRF guard: nothing connects.
    #[tokio::test]
    async fn the_diff_check_asks_only_for_the_certificate_and_dns() {
        use crate::dns::test_support::{mock_dns_resolver_default, spawn_mock_dns_fn, MockReply};
        use hickory_resolver::proto::rr::RecordType as WireType;
        use std::sync::{Arc, Mutex};

        let asked = Arc::new(Mutex::new(Vec::new()));
        let log = Arc::clone(&asked);
        let port = spawn_mock_dns_fn(move |_, qtype| {
            log.lock().unwrap().push(qtype);
            MockReply::NxDomain
        })
        .await;
        let client = StatusClient {
            dns_resolver: mock_dns_resolver_default(port),
            ..StatusClient::new()
        };
        let status = client.check_certificate_and_dns("127.0.0.1").await;
        let failed: Vec<&str> = status.errors.iter().map(|e| e.check.as_str()).collect();
        assert_eq!(failed, ["ssl"]);
        assert!(status.dns_resolution.is_some_and(|d| !d.resolves));
        assert!(!asked.lock().unwrap().contains(&WireType::CAA));
    }

    /// The hostname verdict comes from the rule shared with `ssl.rs`
    /// (`tls::cert_matches_host`, which carries the RFC 6125 cases).
    #[test]
    fn certificate_hostname_uses_the_shared_rule() {
        use crate::tls::test_support::{cert, CN_VICTIM_SAN_IP, CN_VICTIM_SAN_OTHER};

        let verified = |b64, host| {
            parse_certificate_der(&cert(b64), host)
                .unwrap()
                .0
                .hostname_verified
        };
        assert!(!verified(CN_VICTIM_SAN_OTHER, "victim.example"));
        assert!(verified(CN_VICTIM_SAN_IP, "victim.example"));
        // An IP-literal host now matches an iPAddress SAN, as in `seer ssl`.
        assert!(verified(CN_VICTIM_SAN_IP, "203.0.113.7"));
    }

    // --- http_info (hermetic: wiremock on 127.0.0.1 via the test seam) ----

    #[tokio::test]
    async fn http_info_reads_title_only_for_html_success() {
        use wiremock::matchers::path;
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        Mock::given(path("/"))
            .respond_with(ResponseTemplate::new(301).insert_header("location", "/home"))
            .mount(&server)
            .await;
        Mock::given(path("/home"))
            .respond_with(ResponseTemplate::new(200).set_body_raw(
                "<html><title> Home\u{0}Page </title></html>",
                "text/html; charset=utf-8",
            ))
            .mount(&server)
            .await;
        Mock::given(path("/json"))
            .respond_with(ResponseTemplate::new(200).set_body_raw("<title>x</title>", "text/plain"))
            .mount(&server)
            .await;

        let fetcher = GuardedFetcher::new().allowing_private_hosts();
        let info = http_info(&fetcher, &format!("{}/", server.uri()))
            .await
            .unwrap();
        // The redirect's end is reported, so a status is not read as the
        // domain's own (adobe.com: a 403 from www.adobe.com).
        assert_eq!(info.status, 200);
        assert_eq!(info.title.as_deref(), Some("HomePage"));
        assert_eq!(info.final_url, Some(format!("{}/home", server.uri())));

        let info = http_info(&fetcher, &format!("{}/json", server.uri()))
            .await
            .unwrap();
        assert_eq!((info.status, info.title, info.final_url), (200, None, None));

        // Non-2xx reports the status without a title.
        let info = http_info(&fetcher, &format!("{}/missing", server.uri()))
            .await
            .unwrap();
        assert_eq!((info.status, info.status_text.as_str()), (404, "Not Found"));
        assert_eq!((info.title, info.final_url), (None, None));
    }

    /// Plain HTTP is asked once and its redirect is reported, not
    /// followed (remax.web: HTTPS refused, HTTP 301 to
    /// remax.com, whose own answer is another site's).
    #[tokio::test]
    async fn plain_http_reports_a_redirect_without_following_it() {
        use wiremock::matchers::path;
        use wiremock::{Mock, MockServer, ResponseTemplate};

        let server = MockServer::start().await;
        Mock::given(path("/"))
            .respond_with(
                ResponseTemplate::new(301).insert_header("location", "http://elsewhere.test/\t"),
            )
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(path("/ok"))
            .respond_with(ResponseTemplate::new(200))
            .mount(&server)
            .await;
        Mock::given(path("/utf8"))
            .respond_with(ResponseTemplate::new(302).insert_header("location", "/café"))
            .mount(&server)
            .await;

        let fetcher = GuardedFetcher::new()
            .allowing_private_hosts()
            .without_redirects();
        let info = plain_http_info(&fetcher, &format!("{}/", server.uri()))
            .await
            .unwrap();
        assert_eq!(
            info,
            PlainHttp {
                status: 301,
                status_text: "Moved Permanently".to_string(),
                location: Some("http://elsewhere.test/".to_string()),
            }
        );

        let info = plain_http_info(&fetcher, &format!("{}/ok", server.uri()))
            .await
            .unwrap();
        assert_eq!((info.status, info.location), (200, None));

        // Raw UTF-8 bytes in `Location` are kept, not dropped.
        let info = plain_http_info(&fetcher, &format!("{}/utf8", server.uri()))
            .await
            .unwrap();
        assert_eq!(info.location.as_deref(), Some("/café"));
    }

    /// Regression: an HTTPS-only host whose port 80 drops packets held
    /// every `status` for the whole HTTP timeout; plain HTTP has its own
    /// short budget.
    #[tokio::test]
    async fn plain_http_gives_up_after_its_own_budget() {
        // Accepts the connection, never answers.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _held = listener.accept().await;
            std::future::pending::<()>().await;
        });
        let fetcher = plain_http_fetcher(Duration::from_secs(30)).allowing_private_hosts();
        let started = std::time::Instant::now();
        let result = plain_http_info(&fetcher, &format!("http://{addr}/")).await;
        assert!(result.is_err());
        assert!(
            started.elapsed() < PLAIN_HTTP_BUDGET + Duration::from_secs(2),
            "took {:?}",
            started.elapsed()
        );
    }

    /// Regression: a 2xx HTML page whose body stalled failed the whole
    /// "http" sub-check instead of just losing its title.
    #[tokio::test]
    async fn an_unreadable_body_costs_only_the_title() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut tcp, _) = listener.accept().await.unwrap();
            let _ = tcp.read(&mut [0u8; 1024]).await;
            let _ = tcp
                .write_all(
                    b"HTTP/1.1 200 OK\r\ncontent-type: text/html\r\ncontent-length: 100\r\n\r\n<title>",
                )
                .await;
            std::future::pending::<()>().await;
        });

        let fetcher = GuardedFetcher::new()
            .allowing_private_hosts()
            .with_timeout(Duration::from_millis(300));
        let info = http_info(&fetcher, &format!("http://{addr}/"))
            .await
            .unwrap();
        assert_eq!((info.status, info.title, info.final_url), (200, None, None));
    }

    /// Regression: expiry was looked up for the full host, which no registry
    /// holds (`mail.google.com`), so it was always missing.
    #[test]
    fn expiry_is_looked_up_for_the_registrable_domain() {
        assert_eq!(registration_name("mail.google.com"), Some("google.com"));
        assert_eq!(
            registration_name("www.example.co.uk"),
            Some("example.co.uk")
        );
        assert_eq!(registration_name("example.com"), Some("example.com"));
        assert_eq!(registration_name("co.uk"), None);
        assert_eq!(registration_name("192.0.2.1"), None);
    }

    /// Regression: a registration no registry could be read for looked the
    /// same as one with no published expiry.
    #[test]
    fn an_unreadable_registration_is_an_error_and_a_missing_date_is_not() {
        let found = |available, confidence: &str| LookupResult::Available {
            data: Box::new(crate::availability::AvailabilityResult::new(
                "example.com",
                available,
                confidence,
                "test",
            )),
            rdap_error: String::new(),
            whois_error: String::new(),
            whois_data: None,
        };
        assert!(expiration_of(found(false, "none")).is_err());
        assert!(expiration_of(found(false, "medium")).unwrap().is_none());
        assert!(expiration_of(found(true, "high")).unwrap().is_none());
    }

    /// Sub-check errors reach REST/MCP/Python, so they carry the sanitized
    /// message, never the upstream detail.
    #[test]
    /// Regression: `Text/HTML` pages had no title, and entities were shown
    /// as written.
    #[test]
    fn titles_are_read_case_free_and_decoded() {
        assert!(is_html_type("Text/HTML; charset=UTF-8"));
        assert!(!is_html_type("application/json"));
        assert_eq!(
            extract_title("<title>Tom &amp; Jerry&#39;s &lt;shop&gt;</title>").as_deref(),
            Some("Tom & Jerry's <shop>")
        );
        assert_eq!(
            extract_title("<title>a&#10;b</title>").as_deref(),
            Some("a&#10;b")
        );
    }

    #[test]
    fn sub_check_errors_are_sanitized() {
        let e = SeerError::SslError("failed to connect to internal.corp: refused".into());
        let err = sub_check_error("ssl", &e);
        assert_eq!(err.check, "ssl");
        assert_eq!(err.message, e.sanitized_message());
        assert!(!err.message.contains("internal.corp"));
    }

    /// Regression: a host whose port 443 could not be reached was reported
    /// as "Certificate validation failed", though no certificate was seen.
    #[tokio::test]
    async fn no_answer_on_443_is_an_inspection_failure() {
        let e = StatusClient::new()
            .fetch_certificate_info("127.0.0.1")
            .await
            .unwrap_err();
        assert!(matches!(e, SeerError::SslError(_)), "{e:?}");
        assert_eq!(sub_check_error("ssl", &e).message, "SSL inspection failed");
    }
}
