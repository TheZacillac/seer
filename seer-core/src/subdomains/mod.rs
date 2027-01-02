//! Subdomain enumeration via Certificate Transparency logs.
//!
//! CT aggregators are operationally flaky, so enumeration is resilient on two
//! axes: per-source retries that understand crt.sh's transient 404/429/HTML
//! responses, and an ordered chain of independent sources (crt.sh, then
//! certspotter) so a downed primary falls through to a fallback provider.
//!
//! Every request is bounded by the per-request timeout (`timeouts.ct_secs`,
//! 30s by default), and each source — its attempts, backoff, `Retry-After`
//! waits and pages together — by `SOURCE_BUDGET_TIMEOUTS` of them, so the
//! whole chain ends within that many timeouts per source. A paginated source
//! cut short (page cap, a failed later page, the budget) is returned with
//! [`SubdomainResult::truncated`] set. A caller with its own deadline
//! (seer-server) uses [`SubdomainEnumerator::enumerate_by`], which races the
//! fallback against a slow primary instead of running them one after another.
//!
//! Cert Spotter is asked anonymously unless `SEER_CERTSPOTTER_API_KEY`
//! ([`CERTSPOTTER_KEY_ENV`]) holds an SSLMate API key, which is then sent
//! as a Bearer token on each of its pages; crt.sh takes no key.

#[cfg(feature = "cli")]
mod baseline;
mod classify;
mod http;
mod issuance;
mod sources;

use std::collections::BTreeSet;
use std::pin::pin;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::time::Instant;
use tracing::{debug, instrument, warn};

#[cfg(feature = "cli")]
pub use baseline::{SubdomainBaseline, SubdomainBaselineDiff, SubdomainBaselines};
pub use classify::{
    classify_subdomains, ClassifiedSubdomain, SubdomainClassification, SubdomainStatus,
};
pub use issuance::{Issuance, IssuanceReport};

use crate::error::{Result, SeerError};
use sources::{Fetch, PaginationSpec, Source};

/// Result of subdomain enumeration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SubdomainResult {
    pub domain: String,
    pub subdomains: Vec<String>,
    /// Which CT source actually answered (crt.sh or the fallback).
    pub source: String,
    pub count: usize,
    /// True when the source stopped before its last page (page cap, a failed
    /// later page, or the time budget): names may be missing, so a baseline
    /// recorded from it is incomplete.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub truncated: bool,
}

/// The default per-request CT-log timeout (the `timeouts.ct_secs` default).
const DEFAULT_CT_TIMEOUT: Duration = Duration::from_secs(30);

/// Each source may spend at most this many per-request timeouts in total
/// (attempts, backoff, `Retry-After` and pages), so enumeration is bounded by
/// `SOURCE_BUDGET_TIMEOUTS × timeout × sources` — 3 minutes by default. It
/// used to have no overall bound: 4 attempts × 30s plus 30s `Retry-After`
/// waits, over crt.sh and each of up to 10 certspotter pages.
const SOURCE_BUDGET_TIMEOUTS: u32 = 3;

/// Under a deadline, how far into the time left the fallback sources start
/// alongside a primary that has not answered yet, as a fraction. The primary
/// keeps running until the deadline, and its answer wins when it comes.
/// A keyed fallback (a large quota) is asked after a third; a keyless
/// metered one (Cert Spotter's small hourly quota) only after two thirds,
/// so a crt.sh that is merely slow does not spend, on answers thrown away,
/// the quota an outage of crt.sh needs. A primary that fails outright hands
/// over at once either way.
const HEDGE_AFTER: (u32, u32) = (1, 3);
const HEDGE_AFTER_KEYLESS: (u32, u32) = (2, 3);

/// The environment variable holding an optional Cert Spotter (SSLMate) API
/// key. A secret, so it is not in `~/.seer/config.toml`.
pub const CERTSPOTTER_KEY_ENV: &str = "SEER_CERTSPOTTER_API_KEY";

/// Enumerates subdomains using Certificate Transparency logs.
#[derive(Clone)]
pub struct SubdomainEnumerator {
    /// Per-request timeout; a source's budget is a multiple of it.
    timeout: Duration,
    /// Cert Spotter API key, sent with the fallback's requests when set.
    certspotter_key: Option<String>,
}

impl std::fmt::Debug for SubdomainEnumerator {
    // Hand-written so the API key never reaches a log line or panic message.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SubdomainEnumerator")
            .field("timeout", &self.timeout)
            .field(
                "certspotter_key",
                &self.certspotter_key.as_ref().map(|_| "<set>"),
            )
            .finish()
    }
}

/// A non-blank key, trimmed; blank means none.
fn clean_key(key: Option<String>) -> Option<String> {
    key.map(|k| k.trim().to_string()).filter(|k| !k.is_empty())
}

impl Default for SubdomainEnumerator {
    fn default() -> Self {
        Self::new()
    }
}

impl SubdomainEnumerator {
    /// An enumerator with the default 30s per-request timeout, and the Cert
    /// Spotter API key from `SEER_CERTSPOTTER_API_KEY` if that is set.
    pub fn new() -> Self {
        Self {
            timeout: DEFAULT_CT_TIMEOUT,
            certspotter_key: clean_key(std::env::var(CERTSPOTTER_KEY_ENV).ok()),
        }
    }

    /// Sets (or, with `None`, clears) the Cert Spotter API key. Without one,
    /// Cert Spotter is asked anonymously, which its terms allow for personal
    /// or evaluation use at a low hourly limit.
    pub fn with_certspotter_key(mut self, key: Option<String>) -> Self {
        self.certspotter_key = clean_key(key);
        self
    }

    /// Builds an enumerator honoring `~/.seer/config.toml`: the per-request
    /// timeout is `timeouts.ct_secs` (clamped to 1–120s).
    pub fn from_config(config: &crate::config::SeerConfig) -> Self {
        Self::new().with_timeout(config.ct_timeout())
    }

    /// Sets the per-request timeout (each source's budget scales with it).
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// The default CT sources, Cert Spotter carrying this enumerator's key.
    fn sources(&self) -> Vec<Source> {
        sources::default_sources(self.certspotter_key.as_deref())
    }

    /// Discover subdomains for a domain using Certificate Transparency logs.
    ///
    /// Queries CT-log aggregators (crt.sh first, certspotter as a fallback) to
    /// find certificates issued for subdomains of the given domain. Returns a
    /// deduplicated, sorted list of discovered subdomains.
    ///
    /// # Arguments
    /// * `domain` - The domain name to enumerate subdomains for (e.g., "example.com")
    ///
    /// # Returns
    /// * `Ok(SubdomainResult)` - List of discovered subdomains
    /// * `Err(SeerError)` - If every CT source failed
    #[instrument(skip(self), fields(domain = %domain))]
    pub async fn enumerate(&self, domain: &str) -> Result<SubdomainResult> {
        let domain = crate::validation::normalize_domain(domain)?;
        debug!(domain = %domain, "Enumerating subdomains via CT logs");
        enumerate_with_sources(&domain, &self.sources(), self.timeout, None).await
    }

    /// [`enumerate`](Self::enumerate), finished by `end`, for a caller with
    /// a deadline of its own (seer-server's request timeout). crt.sh may run
    /// until `end`; once a third of the time is gone without its answer (two
    /// thirds when no Cert Spotter key is set, to spare its small keyless
    /// quota), Cert Spotter is asked alongside it, and its answer is used
    /// only if crt.sh has none by `end`. A crt.sh that fails outright hands
    /// over at once. So a slow crt.sh is neither cut short nor left to use
    /// the whole deadline alone.
    #[instrument(skip(self), fields(domain = %domain))]
    pub async fn enumerate_by(
        &self,
        domain: &str,
        end: std::time::Instant,
    ) -> Result<SubdomainResult> {
        let domain = crate::validation::normalize_domain(domain)?;
        let end = Instant::from_std(end);
        enumerate_with_sources(&domain, &self.sources(), self.timeout, Some(end)).await
    }
}

/// The subdomains from `srcs`: each in order, the first that yields a
/// parseable response winning, or with an `end`, the first raced against the
/// rest as [`SubdomainEnumerator::enumerate_by`] describes.
async fn enumerate_with_sources(
    domain: &str,
    srcs: &[Source],
    timeout: Duration,
    end: Option<Instant>,
) -> Result<SubdomainResult> {
    let (Some(end), Some((first, rest))) = (end, srcs.split_first()) else {
        return in_order(domain, srcs, timeout, end).await;
    };
    if rest.is_empty() {
        return in_order(domain, srcs, timeout, Some(end)).await;
    }
    let now = Instant::now();
    let budget = http::Budget {
        timeout,
        deadline: (now + timeout * SOURCE_BUDGET_TIMEOUTS).min(end),
    };
    let (after, of) = if rest.iter().any(|s| s.metered && s.bearer.is_none()) {
        HEDGE_AFTER_KEYLESS
    } else {
        HEDGE_AFTER
    };
    let hedge_at = now + end.saturating_duration_since(now) * after / of;
    let mut primary = pin!(fetch_source(domain, first, budget));
    let fallback = in_order(domain, rest, timeout, Some(end));

    let early = tokio::select! {
        fetched = &mut primary => Some(fetched),
        () = tokio::time::sleep_until(hedge_at) => None,
    };
    match early {
        Some(Ok(found)) => return Ok(found_result(domain, first, found)),
        Some(Err(e)) => {
            unavailable(first, &e);
            return fallback.await;
        }
        None => debug!(
            source = first.name,
            "CT source slow; asking the fallback alongside"
        ),
    }
    let mut fallback = pin!(fallback);
    tokio::select! {
        fetched = &mut primary => match fetched {
            Ok(found) => Ok(found_result(domain, first, found)),
            Err(e) => {
                unavailable(first, &e);
                fallback.await
            }
        },
        backup = &mut fallback => match primary.await {
            Ok(found) => Ok(found_result(domain, first, found)),
            Err(e) => {
                unavailable(first, &e);
                backup
            }
        },
    }
}

/// Try each source in order, returning the first that yields a parseable
/// response. Records the last error so a total failure surfaces a real cause.
/// Each source runs under its own `SOURCE_BUDGET_TIMEOUTS` budget, so a
/// primary that eats its whole budget still leaves the fallback its share,
/// and none runs past `end`.
async fn in_order(
    domain: &str,
    srcs: &[Source],
    timeout: Duration,
    end: Option<Instant>,
) -> Result<SubdomainResult> {
    let mut last_err: Option<SeerError> = None;

    for src in srcs {
        let mut deadline = Instant::now() + timeout * SOURCE_BUDGET_TIMEOUTS;
        if let Some(end) = end {
            deadline = deadline.min(end);
        }
        match fetch_source(domain, src, http::Budget { timeout, deadline }).await {
            Ok(found) => return Ok(found_result(domain, src, found)),
            Err(e) => {
                unavailable(src, &e);
                last_err = Some(e);
            }
        }
    }

    Err(last_err.unwrap_or_else(|| {
        SeerError::HttpError(
            "All Certificate Transparency sources are currently unavailable; try again shortly"
                .into(),
        )
    }))
}

/// One source's names, and whether it stopped before its last page.
async fn fetch_source(
    domain: &str,
    src: &Source,
    budget: http::Budget,
) -> Result<(Vec<String>, bool)> {
    match &src.fetch {
        Fetch::Paged(spec) => fetch_paginated(domain, src, spec, budget).await,
        Fetch::Single { build_url, parse } => {
            let url = build_url(&src.base, domain);
            let body = http::fetch_with_retry(
                &url,
                src.bearer.as_deref(),
                src.retries_rate_limit(),
                budget,
            )
            .await?;
            parse(&body).map(|names| (names, false))
        }
    }
}

fn found_result(
    domain: &str,
    src: &Source,
    (names, truncated): (Vec<String>, bool),
) -> SubdomainResult {
    let mut result = build_result(domain, names, src.name);
    result.truncated = truncated;
    result
}

fn unavailable(src: &Source, e: &SeerError) {
    warn!(source = src.name, error = %e, "CT source unavailable or unparseable, trying next");
}

/// Fetches a cursor-paginated source page by page, accumulating DNS names until
/// the cursor is exhausted or `max_pages` is reached, every page within the
/// source's `budget`. A failure on the FIRST page propagates (the source is
/// down — let the chain fall through); a failure on a LATER page returns what
/// was gathered so far rather than discarding the earlier pages. A page whose
/// `Link` header says the next one is empty ends it, as an empty page does.
/// Returns the names and whether pagination stopped before the last page.
async fn fetch_paginated(
    domain: &str,
    src: &Source,
    spec: &PaginationSpec,
    budget: http::Budget,
) -> Result<(Vec<String>, bool)> {
    let (base, bearer) = (&src.base, src.bearer.as_deref());
    let mut names = Vec::new();
    let mut cursor: Option<String> = None;

    for page_num in 0..spec.max_pages {
        let url = (spec.url_after)(base, domain, cursor.as_deref());
        let (page, last) = match http::fetch_page_with_retry(
            &url,
            bearer,
            src.retries_rate_limit(),
            budget,
        )
        .await
        .and_then(|(body, last)| Ok(((spec.parse_page)(&body)?, last)))
        {
            Ok(page) => page,
            Err(e) if page_num == 0 => return Err(e),
            Err(e) => {
                warn!(error = %e, page = page_num, "pagination stopped early; returning partial results");
                return Ok((names, true));
            }
        };

        if page.names.is_empty() {
            return Ok((names, false));
        }
        names.extend(page.names);
        // The server says the next page is empty: no need to ask for it.
        if last {
            return Ok((names, false));
        }

        match page.next_cursor {
            Some(next) => cursor = Some(next),
            None => return Ok((names, false)),
        }
    }

    // The page cap was reached with a cursor still pointing at more.
    Ok((names, true))
}

/// Filter and normalize raw certificate names into the final subdomain list:
/// keep only names under `domain`, strip a wildcard's `*.` (a certificate for
/// `*.dev.example.com` reveals `dev.example.com`), drop the apex itself, and
/// reject anything that isn't a syntactically valid hostname.
fn build_result(domain: &str, raw_names: Vec<String>, source: &str) -> SubdomainResult {
    let mut subdomains = BTreeSet::new();

    for name in raw_names {
        let name = name.trim().to_lowercase();
        let name = name.strip_prefix("*.").unwrap_or(&name);
        if crate::dns::in_zone(name, domain) && !name.contains('*') {
            subdomains.insert(name.to_string());
        }
    }

    // The apex itself is not a subdomain.
    subdomains.remove(domain);

    let subdomains: Vec<String> = subdomains
        .into_iter()
        .filter(|s| {
            !s.is_empty()
                && s.len() <= 253
                // Underscores are valid in DNS names (RFC 8552 service labels,
                // e.g. `_acme-challenge`, `_dmarc`) and appear in CT-log SANs;
                // matches the charset normalize_domain accepts on input, so they
                // are not silently dropped here.
                && s.chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '_')
                && !s.contains("..")
                && !s.starts_with('.')
                && !s.starts_with('-')
        })
        .collect();

    let count = subdomains.len();
    SubdomainResult {
        domain: domain.to_string(),
        subdomains,
        source: source.to_string(),
        count,
        truncated: false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wiremock::matchers::method;
    use wiremock::{Mock, MockServer, ResponseTemplate};

    /// Per-request timeout for the mock-server tests: long enough for the
    /// retry backoff (0.5 + 1 + 2 s) to fit in a source's budget.
    const TEST_TIMEOUT: Duration = Duration::from_secs(5);

    #[test]
    fn test_subdomain_result_serialization() {
        let result = SubdomainResult {
            domain: "example.com".to_string(),
            subdomains: vec![
                "api.example.com".to_string(),
                "mail.example.com".to_string(),
            ],
            source: "crt.sh (Certificate Transparency)".to_string(),
            count: 2,
            truncated: false,
        };
        let json = serde_json::to_string(&result).unwrap();
        assert!(json.contains("api.example.com"));
        assert!(json.contains("mail.example.com"));
        assert!(json.contains("crt.sh"));
    }

    #[test]
    fn test_subdomain_enumerator_default() {
        let _ = SubdomainEnumerator::default();
    }

    #[test]
    fn build_result_filters_and_dedups() {
        let raw = vec![
            "example.com".to_string(),       // apex — dropped
            "API.example.com".to_string(),   // lowercased
            "api.example.com".to_string(),   // dup
            "*.example.com".to_string(),     // wildcard of the apex — dropped
            "*.dev.example.com".to_string(), // wildcard — reveals dev
            "*.evilexample.com".to_string(), // off-domain wildcard — dropped
            "a.*.example.com".to_string(),   // interior wildcard — dropped
            "evil.com".to_string(),          // off-domain — dropped
            "ok.example.com".to_string(),
        ];
        let r = build_result("example.com", raw, "test");
        assert_eq!(
            r.subdomains,
            vec!["api.example.com", "dev.example.com", "ok.example.com"]
        );
        assert_eq!(r.count, 3);
        assert_eq!(r.source, "test");
    }

    #[test]
    fn build_result_keeps_underscore_service_labels() {
        // RFC 8552 service labels (routinely present in CT-log SANs) must not be
        // silently dropped by the hostname-charset filter.
        let raw = vec![
            "_acme-challenge.example.com".to_string(),
            "_dmarc.example.com".to_string(),
            "www.example.com".to_string(),
        ];
        let r = build_result("example.com", raw, "test");
        assert!(r
            .subdomains
            .contains(&"_acme-challenge.example.com".to_string()));
        assert!(r.subdomains.contains(&"_dmarc.example.com".to_string()));
        assert!(r.subdomains.contains(&"www.example.com".to_string()));
        assert_eq!(r.count, 3);
    }

    /// The headline regression: when the primary source rate-limits (429, the
    /// crt.sh failure mode behind the reported `zac.app` 404), enumeration must
    /// fall through to the fallback source instead of erroring out.
    #[tokio::test]
    async fn falls_back_to_second_source_when_primary_rate_limits() {
        let primary = MockServer::start().await;
        Mock::given(method("GET"))
            // Retry-After: 0 keeps the retry budget from sleeping in the test.
            .respond_with(ResponseTemplate::new(429).insert_header("retry-after", "0"))
            .mount(&primary)
            .await;

        let fallback = MockServer::start().await;
        let body = r#"[{"dns_names":["api.example.com","example.com"]}]"#;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_body_string(body))
            .mount(&fallback)
            .await;

        let srcs = vec![
            Source {
                name: "primary",
                base: primary.uri(),
                fetch: Fetch::Single {
                    build_url: |b, d| format!("{}/?q={}", b, d),
                    parse: sources::parse_crtsh,
                },
                bearer: None,
                metered: false,
            },
            Source {
                name: "fallback",
                base: fallback.uri(),
                fetch: Fetch::Single {
                    build_url: |b, d| format!("{}/?domain={}", b, d),
                    parse: |b| Ok(sources::parse_certspotter_page(b)?.names),
                },
                bearer: None,
                metered: false,
            },
        ];

        let result = enumerate_with_sources("example.com", &srcs, TEST_TIMEOUT, None)
            .await
            .unwrap();
        assert_eq!(result.source, "fallback");
        assert_eq!(result.subdomains, vec!["api.example.com"]);
    }

    /// When every source is down, the error should be the friendly exhaustion
    /// message, not a silent empty success.
    #[tokio::test]
    async fn errors_when_all_sources_unavailable() {
        let down = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(503))
            .mount(&down)
            .await;

        let srcs = vec![Source {
            name: "only",
            base: down.uri(),
            fetch: Fetch::Single {
                build_url: |b, d| format!("{}/?q={}", b, d),
                parse: sources::parse_crtsh,
            },
            bearer: None,
            metered: false,
        }];

        let err = enumerate_with_sources("example.com", &srcs, TEST_TIMEOUT, None).await;
        assert!(err.is_err());
    }

    /// A paginated source must follow the `after=` cursor and accumulate names
    /// across pages instead of silently truncating to the first page.
    #[tokio::test]
    async fn paginated_source_follows_cursor_across_pages() {
        use wiremock::matchers::{query_param, query_param_is_missing};

        let server = MockServer::start().await;

        // Page 1 (no cursor): id 100 -> next cursor "100".
        Mock::given(method("GET"))
            .and(query_param_is_missing("after"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_string(r#"[{"id":"100","dns_names":["a.example.com"]}]"#),
            )
            .mount(&server)
            .await;

        // Page 2 (after=100): id 200 -> next cursor "200".
        Mock::given(method("GET"))
            .and(query_param("after", "100"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_string(r#"[{"id":"200","dns_names":["b.example.com"]}]"#),
            )
            .mount(&server)
            .await;

        // Page 3 (after=200): empty -> pagination ends.
        Mock::given(method("GET"))
            .and(query_param("after", "200"))
            .respond_with(ResponseTemplate::new(200).set_body_string("[]"))
            .mount(&server)
            .await;

        let srcs = vec![Source {
            name: "paged",
            base: server.uri(),
            fetch: Fetch::Paged(PaginationSpec {
                url_after: |base, domain, after| {
                    let mut url = format!("{}/v1/issuances?domain={}", base, domain);
                    if let Some(c) = after {
                        url.push_str("&after=");
                        url.push_str(c);
                    }
                    url
                },
                parse_page: sources::parse_certspotter_page,
                max_pages: 10,
            }),
            bearer: None,
            metered: false,
        }];

        let result = enumerate_with_sources("example.com", &srcs, TEST_TIMEOUT, None)
            .await
            .unwrap();
        assert_eq!(
            result.subdomains,
            vec!["a.example.com", "b.example.com"],
            "names from both pages must be accumulated"
        );
        assert!(!result.truncated, "pagination ran to the end");
    }

    fn paged_source(base: String, max_pages: usize) -> Source {
        Source {
            name: "paged",
            base,
            fetch: Fetch::Paged(PaginationSpec {
                url_after: |base, domain, after| match after {
                    Some(c) => format!("{base}/v1/issuances?domain={domain}&after={c}"),
                    None => format!("{base}/v1/issuances?domain={domain}"),
                },
                parse_page: sources::parse_certspotter_page,
                max_pages,
            }),
            bearer: None,
            metered: false,
        }
    }

    /// Regression (INT-6, third review): a domain whose issuances fit on one
    /// page cost a second request for the empty page after it, though Cert
    /// Spotter's `Link` header says there is none (anonymous callers get 10
    /// requests).
    #[tokio::test]
    async fn a_link_marked_results_false_ends_pagination_without_another_request() {
        use wiremock::matchers::{query_param, query_param_is_missing};

        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(query_param_is_missing("after"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header(
                        "link",
                        r#"<https://api.certspotter.com/v1/issuances?after=100>; rel="next"; results="false""#,
                    )
                    .set_body_string(r#"[{"id":"100","dns_names":["a.example.com"]}]"#),
            )
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(query_param("after", "100"))
            .respond_with(ResponseTemplate::new(200).set_body_string("[]"))
            .expect(0)
            .mount(&server)
            .await;

        let srcs = vec![paged_source(server.uri(), 10)];
        let result = enumerate_with_sources("example.com", &srcs, TEST_TIMEOUT, None)
            .await
            .unwrap();
        assert_eq!(result.subdomains, vec!["a.example.com"]);
        assert!(!result.truncated);
    }

    /// A Cert Spotter key reaches every page as a Bearer token, and a source
    /// without one sends no Authorization header at all.
    #[tokio::test]
    async fn certspotter_key_is_sent_as_bearer_on_every_page() {
        use wiremock::matchers::{header, query_param, query_param_is_missing};

        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(header("authorization", "Bearer test-key"))
            .and(query_param_is_missing("after"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_string(r#"[{"id":"1","dns_names":["a.example.com"]}]"#),
            )
            .expect(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(header("authorization", "Bearer test-key"))
            .and(query_param("after", "1"))
            .respond_with(ResponseTemplate::new(200).set_body_string("[]"))
            .expect(1)
            .mount(&server)
            .await;

        let mut src = paged_source(server.uri(), 10);
        src.bearer = Some("test-key".into());
        let result = enumerate_with_sources("example.com", &[src], TEST_TIMEOUT, None)
            .await
            .unwrap();
        assert_eq!(result.subdomains, vec!["a.example.com"]);

        let anon = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_body_string("[]"))
            .mount(&anon)
            .await;
        enumerate_with_sources(
            "example.com",
            &[paged_source(anon.uri(), 10)],
            TEST_TIMEOUT,
            None,
        )
        .await
        .unwrap();
        let requests = anon.received_requests().await.unwrap();
        assert!(requests
            .iter()
            .all(|r| !r.headers.contains_key("authorization")));
    }

    /// A rejected key is not retried, and the error names the variable to fix
    /// without echoing the key.
    #[tokio::test]
    async fn rejected_certspotter_key_names_the_env_var() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(401))
            .expect(1)
            .mount(&server)
            .await;
        let mut src = paged_source(server.uri(), 10);
        src.bearer = Some("secret-key".into());
        let err = enumerate_with_sources("example.com", &[src], TEST_TIMEOUT, None)
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains(CERTSPOTTER_KEY_ENV), "{err}");
        assert!(!err.contains("secret-key"), "{err}");
    }

    #[test]
    fn certspotter_key_is_trimmed_blank_is_none_and_debug_hides_it() {
        let e = SubdomainEnumerator::new().with_certspotter_key(Some("  k123 \n".into()));
        assert_eq!(e.certspotter_key.as_deref(), Some("k123"));
        let dbg = format!("{e:?}");
        assert!(!dbg.contains("k123") && dbg.contains("<set>"), "{dbg}");
        let blank = SubdomainEnumerator::new().with_certspotter_key(Some("   ".into()));
        assert!(blank.certspotter_key.is_none());
    }

    /// A source cut short by its page cap (cursor still pointing at more) or
    /// by a failed later page is marked truncated, so a baseline recorded
    /// from it is known to be incomplete.
    #[tokio::test]
    async fn paginated_source_cut_short_is_truncated() {
        use wiremock::matchers::{query_param, query_param_is_missing};

        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(query_param_is_missing("after"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_string(r#"[{"id":"100","dns_names":["a.example.com"]}]"#),
            )
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(query_param("after", "100"))
            .respond_with(ResponseTemplate::new(400))
            .mount(&server)
            .await;

        // Page cap of 1 with a next cursor.
        let srcs = vec![paged_source(server.uri(), 1)];
        let result = enumerate_with_sources("example.com", &srcs, TEST_TIMEOUT, None)
            .await
            .unwrap();
        assert_eq!(result.subdomains, vec!["a.example.com"]);
        assert!(result.truncated);

        // Page 2 fails (terminal 400): partial names, truncated.
        let srcs = vec![paged_source(server.uri(), 10)];
        let result = enumerate_with_sources("example.com", &srcs, TEST_TIMEOUT, None)
            .await
            .unwrap();
        assert_eq!(result.subdomains, vec!["a.example.com"]);
        assert!(result.truncated);
    }

    /// A slow primary (`delay`, with one name) and a fallback that answers
    /// at once, as the default `crt.sh` then Cert Spotter.
    async fn slow_then_fast(delay: Duration) -> (MockServer, MockServer, Vec<Source>) {
        let slow = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_string(r#"[{"name_value":"p.example.com"}]"#)
                    .set_delay(delay),
            )
            .mount(&slow)
            .await;
        let fallback = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(
                ResponseTemplate::new(200).set_body_string(r#"[{"dns_names":["c.example.com"]}]"#),
            )
            .mount(&fallback)
            .await;
        let srcs = vec![
            Source {
                name: "slow",
                base: slow.uri(),
                fetch: Fetch::Single {
                    build_url: |b, d| format!("{}/?q={}", b, d),
                    parse: sources::parse_crtsh,
                },
                bearer: None,
                metered: false,
            },
            Source {
                name: "fallback",
                base: fallback.uri(),
                fetch: Fetch::Single {
                    build_url: |b, d| format!("{}/?domain={}", b, d),
                    parse: |b| Ok(sources::parse_certspotter_page(b)?.names),
                },
                bearer: None,
                metered: false,
            },
        ];
        (slow, fallback, srcs)
    }

    /// Regression: seer-server's request deadline (30 s) was no longer than
    /// crt.sh's per-request timeout, so a slow crt.sh used all of it and
    /// the route returned 504 without asking Cert Spotter. With an end, the
    /// fallback is asked alongside and answers by it.
    #[tokio::test]
    async fn a_primary_that_never_answers_leaves_the_fallback_answer() {
        let (_slow, _fallback, srcs) = slow_then_fast(Duration::from_secs(30)).await;
        let overall = Duration::from_millis(1500);
        let started = std::time::Instant::now();
        let end = Instant::now() + overall;
        let result =
            enumerate_with_sources("example.com", &srcs, Duration::from_secs(30), Some(end))
                .await
                .unwrap();
        assert_eq!(result.source, "fallback");
        assert!(
            started.elapsed() < overall + Duration::from_millis(500),
            "took {:?}",
            started.elapsed()
        );
    }

    /// Regression: with a fixed two-thirds share, a crt.sh answer that came
    /// after it was dropped for Cert Spotter's, which can list fewer names.
    /// Now the primary runs to the end, and its late answer wins.
    #[tokio::test]
    async fn a_slow_primary_answer_before_the_end_wins_over_the_fallback() {
        let (_slow, _fallback, srcs) = slow_then_fast(Duration::from_millis(1200)).await;
        let end = Instant::now() + Duration::from_millis(1500);
        let result =
            enumerate_with_sources("example.com", &srcs, Duration::from_secs(30), Some(end))
                .await
                .unwrap();
        assert_eq!(result.source, "slow");
        assert_eq!(result.subdomains, vec!["p.example.com"]);
    }

    /// Regression (SRV-2): keyless, Cert Spotter was asked once a third of
    /// the window had gone, so every crt.sh answer slower than that spent
    /// its small hourly quota on an answer then thrown away. Keyless, it is
    /// now asked only after two thirds; keyed, after one.
    #[tokio::test]
    async fn a_keyless_metered_fallback_is_spared_a_primary_that_answers_by_two_thirds() {
        for keyed in [false, true] {
            let (_slow, fallback, mut srcs) = slow_then_fast(Duration::from_millis(800)).await;
            srcs[1].metered = true;
            srcs[1].bearer = keyed.then(|| "k".to_string());
            let end = Instant::now() + Duration::from_millis(1500);
            let result =
                enumerate_with_sources("example.com", &srcs, Duration::from_secs(30), Some(end))
                    .await
                    .unwrap();
            assert_eq!(result.source, "slow");
            let asked = fallback.received_requests().await.unwrap().len();
            assert_eq!(asked, usize::from(keyed), "keyed={keyed}");
        }
    }

    /// Keyless, a metered source's 429 is its spent quota: one request,
    /// not four.
    #[tokio::test]
    async fn a_keyless_metered_429_is_not_retried() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(429).insert_header("retry-after", "0"))
            .expect(1)
            .mount(&server)
            .await;
        let mut src = paged_source(server.uri(), 10);
        src.metered = true;
        assert!(
            enumerate_with_sources("example.com", &[src], TEST_TIMEOUT, None)
                .await
                .is_err()
        );
    }

    /// Regression: enumeration had no overall bound (4 attempts × 30s plus
    /// 30s Retry-After waits per request). A source that never answers now
    /// gives up after its budget and the chain moves on.
    #[tokio::test]
    async fn a_hanging_source_is_bounded_by_its_budget() {
        let hanging = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_string("[]")
                    .set_delay(Duration::from_secs(30)),
            )
            .mount(&hanging)
            .await;
        let fallback = MockServer::start().await;
        Mock::given(method("GET"))
            .respond_with(
                ResponseTemplate::new(200).set_body_string(r#"[{"dns_names":["b.example.com"]}]"#),
            )
            .mount(&fallback)
            .await;

        let srcs = vec![
            Source {
                name: "hanging",
                base: hanging.uri(),
                fetch: Fetch::Single {
                    build_url: |b, d| format!("{}/?q={}", b, d),
                    parse: sources::parse_crtsh,
                },
                bearer: None,
                metered: false,
            },
            Source {
                name: "fallback",
                base: fallback.uri(),
                fetch: Fetch::Single {
                    build_url: |b, d| format!("{}/?domain={}", b, d),
                    parse: |b| Ok(sources::parse_certspotter_page(b)?.names),
                },
                bearer: None,
                metered: false,
            },
        ];
        let timeout = Duration::from_millis(200);
        let started = std::time::Instant::now();
        let result = enumerate_with_sources("example.com", &srcs, timeout, None)
            .await
            .unwrap();
        let elapsed = started.elapsed();
        assert_eq!(result.source, "fallback");
        // The hanging source's budget is 3 timeouts (600ms) plus backoff that
        // fits in it; far below a single 30s response.
        assert!(
            elapsed < Duration::from_secs(5),
            "enumeration took {elapsed:?}"
        );
    }

    #[test]
    fn from_config_takes_the_ct_timeout() {
        let mut config = crate::config::SeerConfig::default();
        config.timeouts.ct_secs = 45;
        assert_eq!(
            SubdomainEnumerator::from_config(&config).timeout,
            Duration::from_secs(45)
        );
        assert_eq!(SubdomainEnumerator::new().timeout, DEFAULT_CT_TIMEOUT);
    }
}
