//! Shared HTTP fetch + retry logic for Certificate Transparency sources.
//!
//! CT-log aggregators (crt.sh in particular) are operationally flaky: under
//! load they return a grab-bag of transient failures — 502/503/504, but also
//! **404** and **429**, and sometimes a `200` carrying an nginx/Cloudflare HTML
//! error page instead of JSON. The standard REST convention ("5xx transient,
//! 4xx your fault") does not hold here, so [`classify_status`] is deliberately
//! tuned to crt.sh's reality: 404 and 429 are treated as retryable.

use std::time::Duration;

use reqwest::StatusCode;
use tokio::time::Instant;
use tracing::debug;

use crate::error::{Result, SeerError};
use crate::http::{read_body_capped, BodyReadError, Overflow};

/// The time limits one CT-log fetch runs under: each attempt (connect + full
/// streaming read) is bounded by `timeout`, and the attempts, their backoff
/// and any `Retry-After` all end by `deadline`.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Budget {
    pub timeout: Duration,
    pub deadline: Instant,
}

impl Budget {
    /// Time left before the deadline (zero once it has passed).
    fn remaining(&self) -> Duration {
        self.deadline.saturating_duration_since(Instant::now())
    }
}

/// Retry budget. CT aggregators are down often enough that a thin 3-attempt
/// budget exhausts before a bad spell clears; 4 attempts with capped
/// exponential backoff rides over most transient failures before the caller
/// falls through to the next source.
const MAX_ATTEMPTS: u32 = 4;
const RETRY_BASE_BACKOFF: Duration = Duration::from_millis(500);
const MAX_BACKOFF: Duration = Duration::from_secs(8);

/// Upper bound on how long we'll honor a server's `Retry-After` before giving
/// up on that source — a hostile or broken server can't park us indefinitely.
const MAX_RETRY_AFTER: Duration = Duration::from_secs(30);

/// Maximum response size for CT log queries (10 MB).
const MAX_CT_RESPONSE_SIZE: usize = 10 * 1024 * 1024;

/// Builds the HTTP client for one CT log request, pinned to the addresses the
/// SSRF guard vetted for `url`.
///
/// The CT hosts are constants, but a constant hostname still resolves through
/// DNS: every outbound leg goes through [`crate::net::validate_http_url`]
/// (http/https, no credentials, ports 80/443, reserved ranges refused) and
/// connects to the vetted addresses, so a poisoned or rebinding answer cannot
/// point the fetch at an internal host. Pinning is per address set, so the
/// client is built per request (the TLS config is shared, see
/// `net::client_builder`).
///
/// Redirects are disabled (`net::client_builder`): a compromised or hijacked
/// CT aggregator could otherwise answer 30x and re-target the fetch; any
/// redirect surfaces as a non-success status instead. The client's timeout
/// is the configurable ceiling; each request sets its own, shorter one from
/// its [`Budget`].
async fn client_for(url: &str) -> Result<reqwest::Client> {
    let parsed = reqwest::Url::parse(url)
        .map_err(|e| SeerError::HttpError(format!("invalid CT log URL: {e}")))?;
    let mut builder = crate::net::client_builder(Duration::from_secs(crate::config::MAX_CT_SECS))
        .user_agent(crate::net::USER_AGENT);
    if !is_test_fixture(&parsed) {
        let addrs = crate::net::validate_http_url(&parsed).await?;
        let host = parsed
            .host_str()
            .ok_or_else(|| SeerError::HttpError("CT log URL has no host".into()))?;
        builder = builder.resolve_to_addrs(host, &addrs);
    }
    builder
        .build()
        .map_err(|e| SeerError::HttpError(format!("failed to build HTTP client: {e}")))
}

/// Test seam: a loopback IP literal (the wiremock fixtures) is fetched
/// unvalidated. Always `false` outside `#[cfg(test)]` builds.
fn is_test_fixture(url: &reqwest::Url) -> bool {
    #[cfg(test)]
    {
        match url.host() {
            Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
            Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
            _ => false,
        }
    }
    #[cfg(not(test))]
    {
        let _ = url;
        false
    }
}

/// How a CT-log HTTP status should be treated by the retry loop.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub(crate) enum StatusClass {
    /// 2xx — use the body.
    Ok,
    /// Transient for CT aggregators — retry (incl. 404, 429, and all 5xx).
    Retry,
    /// A genuine client error (400/403/...) — retrying won't help.
    Terminal,
}

/// Classify a CT-log HTTP status. Unlike a generic REST client, **404 and 429
/// are retryable** here: crt.sh serves both as transient infrastructure
/// hiccups (overloaded backend / rate limiting), not as "this domain has no
/// data" — an empty result set comes back as `200` with an empty JSON array.
pub(crate) fn classify_status(status: StatusCode) -> StatusClass {
    if status.is_success() {
        StatusClass::Ok
    } else if status.is_server_error()
        || status == StatusCode::NOT_FOUND
        || status == StatusCode::TOO_MANY_REQUESTS
    {
        StatusClass::Retry
    } else {
        StatusClass::Terminal
    }
}

/// True if `body` plausibly contains a JSON document (first non-whitespace byte
/// is `[` or `{`). crt.sh sometimes answers `200` with an HTML error page; that
/// body should be retried, not handed to the JSON parser as a terminal failure.
pub(crate) fn looks_like_json(body: &[u8]) -> bool {
    matches!(
        body.iter().find(|b| !b.is_ascii_whitespace()),
        Some(b'[') | Some(b'{')
    )
}

/// Parse a `Retry-After` header value containing delay-seconds. HTTP-date form
/// is not supported (CT aggregators use delta-seconds); capped at
/// `MAX_RETRY_AFTER`.
fn parse_retry_after(value: &str) -> Option<Duration> {
    let secs: u64 = value.trim().parse().ok()?;
    Some(Duration::from_secs(secs).min(MAX_RETRY_AFTER))
}

enum FetchOutcome {
    Retryable {
        err: SeerError,
        retry_after: Option<Duration>,
    },
    /// A 429: retryable, unless the caller says a rate limit is final.
    RateLimited {
        err: SeerError,
        retry_after: Option<Duration>,
    },
    Terminal(SeerError),
}

/// Fetch `url`, retrying up to `MAX_ATTEMPTS` times on transient failures,
/// all within `budget`: each attempt gets at most the per-request timeout or
/// what is left before the deadline, and a backoff (or a server-supplied
/// `Retry-After`, preferred over exponential backoff) that would end past the
/// deadline stops the retries instead. `bearer` is an API key sent as
/// `Authorization: Bearer` (Cert Spotter's, when the user set one). With
/// `retry_rate_limit` false a 429 ends the fetch (a spent hourly quota).
pub(crate) async fn fetch_with_retry(
    url: &str,
    bearer: Option<&str>,
    retry_rate_limit: bool,
    budget: Budget,
) -> Result<Vec<u8>> {
    fetch_page_with_retry(url, bearer, retry_rate_limit, budget)
        .await
        .map(|(body, _)| body)
}

/// [`fetch_with_retry`], also saying whether the response's `Link` header
/// marks this as the last page: Cert Spotter sends
/// `rel="next"; results="false"` when the next page would be empty, which
/// spares the request that would find out.
pub(crate) async fn fetch_page_with_retry(
    url: &str,
    bearer: Option<&str>,
    retry_rate_limit: bool,
    budget: Budget,
) -> Result<(Vec<u8>, bool)> {
    let mut last_err: Option<SeerError> = None;
    for attempt in 0..MAX_ATTEMPTS {
        let timeout = budget.timeout.min(budget.remaining());
        if timeout.is_zero() {
            break;
        }
        match fetch_once(url, bearer, timeout).await {
            Ok(page) => return Ok(page),
            Err(FetchOutcome::Terminal(e)) => return Err(e),
            Err(FetchOutcome::RateLimited { err, .. }) if !retry_rate_limit => return Err(err),
            Err(
                FetchOutcome::Retryable { err, retry_after }
                | FetchOutcome::RateLimited { err, retry_after },
            ) => {
                debug!(
                    attempt = attempt + 1,
                    max_attempts = MAX_ATTEMPTS,
                    error = %err,
                    "Transient CT log failure, retrying"
                );
                last_err = Some(err);
                if attempt + 1 < MAX_ATTEMPTS {
                    let backoff = retry_after.unwrap_or_else(|| {
                        (RETRY_BASE_BACKOFF * 2u32.pow(attempt)).min(MAX_BACKOFF)
                    });
                    if backoff >= budget.remaining() {
                        break;
                    }
                    tokio::time::sleep(backoff).await;
                }
            }
        }
    }
    Err(last_err
        .unwrap_or_else(|| SeerError::Timeout("CT log query ran out of its time budget".into())))
}

/// Single-attempt fetch under `timeout`. Splits failures into retryable vs
/// terminal so `fetch_with_retry` can decide whether another attempt is worth
/// making.
async fn fetch_once(
    url: &str,
    bearer: Option<&str>,
    timeout: Duration,
) -> std::result::Result<(Vec<u8>, bool), FetchOutcome> {
    let mut request = client_for(url)
        .await
        .map_err(FetchOutcome::Terminal)?
        .get(url)
        .timeout(timeout);
    if let Some(key) = bearer {
        request = request.bearer_auth(key);
    }
    let response = request.send().await.map_err(|e| FetchOutcome::Retryable {
        err: SeerError::HttpError(format!("CT log query failed: {}", e)),
        retry_after: None,
    })?;

    let status = response.status();
    match classify_status(status) {
        StatusClass::Ok => {}
        class => {
            let err = if bearer.is_some() && status == StatusCode::UNAUTHORIZED {
                SeerError::HttpError(format!(
                    "CT log refused the API key (status {status}); check {}",
                    super::CERTSPOTTER_KEY_ENV
                ))
            } else {
                SeerError::HttpError(format!("CT log returned status {}", status))
            };
            let retry_after = response
                .headers()
                .get(reqwest::header::RETRY_AFTER)
                .and_then(|v| v.to_str().ok())
                .and_then(parse_retry_after);
            return Err(if status == StatusCode::TOO_MANY_REQUESTS {
                FetchOutcome::RateLimited { err, retry_after }
            } else if class == StatusClass::Retry {
                FetchOutcome::Retryable { err, retry_after }
            } else {
                FetchOutcome::Terminal(err)
            });
        }
    }

    let last_page = response
        .headers()
        .get_all(reqwest::header::LINK)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .any(link_says_no_more);

    if let Some(content_length) = response.content_length() {
        if content_length as usize > MAX_CT_RESPONSE_SIZE {
            return Err(FetchOutcome::Terminal(SeerError::HttpError(format!(
                "CT log response too large: {} bytes (limit: {} bytes)",
                content_length, MAX_CT_RESPONSE_SIZE
            ))));
        }
    }

    // Stream the body under the size cap and a total-duration timeout (a
    // lying Content-Length or a trickling server can't force an unbounded
    // buffer or hang the caller). Only an oversized body is terminal.
    let body = read_body_capped(response, MAX_CT_RESPONSE_SIZE, timeout, Overflow::Reject)
        .await
        .map_err(|e| match e {
            BodyReadError::TooLarge => FetchOutcome::Terminal(SeerError::HttpError(format!(
                "CT log response too large (exceeds {} bytes)",
                MAX_CT_RESPONSE_SIZE
            ))),
            BodyReadError::Chunk(e) => FetchOutcome::Retryable {
                err: SeerError::HttpError(format!("Failed to read CT log response: {}", e)),
                retry_after: None,
            },
            BodyReadError::TimedOut => FetchOutcome::Retryable {
                err: SeerError::Timeout(format!("CT log body read timed out after {:?}", timeout)),
                retry_after: None,
            },
        })?;

    // A 200 carrying an HTML error page (crt.sh does this under load) is a
    // transient failure, not valid-but-unparseable data — retry rather than
    // surfacing a terminal parse error.
    if !looks_like_json(&body) {
        return Err(FetchOutcome::Retryable {
            err: SeerError::HttpError(
                "CT log returned a non-JSON body (likely a transient error page)".into(),
            ),
            retry_after: None,
        });
    }

    Ok((body, last_page))
}

/// Whether a `Link` header value has a `rel="next"` link marked
/// `results="false"` (Cert Spotter: the next page would be empty).
fn link_says_no_more(value: &str) -> bool {
    value.split(',').any(|link| {
        let params: Vec<String> = link
            .split(';')
            .skip(1)
            .map(|p| p.trim().to_ascii_lowercase().replace(' ', ""))
            .collect();
        params
            .iter()
            .any(|p| p == "rel=\"next\"" || p == "rel=next")
            && params
                .iter()
                .any(|p| p == "results=\"false\"" || p == "results=false")
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_link_marked_results_false_ends_pagination() {
        assert!(link_says_no_more(
            r#"<https://api.certspotter.com/v1/issuances?after=9>; rel="next"; results="false""#
        ));
        assert!(!link_says_no_more(
            r#"<https://api.certspotter.com/v1/issuances?after=9>; rel="next""#
        ));
        assert!(!link_says_no_more(
            r#"<https://x.test/>; rel="prev"; results="false""#
        ));
        assert!(!link_says_no_more(""));
    }

    #[test]
    fn status_404_and_429_are_retryable() {
        // The core of the bug: crt.sh's 404/429 are transient, not terminal.
        assert_eq!(classify_status(StatusCode::NOT_FOUND), StatusClass::Retry);
        assert_eq!(
            classify_status(StatusCode::TOO_MANY_REQUESTS),
            StatusClass::Retry
        );
    }

    #[test]
    fn server_errors_are_retryable() {
        assert_eq!(classify_status(StatusCode::BAD_GATEWAY), StatusClass::Retry);
        assert_eq!(
            classify_status(StatusCode::SERVICE_UNAVAILABLE),
            StatusClass::Retry
        );
        assert_eq!(
            classify_status(StatusCode::GATEWAY_TIMEOUT),
            StatusClass::Retry
        );
    }

    #[test]
    fn genuine_client_errors_are_terminal() {
        assert_eq!(
            classify_status(StatusCode::BAD_REQUEST),
            StatusClass::Terminal
        );
        assert_eq!(
            classify_status(StatusCode::FORBIDDEN),
            StatusClass::Terminal
        );
    }

    #[test]
    fn success_is_ok() {
        assert_eq!(classify_status(StatusCode::OK), StatusClass::Ok);
    }

    #[test]
    fn looks_like_json_accepts_arrays_and_objects() {
        assert!(looks_like_json(b"[{\"a\":1}]"));
        assert!(looks_like_json(b"  \n\t {\"a\":1}"));
    }

    #[test]
    fn looks_like_json_rejects_html_error_pages() {
        assert!(!looks_like_json(
            b"<html><body>502 Bad Gateway</body></html>"
        ));
        assert!(!looks_like_json(b""));
    }

    #[test]
    fn retry_after_parses_seconds_and_caps() {
        assert_eq!(parse_retry_after("0"), Some(Duration::ZERO));
        assert_eq!(parse_retry_after(" 5 "), Some(Duration::from_secs(5)));
        assert_eq!(parse_retry_after("not-a-number"), None);
        // Capped at MAX_RETRY_AFTER.
        assert_eq!(parse_retry_after("99999"), Some(MAX_RETRY_AFTER));
    }

    /// Regression: CT log fetches went straight to a shared client, the one
    /// outbound leg that skipped the SSRF guard and address pinning.
    #[tokio::test]
    async fn ct_urls_go_through_the_ssrf_guard() {
        for url in [
            "https://10.0.0.1/?q=example.com",
            "https://169.254.169.254/latest",
            "https://crt.sh:8443/?q=example.com",
            "https://user:pw@crt.sh/?q=example.com",
            "ftp://crt.sh/x",
        ] {
            assert!(client_for(url).await.is_err(), "{url}");
        }
        // A public literal needs no DNS and passes; so does the loopback
        // fixture seam.
        client_for("https://192.0.43.8/?q=example.com")
            .await
            .unwrap();
        client_for("http://127.0.0.1:9/x").await.unwrap();
    }
}
