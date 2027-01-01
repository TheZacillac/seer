//! Assessments: what a domain exposes and how well it is protected.
//! Subdomains from CT logs, a two-domain diff, CAA, email posture, HTTP
//! security headers, the graded audit, takeover exposure and look-alike
//! domains. All keyed. Headers, audit and diff connect to the host named
//! in the path; core resolves, vets and pins every address itself.

use axum::response::Response;
use seer_core::validation::{normalize_domain, normalize_host};
use seer_core::AuditOptions;
use serde::Deserialize;

use crate::call::Call;
use crate::edge::{self, PathParams, QueryParams};
use crate::error::ApiError;

/// Query parameters of `GET /subdomains/{domain}`.
#[derive(Debug, Deserialize)]
pub struct SubdomainsQuery {
    /// `true`: resolve and classify each name (live, dead, wildcard) and
    /// flag dangling CNAMEs. Only `true` and `false` are accepted.
    resolve: Option<bool>,
    /// Fan-out width of the resolve pass (1 to 50, default 10).
    concurrency: Option<usize>,
}

/// `GET /subdomains/{domain}`: names seen in Certificate Transparency
/// logs; with `resolve=true`, each one resolved and classified.
pub async fn subdomains(
    call: Call,
    PathParams(domain): PathParams<String>,
    QueryParams(query): QueryParams<SubdomainsQuery>,
) -> Result<Response, ApiError> {
    edge::domain(&domain)?;
    let concurrency = edge::concurrency(query.concurrency)?;
    let name = normalize_domain(&domain)?;
    let core = &call.state.core;
    if query.resolve.unwrap_or(false) {
        // A different answer shape, so a different cache entry.
        call.respond(
            &[&name, "resolved"],
            core.subdomains_resolved(&domain, concurrency, call.ct_deadline()),
        )
        .await
    } else {
        call.respond(
            &[&name, "names"],
            core.subdomains(&domain, call.ct_deadline()),
        )
        .await
    }
}

/// `GET /diff/{domain_a}/{domain_b}`: registration, DNS and TLS side by
/// side. Each name is compared as the exact host (`www.` kept).
pub async fn diff(
    call: Call,
    PathParams((domain_a, domain_b)): PathParams<(String, String)>,
) -> Result<Response, ApiError> {
    edge::domain(&domain_a)?;
    edge::domain(&domain_b)?;
    edge::public_literal(&domain_a, 443).await?;
    edge::public_literal(&domain_b, 443).await?;
    let a = normalize_host(&domain_a)?;
    let b = normalize_host(&domain_b)?;
    call.respond(&[&a, &b], call.state.core.diff(&domain_a, &domain_b))
        .await
}

/// `GET /caa/{domain}`: the CAA policy that applies to the exact host.
pub async fn caa(call: Call, PathParams(domain): PathParams<String>) -> Result<Response, ApiError> {
    edge::domain(&domain)?;
    let host = normalize_host(&domain)?;
    call.respond(&[&host], call.state.core.caa(&domain)).await
}

/// `GET /blocklist/{domain}`: the domain, its web addresses and its mail
/// hosts against the DNS blocklists.
pub async fn blocklist(
    call: Call,
    PathParams(domain): PathParams<String>,
) -> Result<Response, ApiError> {
    edge::domain(&domain)?;
    let name = normalize_domain(&domain)?;
    call.respond(&[&name], call.state.core.blocklist(&domain))
        .await
}

/// `GET /routing/{domain}`: origin AS, announced prefix and RPKI validity
/// of the domain's web, mail and nameserver addresses.
pub async fn routing(
    call: Call,
    PathParams(domain): PathParams<String>,
) -> Result<Response, ApiError> {
    edge::domain(&domain)?;
    let name = normalize_domain(&domain)?;
    call.respond(&[&name], call.state.core.routing(&domain))
        .await
}

/// `GET /posture/{domain}`: SPF, DMARC, MTA-STS, TLS-RPT, BIMI and DANE.
pub async fn posture(
    call: Call,
    PathParams(domain): PathParams<String>,
) -> Result<Response, ApiError> {
    edge::domain(&domain)?;
    let name = normalize_domain(&domain)?;
    call.respond(&[&name], call.state.core.posture(&domain))
        .await
}

/// `GET /headers/{domain}`: HTTP security headers, cookie flags and
/// version disclosure, from one HTTPS request to the host.
pub async fn headers(
    call: Call,
    PathParams(domain): PathParams<String>,
) -> Result<Response, ApiError> {
    edge::domain(&domain)?;
    edge::public_literal(&domain, 443).await?;
    let host = normalize_host(&domain)?;
    call.respond(&[&host], call.state.core.headers(&domain))
        .await
}

/// Query parameters of the audit, as seer-api's `/audit` takes them.
#[derive(Debug, Deserialize)]
pub struct AuditQuery {
    /// Comma-separated check or category names to run (default all).
    only: Option<String>,
    /// Comma-separated check or category names to leave out.
    skip: Option<String>,
    /// `false` leaves out the checks that ask outside services about the
    /// domain's addresses (default `true`).
    third_party: Option<bool>,
    /// `json` (default), `sarif` (SARIF 2.1.0) or `junit` (JUnit XML).
    #[serde(default)]
    format: AuditFormat,
}

/// The shape of an audit answer.
#[derive(Debug, Default, Clone, Copy, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AuditFormat {
    /// The report itself.
    #[default]
    Json,
    /// SARIF 2.1.0, for code-scanning tools.
    Sarif,
    /// JUnit XML, one suite per category.
    Junit,
}

/// `GET /audit/{domain}`: the graded security audit. Around forty
/// outbound requests, so it is a heavy route with its own deadline.
pub async fn audit(
    call: Call,
    PathParams(domain): PathParams<String>,
    QueryParams(query): QueryParams<AuditQuery>,
) -> Result<Response, ApiError> {
    edge::domain(&domain)?;
    let only = edge::audit_checks(query.only.as_deref())?;
    let skip = edge::audit_checks(query.skip.as_deref())?;
    edge::public_literal(&domain, 443).await?;
    // The host is the finer of the two names an audit uses.
    let host = normalize_host(&domain)?;
    let third_party = query.third_party.unwrap_or(true);
    // Everything that selects the answer is in the key. A name holding the
    // key separator is not a check, so core refuses it and nothing is cached.
    let (only_key, skip_key) = (only.join(","), skip.join(","));
    let format = query.format;
    let parts = [
        host.as_str(),
        match format {
            AuditFormat::Json => "json",
            AuditFormat::Sarif => "sarif",
            AuditFormat::Junit => "junit",
        },
        if third_party {
            "third_party"
        } else {
            "no_third_party"
        },
        &only_key,
        &skip_key,
    ];
    // Default for the rest: no opt-in checks and no active probes, which
    // only the CLI may run.
    let options = AuditOptions {
        only,
        skip,
        no_third_party: !third_party,
        ..AuditOptions::default()
    };
    let work = call.state.core.audit(&domain, options);
    match format {
        AuditFormat::Json => call.respond(&parts, work).await,
        AuditFormat::Sarif => {
            call.respond(&parts, async { work.await.map(|report| report.to_sarif()) })
                .await
        }
        AuditFormat::Junit => {
            call.respond_as(&parts, "application/xml", work, |report| {
                Ok(report.to_junit().into())
            })
            .await
        }
    }
}

/// Query parameters of the scans that fan out over many hosts.
#[derive(Debug, Deserialize)]
pub struct FanOutQuery {
    /// Fan-out width (1 to 50, default 10).
    concurrency: Option<usize>,
}

/// `GET /takeover/{domain}`: every subdomain seen in CT logs, checked for
/// a CNAME to a provider that would let someone else claim it.
pub async fn takeover(
    call: Call,
    PathParams(domain): PathParams<String>,
    QueryParams(query): QueryParams<FanOutQuery>,
) -> Result<Response, ApiError> {
    edge::domain(&domain)?;
    let concurrency = edge::concurrency(query.concurrency)?;
    let name = normalize_domain(&domain)?;
    // `concurrency` is not part of the key: it changes how fast the answer
    // arrives, not the answer.
    call.respond(
        &[&name],
        call.state
            .core
            .takeover(&domain, concurrency, call.ct_deadline()),
    )
    .await
}

/// `GET /confusables/{domain}`: registered look-alike domains.
pub async fn confusables(
    call: Call,
    PathParams(domain): PathParams<String>,
    QueryParams(query): QueryParams<FanOutQuery>,
) -> Result<Response, ApiError> {
    edge::domain(&domain)?;
    let concurrency = edge::concurrency(query.concurrency)?;
    let name = normalize_domain(&domain)?;
    call.respond(&[&name], call.state.core.confusables(&domain, concurrency))
        .await
}
