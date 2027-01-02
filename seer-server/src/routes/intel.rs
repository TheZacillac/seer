//! Intelligence: who and what is behind a domain. The abuse contacts to
//! report it to, whether it is parked or for sale, the DNS, mail and web
//! providers behind it, and its HTTPS (SVCB) service advertisement. All
//! keyed. Parked and svcb fetch the host's page over HTTPS; core resolves,
//! vets and pins every address itself.

use axum::response::Response;
use seer_core::validation::normalize_host;

use crate::call::Call;
use crate::edge::{self, PathParams};
use crate::error::ApiError;

/// `GET /abuse/{domain}`: the registrar's abuse contact and the networks
/// behind the web address, the first nameserver and the first mail host.
pub async fn abuse(
    call: Call,
    PathParams(domain): PathParams<String>,
) -> Result<Response, ApiError> {
    edge::domain(&domain)?;
    let host = normalize_host(&domain)?;
    call.respond(&[&host], call.state.core.abuse(&domain)).await
}

/// `GET /parked/{domain}`: for sale, parked, redirecting or live, with the
/// evidence behind the verdict.
pub async fn parked(
    call: Call,
    PathParams(domain): PathParams<String>,
) -> Result<Response, ApiError> {
    edge::domain(&domain)?;
    edge::public_literal(&domain, 443).await?;
    let host = normalize_host(&domain)?;
    call.respond(&[&host], call.state.core.parked(&domain))
        .await
}

/// `GET /stack/{domain}`: the DNS, mail and web providers, from the host
/// names and the networks announcing the addresses.
pub async fn stack(
    call: Call,
    PathParams(domain): PathParams<String>,
) -> Result<Response, ApiError> {
    edge::domain(&domain)?;
    let host = normalize_host(&domain)?;
    call.respond(&[&host], call.state.core.stack(&domain)).await
}

/// `GET /svcb/{domain}`: the host's HTTPS (SVCB) records and `Alt-Svc`
/// header, and whether HTTP/3 and ECH are advertised.
pub async fn svcb(
    call: Call,
    PathParams(domain): PathParams<String>,
) -> Result<Response, ApiError> {
    edge::domain(&domain)?;
    edge::public_literal(&domain, 443).await?;
    let host = normalize_host(&domain)?;
    call.respond(&[&host], call.state.core.svcb(&domain)).await
}
