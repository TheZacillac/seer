"""Domain status API endpoints."""

from fastapi import APIRouter, Request

import seer
from seer_api._contract import HEAVY_LIMIT, MODERATE_LIMIT, BulkRequest, Domain
from seer_api._run import run_bulk, run_seer
from seer_api.errors import as_http
from seer_api.limiting import limiter
from seer_api.ssrf import guarded
from seer_api.streaming import stream_bulk

router = APIRouter()


@router.get("/{domain}")
@limiter.limit(MODERATE_LIMIT)
async def check_status(request: Request, domain: Domain):
    """
    Check the status of a domain.

    HTTPS after redirects (``final_url``) and plain HTTP side by side, the
    certificate, CAA and the registration expiry, and DNS.

    Args:
        domain: Domain name to check

    Returns:
        Status information including:
        - HTTPS status code, text and site title, and the ``final_url``
          reached after redirects
        - ``plain_http``: what plain HTTP answered
        - SSL certificate details (issuer, validity, days until expiry) and
          the ``caa`` policy
        - Domain registration expiration (days until expiry, registrar)
        - ``dns_resolution``: the addresses and nameservers, or None when
          the DNS check failed
    """
    # The domain is the HTTPS connect target: a reserved one is a 400.
    return await as_http(
        run_seer(guarded(seer.status, hosts=[domain]), domain), "Status check failed"
    )


# The sync and streaming bulk routes share one budget (`shared_limit` scope):
# they run the same operation, so separate limits would double it. No API-layer
# SSRF pre-check: core refuses a reserved host per row (a failed row, not a
# failed batch) — see ssrf.py.
@router.post("/bulk")
@limiter.shared_limit(HEAVY_LIMIT, scope="bulk_status")
async def bulk_status(request: Request, body: BulkRequest):
    """
    Check status for multiple domains.

    Args:
        body: BulkRequest with list of domains and optional concurrency

    Returns:
        List of status results for each domain
    """
    return await as_http(
        run_bulk(seer.bulk_status, body.domains, body.concurrency),
        "Bulk status check failed",
    )


@router.post("/bulk/stream")
@limiter.shared_limit(HEAVY_LIMIT, scope="bulk_status")
async def bulk_status_stream(request: Request, body: BulkRequest):
    """Stream bulk status checks as Server-Sent Events."""
    return await as_http(
        stream_bulk(seer.bulk_status, body.domains, body.concurrency),
        "Bulk status stream failed",
    )
