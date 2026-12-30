"""RDAP API endpoints."""

from fastapi import APIRouter, Path, Request

import seer
from seer_api._contract import IP_MAX_LENGTH, STANDARD_LIMIT, Domain
from seer_api._run import run_seer
from seer_api.errors import as_http
from seer_api.limiting import limiter
from seer_api.ssrf import guarded

router = APIRouter()


@router.get("/domain/{domain}")
@limiter.limit(STANDARD_LIMIT)
async def rdap_domain_lookup(request: Request, domain: Domain):
    """
    Look up RDAP information for a domain.

    Args:
        domain: Domain name to look up

    Returns:
        RDAP response with registration information
    """
    return await as_http(run_seer(seer.rdap_domain, domain), "RDAP domain lookup failed")


@router.get("/ip/{ip}")
@limiter.limit(STANDARD_LIMIT)
async def rdap_ip_lookup(
    request: Request,
    ip: str = Path(..., min_length=1, max_length=IP_MAX_LENGTH),
):
    """
    Look up RDAP information for an IP address.

    Args:
        ip: IP address (IPv4 or IPv6) to look up

    Returns:
        RDAP response with network registration information
    """
    # A reserved IP literal is refused as input validation (400).
    return await as_http(run_seer(guarded(seer.rdap_ip, hosts=[ip]), ip), "RDAP IP lookup failed")


@router.get("/asn/{asn}")
@limiter.limit(STANDARD_LIMIT)
async def rdap_asn_lookup(
    request: Request,
    asn: int = Path(..., ge=0, le=4_294_967_295),
):
    """
    Look up RDAP information for an Autonomous System Number.

    Args:
        asn: AS number (e.g., 15169 for Google)

    Returns:
        RDAP response with ASN registration information
    """
    return await as_http(run_seer(seer.rdap_asn, asn), "RDAP ASN lookup failed")
