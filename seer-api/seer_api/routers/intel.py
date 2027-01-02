"""Single-domain intelligence endpoints.

Reaches parity with the CLI/library surface (availability, subdomains, DNSSEC,
diff, info) and exposes the newer intelligence features (CAA policy, email
security posture, HTTP header audit, subdomain-takeover scan, typosquat
look-alikes). Each router is mounted under its own prefix in ``main.py``.

For most routes here the queried domain is a DNS/RDAP/WHOIS *question*, not a
connect target, so — like ``dns.dns_lookup`` — they apply no API-layer SSRF
guard. ``headers``, ``takeover``, ``audit``, ``parked`` (it fetches the site's
page), ``svcb`` (an HTTPS request for ``Alt-Svc``) and ``diff`` (a status check
of both domains) are the exceptions: they do connect to the queried host. They
still apply no API-layer guard — seer-core
resolves and vets every target itself and pins the validated addresses, so a
second check here would add nothing but its own TOCTOU window. (``ssl`` and
``status`` do guard at the API layer, to keep their 400 contract for reserved
targets.)
"""

from typing import Literal

from fastapi import APIRouter, Query, Request, Response

import seer
from seer_api._contract import (
    AUDIT_CHECKS_MAX_LENGTH,
    BULK_LIMIT,
    CONCURRENCY_DEFAULT,
    HEAVY_LIMIT,
    LIGHT_LIMIT,
    MAX_CONCURRENCY,
    MODERATE_LIMIT,
    STANDARD_LIMIT,
    BulkRequest,
    Domain,
)
from seer_api._run import run_bulk, run_heavy, run_seer
from seer_api.errors import as_http
from seer_api.limiting import limiter

# --- availability --------------------------------------------------------

availability_router = APIRouter()


@availability_router.get("/{domain}")
@limiter.limit(LIGHT_LIMIT)
async def availability(request: Request, domain: Domain):
    """Check whether a domain appears to be available for registration."""
    return await as_http(run_seer(seer.availability, domain), "Availability check failed")


@availability_router.post("/bulk")
@limiter.limit(BULK_LIMIT)
async def bulk_availability(request: Request, body: BulkRequest):
    """Check availability for multiple domains at once."""
    return await as_http(
        run_bulk(seer.bulk_availability, body.domains, body.concurrency),
        "Bulk availability check failed",
    )


# --- info ----------------------------------------------------------------

info_router = APIRouter()


@info_router.get("/{domain}")
@limiter.limit(LIGHT_LIMIT)
async def info(request: Request, domain: Domain):
    """Merged RDAP + WHOIS domain info as flat fields."""
    return await as_http(run_seer(seer.info, domain), "Info lookup failed")


@info_router.post("/bulk")
@limiter.limit(BULK_LIMIT)
async def bulk_info(request: Request, body: BulkRequest):
    """Merged domain info for multiple domains at once."""
    return await as_http(
        run_bulk(seer.bulk_info, body.domains, body.concurrency),
        "Bulk info lookup failed",
    )


# --- subdomains ----------------------------------------------------------

subdomains_router = APIRouter()


@subdomains_router.get("/{domain}")
# A limit is per route, not per argument: sized for the heavier resolve=true
# path (a DNS fan-out over every name found), like the MCP seer_subdomains.
@limiter.limit(HEAVY_LIMIT)
async def subdomains(
    request: Request,
    domain: Domain,
    resolve: bool = Query(
        False, description="Resolve and classify each name (live/dead + takeover risk)"
    ),
    concurrency: int = Query(CONCURRENCY_DEFAULT, ge=1, le=MAX_CONCURRENCY),
):
    """Enumerate subdomains via Certificate Transparency logs.

    With ``resolve=true`` each discovered name is resolved and classified
    (live/dead/wildcard) and dangling CNAMEs to takeover-prone providers are
    flagged.
    """
    call = (
        run_bulk(seer.subdomains_classify, domain, concurrency)
        if resolve
        else run_heavy(seer.subdomains, domain)
    )
    return await as_http(call, "Subdomain enumeration failed")


# --- dnssec --------------------------------------------------------------

dnssec_router = APIRouter()


@dnssec_router.get("/{domain}")
@limiter.limit(LIGHT_LIMIT)
async def dnssec(request: Request, domain: Domain):
    """DNSSEC validation report (DS/DNSKEY digest consistency)."""
    return await as_http(run_seer(seer.dnssec, domain), "DNSSEC check failed")


# --- delegation ------------------------------------------------------------

delegation_router = APIRouter()


@delegation_router.get("/{domain}")
# 30/minute (matching /posture, not /dnssec's 60): each check fans out to
# parent-zone NS queries plus a lameness probe per delegated nameserver.
@limiter.limit(STANDARD_LIMIT)
async def delegation(request: Request, domain: Domain):
    """NS delegation health: parent delegation vs zone NS RRset, plus a
    lameness probe of each delegated nameserver."""
    return await as_http(run_seer(seer.delegation, domain), "Delegation check failed")


# --- diff ----------------------------------------------------------------

diff_router = APIRouter()


@diff_router.get("/{domain_a}/{domain_b}")
@limiter.limit(STANDARD_LIMIT)
async def diff(
    request: Request,
    domain_a: Domain,
    domain_b: Domain,
):
    """Compare two domains side-by-side (registration, DNS, SSL)."""
    return await as_http(run_seer(seer.diff, domain_a, domain_b), "Domain diff failed")


# --- caa -----------------------------------------------------------------

caa_router = APIRouter()


@caa_router.get("/{domain}")
@limiter.limit(LIGHT_LIMIT)
async def caa(request: Request, domain: Domain):
    """CAA (Certification Authority Authorization) policy, incl. iodef and
    wildcard-vs-base consistency analysis."""
    return await as_http(run_seer(seer.caa, domain), "CAA lookup failed")


# --- blocklist -----------------------------------------------------------

blocklist_router = APIRouter()


@blocklist_router.get("/{domain}")
@limiter.limit(MODERATE_LIMIT)
async def blocklist(request: Request, domain: Domain):
    """DNS blocklist check for the domain, its web addresses and its mail
    hosts. A list that refused the query is reported as unavailable."""
    return await as_http(run_seer(seer.blocklist, domain), "Blocklist check failed")


# --- routing -------------------------------------------------------------

routing_router = APIRouter()


@routing_router.get("/{domain}")
@limiter.limit(MODERATE_LIMIT)
async def routing(request: Request, domain: Domain):
    """Origin AS, announced prefix and RPKI validity for the domain's web,
    mail and nameserver addresses."""
    return await as_http(run_seer(seer.routing, domain), "Routing lookup failed")


# --- abuse, parked, stack, svcb -------------------------------------------

abuse_router = APIRouter()
parked_router = APIRouter()
stack_router = APIRouter()
svcb_router = APIRouter()


@abuse_router.get("/{domain}")
@limiter.limit(MODERATE_LIMIT)
async def abuse(request: Request, domain: Domain):
    """Who to report a domain to: the registrar's abuse contact and the
    networks behind its web address, first nameserver and first mail host."""
    return await as_http(run_seer(seer.abuse, domain), "Abuse contact lookup failed")


@parked_router.get("/{domain}")
@limiter.limit(MODERATE_LIMIT)
async def parked(request: Request, domain: Domain):
    """Classify a domain as for sale, parked, redirecting or live, with the
    evidence behind the verdict."""
    return await as_http(run_seer(seer.parked, domain), "Parking check failed")


@stack_router.get("/{domain}")
@limiter.limit(MODERATE_LIMIT)
async def stack(request: Request, domain: Domain):
    """The providers behind a domain's DNS, mail and web, from its host
    names and the networks announcing its addresses."""
    return await as_http(run_seer(seer.stack, domain), "Provider lookup failed")


@svcb_router.get("/{domain}")
@limiter.limit(MODERATE_LIMIT)
async def svcb(request: Request, domain: Domain):
    """A host's HTTPS (SVCB) records and Alt-Svc header, and whether HTTP/3
    and ECH are advertised."""
    return await as_http(run_seer(seer.https_service, domain), "HTTPS record lookup failed")


# --- posture -------------------------------------------------------------

posture_router = APIRouter()


@posture_router.get("/{domain}")
@limiter.limit(STANDARD_LIMIT)
async def posture(request: Request, domain: Domain):
    """Email/DNS security posture (SPF, DMARC, MTA-STS, TLS-RPT, BIMI, DANE)."""
    return await as_http(run_seer(seer.posture, domain), "Posture check failed")


# --- headers -------------------------------------------------------------

headers_router = APIRouter()


@headers_router.get("/{domain}")
@limiter.limit(MODERATE_LIMIT)
async def headers(request: Request, domain: Domain):
    """Audit HTTP security headers, cookie flags, and version disclosure.

    Unlike its sibling routes, this one *connects* to the queried domain over
    HTTPS. No API-layer SSRF guard is applied here: seer-core resolves and
    vets the target itself (refusing reserved/private addresses and pinning
    the validated addresses per redirect hop), so duplicating the check here
    would only add a second resolution with its own TOCTOU window.
    """
    return await as_http(run_seer(seer.headers, domain), "Header audit failed")


# --- audit ---------------------------------------------------------------


def _check_names(value: str | None) -> list[str]:
    """A comma-separated ``only``/``skip``/``with`` parameter as a list of names."""
    return [name.strip() for name in (value or "").split(",") if name.strip()]


audit_router = APIRouter()


@audit_router.get("/{domain}")
@limiter.limit(HEAVY_LIMIT)
async def audit(
    request: Request,
    domain: Domain,
    only: str | None = Query(None, max_length=AUDIT_CHECKS_MAX_LENGTH),
    skip: str | None = Query(None, max_length=AUDIT_CHECKS_MAX_LENGTH),
    third_party: bool = Query(True),
    format: Literal["json", "sarif", "junit"] = Query("json"),
    with_checks: str | None = Query(None, alias="with", max_length=AUDIT_CHECKS_MAX_LENGTH),
):
    """Graded security audit across email, web, TLS, DNS, takeover, registration.

    ``only`` and ``skip`` are comma-separated check names as the report's
    ``runs`` list them (``tls.cipher``) or category names (``email``);
    ``with`` names opt-in checks to run too (``tls.ct-issuers``,
    ``web.exposure``, or ``all``; the CLI-only active probes never run
    here). ``third_party=false`` leaves out the checks that ask outside
    reputation and routing services about the domain's addresses.
    ``format=sarif`` returns SARIF 2.1.0 and ``format=junit`` JUnit XML.

    Roughly forty outbound requests per call (DNS, one HTTPS origin, the
    registry), hence the heavy rate limit. Like ``headers`` it connects to the
    queried host; seer-core resolves, vets and pins every target itself, so no
    API-layer SSRF guard is added (it would only open a second TOCTOU window).
    """
    result = await as_http(
        run_heavy(
            seer.audit,
            domain,
            _check_names(only),
            _check_names(skip),
            third_party,
            None if format == "json" else format,
            _check_names(with_checks),
        ),
        "Security audit failed",
    )
    if format == "junit":
        return Response(content=result, media_type="application/xml")
    return result


# --- takeover ------------------------------------------------------------

takeover_router = APIRouter()


@takeover_router.get("/{domain}")
@limiter.limit(HEAVY_LIMIT)
async def takeover(
    request: Request,
    domain: Domain,
    concurrency: int = Query(CONCURRENCY_DEFAULT, ge=1, le=MAX_CONCURRENCY),
):
    """Scan a domain's subdomains for takeover exposure.

    Enumerates via Certificate Transparency logs, then checks each host whose
    CNAME points at a takeover-prone provider. A host serving that provider's
    unclaimed-resource page is reported as vulnerable with the matched
    fingerprint as evidence; a dangling CNAME that does not resolve is
    reported as potential. Rate-limited like ``confusables`` because it fans
    out across the whole enumerated zone.
    """
    return await as_http(run_bulk(seer.takeover, domain, concurrency), "Takeover scan failed")


# --- confusables ---------------------------------------------------------

confusables_router = APIRouter()


@confusables_router.get("/{domain}")
@limiter.limit(HEAVY_LIMIT)
async def confusables(
    request: Request,
    domain: Domain,
    concurrency: int = Query(CONCURRENCY_DEFAULT, ge=1, le=MAX_CONCURRENCY),
):
    """Find registered typosquat / look-alike domains for a domain."""
    return await as_http(run_bulk(seer.confusables, domain, concurrency), "Confusables scan failed")
