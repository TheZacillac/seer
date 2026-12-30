"""TLD information endpoints.

``GET /tld/{tld}`` resolves the WHOIS server, RDAP endpoint, registry URL,
and classification for a top-level domain; ``GET /tld/`` returns the full
catalog of TLDs seer knows about (embedded data, no network).

The TLD is a map/bootstrap *key*, never a connect target or URL component,
so there is no SSRF surface — validation here only rejects junk tokens with
a clear 400 instead of returning an all-``None`` payload.
"""

from fastapi import APIRouter, HTTPException, Path, Request

import seer
from seer_api._contract import LIGHT_LIMIT, STANDARD_LIMIT, TLD_MAX_LENGTH, TLD_TOKEN_RE
from seer_api._run import run_seer
from seer_api.errors import as_http
from seer_api.limiting import limiter

router = APIRouter()


@router.get("/")
@limiter.limit(STANDARD_LIMIT)
async def tld_list(request: Request):
    """List every TLD seer knows about (sorted, deduplicated)."""
    # Embedded data, no I/O: called directly rather than taking a pool thread.
    return seer.all_tlds()


@router.get("/{tld}")
@limiter.limit(LIGHT_LIMIT)
async def tld_info(
    request: Request,
    tld: str = Path(..., min_length=1, max_length=TLD_MAX_LENGTH),
):
    """Look up WHOIS server, RDAP endpoint, registry URL, and type for a TLD."""
    if not TLD_TOKEN_RE.fullmatch(tld):
        raise HTTPException(
            status_code=400,
            detail="Invalid TLD: expected ASCII letters/digits/hyphens "
            "(punycode allowed), optionally with a leading dot",
        )
    return await as_http(run_seer(seer.tld_info, tld), "TLD lookup failed")
