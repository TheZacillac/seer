"""Input contract shared by the REST routers and the MCP server.

Bulk limits, request models, token validators and the rate limits of the
fan-out operations are defined once here, so both surfaces enforce the same
contract by construction rather than through hand-synced copies.
"""

from __future__ import annotations

import re
from typing import Annotated

from fastapi import Path
from pydantic import BaseModel, Field

from ._core import CONTRACT

# Most domains in one bulk request: the bindings' own cap, so a list that
# passes here is never refused there.
MAX_BULK_DOMAINS: int = CONTRACT["bulk_domains_max"]
# Heavy calls (audit, DNS trace, CT search) at once; see `_run.py`.
HEAVY_SLOTS: int = CONTRACT["heavy_slots"]
# The widest fan-out a caller may ask for: seer-core's ceiling, shared with
# seer-server and the bindings.
MAX_CONCURRENCY: int = CONTRACT["concurrency_max"]
# The fan-out a caller gets by not asking: seer-core's, as for seer-server.
CONCURRENCY_DEFAULT: int = CONTRACT["concurrency_default"]
# Days left below which a certificate or registration is "expiring soon".
EXPIRING_SOON_DAYS: int = CONTRACT["expiring_soon_days"]

# Per-route limits by cost class. The numbers are seer-core's
# (`contract::CostClass`), shared with seer-server.
_RATE_LIMITS: dict[str, int] = CONTRACT["rate_limits"]
LIGHT_LIMIT = f"{_RATE_LIMITS['light']}/minute"
STANDARD_LIMIT = f"{_RATE_LIMITS['standard']}/minute"
MODERATE_LIMIT = f"{_RATE_LIMITS['moderate']}/minute"

# Limits for the expensive fan-out operations, applied per REST route and per
# MCP tool alike so neither surface can outrun the other.
# Bulk jobs exist only in seer-api, so their limit is defined here.
BULK_LIMIT = "10/minute"
# Bulk SSL/status/propagation, confusables and takeover fan out hardest. A DNS
# trace shares their limit for its wall-clock cost rather than its query
# count: it walks the delegation chain from the root servers one level at a
# time, querying each zone's nameservers directly from this host, and the
# caller picks the name, so every level below a zone they own is theirs to
# slow down. seer-core holds the whole walk to 6 DNS timeouts (30s at the
# default 5s), but that is still a bounded dispatch thread (`_run.py`) held
# for up to 30s per request.
HEAVY_LIMIT = f"{_RATE_LIMITS['heavy']}/minute"

# DNS record-type token accepted at the edge; the core parses the name itself.
RECORD_TYPE_PATTERN: str = CONTRACT["record_type_pattern"]
RECORD_TYPE_MAX_LENGTH: int = CONTRACT["record_type_max_length"]

# Plausible TLD token: optional leading dot, then 1-63 ASCII
# letters/digits/hyphens without a leading or trailing hyphen (covers
# punycode A-labels like "xn--p1ai"). Deliberately looser than full IDNA —
# unknown-but-plausible TLDs return a payload with null fields; this only
# rejects junk with a clear error. Never a URL/connect target.
TLD_TOKEN_RE = re.compile(CONTRACT["tld_token_pattern"])

# Longest domain name accepted (RFC 1035's 253-octet presentation form), and
# the longest nameserver spec — room for a DoH URL (https://host/path).
DOMAIN_MAX_LENGTH: int = CONTRACT["domain_max_length"]
NAMESERVER_MAX_LENGTH: int = CONTRACT["nameserver_max_length"]

# Longest TLD token (an optional dot and a 63-octet label), and longest IP
# literal (an IPv6 address with an embedded IPv4 one).
TLD_MAX_LENGTH = 64
IP_MAX_LENGTH = 45

# An audit check selection (`only` / `skip`): at most this many names, each
# at most this long (more than the audit has checks and categories
# together). REST takes them as one comma-separated string of at most
# AUDIT_CHECKS_MAX_LENGTH characters.
AUDIT_CHECKS_MAX = 64
AUDIT_CHECK_NAME_MAX_LENGTH = 64
AUDIT_CHECKS_MAX_LENGTH: int = CONTRACT["audit_checks_max_length"]

# A domain path parameter.
Domain = Annotated[str, Path(min_length=1, max_length=DOMAIN_MAX_LENGTH)]

# One contract with the MCP tools (`_require_domains`, `_get_concurrency`):
# no blank domain, and concurrency a real integer (JSON `true` is not 1).
_DomainList = Annotated[
    list[Annotated[str, Field(max_length=DOMAIN_MAX_LENGTH, pattern=r"\S")]],
    Field(min_length=1, max_length=MAX_BULK_DOMAINS),
]
_Concurrency = Annotated[int, Field(strict=True, ge=1, le=MAX_CONCURRENCY)]
_RecordType = Annotated[
    str, Field(max_length=RECORD_TYPE_MAX_LENGTH, pattern=RECORD_TYPE_PATTERN)
]


class BulkRequest(BaseModel):
    """Request body for the bulk endpoints: domains plus optional concurrency."""

    domains: _DomainList
    concurrency: _Concurrency = CONCURRENCY_DEFAULT


class BulkRecordRequest(BaseModel):
    """Request body for bulk DNS queries: domains, record type, concurrency."""

    domains: _DomainList
    record_type: _RecordType = "A"
    concurrency: _Concurrency = CONCURRENCY_DEFAULT


class BulkPropagationRequest(BulkRecordRequest):
    """Bulk propagation: each domain fans out to every resolver, so it
    defaults to a lower concurrency."""

    concurrency: _Concurrency = 5
