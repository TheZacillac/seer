"""Validated environment-variable parsing.

The lifespan startup checks and the dispatch/streaming bounds read integer
tunables from the environment. A bare ``int(os.environ[...])`` raises an opaque
``ValueError`` traceback on a non-numeric value (e.g. ``WEB_CONCURRENCY=auto``,
a common PaaS convention), instead of the deliberate, readable ``RuntimeError``
the surrounding fail-closed checks use. ``env_int`` centralizes that parsing
with a clear error message (issue #50).

``env_bool`` is the one reader of the on/off switches (``SEER_DOCS_ENABLED``,
``SEER_METRICS_ENABLED``, ``SEER_RELOAD``, ``SEER_TRUST_PROXY``), so each takes
the same spellings.

``rate_limit_storage_uri`` is the one reader of ``SEER_RATE_LIMIT_STORAGE``, so
the REST limiter, the MCP limiter and the multi-worker startup check can never
disagree about which store is in force.
"""

from __future__ import annotations

import os


def env_int(
    name: str, default: int, *, min_value: int | None = None, max_value: int | None = None
) -> int:
    """Read integer env var ``name``, falling back to ``default`` when unset.

    Raises ``RuntimeError`` with a clear message when the variable is set to a
    non-integer value. When ``min_value`` is given, values below it are clamped
    up to ``min_value`` (mirroring the previous ``max(1, int(...))`` idiom);
    ``max_value`` clamps values above it down the same way.
    """
    raw = os.environ.get(name)
    if raw is None or raw.strip() == "":
        value = default
    else:
        try:
            value = int(raw.strip())
        except ValueError:
            raise RuntimeError(
                f"{name} must be an integer (got {raw!r})"
            ) from None
    if min_value is not None and value < min_value:
        value = min_value
    if max_value is not None and value > max_value:
        value = max_value
    return value


def env_bool(name: str) -> bool:
    """Whether switch ``name`` is on: ``1``, ``true``, ``yes`` or ``on`` (any
    case, surrounding spaces ignored). Unset, blank or anything else is off."""
    return (os.environ.get(name) or "").strip().lower() in {"1", "true", "yes", "on"}


def rate_limit_storage_uri() -> str:
    """The rate-limit store in force: ``SEER_RATE_LIMIT_STORAGE``, else ``memory://``.

    A blank value (a placeholder left empty in a compose file or a secrets
    manager) counts as unset, as it does for the other variables. Read
    verbatim it meant three different things: the startup check did not see a
    memory store, slowapi silently fell back to one, and ``limits`` refused it
    on every /mcp request.
    """
    return (os.environ.get("SEER_RATE_LIMIT_STORAGE") or "").strip() or "memory://"
