"""Which failed model answers cost nothing, for every part that has to know (RUN-01, V-RA-01, CR-0074).

The gateway books a refused request at zero and any other failed answer at its maximum; the agent's runtime asks again after a
refusal and stops after an answer that was booked at the maximum. Both read the rule here: two copies of it once let the
runtime ask six times for an answer that cost the maximum each time."""
from __future__ import annotations

import json
from typing import Any

# The provider's documented error types of a request it refused. `timeout_error` and `api_error` (HTTP 500) are not among them: they say
# that the provider failed, not that it rejected the request, so nothing proves that the call is not billed (owner decision 15). Anything beside the documented fields (a `usage`) is an answer this rule does not know.
REFUSAL_TYPES = frozenset({"invalid_request_error", "authentication_error", "billing_error", "permission_error", "not_found_error",
                           "conflict_error", "request_too_large", "rate_limit_error", "overloaded_error"})
# What our own gateway and model channel answer when they sent nothing to the provider.
ACCOUNTING_HOLD = "accounting_hold"          # a charge of the plane waits for the owner: no further paid call (CR-0074)
NOT_SENT_TYPES = frozenset({ACCOUNTING_HOLD, "budget_exhausted", "gateway_refused", "gateway_unreachable", "request_too_large"})


def _once(pairs: list) -> dict:
    if len({k for k, _ in pairs}) != len(pairs):
        raise ValueError("a key twice in one object")
    return dict(pairs)


def _no_constant(name: str) -> Any:
    raise ValueError(f"non-standard JSON constant {name}")


def _error_document(content_type: Any, body: Any) -> dict:
    if not isinstance(body, (bytes, bytearray)) or str(content_type or "").split(";")[0].strip().lower() != "application/json":
        return {}
    try:
        doc = json.loads(bytes(body), object_pairs_hook=_once, parse_constant=_no_constant)
    except (ValueError, RecursionError):
        return {}
    return doc if isinstance(doc, dict) and isinstance(doc.get("error"), dict) else {}


def provider_refusal(status: Any, content_type: Any, body: Any) -> str | None:
    """The documented error type of a request the provider refused, else None."""
    doc = _error_document(content_type, body) if isinstance(status, int) and 400 <= status <= 599 else {}
    err = doc.get("error", {})
    if doc.get("type") != "error" or set(doc) - {"type", "error", "request_id"} \
            or set(err) - {"type", "message", "details"} or not isinstance(err.get("message"), str) \
            or not (doc.get("request_id") is None or isinstance(doc["request_id"], str)):
        return None
    return err["type"] if isinstance(err.get("type"), str) and err["type"] in REFUSAL_TYPES else None


def cost_nothing(status: Any, content_type: Any, body: Any) -> bool:
    """A failed answer that is booked at zero: refused by the provider, or never sent to it (our gateway's own answer, which has
    no `type` beside its `error`)."""
    if provider_refusal(status, content_type, body):
        return True
    doc = _error_document(content_type, body) if isinstance(status, int) and 400 <= status <= 599 else {}
    kind = doc.get("error", {}).get("type")
    return set(doc) == {"error"} and isinstance(kind, str) and kind in NOT_SENT_TYPES
