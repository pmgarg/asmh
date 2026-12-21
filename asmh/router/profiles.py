"""Model profiles and profile-aware matching (S1.6.8; FR-MR-04; LLD C05.2; P26 §16.2 Rec. 2, §13.4 Axis 3; K1 s12).

A model profile is a versioned K5 `artifacts/model-profile` record, pinned by digest. `profile_gaps` compares a
task's needs with the profile's NORMALISED fields only (the control plane never branches on a provider name):

  IMAGES -> "IMAGE" in inputs;  LONG_CONTEXT -> context_window >= the task's minimum;
  STRUCTURED_OUTPUT -> structured_output;  REASONING_CONTROL -> reasoning.supported and control != NONE;
  PARALLEL_TOOL_CALLS -> parallel_tool_calls.

Negotiation (asmh.adapters.conformance.negotiate) rejects a model whose profile lacks a need (AT-FR-MR-04).
"""
from __future__ import annotations

import json
from typing import Any, Mapping, Sequence

from asmh.core.interfaces import ValidationError, record_digest
from asmh.schemas import k5

MODEL_FEATURES = ("IMAGES", "LONG_CONTEXT", "STRUCTURED_OUTPUT", "REASONING_CONTROL", "PARALLEL_TOOL_CALLS")


def validate_profile(profile: Mapping[str, Any]) -> str:
    """Validate against K5 and return the profile digest (the pin used in start-request and the run record)."""
    issues = k5().issues("artifacts/model-profile.schema.json", dict(profile))
    if issues:
        raise ValidationError("model profile fails its schema", issues=[i.as_dict() for i in issues])
    return record_digest(dict(profile))


def profile_gaps(profile: Mapping[str, Any], needs: Sequence[str], *, min_context_tokens: int = 0) -> list[str]:
    unknown = sorted(set(needs) - set(MODEL_FEATURES))
    if unknown:
        raise ValidationError(f"unknown model features {unknown}")
    gaps = []
    if "IMAGES" in needs and "IMAGE" not in profile["inputs"]:
        gaps.append("IMAGES")
    if ("LONG_CONTEXT" in needs or min_context_tokens) and profile["context_window"] < min_context_tokens:
        gaps.append("LONG_CONTEXT")
    if "STRUCTURED_OUTPUT" in needs and not profile["structured_output"]:
        gaps.append("STRUCTURED_OUTPUT")
    if "REASONING_CONTROL" in needs and not (profile["reasoning"]["supported"]
                                             and profile["reasoning"]["control"] != "NONE"):
        gaps.append("REASONING_CONTROL")
    if "PARALLEL_TOOL_CALLS" in needs and not profile["parallel_tool_calls"]:
        gaps.append("PARALLEL_TOOL_CALLS")
    return gaps


def family(profile: Mapping[str, Any]) -> str:
    """Model family used for the QA/judge diversity preference (A-P26-3): provider plus the model id stem before
    the first digit-led segment, e.g. claude-haiku-5-5 -> anthropic/claude-haiku."""
    parts = []
    for p in str(profile["model_id"]).split("-"):
        if p[:1].isdigit():
            break
        parts.append(p)
    return f"{profile['provider']}/{'-'.join(parts) or profile['model_id']}"


def estimate_cost_usd(profile: Mapping[str, Any], *, input_tokens: int, output_tokens: int,
                      cached_input_tokens: int = 0, cache_write_tokens: int = 0) -> float:
    """Budget reservations use the profile pricing (C05.2); actuals come from provider-reported usage."""
    p = profile["pricing"]
    return (input_tokens * p["input_per_mtok"] + cached_input_tokens * p["cached_input_per_mtok"]
            + cache_write_tokens * p["cache_write_per_mtok"] + output_tokens * p["output_per_mtok"]) / 1e6


# ------------------------------------------------------------------------------- C05.2 model-profile store
CACHE_READ_FACTOR = 0.1        # B's gateway (asmh.security.gateway.actual_usd): cache reads at 0.1x the input rate
CACHE_WRITE_FACTOR = 1.25      # ... and cache writes at 1.25x


def gateway_pricing(price: Any) -> dict[str, float]:
    """K5 profile pricing equal to what B's model gateway charges for a model (its `Price`: base input/output rates;
    cache reads at the Price's own cache_read_factor when it has one, else 0.1; writes at 1.25), so usage-record cost and the budget ledger's settled spend are
    computed the same way. A long-prompt tier has no place in K5 pricing: calls above it are charged more by the
    gateway and show as a reconciliation difference (never hidden). Checkpoint 27 CP26-04: neither has the gateway's
    1h cache-write tier (2.0x; this one write rate is the 5m tier's 1.25x), a maximum-basis charge or an overrun:
    the K5 figure is never the authoritative cost; asmh.api.usage reconciles every call EXACTLY with the gateway's
    settled amount and fails (and blocks paid-run authorization) on any call the K5 record cannot represent."""
    i, o = float(price.input_per_mtok), float(price.output_per_mtok)
    read = getattr(price, "cache_read_factor", None)          # B's per-model factor (e.g. 0.05); else the default
    read = CACHE_READ_FACTOR if read is None else float(read)
    return {"input_per_mtok": i, "output_per_mtok": o, "cached_input_per_mtok": round(i * read, 9),
            "cache_write_per_mtok": round(i * CACHE_WRITE_FACTOR, 9)}


class ModelProfiles:
    """The model-profile store (LLD C05.2) the control plane composes: profile artifact ref -> K5 model profile,
    each validated against K5 when added and pinned by digest (a different document under the same ref is refused).
    `store(ref)` is the AdapterManager `profiles=` port (profile-aware negotiation, S1.6.8); `for_model(model_id)`
    is what the usage-record producer prices a call with (S1.14.4). An unknown ref or model is None (fail closed at
    the caller)."""

    def __init__(self, profiles: Mapping[str, Mapping[str, Any]] | None = None):
        self._docs: dict[str, dict[str, Any]] = {}
        self._digests: dict[str, str] = {}
        for ref, doc in (profiles or {}).items():
            self.add(ref, doc)

    def add(self, ref: str, doc: Mapping[str, Any]) -> str:
        if not isinstance(ref, str) or not ref.startswith("art_"):
            raise ValidationError(f"a model profile ref is a K5 artifact id, not {ref!r}")
        digest = validate_profile(doc)
        if ref in self._digests and self._digests[ref] != digest:
            raise ValidationError(f"model profile {ref} is already pinned to another document")
        models = {d["model_id"] for r, d in self._docs.items() if r != ref}
        if doc["model_id"] in models:
            raise ValidationError(f"two profiles for model {doc['model_id']!r}: a call could not be priced unambiguously")
        self._docs[ref], self._digests[ref] = json.loads(json.dumps(dict(doc))), digest
        return digest

    def __call__(self, ref: str) -> dict[str, Any] | None:
        d = self._docs.get(ref)
        return json.loads(json.dumps(d)) if d is not None else None

    def digest(self, ref: str) -> str | None:
        return self._digests.get(ref)

    def for_model(self, model_id: str) -> tuple[str, dict[str, Any]] | None:
        for ref, d in self._docs.items():
            if d["model_id"] == model_id:
                return ref, json.loads(json.dumps(d))
        return None

    def refs(self) -> list[str]:
        return sorted(self._docs)
