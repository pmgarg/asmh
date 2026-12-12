"""Model profiles and profile-aware matching (S1.6.8; FR-MR-04; LLD C05.2; P26 §16.2 Rec. 2, §13.4 Axis 3; K1 s12).

A model profile is a versioned K5 `artifacts/model-profile` record, pinned by digest. `profile_gaps` compares a
task's needs with the profile's NORMALISED fields only (the control plane never branches on a provider name):

  IMAGES -> "IMAGE" in inputs;  LONG_CONTEXT -> context_window >= the task's minimum;
  STRUCTURED_OUTPUT -> structured_output;  REASONING_CONTROL -> reasoning.supported and control != NONE;
  PARALLEL_TOOL_CALLS -> parallel_tool_calls.

Negotiation (asmh.adapters.conformance.negotiate) rejects a model whose profile lacks a need (AT-FR-MR-04).
"""
from __future__ import annotations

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
