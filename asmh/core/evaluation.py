"""Evaluation projects (CR-0012, owner conditions C1 and C5; S1.15.1 with S1.1.2).

An evaluation project is one the trial runner creates for a benchmark trial. Only there may the owner-delegated
evaluation operator decide approvals (B's guards, the EXIT operator), so the evaluation data must be impossible to
forge or change:

* it may only be present when the project is CREATED, and only when the creating actor is the trial runner service
  identity (`TRIAL_RUNNER`); any other creator (a human over the API, another service) is refused;
* its shape is fixed: protocol_digest (sha256:<64 hex>), trial_id, arm (non-empty strings), optionally slice (the
  protocol slice id, e.g. SLICE-1: CR-0012 amendment 3 binds a slice's QA pre-attested manifest), nothing else;
* after creation no write may add, change or remove it (record_data, an effect's patch, a transition);
* the check runs at every project write in the engine (`TransitionEngine._write_entity` and `transition`), in the
  committing transaction, so there is no write path around it.

A project without evaluation data is a normal (production) project: the R3 functional run is one, so every approval
there is a human act (condition C5). Whether a protocol digest is owner-approved and whose rule it carries is
checked by the operator's port (asmh.evals), not here."""
from __future__ import annotations

import re
from typing import Any, Mapping

TRIAL_RUNNER = {"id": "asmh-trial-runner", "kind": "service"}
EVALUATION_KEYS = frozenset({"protocol_digest", "trial_id", "arm"})
OPTIONAL_EVALUATION_KEYS = frozenset({"slice",         # CR-0012 amendment 3: the protocol slice of the trial
                                      "registration"})  # re-review N03: digest of the trial's register start line
_DIGEST = re.compile(r"^sha256:[0-9a-f]{64}\Z")
_MISSING = object()


def evaluation_shape_problems(value: Any) -> list[str]:
    if not isinstance(value, Mapping):
        return ["evaluation data must be a mapping"]
    out = []
    if not EVALUATION_KEYS <= set(value) <= EVALUATION_KEYS | OPTIONAL_EVALUATION_KEYS:
        out.append(f"evaluation data has exactly the keys {sorted(EVALUATION_KEYS)} (and optionally "
                   f"{sorted(OPTIONAL_EVALUATION_KEYS)})")
    if not isinstance(value.get("protocol_digest"), str) or not _DIGEST.match(value.get("protocol_digest", "")):
        out.append("evaluation.protocol_digest is sha256:<64 hex>")
    for k in ("trial_id", "arm") + (("slice",) if "slice" in value else ()):
        if not isinstance(value.get(k), str) or not value.get(k, "").strip():
            out.append(f"evaluation.{k} is a non-empty string")
    if "registration" in value and (not isinstance(value["registration"], str)
                                    or not _DIGEST.match(value["registration"])):
        out.append("evaluation.registration is sha256:<64 hex> (the trial register's start line, written before "
                   "the project exists)")
    return out


def evaluation_refusal(entity_type: str, previous: Mapping[str, Any] | None, data: Mapping[str, Any],
                       actor: Mapping[str, Any] | None) -> str | None:
    """The reason this project write is refused (CR-0012 C1), or None. `previous` is the data before the write
    (None = the project is being created)."""
    if entity_type != "project":
        return None
    new = data.get("evaluation", _MISSING)
    a = dict(actor or {})
    runner = a.get("id") == TRIAL_RUNNER["id"] and a.get("kind") == TRIAL_RUNNER["kind"]
    if previous is None:
        if new is _MISSING:
            # CR-0012 amendment 1: the trial runner accepts the request only of the evaluation project it creates
            return ("the trial runner creates only evaluation projects (CR-0012 amendment 1)" if runner else None)
        if not runner:
            return "evaluation data may only be set by the trial runner when it creates the project (CR-0012 C1)"
        problems = evaluation_shape_problems(new)
        return "; ".join(problems) if problems else None
    old = previous.get("evaluation", _MISSING)
    if runner and _plain(data.get("request_accepted", _MISSING)) != _plain(previous.get("request_accepted", _MISSING)):
        return "the trial runner records request acceptance only when it creates the project (CR-0012 amendment 1)"
    if _plain(new) != _plain(old):
        return "evaluation data is fixed when the project is created and can never be added, changed or removed " \
               "(CR-0012 C1)"
    return None


def evaluation_of(project_data: Mapping[str, Any] | None) -> Mapping[str, Any] | None:
    """The project's evaluation data, or None for a normal project."""
    if not project_data:
        return None
    v = project_data.get("evaluation")
    return v if isinstance(v, Mapping) else None


def _plain(v: Any) -> Any:
    if v is _MISSING:
        return v
    if isinstance(v, Mapping):
        return {k: _plain(x) for k, x in v.items()}
    if isinstance(v, (list, tuple)):
        return [_plain(x) for x in v]
    return v


__all__ = ["EVALUATION_KEYS", "TRIAL_RUNNER", "evaluation_of", "evaluation_refusal", "evaluation_shape_problems"]
