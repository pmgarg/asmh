"""Model routing with pinned versions and evaluation-gated changes (S1.6.5; FR-MR-01, FR-MR-03; LLD C05.1).

Routing table (config key `router.table`):

    {"entries": {task_type: {"provider", "model_id", "model_version", "model_profile": {"ref", "digest"},
                             "params": {...}, "alternatives": [<entry>, ...]}},
     "data_class_providers": {data_class: [provider, ...]},
     "eval_report_ref": "<report digest>"}

* `route` returns the pinned entry for the task type. Every data class the task touches must allow the entry's
  provider, otherwise the route is refused (never silently another provider). The decision carries provider, model
  id, version and the profile pin, to be written on the ExecutionRun before start (AT-FR-MR-01).
* QA and judge roles prefer a model family different from the builder's where an allowed alternative exists
  (A-P26-3); the choice and its reason are recorded. It is a preference, not a hard rule.
* `check_routing_change` is the configuration validator rule of FR-MR-03: a change to any pinned model or profile
  must reference an evaluation report that verifies (digest), completed, used repeated runs, and evaluated every
  newly pinned model. Without it the change is rejected (AT-FR-MR-03).
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable, Mapping, Sequence

from asmh.core.interfaces import PolicyDenied, ValidationError, is_digest, record_digest

MIN_REPEATED_RUNS = 5
PIN_FIELDS = ("provider", "model_id", "model_version")


@dataclass(frozen=True)
class RouteDecision:
    task_type: str
    provider: str
    model_id: str
    model_version: str
    model_profile_ref: str
    model_profile_digest: str
    params: Mapping[str, Any]
    diversity: str                      # NOT_APPLICABLE | DIFFERENT_FAMILY | SAME_FAMILY_NO_ALLOWED_ALTERNATIVE

    def model(self) -> dict[str, str]:
        return {"provider": self.provider, "model_id": self.model_id, "model_version": self.model_version}

    def run_fields(self) -> dict[str, Any]:
        """Fields for the ExecutionRun record (K5 execution-run: model, model_profile)."""
        return {"model": self.model(), "model_profile": self.model_profile_ref}


def _check_entry(task_type: str, e: Mapping[str, Any]) -> None:
    missing = [f for f in (*PIN_FIELDS, "model_profile") if not e.get(f)]
    if missing:
        raise ValidationError(f"routing entry {task_type} lacks {missing}")
    if not is_digest(e["model_profile"].get("digest")) or not e["model_profile"].get("ref"):
        raise ValidationError(f"routing entry {task_type} must pin its model profile by ref and digest")
    if e["model_version"] in ("latest", "*", ""):
        raise ValidationError(f"routing entry {task_type} must pin an exact model version")


def validate_table(table: Mapping[str, Any]) -> None:
    entries = table.get("entries")
    if not isinstance(entries, Mapping) or not entries:
        raise ValidationError("routing table has no entries")
    for t, e in entries.items():
        _check_entry(t, e)
        for alt in e.get("alternatives", ()):
            _check_entry(f"{t} alternative", alt)
    if not isinstance(table.get("data_class_providers"), Mapping):
        raise ValidationError("routing table needs per-data-class provider allowlists")


def _allowed(table: Mapping[str, Any], provider: str, data_classes: Sequence[str]) -> bool:
    lists = table["data_class_providers"]
    return all(provider in (lists.get(dc) or ()) for dc in data_classes)


def route(table: Mapping[str, Any], *, task_type: str, data_classes: Sequence[str], role: str = "builder",
          builder_family: str | None = None, family_of: Callable[[Mapping[str, Any]], str] | None = None
          ) -> RouteDecision:
    validate_table(table)
    entry = table["entries"].get(task_type)
    if entry is None:
        raise ValidationError(f"no routing entry for task type {task_type}")
    candidates = [entry, *entry.get("alternatives", ())]
    allowed = [c for c in candidates if _allowed(table, c["provider"], data_classes)]
    if not allowed:
        raise PolicyDenied(f"no routed model for {task_type} is allowed for data classes {sorted(data_classes)}")
    chosen, diversity = allowed[0], "NOT_APPLICABLE"
    if role in ("verifier", "judge") and builder_family and family_of is not None:
        different = [c for c in allowed if family_of(c) != builder_family]
        chosen, diversity = ((different[0], "DIFFERENT_FAMILY") if different
                             else (allowed[0], "SAME_FAMILY_NO_ALLOWED_ALTERNATIVE"))
    return RouteDecision(task_type, chosen["provider"], chosen["model_id"], chosen["model_version"],
                         chosen["model_profile"]["ref"], chosen["model_profile"]["digest"],
                         dict(chosen.get("params") or {}), diversity)


def _pins(table: Mapping[str, Any]) -> dict[str, tuple]:
    out = {}
    for t, e in (table.get("entries") or {}).items():
        for i, c in enumerate([e, *e.get("alternatives", ())]):
            out[f"{t}#{i}"] = (c["provider"], c["model_id"], c["model_version"], c["model_profile"]["digest"])
    return out


def check_routing_change(old: Mapping[str, Any] | None, new: Mapping[str, Any], *,
                         reports: Callable[[str], Mapping[str, Any] | None],
                         verify_report: Callable[[Mapping[str, Any]], bool]) -> list[str]:
    """Return the reasons the change is rejected (empty = allowed). `reports(ref)` resolves an evaluation report by
    its digest; `verify_report` is the evaluation runner's digest check (asmh.evals.api.verify_report_digest)."""
    validate_table(new)
    old_pins = _pins(old) if old else {}
    changed = {k: v for k, v in _pins(new).items() if old_pins.get(k) != v}
    if not changed:
        return []
    ref = new.get("eval_report_ref")
    if not ref:
        return ["routing change without an evaluation report reference (FR-MR-03)"]
    if old is not None and ref == old.get("eval_report_ref"):
        return ["routing change reuses the previous evaluation report; a new evaluation is required"]
    rep = reports(ref)
    if rep is None:
        return [f"evaluation report {ref} not found"]
    errs = []
    if not verify_report(rep) or rep.get("report_digest") != ref:
        errs.append("evaluation report digest does not verify")
    if rep.get("status") != "COMPLETE":
        errs.append(f"evaluation report status is {rep.get('status')}, not COMPLETE")
    if int(rep.get("trials_per_task") or 0) < MIN_REPEATED_RUNS:
        errs.append(f"evaluation used fewer than {MIN_REPEATED_RUNS} repeated runs per task")
    evaluated = {str(c.get("model")) for c in rep.get("configurations", ())}
    for key, (prov, mid, ver, _) in sorted(changed.items()):
        if not any(m in evaluated for m in (mid, f"{mid}@{ver}", f"{prov}/{mid}@{ver}")):
            errs.append(f"{key}: model {prov}/{mid}@{ver} was not evaluated in report {ref}")
    return errs


def table_digest(table: Mapping[str, Any]) -> str:
    return record_digest(dict(table))
