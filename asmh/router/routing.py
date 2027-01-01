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

import json
from dataclasses import dataclass
from typing import Any, Callable, Mapping, Sequence

from asmh.core.interfaces import SEPARATE_GRADING, PolicyDenied, ValidationError, is_digest, record_digest
from asmh.router.escalation import escalate
from asmh.router.profiles import family as _family
from asmh.router.profiles import profile_gaps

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
    escalation: str = ""                # FR-MR-02: "" | ESCALATED_<n> | EXHAUSTED (another model is due and no allowed one is left)
    passed_over: tuple[str, ...] = ()   # FR-MR-05: models of the chain that could not be used now, each with why

    def model(self) -> dict[str, str]:
        return {"provider": self.provider, "model_id": self.model_id, "model_version": self.model_version}

    def run_fields(self) -> dict[str, Any]:
        """Fields for the ExecutionRun record (K5 execution-run: model, model_profile)."""
        return {"model": self.model(), "model_profile": self.model_profile_ref}


def _identity(v: Any) -> bool:
    """A model identity field (provider, model id, version, profile ref): a non-empty string with no surrounding
    whitespace. The frozen K5 model definition only types these as strings, so an empty, blank or padded value would
    otherwise reach the ExecutionRun as the routed model (FR-MR-01)."""
    return isinstance(v, str) and bool(v) and v == v.strip()


UNPINNED_VERSIONS = frozenset({"latest", "*", "stable", "default"})     # aliases, never an exact pin (any case)


def _model_identity_problem(model: Mapping[str, Any]) -> str | None:
    """Why `model` (a K5 model document {provider, model_id, model_version}) is not a usable model identity, or None.
    Every routing entry passes this check (FR-MR-01), so no route carries an unusable identity: each field
    present, a non-empty string without surrounding whitespace, and the version an exact pin, never an alias."""
    missing = [f for f in PIN_FIELDS if model.get(f) is None or model.get(f) == ""]
    if missing:
        return f"lacks {missing}"
    invalid = [f for f in PIN_FIELDS if not _identity(model[f])]
    if invalid:
        return f"{invalid} must be non-empty strings without surrounding whitespace"
    if model["model_version"].lower() in UNPINNED_VERSIONS:
        return f"must pin an exact model version, not {model['model_version']!r}"
    return None


def _check_entry(task_type: str, e: Any) -> None:
    if not isinstance(e, Mapping):
        raise ValidationError(f"routing entry {task_type} is not an entry object (FR-MR-01)")
    why = _model_identity_problem(e)
    if why is None and not e.get("model_profile"):
        why = "lacks ['model_profile']"
    if why is not None:
        raise ValidationError(f"routing entry {task_type} {why} (FR-MR-01: an empty or malformed model identity is "
                              "never routed)")
    pin = e["model_profile"]
    if not isinstance(pin, Mapping) or not is_digest(pin.get("digest")) or not _identity(pin.get("ref")):
        raise ValidationError(f"routing entry {task_type} must pin its model profile by ref and digest")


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
          builder_family: str | None = None, family_of: Callable[[Mapping[str, Any]], str] | None = None,
          failures: Sequence[Mapping[str, Any]] = (), fits: Callable[[Mapping[str, Any]], bool] = lambda entry: True,
          provider_allowed: Callable[[str], bool] = lambda provider: True) -> RouteDecision:
    """The route of a task. `failures`: the task's diagnosed failures, oldest first (FR-MR-02, from phase 5); `fits(entry)`: the model meets
    the task's declared needs (it decides only which model a repeated failure moves the task to; negotiation checks the first one).
    `provider_allowed`: what the project's organisation says beside the table (phase 7)."""
    validate_table(table)
    entry = table["entries"].get(task_type)
    if entry is None:
        raise ValidationError(f"no routing entry for task type {task_type}")
    candidates = [entry, *entry.get("alternatives", ())]
    allowed = [c for c in candidates if _allowed(table, c["provider"], data_classes) and provider_allowed(c["provider"])]
    if not allowed:
        raise PolicyDenied(f"no routed model for {task_type} is allowed for data classes {sorted(data_classes)}")
    chosen, diversity = allowed[0], "NOT_APPLICABLE"
    if role in ("verifier", "judge") and builder_family and family_of is not None:
        different = [c for c in allowed if family_of(c) != builder_family]
        chosen, diversity = ((different[0], "DIFFERENT_FAMILY") if different
                             else (allowed[0], "SAME_FAMILY_NO_ALLOWED_ALTERNATIVE"))
        allowed = [*different, *(c for c in allowed if family_of(c) == builder_family)]
    escalation, seen = "", list(failures)
    while seen:
        try:
            chosen, steps = escalate(allowed, failures=seen, allowed=fits)
        except PolicyDenied:
            escalation = "EXHAUSTED"
            seen.pop()                              # the last model it could have goes on
            continue
        escalation = escalation or (f"ESCALATED_{steps}" if steps else "")
        break
    return RouteDecision(task_type, chosen["provider"], chosen["model_id"], chosen["model_version"],
                         chosen["model_profile"]["ref"], chosen["model_profile"]["digest"],
                         dict(chosen.get("params") or {}), diversity, escalation)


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
    if rep.get("grading") != SEPARATE_GRADING:         # P0EV-01: scores the candidate's process could write decide no route
        errs.append(f"evaluation report is graded by {rep.get('grading')!r}, not {SEPARATE_GRADING}: descriptive only")
    if rep.get("own_report") != []:                    # CR-0097 clause 2: not measured, or tests that rest on the candidate's own report
        errs.append("evaluation report does not show that no hidden test rests only on the candidate's own report: descriptive only")
    if int(rep.get("trials_per_task") or 0) < MIN_REPEATED_RUNS:
        errs.append(f"evaluation used fewer than {MIN_REPEATED_RUNS} repeated runs per task")
    evaluated = {str(c.get("model")) for c in rep.get("configurations", ())}
    for key, (prov, mid, ver, _) in sorted(changed.items()):
        if not any(m in evaluated for m in (mid, f"{mid}@{ver}", f"{prov}/{mid}@{ver}")):
            errs.append(f"{key}: model {prov}/{mid}@{ver} was not evaluated in report {ref}")
    return errs


def table_digest(table: Mapping[str, Any]) -> str:
    return record_digest(dict(table))


# ------------------------------------------------------------------------------------------- the production model port
QA_KINDS = frozenset({"VERIFICATION_JOB", "TEST_AUTHORING"})        # QA roles: the A-P26-3 diversity preference
BUILDER_KINDS = ("IMPLEMENTATION", "REPAIR")


class RoutedModels:
    """The `model(task) -> (model, model_profile_ref)` port of the run path (RequestBuilder, TaskContext), taken from
    the routing table (S1.6.5, FR-MR-01; LLD C05.1). Built once per composition and checked there:

    * the table validates (pinned versions, profile pins by ref and digest, per-data-class provider lists);
    * with `profiles` (the C05.2 store, asmh.router.api.ModelProfiles) every pinned profile is in the store under the
      same digest and names the same model, so negotiation and pricing see exactly the pinned profile (FR-MR-04);
    * with `served(provider, model_id)` (the composed gateway's pinned model list) every routed model is served:
      a table naming a model the gateway would refuse is refused here, not at the first call.

    `data_classes_of(task)` is the run's data classes (the same the gateway's RunRequirements use). QA kinds prefer a
    model family different from the builder entry of the table (A-P26-3); `decision(task)` returns the recorded
    RouteDecision. The model document returned carries provider, model id and version (AT-FR-MR-01)."""

    def __init__(self, table: Mapping[str, Any], *, data_classes_of: Callable[[Mapping[str, Any]], Sequence[str]],
                 profiles: Any = None, served: Callable[[str, str], bool] | None = None,
                 failures_of: Callable[[str], Sequence[Mapping[str, Any]]] | None = None,
                 needs_of: Callable[[Mapping[str, Any]], Sequence[str]] | None = None, organisation: Any = None):
        """From phase 5 (S5.1.2) the composition gives `failures_of(task id)` (asmh.router.api.diagnosed(store)) and `needs_of(task)`, the
        C05.2 needs the task declares; without `failures_of` nothing is escalated. `organisation` (phase 7, asmh.policy.organisation): which
        providers the project's organisation allows."""
        validate_table(table)
        self.failures_of, self.needs_of, self.profiles, self.organisation = failures_of, needs_of, profiles, organisation
        self.table = json.loads(json.dumps(dict(table)))
        self.digest = table_digest(self.table)
        self.data_classes_of = data_classes_of
        problems = []
        for t, e in self.table["entries"].items():
            for i, c in enumerate([e, *e.get("alternatives", ())]):
                where = f"{t}#{i}"
                pin = c["model_profile"]
                if profiles is not None:
                    doc = profiles(pin["ref"])
                    if doc is None:
                        problems.append(f"{where}: model profile {pin['ref']} is not in the profile store")
                    elif profiles.digest(pin["ref"]) != pin["digest"]:
                        problems.append(f"{where}: model profile {pin['ref']} is pinned to another digest")
                    elif any(doc.get(k) != c[k] for k in ("provider", "model_id", "model_version")):
                        problems.append(f"{where}: model profile {pin['ref']} describes {doc.get('provider')}/"
                                        f"{doc.get('model_id')} {doc.get('model_version')}, not {c['provider']}/"
                                        f"{c['model_id']} {c['model_version']}")
                if served is not None and not served(c["provider"], c["model_id"]):
                    problems.append(f"{where}: the composed model gateway does not serve {c['provider']}/"
                                    f"{c['model_id']}")
        if problems:
            raise ValidationError("routing table does not match the composition: " + "; ".join(problems))

    def decision(self, task: Mapping[str, Any]) -> RouteDecision:
        kind = str(task.get("kind") or "")
        classes = list(self.data_classes_of(task) or ())
        more = {} if self.failures_of is None else {"failures": list(self.failures_of(task["id"])), "fits": lambda entry: self._fits(task, entry)}
        if self.organisation is not None:
            more["provider_allowed"] = lambda provider: self.organisation.provider_allowed(task.get("project_id"), classes, provider)
        if kind in QA_KINDS:
            builder = next((self.table["entries"][k] for k in BUILDER_KINDS if k in self.table["entries"]), None)
            return route(self.table, task_type=kind, data_classes=classes, role="verifier",
                         builder_family=_family(builder) if builder else None, family_of=_family, **more)
        return route(self.table, task_type=kind, data_classes=classes, **more)

    def _fits(self, task: Mapping[str, Any], entry: Mapping[str, Any]) -> bool:
        needs = list(self.needs_of(task) or ()) if self.needs_of is not None else []
        doc = self.profiles(entry["model_profile"]["ref"]) if self.profiles is not None else None
        return not needs or (doc is not None and not profile_gaps(doc, needs))

    def __call__(self, task: Mapping[str, Any]) -> tuple[dict[str, str], str]:
        d = self.decision(task)
        return d.model(), d.model_profile_ref
