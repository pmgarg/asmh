"""Identifier fields of agent proposals (real-model run 9 finding, CR-0016 revision 2 class): every proposal field
whose K5 schema has an id pattern, the ids a run may put there, and the deterministic check that names them.

Run 9's DESIGN run sent five `adr.draft` proposals whose `options[].evidence_claims` held free text. The adr.draft
BODY schema has no pattern there, but the ArchitectureDecision entity it commits does (`^CLM-[0-9]+$`), so the run
never saw the rule and the K5 refusal at commit time named no allowed id. The class is closed here:

* `id_paths(kind)`: every patterned string field of the body schema AND of the committed K5 schema where it is
  stricter (`COMMITTED_SCHEMAS`; a test re-derives that map from the schemas so a new mismatch fails it).
* `ID_CLASSES`: what each pattern means for a run. A REFERENCE class (claims, acceptance criteria, this
  project/run/task) has a resolver over committed state, so membership is checked and the allowed ids are named; a
  DEFINITION class (RN-n, IF-x, TO-x, ST-n, ASM-n, ...) names the ids the proposal itself defines, so only the form is
  checked and stated; anything else is checked against its pattern.
* `id_findings(view, task, run_id, kind, body)`: the submission check (a REJECTED ack lists the findings, naming the
  allowed ids or saying plainly that there are none and the field must be omitted or left empty).
* `id_reference_text(view, task, run_id, kinds)`: the pinned context item stating the same, before the run starts.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Any, Callable, Mapping, Sequence

from asmh.core.api import thaw

# Proposal kinds whose committed K5 record is stricter than the body schema the run is shown (same field paths).
COMMITTED_SCHEMAS = {"adr.draft": "entities/architecture-decision.schema.json"}
MAX_LISTED = 40
# Fields of a REFERENCE class where this kind DEFINES the id instead (phase 2, C09): the claims a research run submits are
# new rows of its claim ledger. Without this entry the first ledger of a project could never be submitted.
DEFINED_HERE = {("research_evidence.add", "/claim_ledger/claims/*/id"):
                "claim ids this ledger defines (`CLM-<n>`; keep the id of a claim you submit again)"}


@dataclass(frozen=True)
class IdClass:
    name: str
    pattern: str
    what: str                                                 # how the agent is told what the field holds
    allowed: Callable[[Any, Mapping[str, Any], str], dict[str, str]] | None = None    # view, task, run -> id: label
    when_none: str = "omit the field or leave the list empty"


def _project_records(view: Any, rtype: str, pid: str) -> list:
    return [p for p in view.projections(rtype) if p.data.get("project_id") == pid]


def _claims(view: Any, task: Mapping[str, Any], run_id: str) -> dict[str, str]:
    """The project's research claims (record:claim_ledger, ledger.claims[].id) with their recorded status."""
    out: dict[str, str] = {}
    for led in _project_records(view, "record:claim_ledger", str(task.get("project_id"))):
        for c in (thaw(led.data).get("ledger") or {}).get("claims") or ():
            if isinstance(c, Mapping) and c.get("id"):
                said = f"{c.get('status', 'PROPOSED')}: {str(c.get('statement') or c.get('text') or '')[:80]}"
                n = str(c["id"])                       # the same id in several ledgers: an ADR names the ledger it means
                out[n] = f"{out[n]} | in {led.entity_id}: {said}" if n in out else said
    return out


def _criteria(view: Any, task: Mapping[str, Any], run_id: str) -> dict[str, str]:
    """Acceptance-criterion ids of the project's requirements (`<requirement id>.AC<n>`), with the requirement state. A
    test-authoring job tests the criteria it was ordered for: only those (one job per criterion; each used to read them all)."""
    out: dict[str, str] = {}
    ordered = {str(c) for c in (task.get("test_order") or {}).get("criteria") or ()}
    for r in _project_records(view, "requirement", str(task.get("project_id"))):
        for n, c in enumerate(r.data.get("criteria") or (), 1):
            cid = c.get("id") if isinstance(c, Mapping) else (c if isinstance(c, str) else None)
            out[str(cid or f"{r.entity_id}.AC{n}")] = f"{r.state} {str(r.data.get('title') or '')[:60]}"
    return {c: said for c, said in out.items() if not ordered or c in ordered}


def _requirements(view: Any, task: Mapping[str, Any], run_id: str) -> dict[str, str]:
    return {r.entity_id: f"{r.state} {str(r.data.get('title') or '')[:60]}"
            for r in _project_records(view, "requirement", str(task.get("project_id")))}


ULID = "^[a-z]{3}_[0-9A-HJKMNP-TV-Z]{26}$"
CRITERION = r"^req_[0-9A-HJKMNP-TV-Z]{26}\.AC[0-9]+$"
ID_CLASSES: tuple[IdClass, ...] = (
    IdClass("claim", "^CLM-[0-9]+$", "research claim ids (`CLM-<n>`) from the project's claim ledgers", _claims,
            # run 12: "omit the field" alone let a DESIGN run draft ADRs that SR-04 can never accept
            "omit the field or leave the list empty. An `adr.draft` is accepted only when an option cites a claim, "
            "so while there are none do not submit an ADR: record the design in the design compilation"),
    IdClass("criterion", CRITERION, "acceptance-criterion ids (`<requirement id>.AC<n>`) of the project's "
            "requirements", _criteria),
    IdClass("assumption", "^ASM-[0-9]+$", "assumption ids this report defines (`ASM-<n>`)"),
    IdClass("subtask", "^ST-[0-9]+$", "subtask ids this plan defines (`ST-<n>`)"),
    IdClass("node", "^RN-[0-9]+$", "requirement-node ids this compilation defines (`RN-<n>`)"),
    IdClass("interface", "^IF-[A-Z0-9_-]+$", "interface ids (`IF-<NAME>`, upper case)"),
    IdClass("obligation", "^TO-[A-Z0-9_-]+$", "test-obligation ids (`TO-<NAME>`, upper case)"),
)
# Fixed K5 ids of this run (any ULID-pattern field with this name): the value is known, so it is stated and checked.
FIXED = {"project_id": "project", "run_id": "run", "task_id": "task", "job_task_id": "task"}
REFERENCE_ULID = {"requirement_ref/id": _requirements, "requirement/id": _requirements, "parent/id": _requirements}


def _class_of(pattern: str) -> IdClass | None:
    return next((c for c in ID_CLASSES if c.pattern == pattern), None)


# --------------------------------------------------------------------------------------------- schema walk
def _walk_schema(rel: str, sch: Any, path: str, out: dict[str, set[str]], depth: int = 0, seen: tuple = ()) -> None:
    from asmh.adapters.stages import _resolve
    if depth > 30 or not isinstance(sch, Mapping):
        return
    if "$ref" in sch:
        key = (rel, sch["$ref"])
        if key in seen:
            return
        rel, sch = _resolve(rel, sch["$ref"])
        seen += (key,)
    if isinstance(sch.get("pattern"), str):
        out.setdefault(path, set()).add(sch["pattern"])
    elif sch.get("type") == "string":
        out.setdefault(path, set())                     # a string field: stricter in the committed schema?
    for k in ("allOf", "anyOf", "oneOf"):
        for s in sch.get(k) or ():
            _walk_schema(rel, s, path, out, depth + 1, seen)
    for k in ("then", "else"):
        _walk_schema(rel, sch.get(k), path, out, depth + 1, seen)
    for k, v in (sch.get("properties") or {}).items():
        _walk_schema(rel, v, f"{path}/{k}", out, depth + 1, seen)
    if isinstance(sch.get("items"), Mapping):
        _walk_schema(rel, sch["items"], f"{path}/*", out, depth + 1, seen)


def schema_paths(rel: str) -> dict[str, set[str]]:
    from asmh.adapters.stages import _schema
    out: dict[str, set[str]] = {}
    _walk_schema(rel, _schema(rel), "", out)
    return out


def id_paths(kind: str) -> dict[str, str]:
    """path (with `*` for list items) -> pattern, for every patterned field of the kind's body as committed."""
    from asmh.adapters.stages import _body_schema_rel
    try:
        body = schema_paths(_body_schema_rel(kind))
    except (OSError, KeyError, IndexError):
        return {}
    committed = schema_paths(COMMITTED_SCHEMAS[kind]) if kind in COMMITTED_SCHEMAS else {}
    out = {}
    for p, pats in body.items():
        both = sorted(pats | (committed.get(p) or set()))
        if both:
            out[p] = both[-1] if len(both) > 1 else both[0]
    return out


def _values(inst: Any, parts: Sequence[str], at: str = ""):
    if not parts:
        yield at, inst
        return
    head, rest = parts[0], parts[1:]
    if head == "*":
        if isinstance(inst, list):
            for i, v in enumerate(inst):
                yield from _values(v, rest, f"{at}/{i}")
    elif isinstance(inst, Mapping) and head in inst:
        yield from _values(inst[head], rest, f"{at}/{head}")


def _fixed(task: Mapping[str, Any], run_id: str | None) -> dict[str, str]:
    return {"project": str(task.get("project_id") or ""), "run": str(run_id or task.get("current_run_id") or ""),
            "task": str(task.get("id") or "")}


# --------------------------------------------------------------------------------------------- the check
def id_findings(view: Any, task: Mapping[str, Any], run_id: str | None, kind: str, body: Any) -> list[str]:
    """Every id-pattern field of the proposal: the form, and for a reference the membership, naming what is
    allowed (or that there is nothing to cite, so the field is omitted or left empty)."""
    if not isinstance(body, Mapping):
        return []
    inst, out, cache = thaw(body), [], {}
    fixed = _fixed(task, run_id)

    def allowed(key, fn):
        if key not in cache:
            cache[key] = fn(view, task, run_id)
        return cache[key]
    for path, pat in sorted(id_paths(kind).items()):
        cls, leaf = _class_of(pat), path.rsplit("/", 1)[-1]
        tail = "/".join(path.split("/")[-2:])
        for at, v in _values(inst, [p for p in path.split("/") if p]):
            if not isinstance(v, str):
                continue
            ok_form = re.search(pat, v) is not None
            ordered = (task.get("test_order") or {}).get("obligation_id") if leaf == "obligation_id" else None
            if ordered:                              # run 11: a test-authoring job tests the obligation it was ordered for
                if v != ordered:
                    out.append(f"{at}: {v!r} must be this job's obligation {ordered}")
            elif (kind, path) in DEFINED_HERE:
                if not ok_form:
                    out.append(f"{at}: {v!r} is not one of the {DEFINED_HERE[(kind, path)]} (pattern {pat})")
            elif cls is not None and cls.allowed is not None:
                ids = allowed(cls.name, cls.allowed)
                if v not in ids:
                    out.append(f"{at}: {v!r} is not one of the {cls.what}. " + _allowed_text(ids, cls.when_none))
            elif pat == ULID and leaf in FIXED:
                want = fixed[FIXED[leaf]]
                if want and v != want:
                    out.append(f"{at}: {v!r} must be this {FIXED[leaf]}'s id {want}")
            elif pat == ULID and tail in REFERENCE_ULID:
                ids = allowed(tail, REFERENCE_ULID[tail])
                if v not in ids:
                    out.append(f"{at}: {v!r} is not a requirement of this project. " + _allowed_text(ids, "omit it"))
            elif not ok_form:
                what = cls.what if cls is not None else f"an id of the form {pat}"
                out.append(f"{at}: {v!r} is not {what} (pattern {pat})")
    return out


def _allowed_text(ids: Mapping[str, str], when_none: str) -> str:
    if not ids:
        return f"There are none in this project: {when_none}."
    shown = sorted(ids)[:MAX_LISTED]
    more = f" (+{len(ids) - len(shown)} more)" if len(ids) > len(shown) else ""
    return "Allowed: " + ", ".join(shown) + more + "."


# --------------------------------------------------------------------------------------------- the context item
def id_reference_text(view: Any, task: Mapping[str, Any], run_id: str, kinds: Sequence[str]) -> str | None:
    """What the run's offered proposal kinds' id fields must hold, with the ids it may cite now."""
    fixed, lines, refs = _fixed(task, run_id), [], {}
    defs: dict[str, list[str]] = {}
    fixed_fields: set[str] = set()
    own: list[str] = []
    for kind in kinds:
        for path, pat in sorted(id_paths(kind).items()):
            cls, leaf = _class_of(pat), path.rsplit("/", 1)[-1]
            field = f"{kind} {path.lstrip('/').replace('/*', '[]').replace('/', '.')}"
            if (kind, path) in DEFINED_HERE:
                own.append(f"- {field}: {DEFINED_HERE[(kind, path)]}, matching {pat}.")
            elif cls is not None and cls.allowed is not None:
                refs.setdefault(cls.name, []).append(field)
            elif cls is not None:
                defs.setdefault(cls.name, []).append(field)
            elif pat == ULID and leaf in FIXED:
                fixed_fields.add(leaf)
    if not (refs or defs or fixed_fields or own):
        return None
    lines.append("Identifier fields (checked when you submit; a wrong id is refused and the refusal names the "
                 "allowed ids):")
    for name, fields in refs.items():
        cls = next(c for c in ID_CLASSES if c.name == name)
        ids = cls.allowed(view, task, run_id)
        lines.append(f"- {', '.join(fields)}: only {cls.what}. Free text is never accepted. "
                     + (_allowed_text(ids, cls.when_none) if ids else
                        f"There are none in this project now: {cls.when_none}."))
        if ids:
            lines.append("  " + json.dumps(dict(sorted(ids.items())[:MAX_LISTED]), ensure_ascii=False))
    for name, fields in defs.items():
        cls = next(c for c in ID_CLASSES if c.name == name)
        lines.append(f"- {', '.join(fields)}: {cls.what}, matching {cls.pattern}.")
    lines += own
    if fixed_fields:
        lines.append("- " + ", ".join(f"{f} = {fixed[FIXED[f]]}" for f in sorted(fixed_fields))
                     + " (these exact values wherever the schema has the field).")
    return "\n".join(lines)


__all__ = ["COMMITTED_SCHEMAS", "ID_CLASSES", "IdClass", "id_findings", "id_paths", "id_reference_text",
           "schema_paths"]
