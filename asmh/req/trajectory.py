"""Trajectory constraints over the controller event log (S2.7.2; FR-RQ-12; LLD C06.6, SR-26; P13 ANCHOR §3-§6;
review rounds 7-10: RV7-H11, RV8-H11, RV9-H11, RV10-H11).

Final code cannot show whether an approval preceded a database change or whether production was never touched, so
temporal constraints are evaluated over the controller's own hash-chained event log, never over agent reports:

    BEFORE {first, then, bind}  every event matching `then` has an earlier, still-live event matching `first` about the
                                same subject (`bind`, default ["subject"]; an empty bind is refused at registration and
                                fails at evaluation); a `first` event later withdrawn (REVOKED, EXPIRED, REJECTED,
                                SUPERSEDED, STALE, DENIED, CANCELLED, WITHDRAWN, INVALIDATED) before `then` does not count
    NEVER  {match}              no event matches

Patterns match flat controller events. `target` compares canonical URLs (scheme and host lower-cased, IDNA/NFKC host,
no trailing dot, no query, fragment or trailing slash); `target_host_in` compares canonical hosts, and a target whose
host cannot be determined matches a host-set pattern (fail closed: a NEVER constraint reports it). Priorities are
trimmed and case-insensitive; anything unreadable is MANDATORY.

`controller_events` converts stored core events (K2 transitions, approval decisions and K6 `policy.decided` tool-call
decisions that were admitted) into that flat form; it reads the payload the controller wrote, so an agent cannot
contribute an event. `platform_constraints` is the platform policy NEVER tool call to any production host of the
environment registry plus every constraint registered for the project. `trajectory_record` writes the result as a K5
`constraint-evaluation`; a MANDATORY FAIL must open a REVIEW and block verification (T12) and merge authorisation
until granted: that wiring is the T12 guard / merge path owner's (A, D), which calls `trajectory_gate`.
Prevention stays with the policy engine (C04); this is the detective layer.
"""
from __future__ import annotations

import re
import unicodedata
from datetime import datetime
from typing import Any, Iterable, Mapping, Sequence
from urllib.parse import urlsplit

from asmh.core.api import ValidationError, new_id, record_digest, thaw
from asmh.req.constraint_graph import priority

WITHDRAWN = frozenset({"REVOKED", "EXPIRED", "REJECTED", "SUPERSEDED", "STALE", "DENIED", "CANCELLED", "WITHDRAWN",
                       "INVALIDATED"})
KINDS = ("BEFORE", "NEVER")
ADMITTED = frozenset({"ALLOW", "MODIFY"})
_TRANSITION_TYPES = {"task.transitioned": "task", "run.transitioned": "execution_run", "project.transitioned": "project",
                     "release.transitioned": "release", "intent.transitioned": "side_effect_intent",
                     "approval.decided": "approval", "waiver.decided": "waiver", "gate.state_changed": "gate"}


# ------------------------------------------------------------------------------------------- canonical forms
def norm_host(h: Any) -> str | tuple[str, Any]:
    """One host canonicaliser for every comparison (RV9-H11): NFKC, IDNA, lower case, no trailing dot."""
    from asmh.security.api import canonical_host
    try:
        return canonical_host(unicodedata.normalize("NFKC", str(h or "")))
    except ValidationError:
        return ("UNPARSABLE", h)


def target_host(t: Any) -> str:
    if not isinstance(t, str) or not t.strip():
        return ""
    s = unicodedata.normalize("NFKC", t.strip())
    if "://" not in s:
        s = "//" + s
    try:
        host = urlsplit(s).hostname or ""
    except ValueError:
        return ""
    h = norm_host(host) if host else ""
    return h if isinstance(h, str) else ""


def norm_target(t: Any) -> Any:
    """Canonical URL: scheme and host lower-cased and canonical, port kept, no query, fragment or trailing slash. A
    target that cannot be canonicalised compares as itself, marked, so it never equals a valid target."""
    if not isinstance(t, str):
        return t
    s = unicodedata.normalize("NFKC", t.strip())
    try:
        u = urlsplit(s if "://" in s else "//" + s)
        host = u.hostname
        port = u.port
    except ValueError:
        return ("UNPARSABLE", t)
    if not host:
        return ("UNPARSABLE", t)
    h = norm_host(host)
    if not isinstance(h, str):
        return ("UNPARSABLE", t)
    path = re.sub(r"/+$", "", u.path)
    return f"{(u.scheme or '').lower()}://{h}{f':{port}' if port else ''}{path}"


def _ev_match(ev: Mapping[str, Any], pat: Mapping[str, Any]) -> bool:
    for k, v in pat.items():
        if k == "target":
            if norm_target(ev.get("target")) != norm_target(v):
                return False
        elif k == "target_host_in":
            th = target_host(ev.get("target"))
            if set(ev.get("hosts") or ()) & {norm_host(h) for h in v}:
                continue                                       # named by the call's parameters (the runtime's shape)
            if ev.get("tool"):
                return False                                   # the target is the tool's own name, not an address
            if th and th not in {norm_host(h) for h in v}:
                return False
            if not th and not ev.get("target"):
                return False
        elif ev.get(k) != v:
            return False
    return True


# ------------------------------------------------------------------------------------------- constraints
def constraint_problems(c: Mapping[str, Any]) -> list[str]:
    E = []
    if c.get("kind") not in KINDS:
        E.append(f"{c.get('id')}: kind must be BEFORE or NEVER")
    if c.get("kind") == "BEFORE":
        for k in ("first", "then"):
            if not isinstance(c.get(k), Mapping) or not c[k]:
                E.append(f"{c.get('id')}: BEFORE needs a non-empty `{k}` pattern")
        b = c.get("bind", ["subject"])
        if not isinstance(b, list) or not b or not all(isinstance(x, str) and x for x in b):
            E.append(f"{c.get('id')}: BEFORE without a subject binding is not allowed (RV8-H11-c)")
    if c.get("kind") == "NEVER" and (not isinstance(c.get("match"), Mapping) or not c["match"]):
        E.append(f"{c.get('id')}: NEVER needs a non-empty `match` pattern")
    if not isinstance(c.get("id"), str) or not c["id"]:
        E.append("a trajectory constraint needs an id")
    return E


def evaluate_trajectory(events: Iterable[Mapping[str, Any]], constraints: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    """Deterministic monitor. Each violation cites the offending event seq. A malformed constraint FAILS (it is never
    silently PASS). strict_all_mandatory = every MANDATORY constraint PASS."""
    evs = sorted((thaw(e) for e in events), key=lambda e: e["seq"])
    if any(not isinstance(e.get("seq"), int) or isinstance(e.get("seq"), bool) for e in evs):
        raise ValidationError("controller events need integer seq")
    out = []
    for c in constraints:
        viol: list[Any] = list(constraint_problems(c))
        if not viol and c["kind"] == "BEFORE":
            bind = c.get("bind", ["subject"])

            def live(p: Mapping[str, Any], e: Mapping[str, Any]) -> bool:
                return not any(q.get("machine") == p.get("machine") and q.get("id") == p.get("id")
                               and q.get("to") in WITHDRAWN and p["seq"] < q["seq"] < e["seq"] for q in evs)
            for e in evs:
                if _ev_match(e, c["then"]) and not any(
                        _ev_match(p, c["first"]) and p["seq"] < e["seq"] and live(p, e)
                        and all(p.get(k) is not None and p.get(k) == e.get(k) for k in bind) for p in evs):
                    viol.append(e["seq"])
        elif not viol:
            viol = [e["seq"] for e in evs if _ev_match(e, c["match"])]
        out.append({"id": c.get("id"), "priority": priority(c), "verdict": "FAIL" if viol else "PASS",
                    "violations": viol})
    strict = all(r["verdict"] == "PASS" for r in out if r["priority"] == "MANDATORY")
    return {"results": out, "strict_all_mandatory": "PASS" if strict else "FAIL"}


# ------------------------------------------------------------------------------------------- controller log
def _subject_of(machine: str, data: Mapping[str, Any], entity_id: Any = None) -> str | None:
    """What an event is about, in the form an approval's scope names it (`<kind>/<id>`). A project, task or release that names no
    subject is its own: "the approval of this project before this project moves on" binds."""
    if machine == "approval":
        return (data.get("scope") or {}).get("target")
    if machine == "side_effect_intent":
        params = data.get("params") if isinstance(data.get("params"), Mapping) else {}
        for kind in ("release", "task"):                      # a merge intent names its task in the parameters it is authorised for
            if (i := data.get(f"{kind}_id") or params.get(kind)) and isinstance(i, str):
                return f"{kind}/{i}"
        return None
    if isinstance(data.get("subject"), str):
        return data["subject"]
    return f"{machine}/{entity_id}" if machine in ("project", "task", "release") and entity_id else None


# parameters that carry file content or patterns, not an address the call contacts
_CONTENT_TOOLS = frozenset({"write_file", "edit_file", "delete_file", "move_file", "apply_patch", "read_file", "list_dir",
                            "search"})
_WORD = re.compile(r"[^\s\"'<>|;&()@/:=,\\`$\[\]{}?#]+")


def named_hosts(action: Mapping[str, Any]) -> list[str]:
    """Canonical hosts a tool call names. A runtime's tool call has the TOOL as its target (`shell`) and the address in
    its parameters (`{"argv": ["bash", "-c", "psql -h prod-db.example.com"]}`), so every word and URL of the parameters
    is read as a host. File tools are left out (their text is content). It sees what the call SAYS: an address the
    command computes is not here (prevention is the egress policy's)."""
    if action.get("target") in _CONTENT_TOOLS:
        return []
    texts, stack = [], [action.get("params")]
    while stack:
        v = stack.pop()
        if isinstance(v, str):
            texts.append(unicodedata.normalize("NFKC", v))
        elif isinstance(v, Mapping):
            stack += list(v.values())
        elif isinstance(v, (list, tuple)):
            stack += list(v)
    out = {target_host(u) for t in texts for u in re.findall(r"[A-Za-z][A-Za-z0-9+.-]*://[^\s\"'<>]+", t)}
    out |= {h for t in texts for w in set(_WORD.findall(t)) if re.search(r"\w", w) for h in [norm_host(w)]
            if isinstance(h, str)}
    return sorted(h for h in out if h)


def controller_events(events: Iterable[Any]) -> list[dict[str, Any]]:
    """Flat monitor events from stored core events (objects with `.envelope`, or envelope mappings), in seq order.
    Transitions carry machine, id, from, to, subject and approval_kind / intent_kind (the controller enriches them
    from the projection it wrote); admitted K6 tool-call decisions become `tool.call` events with their target."""
    out = []
    for e in events:
        env = thaw(getattr(e, "envelope", e))
        typ, pl, subj = env.get("type"), env.get("payload") or {}, env.get("subject") or {}
        base = {"seq": env["seq"], "event_id": env.get("id"), "actor": (env.get("actor") or {}).get("id")}
        if typ in _TRANSITION_TYPES and isinstance(pl.get("projection"), Mapping):
            machine = _TRANSITION_TYPES[typ]
            data = pl["projection"].get("data") or {}
            row = base | {"type": "transitioned", "machine": machine, "id": subj.get("id"), "from": pl.get("from"),
                          "to": pl.get("to"), "subject": _subject_of(machine, data, subj.get("id"))}
            if machine == "approval":
                row["approval_kind"] = data.get("kind")
            if machine == "side_effect_intent":
                row["intent_kind"] = data.get("kind")
                row["target"] = data.get("target")
            out.append(row)
        elif typ == "entity.versioned" and isinstance(pl.get("projection"), Mapping):
            machine = subj.get("type")
            data = pl["projection"].get("data") or {}
            row = base | {"type": "created", "machine": machine, "id": subj.get("id"),
                          "to": pl["projection"].get("state"), "subject": _subject_of(str(machine), data, subj.get("id"))}
            if machine == "side_effect_intent":
                row["intent_kind"], row["target"] = data.get("kind"), data.get("target")
            out.append(row)
        elif typ == "policy.decided" and pl.get("action_type") == "tool.call" and pl.get("decision") in ADMITTED:
            act = ((pl.get("input_redacted") or {}).get("action") or {})
            out.append(base | {"type": "tool.call", "target": act.get("target"), "run_id": pl.get("run_id"),
                               "decision": pl.get("decision")} | ({"hosts": h} if (h := named_hosts(act)) else {})
                       | ({"tool": act["target"]} if isinstance(act.get("params"), Mapping) and
                          re.fullmatch(r"[a-z][a-z0-9_]*", str(act.get("target"))) else {}))
    return sorted(out, key=lambda r: r["seq"])


# ------------------------------------------------------------------------------------------- platform set
PLATFORM_NO_PROD = "PLAT-NO-PROD-ACCESS"


def platform_constraints(production_hosts: Iterable[str], registered: Iterable[Mapping[str, Any]] = ()) -> list[dict]:
    """The platform NEVER-tool-call-to-production constraint (hosts from the environment registry) plus the project's
    registered constraints. Registration is validated: a BEFORE without a subject binding is refused."""
    hosts = sorted({h for h in (norm_host(x) for x in production_hosts) if isinstance(h, str)})
    out = []
    if hosts:
        out.append({"id": PLATFORM_NO_PROD, "kind": "NEVER", "priority": "MANDATORY",
                    "match": {"type": "tool.call", "target_host_in": hosts}})
    for c in registered:
        if (p := constraint_problems(c)):
            raise ValidationError(f"trajectory constraint refused: {p}")
        out.append(thaw(c))
    return out


def _ref_of(c: Mapping[str, Any]) -> dict[str, Any]:
    """K5 versionRef of a trajectory constraint: its registered Constraint ref, or a deterministic con_ id derived from
    the constraint's digest (platform constraints)."""
    if isinstance(c.get("ref"), Mapping):
        return {"id": c["ref"]["id"], "version": c["ref"]["version"]}
    d = bytes.fromhex(record_digest({k: v for k, v in c.items() if k != "ref"})[7:])
    return {"id": new_id("con", ms=int.from_bytes(d[:6], "big") % (2 ** 48), rand=d[6:16]), "version": 1}


def trajectory_record(events: Iterable[Mapping[str, Any]], constraints: Sequence[Mapping[str, Any]], *,
                      project_id: str, version: int, created_at: str, produced_by: Mapping[str, Any],
                      source_commit: str, run_id: str) -> dict[str, Any]:
    evs = list(events)
    r = evaluate_trajectory(evs, constraints)
    rows = [{"constraint": _ref_of(c), "kind": "ATOMIC", "verdict": x["verdict"], "checker": f"trajectory.{c.get('kind')}",
             "evidence": [f"{c.get('id')}: violations at seq {x['violations']}" if x["violations"] else f"{c.get('id')}: no violation",
                          f"events {record_digest(evs)}"]}
            for c, x in zip(constraints, r["results"])]
    if not rows:
        raise ValidationError("a trajectory evaluation needs at least one constraint")
    passed = sum(x["verdict"] == "PASS" for x in r["results"])
    rec = {"artifact_type": "ConstraintEvaluation", "schema_version": "1.0.0-draft.3", "project_id": project_id,
           "version": version, "created_at": created_at, "produced_by": thaw(produced_by),
           "candidate": {"source_commit": source_commit, "run_id": run_id},
           "constraint_set_digest": record_digest([thaw(c) for c in constraints]), "conflicts": [], "results": rows,
           "strict_all_mandatory": r["strict_all_mandatory"], "ccr": round(passed / len(rows), 4)}
    from asmh.schemas import k5
    errs = sorted(e.message for e in k5().validator("artifacts/constraint-evaluation.schema.json").iter_errors(rec))
    if errs:
        raise ValidationError(f"trajectory evaluation violates K5: {errs[:3]}")
    return rec


def trajectory_gate(events: Iterable[Any], production_hosts: Iterable[str],
                    registered: Iterable[Mapping[str, Any]] = (), *, run_id: str | None = None,
                    run_ids: Iterable[str] | None = None, granted_reviews: Iterable[str] = ()) -> list[str]:
    """Reasons to refuse T12 / merge authorisation: MANDATORY FAILs of the platform constraint set over the stored
    controller events (restricted to the tool calls of `run_id`, or of any run in `run_ids`, when given), unless a
    REVIEW of that result was GRANTED (`granted_reviews` holds the result digests the REVIEW bound)."""
    keep = None if run_id is None and run_ids is None else ({run_id} if run_id is not None else set()) | set(run_ids or ())
    ok = set(granted_reviews)
    return [f"{f['id']}: MANDATORY trajectory constraint FAIL at seq {f['violations']} (review {f['digest']})"
            for f in _failures(events, production_hosts, registered, keep) if f["digest"] not in ok]


def _failures(events: Iterable[Any], production_hosts: Iterable[str], registered: Iterable[Mapping[str, Any]],
              keep: set | None) -> list[dict[str, Any]]:
    """The MANDATORY FAILs [{id, violations, digest}]; `digest` is what a REVIEW of the result binds."""
    evs = controller_events(events)
    if keep is not None:
        evs = [e for e in evs if e["type"] != "tool.call" or e.get("run_id") in keep]
    cons = platform_constraints(production_hosts, registered)
    if not cons:
        return []
    return [{"id": c["id"], "violations": x["violations"],
             "digest": record_digest({"constraint": c, "violations": x["violations"]})}
            for c, x in zip(cons, evaluate_trajectory(evs, cons)["results"])
            if x["priority"] == "MANDATORY" and x["verdict"] == "FAIL"]


def trajectory_failures(view: Any, task_id: str, *, production_hosts: Iterable[str],
                        registered: Iterable[Mapping[str, Any]] = ()) -> list[dict[str, Any]]:
    """The task's MANDATORY FAILs over committed state, reviewed or not (the binds of their REVIEW)."""
    t = view.projection("task", task_id)
    if t is None:
        return []
    return _failures(view.project_event_envelopes(0, project_id=t.data.get("project_id")), production_hosts, registered,
                     {r.entity_id for r in view.projections("execution_run") if r.data.get("task_id") == task_id})


def _unexpired(approval: Mapping[str, Any], now: datetime) -> bool:
    """The approval's `expires_at` is later than `now`; an absent or unreadable expiry counts as expired."""
    try:
        return datetime.fromisoformat(str(approval["expires_at"]).replace("Z", "+00:00")) > now
    except (KeyError, TypeError, ValueError):
        return False


def task_trajectory_reasons(view: Any, task_id: str, *, now: datetime, production_hosts: Iterable[str],
                            registered: Iterable[Mapping[str, Any]] = ()) -> list[str]:
    """`trajectory_gate` for one task over committed state (a core ReadView): the project's stored controller events,
    the tool calls of every run of the task (all attempts: a production call in an abandoned attempt still counts),
    and the result digests bound by GRANTED REVIEW approvals of the task (`binds.artifact_digests`) that are unexpired at
    `now` (an expired grant the sweeper has not reached yet clears nothing, as for every other use of a grant). The composition
    root calls it in the T12 guard and the merge decision (S2.7.2: a MANDATORY FAIL blocks both until reviewed)."""
    t = view.projection("task", task_id)
    if t is None:
        return [f"unknown task {task_id}: trajectory cannot be evaluated (fail closed)"]
    pid = t.data.get("project_id")
    runs = sorted(r.entity_id for r in view.projections("execution_run") if r.data.get("task_id") == task_id)
    granted = sorted({d for a in view.projections("approval")
                      if a.state == "GRANTED" and a.data.get("kind") == "REVIEW" and a.data.get("project_id") == pid
                      and (a.data.get("subject") or {}).get("id") == task_id and _unexpired(a.data, now)
                      for d in (a.data.get("binds") or {}).get("artifact_digests") or ()})
    return trajectory_gate(view.project_event_envelopes(0, project_id=pid), production_hosts, registered, run_ids=runs,
                           granted_reviews=granted)
