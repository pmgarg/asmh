"""Executable regression scenarios, their review into the protected suite, and root-cause routing of product defects
(S2.8.3; FR-VR-38; LLD C13.23 "Defects and routing", C13.24 "Cross-version defects (K09)", C13.14; AT-FR-VR-38: APV-21 to APV-23,
K-09-same-defect, K-09-fixed).

Phase 1 re-checks an OPEN ticket by class and place (``journeys.exercised``; LLD residual "not a replay of the recorded
reproduction steps"). This module closes that residual:

* :func:`scenario_from_ticket` turns a defect ticket's RECORDED reproduction into a deterministic scenario: the public actions only
  (page, click, api, restart), with the defect's own generic oracle (:func:`asmh.verify.explorer_job.confirm`) as the assertion.
  It is derived by the controller from controller-recorded observations, so its author never saw candidate code (SR-15).
* :func:`replay` runs the scenario on a new build through ``act()`` and answers RECURRED, NOT_RECURRED or NOT_CHECKED. A step whose
  surface no longer exists, a write the new build refused, or a missing restart means the check that found the defect did not run:
  NOT_CHECKED, never "fixed". A click re-fills the control's CURRENT fields the way a user would (recorded values for fields that
  still exist, synthetic values for new ones), so a renamed field cannot make a fixed build look broken. A recorded
  value that is not the synthetic one is the defect's own input: a renamed field gets it too, and when it could not be given the
  answer is NOT_CHECKED unless the defect shows anyway (:func:`_refill`). An id the old build made is no input: the replay uses the
  id this build gives the same record, or a new one of its kind, and a refusal of an id it could not translate is NOT_CHECKED.
  A lost record is fixed only when a view of this build shows the record that was written (a list may show one page).
* :class:`RegressionSuite` keeps one scenario per ticket (id = the ticket's ``regression_test``). A scenario counts only after a
  human with the QA, reviewer or owner role REVIEWED it, bound it to a criterion of an APPROVED requirement and its obligation, and
  it was admitted to the protected test store with a GRANTED TEST_REVIEW approval (:meth:`RegressionSuite.admit_reviewed`). A
  reviewer who finds no criterion it violates records a SPEC_GAP triage, which routes the ticket to requirement clarification.
* :func:`route_work_item` maps a ticket's root-cause route to the owner of the next step (builder repair, architect redesign,
  research question, requirement clarification, QA obligation repair). A passing test suite is never an input here.
* Forms. ``REPLAY`` (above); ``NATIVE_REPLAY``: the recorded ``cli`` / ``call`` action of a command-line or library product, run
  twice and judged by the native oracle of its class (a command that gives every input the same refusal is not there: NOT_CHECKED); ``SESSION_CHECK``: a defect the session itself re-checks (a QA journey or
  check, a lifecycle phase, the packaging or integration comparison) has no action list of its own, so its executable form is that
  check of a session of the same stage, read from the session's ``regressions`` (:func:`asmh.verify.journeys.exercised`).
* Persistence: with an ``engine`` every change is one ``record:regression_scenario`` write by the verification controller (one
  hash-chained event with the full after-state). Loading trusts nothing but the committed events: each entry must be the last
  committed write of its record, made by the controller for this project, with an unchanged scenario digest and an unbroken
  ``prev`` link over its own versions. An altered or older copy, or one written by anybody else, is refused (never skipped, never
  reset): the whole suite does not load, so no session can run without the scenarios it should replay.
"""
from __future__ import annotations

import copy
import hashlib
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Callable, Iterable, Mapping

from asmh.core.api import AsmhError, Conflict, PolicyDenied, ReadView, ValidationError, bytes_digest, canonical_json, new_id, quotas, thaw
from asmh.verify.explorer_job import BOUNDARY, CONFIRMABLE, Recorder, _ack_id, _code, _Index, ask_complete_views, confirm, gives_input, plain_name, still_there
from asmh.verify.journeys import effect_of, synth, synth_alt
from asmh.verify.jcs_values import decode, encode
from asmh.verify.native_explorer import CLASSES as NATIVE_CLASSES, REPEATS, confirm_native
from asmh.verify.protected_store import CONTROLLER, SCENARIO_LANGUAGE

STEP_OPS = ("page", "click", "api", "restart")
NATIVE_OPS = ("cli", "call")
SCENARIO_RECORD = "regression_scenario"
GENESIS = "sha256:" + "0" * 64
FORMS = ("REPLAY", "NATIVE_REPLAY", "SESSION_CHECK")
OUTCOMES = ("RECURRED", "NOT_RECURRED", "NOT_CHECKED")
REVIEW_ROLES = frozenset({"qa", "reviewer", "owner"})
# CR-0077 (P2B-04): the findings of the exploration a person can call no defect. After the first kind the product cannot be used, or data was lost or
# changed: only the owner decides on them. A failed journey, check, start or comparison is none of these: its rule is what a person changes.
OWNERS_FINDINGS = frozenset({"CRASH", "HANG", "EXITED", "SERVER_ERROR", "NOT_PERSISTED", "STATE_LOST_ON_RESTART", "UNEXPECTED_STATE"})
DECIDABLE_FINDINGS = OWNERS_FINDINGS | {"VIEW_MISMATCH", "CONTROL_NO_EFFECT", "OBSERVATION_FAILED", "INTERFACE_MISMATCH", "NONDETERMINISTIC"}
NOT_A_DEFECT = "NOT_A_DEFECT"


MAX_OBSERVATIONS = 60                  # of one finding that a person can decide about; with more the product is repaired instead
# what the harness itself measures of one step; a product's own field of such a name is an answer like any other
_MEASURED = frozenset({"t_ms", "latency_ms", "cost_ms", "call_ms", "process_ms", "mem_mb", "digest", "screenshot"})
# what differs between two runs of the same product in its ANSWERS: ids it draws, the time of the run, the address it has in the run, memory
# addresses and the directories of the run. An input is compared as it was sent.
_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
_RUN = re.compile(r"(?<=://localhost:)\d+|(?<=://127\.0\.0\.1:)\d+|(?<=://0\.0\.0\.0:)\d+|\b0x[0-9a-f]{6,}\b|/tmp/[\w./-]+", re.I)
_TIME = re.compile(r"\b(\d{4}-\d\d-\d\d)(?:[T ](\d\d:\d\d(?::\d\d)?)(?:[.,]\d+)?(Z|[+-]\d\d:?\d\d)?)?\b|(?<![\w.])\d{10}(?:\d{3}){0,2}(?:\.\d+)?(?![\w.])")
_CLOCK_S = 60                          # what the product's clock may be off from the harness's


_ID_KEY = re.compile(r"(?:^|_)ids?$|[a-z]Ids?$")


def _made_ids(v, key: str = "") -> set[str]:
    """The record ids the product gave in ``v``: what stands under an id, and the rows and records a page or the database shows."""
    if isinstance(v, Mapping):
        return {i for k, x in v.items() for i in _made_ids(x, str(k))} | ({str(k) for k in v if _server_made(k)} if key == "records" else set())
    if isinstance(v, (list, tuple)):
        return {i for x in v for i in _made_ids(x, "id" if key == "rows" else key)}
    return {str(v)} if _ID_KEY.search(key) and isinstance(v, (str, int)) and not isinstance(v, bool) and _server_made(v) else set()


def _in_run(text: str, at) -> bool:
    """Whether a time or date (or seconds, ms, us since 1970) lies in the time from the start of the exploration to this observation."""
    if not isinstance(at, (list, tuple)) or len(at) != 2:
        return False                                            # nobody noted when it was: the time stays an answer
    lo, hi = at[0] - _CLOCK_S, at[1] + _CLOCK_S
    m = _TIME.fullmatch(text)
    if m[1] is None:
        n = float(text)
        return lo <= n / 1000 ** ((len(text.split(".")[0]) - 10) // 3) <= hi
    try:
        if m[2] is None:
            return any(datetime.fromtimestamp(t, timezone.utc).strftime("%Y-%m-%d") == m[1] for t in (lo, hi))
        t = datetime.fromisoformat(f"{m[1]}T{m[2]}{(m[3] or 'Z').replace('Z', '+00:00')}").timestamp()
    except ValueError:
        return False                                            # 2026-02-30 is no time of any run
    return lo - 1 <= t <= hi


class _Told:
    """The values of one observation without what the next run of the same product has different. A record id is named by its first place, so that
    another record is another answer, and which one was meant is told by its content."""

    def __init__(self, ids: set[str]):
        self.ids, self.names = ids, {}

    def name(self, i: str) -> str:
        return self.names.setdefault(i.lower(), f"<id {len(self.names) + 1}>")

    def sent(self, v, key: str = ""):
        """An input: as it was sent, but for the ids that the product had given before."""
        if isinstance(v, Mapping):
            return {str(k): self.sent(x, str(k)) for k, x in sorted(v.items(), key=lambda kv: str(kv[0]))}
        if isinstance(v, (list, tuple)):
            return [self.sent(x, key) for x in v]
        return self.name(str(v)) if _ID_KEY.search(key) and not isinstance(v, bool) and str(v) in self.ids else v

    def answered(self, v, at, key: str = ""):
        if isinstance(v, Mapping):
            if key == "records":                                # {id: record}, in the order of what the records hold
                alone = lambda x: canonical_json(_Told(self.ids).answered(x, at))                                 # noqa: E731
                return [[self.answered(k, at, "id"), self.answered(x, at)] for k, x in sorted(v.items(), key=lambda kv: (alone(kv[1]), str(kv[0])))]
            return {str(k): self.answered(x, at, str(k)) for k, x in sorted(v.items(), key=lambda kv: str(kv[0]))}
        if isinstance(v, (list, tuple)):
            return [self.answered(x, at, "id" if key == "rows" else key) for x in v]
        if v is None or isinstance(v, bool):
            return v
        if _ID_KEY.search(key) and str(v) in self.ids:
            return self.name(str(v))
        if not isinstance(v, str):
            return "<time>" if _TIME.fullmatch(str(v)) and _in_run(str(v), at) else v
        for i in sorted(self.ids, key=len, reverse=True):
            v = v.replace(f"'{i}'", f"'{self.name(i)}'") if len(i) < 6 and f"'{i}'" in v else v.replace(i, self.name(i)) if len(i) >= 6 and i in v else v
        v = re.sub(_UUID, lambda m: self.name(m[0]), v, flags=re.I)
        return _RUN.sub("<run>", _TIME.sub(lambda m: "<time>" if _in_run(m[0], at) else m[0], v))


def observations(reproduction) -> list[list[dict]]:
    """Every observation of one finding on record: those the exploration made at the same place, or, without them, the recorded steps."""
    if not isinstance(reproduction, (list, tuple)):
        return []
    also = [o for s in reproduction if isinstance(s, Mapping) for o in s.get("also") or ()]
    return also or [[s if isinstance(s, Mapping) else {} for s in reproduction]]


def with_observations(finding: dict, others: Iterable[list[dict]]) -> None:
    """Write into the finding's last recorded step what the check said and every way the exploration saw this go wrong at the same place, each
    once: the ticket keeps them, and a person who decides is shown them. One more than can be decided is kept, so that a decision never covers the rest."""
    steps = list(finding["reproduction"])
    last = {**steps[-1], **({"said": finding["detail"]} if finding.get("detail") else {})}
    also: dict[str, list[dict]] = {}
    every = [list(o) for o in others if o]
    own = {e.get("i") for e in finding.get("evidence") or () if isinstance(e, Mapping)}
    if every and not any(own and own <= {s.get("i") for s in o} for o in every):
        every.insert(0, [*steps[:-1], last])                    # what the finding itself rests on is always among them
    for o in every:
        if finding.get("detail") and own <= {s.get("i") for s in o}:
            o = [*o[:-1], {**o[-1], "said": finding["detail"]}]
        also.setdefault(seen(finding["class"], finding.get("where"), o), o)
    finding["reproduction"] = [*steps[:-1], {**last, **({"also": list(also.values())[:MAX_OBSERVATIONS + 1]} if also else {})}]


def seen(cls, where, steps) -> str:
    """CR-0077: one observation of the exploration, for "the same finding in a later candidate": its class and place, every step the finding rests on
    and the last input before it (of a recorded way without that mark: everything from its last input on), each with its input as it was sent, the
    product's whole answer, and what the check said. Left out: the rest of the way there; of an input, only the ids the product gave earlier; of an
    answer, what differs between two runs of the same product. When the finding is that the answer changes or never comes, the answer is no part."""
    steps, marked = list(steps), bool(steps) and all("given" in s for s in steps)
    given = {str(i) for s in steps for i in s.get("given") or ()} | {
        i for n, s in enumerate(steps) if n + 1 < len(steps) for i in _made_ids(s.get("observation"))}
    if not marked:
        steps = steps[max((n for n, s in enumerate(steps) if gives_input(s.get("action") or {})), default=len(steps) - 1):]
    told = _Told(given)
    did, got = [], []
    for s in steps:
        did.append(told.sent(s.get("action") or {k: s[k] for k in s if k not in ("observation", "said", "i", "given", "at", "also")}))
        o = s.get("observation")
        told.ids = told.ids | _made_ids(o)
        o = {k: x for k, x in o.items() if k not in _MEASURED and not (k == "stdout_digest" and "stdout" in o)} if isinstance(o, Mapping) else o
        got.append(told.answered(o, s.get("at")))
    answer = {} if cls in ("NONDETERMINISTIC", "HANG") else {"got": got, "said": told.answered((steps[-1] if steps else {}).get("said"),
                                                                                                    (steps[-1] if steps else {}).get("at"))}
    return _digest({"class": cls, "where": plain_name(where or ""), "did": did, **answer})


ROUTE_OWNERS = {
    "IMPLEMENTATION_REPAIR": ("builder", "repair the implementation; the scenario is the failing check"),
    "ARCHITECTURE_REDESIGN": ("architect", "revise the design (interfaces, state or dependency) before any repair"),
    "RESEARCH": ("research", "answer the technology question before design or repair"),
    "REQUIREMENT_CLARIFICATION": ("requirements_owner", "clarify the expected behaviour; no repair until it is approved"),
    "OBLIGATION_REPAIR": ("qa", "repair the obligation or check, not the product"),
}


def _digest(obj) -> str:
    return "sha256:" + hashlib.sha256(canonical_json(obj)).hexdigest()


# ---------------------------------------------------------------------------------------------------------------- scenarios
def scenario_from_ticket(ticket: Mapping) -> dict:
    """The executable scenario of a defect ticket (refused when the class has no confirming oracle or no public step)."""
    cls, where = ticket.get("class"), ticket.get("where")
    if cls not in CONFIRMABLE:
        raise ValidationError(f"defect class {cls!r} has no replayable oracle (it is re-checked by its stage instead)")
    steps = []
    for s in ticket.get("reproduction") or []:
        a = s.get("action") if isinstance(s, Mapping) and isinstance(s.get("action"), Mapping) else s
        if isinstance(a, Mapping) and a.get("op") in STEP_OPS:
            steps.append({k: copy.deepcopy(a[k]) for k in ("op", "page", "control", "name", "body") if k in a})
            made = _ack_id(s["observation"]) if a["op"] in ("click", "api") and isinstance(s.get("observation"), Mapping) else None
            if made is not None:
                steps[-1]["made"] = made
    used = {str((st.get("body") or {}).get("id")) for st in steps}
    for st in steps:
        if st.get("made") not in used:             # only an id that a later step acts on
            st.pop("made", None)
    if not any(st["op"] in ("click", "api", "page") for st in steps):
        raise ValidationError("the reproduction has no public action to replay")
    sc = {"id": str(ticket.get("regression_test")), "defect_key": ticket.get("defect_key"), "class": cls, "where": where,
          "steps": steps, "assertion": {"oracle": "DEFECT_ABSENT", "class": cls, "where": where}}
    sc["digest"] = _digest(sc)
    return sc


def native_scenario(ticket: Mapping) -> dict | None:
    """The NATIVE_REPLAY scenario of a crash, hang, exit or nondeterminism found on a CLI command or library function."""
    if ticket.get("class") not in NATIVE_CLASSES:
        return None
    for s in ticket.get("reproduction") or []:
        a = s.get("action") if isinstance(s, Mapping) else None
        if isinstance(a, Mapping) and a.get("op") in NATIVE_OPS:
            step = {k: copy.deepcopy(a[k]) for k in ("op", "command", "name", "fn", "args", "stdin") if k in a}
            sc = {"id": str(ticket.get("regression_test")), "form": "NATIVE_REPLAY", "defect_key": ticket.get("defect_key"),
                  "class": ticket["class"], "where": ticket.get("where"), "steps": [step],
                  "assertion": {"oracle": "DEFECT_ABSENT", "class": ticket["class"], "where": ticket.get("where")}}
            return {**sc, "digest": _digest(sc)}
    return None


def session_scenario(ticket: Mapping) -> dict:
    """The SESSION_CHECK scenario: the session check of the ticket's stage that found the defect is its executable form."""
    if not ticket.get("class") or not ticket.get("stage"):
        raise ValidationError("a session check needs the ticket's defect class and stage")
    sc = {"id": str(ticket.get("regression_test")), "form": "SESSION_CHECK", "defect_key": ticket.get("defect_key"),
          "class": ticket["class"], "where": ticket.get("where"), "stage": ticket["stage"], "steps": [],
          "assertion": {"oracle": "DEFECT_ABSENT", "class": ticket["class"], "where": ticket.get("where")}}
    return {**sc, "digest": _digest(sc)}


def scenario_for(ticket: Mapping) -> dict:
    """The most direct executable form a ticket's recorded reproduction supports (every defect has one, FR-VR-38)."""
    sc = native_scenario(ticket)
    if sc is not None:
        return sc
    try:
        return scenario_from_ticket(ticket)
    except ValidationError:
        return session_scenario(ticket)


def _fields_now(rec: Recorder, control: str) -> list[str] | None:
    for e in reversed(rec.entries):
        if e["action"].get("op") == "page":
            for c in e["observation"].get("controls") or []:
                if isinstance(c, Mapping) and c.get("id") == control:
                    return [str(f) for f in c.get("fields") or []]
    return None


def _refill(old: Mapping, now: Iterable[str]) -> tuple[dict, list[str]]:
    """(the body for the fields a build shows now, the recorded inputs it could not give). A recorded value a user would not
    type by default is the defect's own input: when its field is gone and it is the only such value, every new field gets
    it (one of them may be the renamed field); with several, or without a new field, it stays ungiven."""
    now = list(now)
    gone = [f for f in old if f not in now and str(old[f]) != str(synth(f))]
    new = [f for f in now if f not in old]
    body = {f: old[f] if f in old else old[gone[0]] if len(gone) == 1 else synth(f) for f in now}
    return body, [] if len(gone) == 1 and new else gone


def _absent(action: Mapping, obs: Mapping, surfaces: Mapping) -> bool:
    """The build has no such page or route: a renamed or removed one says nothing about the defect it had. A 404 of an operation on
    one record ("/orders/{id}") may be its answer about that record, so it is no missing route."""
    code = obs.get("code") or (obs.get("response") or {}).get("code")
    if action.get("op") == "page":
        return code in (404, 405, 410)
    if action.get("op") != "api" or code not in (404, 405, 410):
        return False
    path = next((str((o.get("http") or {}).get("path") or "") for o in surfaces.get("api") or () if o.get("name") == action.get("name")), "")
    return code != 404 or "{" not in path


def _server_made(rid) -> bool:
    """Whether a recorded id was given by the old build: not one that exploration makes up (synthetic and boundary values)."""
    return rid not in (None, synth("id"), synth_alt("id"), *BOUNDARY["text"], *BOUNDARY["number"])


def _new_record(rec: Recorder, step: Mapping, surfaces: Mapping) -> str | None:
    """The id of a new record, with synthetic values, of the kind ``step`` acts on; None when this build cannot make one."""
    ix = _Index(surfaces, rec.entries)
    ent = (ix.api.get(step.get("name") or ix.control_op.get(str(step.get("control")))) or {}).get("entity")
    op = next((o for _n, o in sorted(ix.api.items()) if ent and o.get("entity") == ent and effect_of(o) == "create"), None)
    return None if op is None else _ack_id(rec.act({"op": "api", "name": op["name"], "body": {f: synth(f) for f in op.get("required") or []}},
                                                   "replay"))


def _exercised(cls: str, where: str, rec: Recorder, ran: list[int], surfaces: Mapping, foreign: Iterable[int] = ()) -> bool:
    """Did the replay run the check that found the defect (on the new build's own answers)? ``foreign``: the entries that had to
    use an id of the old build; this one refused the id, not the input."""
    es = [rec.entries[i] for i in ran]
    where = plain_name(where)                     # "create_order (invalid input)" is a finding on create_order
    tgt = [e for e in es if where in (e["action"].get("control"), e["action"].get("name"), e["action"].get("page"))]
    if not tgt:
        return False
    if any(_absent(e["action"], e["observation"], surfaces) or (e["i"] in foreign and 400 <= _code(e["observation"]) < 500) for e in tgt):
        return False
    if any("no such control" in str(e["observation"].get("error") or "") or "no HTTP binding" in str(e["observation"].get("error") or "")
           for e in tgt):
        return False
    if cls in ("NOT_PERSISTED", "STATE_LOST_ON_RESTART"):
        acked = [e for e in tgt if e["action"].get("op") in ("click", "api") and 0 < int(
            (e["observation"].get("code") or (e["observation"].get("response") or {}).get("code") or 0)) < 300]
        if not acked:
            return False
        after = [e for e in es if e["i"] > acked[0]["i"] and e["action"].get("op") in ("api", "page") and e["action"] is not acked[0]["action"]]
        if not after:
            return False
        if cls == "STATE_LOST_ON_RESTART" and not any(e["action"].get("op") == "restart" and e["i"] > acked[0]["i"] for e in es):
            return False
        ix = _Index(surfaces, rec.entries)
        return all(still_there(cls, e, ix) for e in acked[-1:] if ix.made(e))
    return True


def replay(scenario: Mapping, act: Callable[[dict], dict], surfaces: Mapping) -> dict:
    """Run ``scenario`` on a started product through ``act``; returns {outcome, evidence, trajectory_digest, steps}."""
    if _digest({k: v for k, v in scenario.items() if k != "digest"}) != scenario.get("digest"):
        raise ValidationError("regression scenario was changed after it was derived")
    rec = Recorder(act)
    ran, lost, ids, foreign = [], [], {}, set()
    for st in scenario["steps"]:
        a = {k: copy.deepcopy(v) for k, v in st.items() if k != "made"}
        old_id = a["body"].get("id") if isinstance(a.get("body"), Mapping) else None
        if a["op"] == "click":
            now = _fields_now(rec, a.get("control"))
            if now is None:         # open the page that shows the control: the declared surfaces name it, else the recorded one
                page = next((p for p, ids in sorted((surfaces.get("pages") or {}).items()) if a.get("control") in (ids or ())),
                            None) or next((s.get("page") for s in scenario["steps"] if s["op"] == "page"), None)
                if page:
                    rec.act({"op": "page", "page": page}, "replay")
                    now = _fields_now(rec, a.get("control"))
            if now is not None:
                old = a.get("body") if isinstance(a.get("body"), Mapping) else {}
                a["body"], gone = _refill(old, now) if old else ({}, [])
                lost += gone
            elif a.get("body"):     # the form this build shows was not read: the old body says nothing about it (NOT_CHECKED)
                continue
        elif a["op"] == "api" and isinstance(a.get("body"), Mapping) and a["body"]:
            needs = next((o.get("required") for o in surfaces.get("api") or () if o.get("name") == a.get("name")), None) or ()
            full, gone = _refill(a["body"], needs)           # maybe renamed: fields beside the required ones are kept as recorded
            a["body"] = {**a["body"], **full}
            lost += gone                                     # a recorded bad value whose field is not declared any more: maybe optional now
        elif a["op"] == "restart":
            ask_complete_views(rec, surfaces, "replay", every=True)
        if _server_made(old_id) and isinstance(a.get("body"), Mapping) and a["body"].get("id") == old_id:
            if str(old_id) not in ids and (rid := _new_record(rec, a, surfaces)) is not None:
                ids[str(old_id)] = rid
            a["body"]["id"] = ids.get(str(old_id), old_id)
        obs = rec.act(a, "replay")
        ran.append(len(rec.entries) - 1)
        if _server_made(old_id) and str(old_id) not in ids:
            foreign.add(ran[-1])
        if "made" in st and _ack_id(obs) is not None:
            ids[st["made"]] = _ack_id(obs)
        if a["op"] in ("click", "api"):
            hp = rec.act({"op": "probe", "what": "health"}, "replay")
            if hp.get("status") != "PASS" or obs.get("status") == "DOWN":
                rec.act({"op": "start"}, "replay")
    ask_complete_views(rec, surfaces, "replay", every=True)
    cls, where = scenario["class"], str(scenario["where"])
    found, _ = confirm([{"class": cls, "where": where, "source": "replay"}], rec, surfaces)
    if found:
        outcome = "RECURRED"
    elif not lost and _exercised(cls, where, rec, ran, surfaces, foreign):
        outcome = "NOT_RECURRED"
    else:
        outcome = "NOT_CHECKED"
    return {"scenario": scenario["id"], "outcome": outcome, "evidence": found[0]["evidence"] if found else [],
            "trajectory_digest": rec.head, "steps": len(ran)}


def _refuses_everything(rec: Recorder) -> bool:
    """Whether the replayed command gives other inputs exactly the refusal it gave the recorded one: the usage error of a command
    that has another name now, not an answer about the input."""
    a, said = rec.entries[0]["action"], lambda o: (o.get("exit_code"), o.get("stdout_digest"), o.get("stderr"))
    first = said(rec.entries[0]["observation"])
    return a.get("op") == "cli" and all(said(rec.act({**a, "args": args, "stdin": stdin}, "replay")) == first
                                        for args, stdin in (([], ""), ([], "1 2 3"), ([], "abc"), (["--help"], ""), (["--version"], "")))


def replay_native(scenario: Mapping, act: Callable[[dict], dict]) -> dict:
    """Run a NATIVE_REPLAY scenario on a started CLI or library product: the recorded action, ``REPEATS`` times."""
    if _digest({k: v for k, v in scenario.items() if k != "digest"}) != scenario.get("digest"):
        raise ValidationError("regression scenario was changed after it was derived")
    rec = Recorder(lambda a: encode(act(decode(a))))
    for _ in range(REPEATS):
        rec.act(copy.deepcopy(scenario["steps"][0]), "replay")
    found, _ = confirm_native([{"class": scenario["class"], "at": [i]} for i in range(REPEATS)]
                              if scenario["class"] != "NONDETERMINISTIC"
                              else [{"class": "NONDETERMINISTIC", "at": list(range(REPEATS))}], rec)
    # an action the new build does not offer (REFUSED, no command) or that was not measured never counts as fixed
    ran = all("exit_code" in e["observation"] and e["observation"].get("status") != "UNKNOWN" for e in rec.entries)
    if ran and not found and rec.entries[0]["observation"]["exit_code"] != 0 and _refuses_everything(rec):
        ran = False
    return {"scenario": scenario["id"], "outcome": "RECURRED" if found else "NOT_RECURRED" if ran else "NOT_CHECKED",
            "evidence": found[0]["evidence"] if found else [], "trajectory_digest": rec.head, "steps": REPEATS}


# ---------------------------------------------------------------------------------------------------------------- review
STATUSES = ("PROPOSED", "REVIEWED", "SUBMITTED", "ADMITTED", "REJECTED", "WITHDRAWN")


@dataclass
class _Entry:
    scenario: dict
    ticket: dict
    status: str = "PROPOSED"                 # PROPOSED -> REVIEWED (-> PROPOSED) -> (SUBMITTED ->) ADMITTED | REJECTED (-> WITHDRAWN)
    review: dict | None = None
    handle: str | None = None
    approval: str | None = None              # the TEST_REVIEW approval of a SUBMITTED scenario
    rid: str | None = None                   # persisted record id, its version and the digest of its last body
    version: int = 0
    head: str = GENESIS
    withdrawal: dict | None = None           # who ended an ADMITTED or REJECTED scenario, when and why (CR-0068); its review and test stay
    lapsed: list = field(default_factory=list)   # the acceptances whose criterion or obligation left before the test was admitted, each with why


@quotas.one_act
@dataclass
class RegressionSuite:
    """Regression scenarios of one project's defect tickets, from derivation to admission in the protected suite."""
    project_id: str
    clock: Callable[[], str]
    human_roles: Callable[[str], Iterable[str]] = lambda _id: ()
    entries: dict[str, _Entry] = field(default_factory=dict)
    engine: object | None = None             # a TransitionEngine: persisted (module docstring); None: in memory

    def __post_init__(self):
        if self.engine is None:
            return
        with self.engine.store.read() as u:
            view = ReadView(u)
            for p in view.projections(f"record:{SCENARIO_RECORD}"):
                if p.data.get("project_id") == self.project_id:
                    e = _load_entry(view, p, self.project_id)
                    if e.scenario["id"] in self.entries:
                        raise Conflict(f"two regression scenario records of {e.scenario['id']} (refused)")
                    self.entries[e.scenario["id"]] = e

    def _save(self, e: _Entry) -> None:
        if self.engine is None:
            return
        rid = e.rid or new_id("art")
        body = _body(e)
        p = self.engine.put_record(SCENARIO_RECORD, rid, body, project_id=self.project_id, actor=dict(CONTROLLER),
                                   idempotency_key=f"rs:{self.project_id}:{e.scenario['id']}:{e.version}",
                                   expected_version=e.version)
        e.rid, e.version, e.head = rid, p.version, _digest(body)

    def _change(self, e: _Entry, **over) -> None:
        """Change an entry and persist it; memory never runs ahead of the committed record."""
        before = {k: getattr(e, k) for k in over}
        for k, v in over.items():
            setattr(e, k, v)
        try:
            self._save(e)
        except AsmhError:
            for k, v in before.items():
                setattr(e, k, v)
            raise

    def propose(self, ticket: Mapping) -> dict:
        sc = scenario_for(ticket) if self.engine is not None else scenario_from_ticket(ticket)
        if ticket.get("project_id") not in (None, self.project_id):
            raise ValidationError("a regression scenario is derived from a ticket of this project")
        if sc["id"] in self.entries:
            return copy.deepcopy(self.entries[sc["id"]].scenario)
        e = _Entry(sc, copy.deepcopy(dict(ticket)))
        self._save(e)
        self.entries[sc["id"]] = e
        return copy.deepcopy(sc)

    def _human(self, principal: Mapping) -> str:
        if not isinstance(principal, Mapping) or principal.get("kind") != "human" or \
                not REVIEW_ROLES & set(self.human_roles(str(principal.get("id")))):
            raise PolicyDenied("FR-VR-38: a regression scenario is reviewed by a human with the QA, reviewer or owner role")
        return str(principal["id"])

    def review(self, scenario_id: str, principal: Mapping, *, decision: str, reason: str, criterion: str | None = None,
               obligation_id: str | None = None, requirement: Mapping | None = None, versions: Mapping | None = None,
               basis: str | None = None, observed: Mapping | None = None, covers: Iterable[str] = (), signed: str | None = None,
               proof: Mapping | None = None) -> dict:
        """ACCEPT binds the scenario to the criterion it protects; REJECT with ``spec_gap=True`` style reason records triage. NOT_A_DEFECT (CR-0077)
        ends what the exploration found while ``versions``, the design and requirement versions in force, stay the same; ``basis`` is the criterion or
        interface under which the person says the product is right, ``observed`` the candidates and signed sessions that showed the finding, ``covers`` the
        observations (:func:`seen`) the person was shown, ``signed`` the digest of the decision they signed: without one it is no decision. ``proof``: that decision and its packet."""
        who = self._human(principal)
        e = self.entries.get(scenario_id)
        if e is None or e.status != "PROPOSED":
            raise ValidationError("not a PROPOSED regression scenario")
        if not str(reason or "").strip():
            raise ValidationError("a review needs a reason")
        if decision == "ACCEPT":
            if not criterion or not obligation_id or not isinstance(requirement, Mapping):
                raise ValidationError("an accepted regression scenario names its criterion, obligation and requirement version")
            r = {"decision": "ACCEPT", "by": {"kind": "human", "id": who}, "reason": str(reason), "criterion": criterion,
                 "obligation_id": obligation_id, "requirement": {"id": requirement["id"], "version": requirement["version"]},
                 "at": self.clock()}
            self._change(e, review=r, status="REVIEWED")
        elif decision in ("REJECT", "SPEC_GAP"):
            self._change(e, review={"decision": decision, "by": {"kind": "human", "id": who}, "reason": str(reason),
                                    "at": self.clock()}, status="REJECTED")
        elif decision == NOT_A_DEFECT:
            cls = str(e.scenario["class"])
            if cls not in DECIDABLE_FINDINGS:
                raise ValidationError(f"CR-0077: {cls} is not a finding of the exploration: change the journey, check, requirement or design it follows from")
            if cls in OWNERS_FINDINGS and "owner" not in set(self.human_roles(who)):
                raise PolicyDenied(f"CR-0077: only the owner can say that {cls} is no defect")
            if not re.fullmatch(r"sha256:[0-9a-f]{64}", str(signed or "")):
                raise PolicyDenied("CR-0077: that a finding is no defect is decided with a signature, in the signed round, not by a statement")
            covers = sorted(set(covers))
            if not covers:
                raise ValidationError("CR-0077: the decision covers no recorded observation")
            if not versions:
                raise ValidationError("CR-0077: there is no design in force that the decision could hold for")
            if not str(basis or "").strip():
                raise ValidationError("CR-0077: name the criterion or interface under which the product is right")
            if not (observed or {}).get("sessions"):
                raise ValidationError("CR-0077: no recorded session shows this finding")
            self._change(e, review={"decision": decision, "by": {"kind": "human", "id": who}, "reason": str(reason), "at": self.clock(),
                                    "class": cls, "where": str(e.scenario.get("where") or ""), "versions": copy.deepcopy(dict(versions)),
                                    "basis": str(basis), "covers": covers, "signed": signed, "observed": copy.deepcopy(dict(observed)),
                                    **({"proof": copy.deepcopy(dict(proof))} if proof else {})}, status="REJECTED")
        else:
            raise ValidationError("decision is ACCEPT, REJECT, SPEC_GAP or NOT_A_DEFECT")
        return copy.deepcopy(e.review)

    def reopen(self, scenario_id: str, why: str) -> None:
        """What a person's acceptance named is not in force any more and no test was admitted: the scenario is put to a person again."""
        e = self.entries.get(scenario_id)
        if e is None or e.status != "REVIEWED":
            raise ValidationError("not a REVIEWED regression scenario")
        self._change(e, status="PROPOSED", review=None, lapsed=[*e.lapsed, {"review": e.review, "why": why, "at": self.clock()}])

    def withdraw(self, scenario_id: str, principal: Mapping, *, reason: str, defect: str | None) -> dict:
        """CR-0068: a person ends an ADMITTED or REJECTED scenario that no longer applies. Refused unless its defect is CLOSED."""
        who = self._human(principal)
        e = self.entries.get(scenario_id)
        if e is None or e.status not in ("ADMITTED", "REJECTED"):
            raise ValidationError("not an ADMITTED or REJECTED regression scenario")
        if not isinstance(reason, str) or not reason.strip():
            raise ValidationError("a withdrawal needs a reason")
        if defect != "CLOSED":
            raise Conflict(f"the defect is {defect or 'not on record'}: its regression test stays until a later build passed without it, "
                           "or a person closed its ticket")
        self._change(e, status="WITHDRAWN", withdrawal={"by": {"kind": "human", "id": who}, "reason": reason, "at": self.clock(),
                                                        "test": e.handle, "digest": e.scenario["digest"]})
        return copy.deepcopy(e.withdrawal)

    def no_defects(self, versions: Mapping | None) -> dict[str, list[str]]:
        """CR-0077: {what was observed (:func:`seen`): the scenarios whose decision covers it} of the findings a person called no defect for exactly
        these versions. All of them: one whose key has ended counts for nothing where it is checked again, a later one does (V-WDD-01)."""
        out: dict[str, list[str]] = {}
        for sid, e in sorted(self.entries.items()):
            if versions and (e.review or {}).get("decision") == NOT_A_DEFECT and e.review["versions"] == dict(versions):
                for o in e.review.get("covers") or ():
                    out.setdefault(o, []).append(sid)
        return out

    def triage(self, scenario_id: str) -> dict | None:
        """K5 defect-ticket ``triage`` for a SPEC_GAP review (P09 §2.3), else None."""
        e = self.entries.get(scenario_id)
        if e is None or not e.review or e.review["decision"] != "SPEC_GAP":
            return None
        return {"class": "SPEC_GAP", "by": dict(e.review["by"]), "reason": e.review["reason"]}

    def protected_test(self, scenario_id: str) -> tuple[dict, bytes]:
        """The K5 protected-test record (PROPOSED) and body of a REVIEWED scenario, for the controller to admit."""
        e = self.entries.get(scenario_id)
        if e is None or e.status != "REVIEWED":
            raise ValidationError("only a REVIEWED regression scenario becomes a protected test")
        body = canonical_json(e.scenario)
        r = e.review
        oid = r["obligation_id"]
        rec = {"artifact_type": "ProtectedTest", "schema_version": "1.0.0-draft.3", "project_id": self.project_id, "version": 1,
               "created_at": self.clock(), "produced_by": {"principal": dict(CONTROLLER)}, "obligation_id": oid,
               "criterion": r["criterion"], "requirement": dict(r["requirement"]), "interface": str(e.scenario["where"]),
               "mode": "BLACK_BOX",
               "contract": {"preconditions": ["product started from the exact build under validation"],
                            "trigger": {"kind": "UI_ACTION" if any(s["op"] == "click" for s in e.scenario["steps"]) else
                                        "CLI" if any(s["op"] == "cli" for s in e.scenario["steps"]) else "CALL",
                                        "ref": str(e.scenario["where"])},
                            "sequence": [canonical_json(s).decode() for s in e.scenario["steps"]]
                            or [f"the {e.scenario.get('stage')} session check of {e.scenario['class']}"],
                            "expected": {"outputs": {"defect_absent": e.scenario["class"]}},
                            "inputs": {}, "polarity": "NEGATIVE",
                            "assertions": [{"subject": "replay.outcome", "operator": "EQUALS", "expected": "NOT_RECURRED"}],
                            "cleanup": ["discard the product sandbox"]},
               "body": {"language": SCENARIO_LANGUAGE, "content_digest": bytes_digest(body),
                        "entry": e.scenario["id"]},
               "authoring": {"job_task_id": e.ticket.get("session_task_id") or _task_id(e.ticket),
                             "inputs_digest": _digest(e.ticket.get("reproduction")), "saw_candidate": False},
               "status": "PROPOSED"}
        return rec, body

    def admit_reviewed(self, store, scenario_id: str, approval: Mapping, *, obligation: Mapping,
                       approved_criteria: Iterable[str]) -> str:
        """Admit a REVIEWED scenario to the protected test store as a critical test and bind its GRANTED TEST_REVIEW approval
        (the store checks the approval binds this exact body and requirement version, decided by a human)."""
        rec, body = self.protected_test(scenario_id)
        h = store.admit(CONTROLLER, rec, body, obligation=obligation, approved_criteria=approved_criteria, critical=True)
        store.record_review(CONTROLLER, h, approval)
        self._change(self.entries[scenario_id], handle=h, status="ADMITTED")
        return h

    def submit(self, store, scenario_id: str, *, obligation: Mapping, approved_criteria: Iterable[str],
               request_review: Callable[[str, Mapping], str]) -> str:
        """A REVIEWED scenario enters the protected store as a critical test (PROPOSED there: it decides nothing yet) and its
        TEST_REVIEW is requested; :meth:`bind_review` admits it once a human granted exactly this body."""
        e = self.entries.get(scenario_id)
        rec, body = self.protected_test(scenario_id)
        try:
            h = store.admit(CONTROLLER, rec, body, obligation=obligation, approved_criteria=approved_criteria, critical=True)
        except Conflict:                     # admitted before a crash lost this suite's write: the same record and body
            h = _handle_of(store, body)
            if h is None:
                raise
        self._change(e, handle=h, approval=request_review(h, rec), status="SUBMITTED")
        return h

    def bind_review(self, store, scenario_id: str, approval: Mapping | None, signature: Callable[[str], Mapping | None] | None = None) -> str:
        """The next state of a SUBMITTED scenario from its TEST_REVIEW approval as committed (None: not found, waits). ``signature``: gives the
        person's own signed yes to a test, without which the verification controller's service takes no review of a person (DEC28-01)."""
        e = self.entries.get(scenario_id)
        if e is None or e.status != "SUBMITTED":
            raise ValidationError("not a SUBMITTED regression scenario")
        if approval is None or approval.get("id") != e.approval:
            return e.status
        if approval.get("state") == "GRANTED":
            if not store.usable_for_pass(e.handle):
                signed = signature(e.handle) if signature is not None else None
                store.record_review(CONTROLLER, e.handle, {k: v for k, v in approval.items() if k != "subject"}, **({"signed": signed} if signed else {}))
            self._change(e, status="ADMITTED")
        elif approval.get("state") == "DENIED":
            self._change(e, status="REJECTED")
        elif approval.get("state") not in ("REQUESTED",):       # expired or stale: the human is asked again
            self._change(e, status="REVIEWED", approval=None)
        return e.status

    def admitted(self, scenario_id: str, store) -> bool:
        e = self.entries.get(scenario_id)
        return bool(e and e.status == "ADMITTED" and e.handle and store.usable_for_pass(e.handle))


def _handle_of(store, body: bytes) -> str | None:
    d = bytes_digest(body)
    return next((r["handle"] for r in store.inventory(CONTROLLER, purpose="regression scenario recovery")
                 if (r.get("file_digest") or r.get("body_digest")) == d), None)


def _body(e: _Entry) -> dict:
    return {"scenario_id": e.scenario["id"], "scenario": copy.deepcopy(e.scenario), "ticket": copy.deepcopy(e.ticket),
            "status": e.status, "review": copy.deepcopy(e.review), "handle": e.handle, "approval": e.approval, "prev": e.head,
            **({"withdrawal": copy.deepcopy(e.withdrawal)} if e.withdrawal else {}), **({"lapsed": copy.deepcopy(e.lapsed)} if e.lapsed else {})}


def committed_writes(view: ReadView, record_type: str, rid: str, project_id: str) -> list[dict]:
    """The committed after-states of one controller record, oldest first, checked against the event log: every write by the
    verification controller for ``project_id`` and the projection equal to the last one (an altered or older projection, or a
    foreign writer or project, is refused with Conflict)."""
    etype = f"record:{record_type}"
    states = []
    for ev in view.record_provenance(etype, rid):
        after = thaw(ev.payload).get("projection")
        if not isinstance(after, Mapping) or not isinstance(after.get("data"), Mapping):
            continue
        if thaw(ev.envelope.get("actor")) != dict(CONTROLLER) or ev.envelope.get("project_id") != project_id:
            raise Conflict(f"{etype} {rid} was not written by the verification controller of this project (refused)")
        states.append(dict(after))
    cur = view.projection(etype, rid)
    if cur is None or not states or thaw(cur.data) != states[-1]["data"] or cur.version != states[-1].get("version", cur.version):
        raise Conflict(f"{etype} {rid} is not its last committed write (altered or older copy, refused)")
    return [s["data"] for s in states]


def scenario_reviews(view: ReadView, project_id: str) -> dict[str, str]:
    """{the TEST_REVIEW request: its protected test} of the regression scenarios that wait for this review: always a person's (module docstring),
    also in an evaluation project, whose rule judges what a test author wrote."""
    return {str(p.data["approval"]): str(p.data["handle"]) for p in view.projections(f"record:{SCENARIO_RECORD}")
            if p.data.get("project_id") == project_id and p.data.get("status") == "SUBMITTED" and p.data.get("approval")}


def _load_entry(view: ReadView, p, project_id: str) -> _Entry:
    head, d = GENESIS, None
    for d in committed_writes(view, SCENARIO_RECORD, p.entity_id, project_id):
        body = {k: v for k, v in d.items() if k != "project_id"}
        if body.get("prev") != head:
            raise Conflict(f"regression scenario record {p.entity_id}: broken version chain (refused)")
        head = _digest(body)
    sc = d.get("scenario") or {}
    if _digest({k: v for k, v in sc.items() if k != "digest"}) != sc.get("digest") or d.get("scenario_id") != sc.get("id") \
            or d.get("status") not in STATUSES:
        raise Conflict(f"regression scenario record {p.entity_id}: scenario changed after it was derived (refused)")
    return _Entry(sc, d["ticket"], d["status"], d.get("review"), d.get("handle"), d.get("approval"), p.entity_id, p.version, head, d.get("withdrawal"),
                  list(d.get("lapsed") or ()))


def _task_id(ticket: Mapping) -> str:
    """A stable id for the controller's derivation step of this ticket (K5 id form)."""
    return "tsk_" + hashlib.sha256(str(ticket.get("regression_test")).encode()).hexdigest()[:26].upper()


# ---------------------------------------------------------------------------------------------------------------- routing
def route_work_item(ticket: Mapping, *, triage: Mapping | None = None) -> dict:
    """The next step a ticket's root cause calls for. A SPEC_GAP triage always routes to requirement clarification."""
    route = "REQUIREMENT_CLARIFICATION" if triage and triage.get("class") == "SPEC_GAP" else ticket.get("route")
    if route not in ROUTE_OWNERS:
        raise ValidationError(f"unknown defect route {route!r}")
    owner, step = ROUTE_OWNERS[route]
    return {"route": route, "owner": owner, "step": step, "ticket_key": ticket.get("defect_key"),
            "regression_test": ticket.get("regression_test"), "class": ticket.get("class"), "where": ticket.get("where"),
            "blocks": "merge and release of every affected build until the ticket closes"}
