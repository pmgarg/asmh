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
  still exist, synthetic values for new ones), so a renamed field cannot make a fixed build look broken or a broken one look fixed.
* :class:`RegressionSuite` keeps one scenario per ticket (id = the ticket's ``regression_test``). A scenario counts only after a
  human with the QA, reviewer or owner role REVIEWED it, bound it to a criterion of an APPROVED requirement and its obligation, and
  it was admitted to the protected test store with a GRANTED TEST_REVIEW approval (:meth:`RegressionSuite.admit_reviewed`). A
  reviewer who finds no criterion it violates records a SPEC_GAP triage, which routes the ticket to requirement clarification.
* :func:`route_work_item` maps a ticket's root-cause route to the owner of the next step (builder repair, architect redesign,
  research question, requirement clarification, QA obligation repair). A passing test suite is never an input here.
"""
from __future__ import annotations

import copy
import hashlib
from dataclasses import dataclass, field
from typing import Callable, Iterable, Mapping

from asmh.core.api import PolicyDenied, ValidationError, bytes_digest, canonical_json
from asmh.verify.explorer_job import CONFIRMABLE, Recorder, confirm
from asmh.verify.journeys import synth
from asmh.verify.protected_store import CONTROLLER

STEP_OPS = ("page", "click", "api", "restart")
OUTCOMES = ("RECURRED", "NOT_RECURRED", "NOT_CHECKED")
REVIEW_ROLES = frozenset({"qa", "reviewer", "owner"})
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
    if not any(st["op"] in ("click", "api", "page") for st in steps):
        raise ValidationError("the reproduction has no public action to replay")
    sc = {"id": str(ticket.get("regression_test")), "defect_key": ticket.get("defect_key"), "class": cls, "where": where,
          "steps": steps, "assertion": {"oracle": "DEFECT_ABSENT", "class": cls, "where": where}}
    sc["digest"] = _digest(sc)
    return sc


def _fields_now(rec: Recorder, control: str) -> list[str] | None:
    for e in reversed(rec.entries):
        if e["action"].get("op") == "page":
            for c in e["observation"].get("controls") or []:
                if isinstance(c, Mapping) and c.get("id") == control:
                    return [str(f) for f in c.get("fields") or []]
    return None


def _exercised(cls: str, where: str, rec: Recorder, ran: list[int]) -> bool:
    """Did the replay run the check that found the defect (on the new build's own answers)?"""
    es = [rec.entries[i] for i in ran]
    tgt = [e for e in es if where in (e["action"].get("control"), e["action"].get("name"), e["action"].get("page"))]
    if not tgt:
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
    return True


def replay(scenario: Mapping, act: Callable[[dict], dict], surfaces: Mapping) -> dict:
    """Run ``scenario`` on a started product through ``act``; returns {outcome, evidence, trajectory_digest, steps}."""
    if _digest({k: v for k, v in scenario.items() if k != "digest"}) != scenario.get("digest"):
        raise ValidationError("regression scenario was changed after it was derived")
    rec = Recorder(act)
    ran = []
    for st in scenario["steps"]:
        a = copy.deepcopy(st)
        if a["op"] == "click":
            now = _fields_now(rec, a.get("control"))
            if now is None:
                page = next((s.get("page") for s in scenario["steps"] if s["op"] == "page"), None)
                if page:
                    rec.act({"op": "page", "page": page}, "replay")
                    now = _fields_now(rec, a.get("control"))
            if now is not None:
                old = a.get("body") if isinstance(a.get("body"), Mapping) else {}
                a["body"] = {f: (old[f] if f in old else synth(f)) for f in now} if old else {}
        obs = rec.act(a, "replay")
        ran.append(len(rec.entries) - 1)
        if a["op"] in ("click", "api"):
            hp = rec.act({"op": "probe", "what": "health"}, "replay")
            if hp.get("status") != "PASS" or obs.get("status") == "DOWN":
                rec.act({"op": "start"}, "replay")
    cls, where = scenario["class"], str(scenario["where"])
    found, _ = confirm([{"class": cls, "where": where, "source": "replay"}], rec, surfaces)
    if found:
        outcome = "RECURRED"
    elif _exercised(cls, where, rec, ran):
        outcome = "NOT_RECURRED"
    else:
        outcome = "NOT_CHECKED"
    return {"scenario": scenario["id"], "outcome": outcome, "evidence": found[0]["evidence"] if found else [],
            "trajectory_digest": rec.head, "steps": len(ran)}


# ---------------------------------------------------------------------------------------------------------------- review
@dataclass
class _Entry:
    scenario: dict
    ticket: dict
    status: str = "PROPOSED"                 # PROPOSED -> REVIEWED -> ADMITTED | REJECTED
    review: dict | None = None
    handle: str | None = None


@dataclass
class RegressionSuite:
    """Regression scenarios of one project's defect tickets, from derivation to admission in the protected suite."""
    project_id: str
    clock: Callable[[], str]
    human_roles: Callable[[str], Iterable[str]] = lambda _id: ()
    entries: dict[str, _Entry] = field(default_factory=dict)

    def propose(self, ticket: Mapping) -> dict:
        sc = scenario_from_ticket(ticket)
        if sc["id"] in self.entries:
            return copy.deepcopy(self.entries[sc["id"]].scenario)
        self.entries[sc["id"]] = _Entry(sc, copy.deepcopy(dict(ticket)))
        return copy.deepcopy(sc)

    def _human(self, principal: Mapping) -> str:
        if not isinstance(principal, Mapping) or principal.get("kind") != "human" or \
                not REVIEW_ROLES & set(self.human_roles(str(principal.get("id")))):
            raise PolicyDenied("FR-VR-38: a regression scenario is reviewed by a human with the QA, reviewer or owner role")
        return str(principal["id"])

    def review(self, scenario_id: str, principal: Mapping, *, decision: str, reason: str, criterion: str | None = None,
               obligation_id: str | None = None, requirement: Mapping | None = None) -> dict:
        """ACCEPT binds the scenario to the criterion it protects; REJECT with ``spec_gap=True`` style reason records triage."""
        who = self._human(principal)
        e = self.entries.get(scenario_id)
        if e is None or e.status != "PROPOSED":
            raise ValidationError("not a PROPOSED regression scenario")
        if not str(reason or "").strip():
            raise ValidationError("a review needs a reason")
        if decision == "ACCEPT":
            if not criterion or not obligation_id or not isinstance(requirement, Mapping):
                raise ValidationError("an accepted regression scenario names its criterion, obligation and requirement version")
            e.review = {"decision": "ACCEPT", "by": {"kind": "human", "id": who}, "reason": str(reason), "criterion": criterion,
                        "obligation_id": obligation_id, "requirement": {"id": requirement["id"], "version": requirement["version"]},
                        "at": self.clock()}
            e.status = "REVIEWED"
        elif decision in ("REJECT", "SPEC_GAP"):
            e.review = {"decision": decision, "by": {"kind": "human", "id": who}, "reason": str(reason), "at": self.clock()}
            e.status = "REJECTED"
        else:
            raise ValidationError("decision is ACCEPT, REJECT or SPEC_GAP")
        return copy.deepcopy(e.review)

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
                            "trigger": {"kind": "UI_ACTION" if any(s["op"] == "click" for s in e.scenario["steps"]) else "CALL",
                                        "ref": str(e.scenario["where"])},
                            "sequence": [canonical_json(s).decode() for s in e.scenario["steps"]],
                            "expected": {"outputs": {"defect_absent": e.scenario["class"]}},
                            "inputs": {}, "polarity": "NEGATIVE",
                            "assertions": [{"subject": "replay.outcome", "operator": "EQUALS", "expected": "NOT_RECURRED"}],
                            "cleanup": ["discard the product sandbox"]},
               "body": {"language": "asmh-regression-scenario+json", "content_digest": bytes_digest(body),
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
        e = self.entries[scenario_id]
        e.handle, e.status = h, "ADMITTED"
        return h

    def admitted(self, scenario_id: str, store) -> bool:
        e = self.entries.get(scenario_id)
        return bool(e and e.status == "ADMITTED" and e.handle and store.usable_for_pass(e.handle))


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
