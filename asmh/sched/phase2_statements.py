"""What a person states to the running plane through the existing K4 operations (S2.7.2 environment registry, S2.8.3 review
of a regression scenario).

K4 is frozen, so no operation is added: the person submits a request (POST /requests) whose ``change_of`` names what the
statement is about and whose ``text`` is the statement as JSON; the maintenance job ``human_statements`` applies it with
the same call, and so the same checks, as a caller in code. ``change_of``:

* ``environment_registry``: the list of environments (asmh.sched.phase2_trajectory registry_problems);
* ``architecture_basis``: {weights?, constraints?} of the owner for the comparison of designs (S2.7.9, SR-25;
  ControlPlane.set_architecture_basis);
* ``architecture_rule_spec``: {ref, kind, spec} of an accepted decision's check (S2.6.4; GateControl.register_rule_spec);
* ``regression_scenario/<scenario id>``: {decision ACCEPT | REJECT | SPEC_GAP, reason, criterion?, obligation_id?};
* ``maintenance_item/<item id>`` (phase 6, FR-OP-07): {obligation_id, reason} of a person in the role qa: which test shows that a reported
  vulnerability is gone (asmh.ops Operations.state_test). Nobody else's statement is put to a review: it is refused.

What it trusts: the record the API wrote as the authenticated caller. The writer of the record's own event must be the
person it names, a human, and nobody may have written the record since. That person decides when the plane's directory gives them
the role (the token's role alone is not enough); a statement of anybody else asks the person who has the role for a REVIEW
bound to the statement's exact digest, and only that grant applies it, as the approver's decision. A statement older than the
registry in force, or than an applied one about the same basis or rule, changes nothing. The outcome and its reason are written on the
request (APPLIED or REFUSED), which ``asmh requests status`` shows; it cannot be accepted as a product request."""
from __future__ import annotations

import json
from typing import Any, Mapping

from asmh.core.api import AsmhError, ReadView, ValidationError, quotas, record_digest, thaw
from asmh.arch.api import design_record_digest
from asmh.evals.api import designs_shown
from asmh.ops.api import REPORTED_TEST_WAIT
from asmh.sched.phase2_constraints import derived
from asmh.sched.phase2_product import DESIGN_REVIEW, ProductDefects
from asmh.sched.phase2_reviews import SERVICE, review
from asmh.sched.phase2_trajectory import ENVIRONMENTS, RECORD, WRITERS
from asmh.sched.waits import WAIT_SUBJECT
from asmh.verify.api import DECIDABLE_FINDINGS, REVIEW_ROLES

SUBJECT, REQUEST = "human_statement", "project_request"
SCENARIO = "regression_scenario/"
REPORTED = "maintenance_item/"
WAIT_SCENARIOS = "regression-scenario-review"
BASIS, RULE = "architecture_basis", "architecture_rule_spec"
OWNER = frozenset({"owner"})
# change_of -> (the roles of the plane's directory that decide it, the role asked for a review); a scenario: REVIEW_ROLES
DECIDERS = {ENVIRONMENTS: (WRITERS, "owner"), BASIS: (OWNER, "owner"), RULE: (OWNER | {"reviewer"}, "reviewer")}
FIELDS = {"decision", "reason", "criterion", "obligation_id", "basis"}
WAIT_ENVIRONMENTS = "environment-registry"
STATED = frozenset({WAIT_SCENARIOS, WAIT_ENVIRONMENTS, REPORTED_TEST_WAIT})          # waits that a GRANT or a DENY does not answer: they need a statement
MERGE_STAGE = "REGRESSION_AFTER_INTEGRATION"


def is_statement(change_of: Any) -> bool:
    return isinstance(change_of, str) and (change_of in DECIDERS or change_of.startswith((SCENARIO, REPORTED)))


def _once(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    if len(out := dict(pairs)) != len(pairs):
        raise ValidationError("the statement gives a key twice")
    return out


class Statements:
    def __init__(self, cp: Any):
        self.cp = cp

    owns = staticmethod(is_statement)

    # ------------------------------------------------------------------------------------------- the record
    def _author(self, view: Any, p: Any) -> dict | None:
        """The human who wrote the statement: the actor of its one event, equal to the person it names."""
        d = thaw(p.data)
        who = d.get("submitted_by") or {}
        if p.version != 1 or d.get("status") != "SUBMITTED" or not is_statement(d.get("change_of")):
            return None
        ev = [e for e in view.events_since(p.last_seq - 1) if e.envelope["seq"] == p.last_seq]
        actor = thaw(ev[0].envelope["actor"]) if ev else {}
        same = who.get("kind") == "human" == actor.get("kind") and who.get("id") == actor.get("id")
        return {"id": who["id"], "kind": "human"} if same and ev[0].envelope["project_id"] == d.get("project_id") else None

    def binds(self, view: Any, request_id: str) -> dict | None:
        p = view.projection(f"record:{REQUEST}", request_id)
        if p is None or (who := self._author(view, p)) is None:
            return None
        return {"artifact_digests": [record_digest({"project": p.data["project_id"], "change_of": p.data["change_of"],
                                                    "text": p.data.get("text"), "by": who["id"]})]}

    def _decider(self, pid: str, rid: str, read: Mapping | None, who: Mapping[str, str], roles: frozenset, ask: str
                 ) -> tuple[str, Mapping[str, str] | None]:
        """(GRANTED | DENIED | REQUESTED, who decided) for the statement as this round read it (`read`: its binds)."""
        if self.cp.roles_in(pid, who["id"]) & roles:
            return "GRANTED", who
        state, by = review(self.cp, pid, (SUBJECT, rid), role=ask)
        if state == "GRANTED" and (by or {}).get("id") == who["id"]:
            return "DENIED", by                                             # nobody approves their own statement
        with self.cp.store.read() as u:
            if read is None or self.binds(ReadView(u), rid) != read:
                return "REQUESTED", None                                     # it changed since it was read: next round
        return state or "REQUESTED", by

    # ------------------------------------------------------------------------------------------- one round
    @quotas.one_act
    def step(self, pid: str) -> list[dict]:
        out = []
        with self.cp.store.read() as u:
            view = ReadView(u)
            todo = [(p.last_seq, p.entity_id, thaw(p.data), self._author(view, p), self.binds(view, p.entity_id)) for p in view.projections(f"record:{REQUEST}")
                    if p.data.get("project_id") == pid and p.data.get("status") == "SUBMITTED" and is_statement(p.data.get("change_of"))]
        for seq, rid, d, who, read in sorted(todo, key=lambda x: x[0]):
            if who is None:
                out.append(self._settle(pid, rid, "REFUSED", "the statement was not written by the person it names"))
                continue
            about = d["change_of"]
            roles, ask = DECIDERS.get(about, (REVIEW_ROLES, "reviewer"))
            try:
                said = json.loads(d.get("text") or "", object_pairs_hook=_once)         # who decides reads the text, so it has one reading
                if about.startswith(REPORTED):
                    self._reported(pid, about[len(REPORTED):], said, who)
                    out.append(self._settle(pid, rid, "APPLIED", f"recorded as the statement of {who['id']}", who, seq))
                    continue
                state, by = self._decider(pid, rid, read, who, roles, ask)
                if state == "REQUESTED":
                    out.append({"action": "STATEMENT_REVIEW", "request": rid, "state": state})
                    continue
                if state != "GRANTED":
                    raise ValidationError(f"{(by or {}).get('id')} denied the statement")
                if about == ENVIRONMENTS:
                    self._environments(pid, said, by, seq)
                elif about in (BASIS, RULE):
                    self._architecture(pid, about, said, by, seq)
                else:
                    self._scenario(pid, about[len(SCENARIO):], said, by)
            except (ValueError, TypeError, AsmhError) as e:
                out.append(self._settle(pid, rid, "REFUSED", str(e)))
            else:
                out.append(self._settle(pid, rid, "APPLIED", f"recorded as the statement of {by['id']}", by, seq))
        return out + self._ask_scenarios(pid)

    def _environments(self, pid: str, said: Any, by: Mapping[str, str], seq: int) -> None:
        with self.cp.store.read() as u:
            cur = u.projections.get(f"record:{RECORD}", derived("art", RECORD, pid))
        if cur is not None and cur.last_seq > seq:
            if thaw(cur.data)["environments"] == said and cur.data["recorded_by"]["id"] == by["id"]:
                return                                                       # applied before a crash lost the outcome
            raise ValidationError("a newer environment registry was recorded after this statement")
        self.cp.phase2.trajectory.register_environments(pid, said, actor=by)

    def _architecture(self, pid: str, about: str, said: Any, by: Mapping[str, str], seq: int) -> None:
        fields = {"weights", "constraints"} if about == BASIS else {"ref", "kind", "spec"}
        if not isinstance(said, Mapping) or not said or set(said) - fields \
                or (about == RULE and (set(said) != fields or not isinstance(said["spec"], Mapping))):
            raise ValidationError(f"the statement is an object of {sorted(fields)}")
        with self.cp.store.read() as u:
            newer = [p.entity_id for p in u.projections.list(f"record:{REQUEST}")
                     if p.data.get("project_id") == pid and p.data.get("change_of") == about and p.data.get("status") == "APPLIED"
                     and p.data.get("stated_seq", 0) > seq
                     and (about == BASIS or json.loads(p.data["text"])["ref"] == said["ref"])]
        if newer:
            raise ValidationError(f"a newer statement about it was applied: {newer[0]}")
        if about == BASIS:
            weights, constraints = said.get("weights"), said.get("constraints", [])
            if (weights is not None and not isinstance(weights, Mapping)) or not isinstance(constraints, list) \
                    or not all(isinstance(c, Mapping) for c in constraints):
                raise ValidationError("weights is an object and constraints a list of objects")
            self.cp.set_architecture_basis(pid, weights=weights, constraints=constraints, actor=by)
        else:
            self.cp.phase2.gates.register_rule_spec(pid, said["ref"], said["kind"], said["spec"], actor=by)

    def _scenario(self, pid: str, sid: str, said: Any, by: Mapping[str, str], signed: str | None = None, proof: Mapping | None = None) -> None:
        if not isinstance(said, Mapping) or set(said) - FIELDS or not isinstance(said.get("reason"), str):
            raise ValidationError(f"the review is an object of {sorted(FIELDS)} with a reason")
        defects = ProductDefects(self.cp, pid)
        e = defects.phase2.suite(pid).entries.get(sid)
        prior = (e.review or {}) if e is not None else {}
        if prior and all(prior.get(k) == said.get(k) for k in FIELDS) and prior["by"]["id"] == by["id"]:
            return                                                           # applied before a crash lost the outcome
        defects.review(sid, by, decision=str(said.get("decision")), reason=said["reason"], criterion=said.get("criterion"),
                       obligation_id=said.get("obligation_id"), basis=said.get("basis"), signed=signed, proof=proof)

    def _reported(self, pid: str, item: str, said: Any, by: Mapping[str, str]) -> None:
        if self.cp.operations is None:
            raise ValidationError("no operations component is composed on this plane: it knows no maintenance item")
        self.cp.operations.state_test(pid, item, said, by)

    def _settle(self, pid: str, rid: str, status: str, why: str, by: Mapping[str, str] | None = None,
                seq: int | None = None) -> dict:
        with self.cp.store.read() as u:
            p = u.projections.get(f"record:{REQUEST}", rid)
        self.cp.engine.put_record(REQUEST, rid, {**thaw(p.data), "status": status, "result": why[:2000],
                                                 **({"decided_by": dict(by)} if by else {}),
                                                 **({"stated_seq": seq} if seq is not None else {})},
                                  project_id=pid, actor=SERVICE, idempotency_key=f"statement:{rid}:{p.version}", expected_version=p.version)
        return {"action": f"STATEMENT_{status}", "request": rid, "reason": why}

    # ------------------------------------------------------------------------------------------- what waits, and how to answer
    def proposed(self, pid: str) -> list[str]:
        """The scenarios a person is asked about. Not the comparison defect of a merge session that also ticketed the failed check itself:
        it is the same failure seen twice, and the next merge session makes that comparison again without any test (CORE2-12)."""
        defects = ProductDefects(self.cp, pid)
        rows = [t["record"] for t in defects.tickets().values()]
        found = {o["session"] for r in rows if r["class"] != MERGE_STAGE for o in (r, *r["occurrences"])}
        covered = {r["regression_test"] for r in rows if r["class"] == MERGE_STAGE and r["session"] in found}
        return sorted(i for i, e in defects.phase2.suite(pid).entries.items() if e.status == "PROPOSED" and i not in covered)

    def questions(self, pid: str) -> list[dict]:
        """What waits for a person's statement or for the owner's word on an ask they denied, where no approval carries the answer: a
        machine without the API puts these to the person by signed files (asmh.evals.approval_review)."""
        # asked again under a name of its own: beside the first question's packet lies its answer
        shown = [(sid, self._shown(pid, sid)) for sid in self.proposed(pid)]
        out = [{"id": sid + (f"-again-{len(c['lapsed'])}" if c["lapsed"] else ""), "kind": "REGRESSION_SCENARIO", "role": "reviewer", "content": c}
               for sid, c in shown]
        w = self.cp.waits.record(pid, WAIT_ENVIRONMENTS) or {}
        if w.get("status") == "ESCALATED":
            out.append({"id": w["escalation"]["approval"], "kind": "ENVIRONMENT_REGISTRY", "role": "owner",
                        "content": {"why": w["escalation"].get("reason"), "needed": (w["escalation"].get("details") or {}).get("needed")}})
        if self.cp.operations is not None and self.cp.engine.enabled_phase >= 6:
            out += [{"id": r["item"], "kind": "REPORTED_VULNERABILITY_TEST", "role": "qa", "content": {**r, "bindings": [
                {"obligation_id": o["id"]} for o in (self.cp._compilation(pid) or {}).get("test_obligations") or []]}}
                for r in self.cp.operations.unstated_tests(pid)]
        out += [{"id": f"{d['escalation']}-reopen", "kind": "DENIED_ESCALATION", "role": "owner", "content": d} for d in self.cp.waits.denied(pid)]
        return out

    def answers(self, approval: Mapping[str, Any]) -> bool:
        """Whether one of the questions above carries what this open approval asks (its GRANT or DENY would decide nothing)."""
        subj = approval.get("subject") or {}
        if approval.get("kind") != "ESCALATION" or subj.get("type") != WAIT_SUBJECT:
            return False
        with self.cp.store.read() as u:
            p = u.projections.get(f"record:{WAIT_SUBJECT}", str(subj.get("id")))
        return p is not None and p.data.get("key") in STATED

    @quotas.one_act
    def answer(self, pid: str, question: Mapping[str, Any], said: Mapping[str, Any], by: Mapping[str, str], signed: str | None = None,
               proof: Mapping[str, Any] | None = None) -> None:
        """Apply the person's answer with the same call, and so the same checks, as a statement made through the API. ``signed``: the digest of the
        signed decision that carries it; that a finding is no defect is decided in no other way (CR-0077). ``proof``: that decision and its packet,
        kept so that whoever verifies checks the signature itself."""
        if question["kind"] == "REGRESSION_SCENARIO":
            self._scenario(pid, question["content"]["id"], said, by, signed, proof)
            self._ask_scenarios(pid)
        elif question["kind"] == "ENVIRONMENT_REGISTRY":
            self.cp.phase2.trajectory.register_environments(pid, said.get("environments"), actor=by)
            self.cp.waits.settle(pid, WAIT_ENVIRONMENTS)
        elif question["kind"] == "REPORTED_VULNERABILITY_TEST":
            self._reported(pid, question["id"], {k: said.get(k) for k in ("obligation_id", "reason")}, by)
        elif question["kind"] == "DENIED_ESCALATION":
            self.cp.reopen_wait(pid, question["content"]["key"], actor=by)
        else:
            raise ValidationError(f"no such question: {question['kind']}")

    def design_reviewed(self, pid: str, proof: Mapping[str, Any]) -> None:
        """Keep the signed approval of a design with its packet (CR-0077): the verification service reads from it, and from nothing the plane says,
        which design a person approved."""
        (rid, data), = designs_shown(proof["packet"]).items()
        key = derived("art", DESIGN_REVIEW, pid, design_record_digest(data))
        with self.cp.store.read() as u:
            old = u.projections.get(f"record:{DESIGN_REVIEW}", key)
        body = {"project_id": pid, "design": rid, "digest": design_record_digest(data), "proof": thaw(dict(proof))}
        if old is None or thaw(old.data) != body:
            self.cp.engine.put_record(DESIGN_REVIEW, key, body, project_id=pid, actor=dict(SERVICE), idempotency_key=f"design-review:{record_digest(body)}",
                                      expected_version=0 if old is None else old.version)

    def _ask_scenarios(self, pid: str) -> list[dict]:
        ids = self.proposed(pid)
        if not ids:
            self.cp.waits.settle(pid, WAIT_SCENARIOS)
            return []
        asked = ((self.cp.waits.record(pid, WAIT_SCENARIOS) or {}).get("escalation") or {}).get("details") or {}
        if asked and asked.get("scenarios") != ids:
            self.cp.waits.settle(pid, WAIT_SCENARIOS)                        # the open ask names other scenarios
        self.cp.waits.escalate(pid, WAIT_SCENARIOS, (
            f"{len(ids)} regression scenarios wait for a person's review: {', '.join(ids[:8])}. Read them with `asmh regressions list "
            f"{pid}` (QA, reviewer or owner) and decide it with `asmh regressions review {pid} <scenario id> --body "
            "'{\"decision\": \"ACCEPT\", \"reason\": \"...\", \"criterion\": \"<criterion id>\", \"obligation_id\": \"<obligation id>\"}'` "
            "(or REJECT or SPEC_GAP with a reason)"), details={"scenarios": ids}, hold=False)
        return [{"action": "SCENARIO_REVIEW_NEEDED", "scenarios": ids}]

    @quotas.one_act
    def scenario(self, pid: str, sid: str, actor: Mapping[str, str]) -> dict | None:
        """What a reviewer reads before deciding: the scenario, its defect and the bindings it can take. None for anybody
        without a review role in the plane's directory (an accepted scenario becomes a protected test)."""
        if actor.get("kind") != "human" or not self.cp.roles_in(pid, actor.get("id")) & REVIEW_ROLES:
            return None
        return self._shown(pid, sid)

    def _shown(self, pid: str, sid: str) -> dict | None:
        e = ProductDefects(self.cp, pid).phase2.suite(pid).entries.get(sid)
        if e is None:
            return None
        approved, defects = set(self.cp._approved_criteria(pid)), ProductDefects(self.cp, pid)
        no_defect = {"possible": not (why := defects.not_dismissible(sid)), **({"why_not": why} if why else {}), "bases": defects.bases(),
                     "for_versions": defects.phase2.versions_of(pid), "covers": defects.covers(sid), **defects.observed(sid)} if e.scenario["class"] in DECIDABLE_FINDINGS else {
                         "possible": False, "why_not": f"{e.scenario['class']} is not a finding of the exploration"}
        return {"id": sid, "artifact_type": "REGRESSION_SCENARIO", "project_id": pid, "status": e.status, "scenario": thaw(e.scenario),
                "defect": thaw(e.ticket), "review": thaw(e.review) if e.review else None,
                "withdrawal": thaw(e.withdrawal) if e.withdrawal else None, "lapsed": thaw(e.lapsed), "bindings": [
                    {"criterion": c, "obligation_id": o["id"]} for o in (self.cp._compilation(pid) or {}).get("test_obligations") or []
                    for c in o.get("criteria") or () if c in approved], "no_defect": no_defect}


__all__ = ["SUBJECT", "Statements", "is_statement"]
