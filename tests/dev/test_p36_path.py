"""The path of phases 3 to 6 on one plane, from an issue to a second release that goes back by itself (the coordinator's build plan of 2026-12-28). Its
count of working steps is the progress number of these phases; it is no acceptance of any story.

Real: everything that tests/dev/path_world.py and tests/dev/path_host.py name as real. Not real, each by name: STAND_INS below.
A step that is not reached or does not hold says so by its name, and the steps after it are not tried. Set ASMH_PATH_COUNT to a file name to get the
table, also of a run that fails."""
from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any, Callable

import pytest

from asmh.core.api import ReadView, thaw
from asmh.release.model import PRODUCTION
from tests.dev import release_world as W
from tests.dev.path_world import Agents, Customers, PathWorld, bad_repair
from tests.dev.test_pi_composed import pi_image  # noqa: F401 (fixture)
from tests.dev.test_verify_service import needs_grader

STAND_INS = ("the agents are scripts, or scripts answer as the model of agents in containers: no model is called", "the persons (owner, reviewer, QA) are scripts", "GitHub, its check runner and its code owner",
             "customers", "the data-admission profile of phases 3 to 6 (fixture phase6_data, CR-0135)",
             "the policy bundle with the deploy rule is signed by test keys (fixture phase4_registry, CR-0112)", "the architecture round of the design",
             "the owner's risk assessment and declaration of operation", "an observation window of half a second")


class Path36:
    """The steps in their order. Each returns what it saw, or fails with why it does not hold."""

    def __init__(self, w: PathWorld):
        self.w, self.first, self.second, self.bad = w, "", "", ""

    # ------------------------------------------------------------------------------------------------ what the records say
    def all(self, kind: str) -> list[Any]:
        with self.w.p.store.read() as u:
            return [p for p in ReadView(u).projections(kind) if p.data.get("project_id") == self.w.pid]

    def way(self, release: str) -> list[tuple[str, dict[str, Any]]]:
        """[(state reached, the transition's payload)] of a release."""
        out = []
        for e in self.w.p.store.iter_events():
            said = thaw(e.envelope["payload"])
            if e.envelope["subject"].get("id") == release and said.get("to"):
                out.append((said["to"], (said.get("command") or {}).get("payload") or {}))
        return out

    def approval(self, kind: str, release: str) -> Any:
        """The yes a person gave. It is STALE as soon as what it bound has moved on, which the deployment it allowed does itself."""
        got = [a for a in self.all("approval") if a.data["kind"] == kind and (a.data.get("subject") or {}).get("id") == release
               and a.state in ("GRANTED", "STALE") and (a.data.get("approver") or {}).get("kind") == "human"]
        assert len(got) == 1, f"{len(got)} {kind} approvals of {release} by a person"
        return got[0]

    def incidents(self) -> list[dict[str, Any]]:
        return [thaw(p.data) | {"id": p.entity_id} for p in self.all("record:incident")]

    def reach(self, state: str, release: Callable[[], Any], turns: int = 40) -> None:
        said = self.w.until(lambda: (r := release()) is not None and r.state in (state, "ROLLED_BACK", "FAILED", "REFUSED"), turns=turns)
        r = release()
        assert r is not None and r.state == state, (None if r is None else [(s, p.get("reason")) for s, p in self.way(r.entity_id)], said[-2:], self.w.record.errors[-3:])

    # ------------------------------------------------------------------------------------------------ phase 3: from the issue to the merged product
    def issue_becomes_the_accepted_request(self) -> Any:
        self.w.product()
        (r,) = self.all("record:project_request")
        assert (r.data["status"], r.data["source"]["kind"], r.data["source"]["number"], r.data["accepted_by"]["kind"]) == ("ACCEPTED", "ISSUE", self.w.host.issue, "human")
        return r.entity_id

    def requirements_are_approved(self) -> Any:
        reqs = self.all("requirement")
        assert reqs and all(r.state == "APPROVED" for r in reqs), [(r.entity_id, r.state) for r in reqs]
        return f"{len(reqs)} requirements"

    def two_builders_work_at_once(self) -> Any:
        beside = [(part, others) for part, _t, others in Agents.building if others]
        assert beside, Agents.building
        return [part for part, *_ in Agents.building]

    def every_change_is_merged_through_its_reviewed_pull_request(self) -> Any:
        merged = [m for m in self.all("record:merge_request") if m.data["status"] == "MERGED"]
        pulls = {p.data["task"]: p.data for p in self.all("record:pull_request")}
        assert merged and {m.data["task"] for m in merged} == {t for t, p in pulls.items() if p.get("merge_commit")}
        for p in (pulls[m.data["task"]] for m in merged):
            assert self.w.host.merged_by_review(p["number"]), p
            made = [(i.data["params"]["operation"], i.state) for i in self.all("side_effect_intent") if i.data["params"].get("task") == p["task"]
                    and i.data["params"].get("operation") in ("push", "pull_request.open", "pull_request.update")]      # CR-0120: none without its intent
            assert {o for o, _s in made} >= {"push", "pull_request.open"} and {s for _o, s in made} == {"CONFIRMED"}, made
        assert self.w.host.main() == W.git(self.w.p.product_repo, "rev-parse", "main")
        return sorted(p["number"] for p in pulls.values())

    def the_merged_product_is_verified(self) -> Any:
        assert (self.w.record.outcome, self.w.record.final_state) == ("DONE", "VERIFICATION"), (self.w.record.outcome, self.w.record.blockers)
        return self.w.record.rounds

    def the_issue_says_what_happened(self) -> Any:
        self.w.p.conductor.round(self.w.record)
        said = self.w.host.comments()
        assert any("accepted" in s for s in said) and any("was merged" in s for s in said), said
        return len(said)

    # ------------------------------------------------------------------------------------------------ phase 4: the first release
    def a_signed_build_passes_every_gate_before_staging(self) -> Any:
        self.w.releases()
        self.w.declared()
        self.reach("READY_FOR_PRODUCTION_APPROVAL", self.w.newest)
        self.first = self.w.newest().entity_id
        a = self.w.newest().data["artifacts"][0]
        assert a["digest"] and a["signature_ref"] and a["provenance_ref"] and a["sbom_ref"]
        gates = {g["gate"]: g["state"] for g in self.w.newest().data["gates"]}
        assert set(gates.values()) <= {"PASS", "NOT_APPLICABLE"}, gates
        return a["digest"]

    def staging_needs_the_owners_yes(self) -> Any:
        states = [s for s, _ in self.way(self.first)]
        assert states[:6] == ["CANDIDATE", "PRE_STAGING_CHECKS", "STAGING_AUTHORIZED", "DEPLOYING_STAGING", "STAGING_VERIFYING", "STAGING_VERIFIED"], states
        return self.approval("STAGING_DEPLOY", self.first).entity_id

    def the_first_release_goes_over_a_canary_to_everybody(self) -> Any:
        self.reach("DEPLOYED", self.w.newest)
        states = [s for s, _ in self.way(self.first)]
        assert states[-4:] == ["PRODUCTION_APPROVED", "CANARY", "PROMOTING", "DEPLOYED"], states
        assert self.w.p.proj("project", self.w.pid).state == "OPERATIONS"
        yes = self.approval("RELEASE", self.first)
        assert yes.data["approver"]["id"] not in {"rita"}, "the reviewer of the source approved the release"
        return yes.entity_id

    # ------------------------------------------------------------------------------------------------ phase 6: a fault in the serving product
    def a_fault_in_production_opens_an_incident(self) -> Any:
        self.w.break_production()
        self.w.until(lambda: bool(self.incidents()), turns=5)
        (i,) = self.incidents()
        assert (i["release"], i["kind"], i["severity"]) == (self.first, "PRODUCTION_HEALTH_FAILURE", "SEV1"), i
        return i["id"]

    def an_agent_plans_and_builds_the_repair(self) -> Any:
        self.w.until(lambda: any(t.state == "SUCCEEDED" for t in self.w.p.tasks("REPAIR")), turns=15)
        (t,) = self.w.p.tasks("REPAIR")
        assert t.state == "SUCCEEDED" and t.data["repairs_incident"] == self.incidents()[0]["id"], (t.state, self.w.agents.acks[-4:])
        return t.entity_id

    def a_newer_release_with_the_repair_serves(self) -> Any:
        self.reach("DEPLOYED", lambda: r if (r := self.w.newest()).entity_id != self.first else None)
        self.second = self.w.newest().entity_id
        return self.second

    def the_incident_ends_with_the_owners_yes(self) -> Any:
        self.w.until(lambda: self.incidents()[0]["state"] == "CLOSED", turns=6)
        assert self.incidents()[0]["state"] == "CLOSED", self.incidents()
        return self.incidents()[0]["id"]

    # ------------------------------------------------------------------------------------------------ a bad release
    def a_bad_release_goes_back_by_itself(self) -> Any:
        """It passes every check in staging; only customers notice. Nobody is asked before it is taken back. The release that stays is running by then,
        because a person started it again: had it stayed down, nothing would be started and the incident would escalate (CR-0112 point 5; that case is in
        test_release_pipeline.py)."""
        self.w.agents.script = {**self.w.agents.script, "REPAIR": bad_repair}
        before = len(self.incidents())
        stopped = self.w.break_production()                          # the reason for the next change
        self.w.until(lambda: len(self.incidents()) > before, turns=5)
        assert len(self.incidents()) == before + 1
        self.w.started_again(stopped)
        customers = Customers(self.w.door())
        try:
            self.reach("ROLLED_BACK", lambda: r if (r := self.w.newest()).entity_id not in (self.first, self.second) else None, turns=60)
        finally:
            seen = customers.gone()
        self.bad = self.w.newest().entity_id
        way = self.way(self.bad)
        (why,) = [p for s, p in way if s == "ROLLING_BACK"]
        assert "STAGING_VERIFIED" in [s for s, _ in way] and why["trigger"] == "health.breach" and "real requests failed" in why["reason"], way
        return dict(seen), why["reason"]

    def the_good_release_serves_again(self) -> Any:
        active = self.w.target._state(PRODUCTION)["active"]
        assert [(a["release_id"], a["percent"]) for a in active] == [(self.second, 100)], active
        customers = Customers(self.w.door())
        while sum(customers.seen.values()) < 50:
            pass
        seen = customers.gone()
        assert set(seen) == {200}, seen
        return dict(seen)

    STEPS = (issue_becomes_the_accepted_request, requirements_are_approved, two_builders_work_at_once,
             every_change_is_merged_through_its_reviewed_pull_request, the_merged_product_is_verified, the_issue_says_what_happened,
             a_signed_build_passes_every_gate_before_staging, staging_needs_the_owners_yes, the_first_release_goes_over_a_canary_to_everybody,
             a_fault_in_production_opens_an_incident, an_agent_plans_and_builds_the_repair, a_newer_release_with_the_repair_serves,
             the_incident_ends_with_the_owners_yes, a_bad_release_goes_back_by_itself, the_good_release_serves_again)


def walk(w: PathWorld, say: Callable[[str], None] = lambda _text: None) -> list[dict[str, Any]]:
    path, rows = Path36(w), []
    for step in Path36.STEPS:
        name = step.__name__.replace("_", " ")
        if rows and not rows[-1]["works"]:
            rows.append({"step": name, "works": False, "why": "not reached"})
            continue
        try:
            say(f"step {len(rows) + 1} of {len(Path36.STEPS)}: {name}")
            rows.append({"step": name, "works": True, "seen": step(path)})
        except Exception as e:  # noqa: BLE001 - the step's own reason is the result
            rows.append({"step": name, "works": False, "why": f"{type(e).__name__}: {e}"[:3000]})
    return rows


@needs_grader
@pytest.mark.usefixtures("phase6_data")
@pytest.mark.parametrize("pi", [False, True], ids=["scripts", "containers"])
def test_the_path_from_an_issue_to_a_release_that_goes_back_by_itself(phase4_registry, tmp_path, request, pi):
    """`containers`: every agent task, from the discovery to the repairs, runs in its own Pi container."""
    if pi:
        request.getfixturevalue("pi_image")
    w = PathWorld(tmp_path, policy_registry=phase4_registry, pi=pi)
    try:
        rows = walk(w)
    finally:
        w.close()
        if (target := getattr(w, "target", None)) is not None:
            target.remove()                              # what the releases of this run left on the computer
    said = {"working": sum(r["works"] for r in rows), "of": len(rows), "steps": rows, "stand_ins": STAND_INS}
    if at := os.environ.get("ASMH_PATH_COUNT"):
        Path(at).write_text(json.dumps(said, indent=1, default=str))
    assert said["working"] == said["of"] == 15, next(r for r in rows if not r["works"])
