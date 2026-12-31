"""Four release attacks of the design's review round 30 (R31) on the composed plane, with real releases on real containers:

* RV30-REL-b: releases reach production in the order of their composition, never by who was faster;
* RV30-RB-a: a rollback never restores a release that failed in production and whose incident a later repair resolved;
* RV30-CAN-a: a canary that the release decision refuses does not stay beside the release that serves;
* RV30-P13-c: a constraint of one task is read on the tree that ships, also when the change of another task breaks it.

One product goes through all four, because each needs what the one before leaves behind; `Story` writes down what it saw, and a test per attack
reads that. The same rules on small stand-ins: test_release_order.py. Real and not real: tests/dev/path_world.py and STAND_INS of
test_p36_path.py; there is no code host here (S3.1.x is not the question). It counts for no acceptance."""
from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest

from asmh.core.api import AsmhError, ReadView, new_id
from asmh.release.model import PRODUCTION
from tests.dev.path_world import OWNER, PathWorld, write
from tests.dev.test_p36_path import Path36
from tests.dev.test_verify_service import needs_grader

WORDS = "trial offer"
ENDED = ("DEPLOYED", "ROLLED_BACK", "FAILED", "REFUSED")


def offer(p: Any, t: Any) -> list:
    """A repair whose change breaks what was agreed about another task's change; nothing in its own scope says so."""
    return write(p, t, {"NOTES.md": f"{t.entity_id}: the service answers its health question again. Ask for our {WORDS}.\n"}, "repair")


class Story:
    def __init__(self, w: PathWorld):
        self.w, self.path, self.saw = w, Path36(w), {}

    def read(self, look: Any) -> Any:
        with self.w.p.store.read() as u:
            return look(ReadView(u))

    def state(self, rid: str) -> str:
        return str(self.read(lambda v: v.projection("release", rid).state))

    def new_release(self, *old: str, state: tuple[str, ...] = ENDED, turns: int = 40) -> str:
        """The next release, once it is in one of these states."""
        said = self.w.until(lambda: (r := self.w.newest()) is not None and r.entity_id not in old and r.state in state, turns=turns)
        r = self.w.newest()
        assert r is not None and r.entity_id not in old, (said[-2:], self.w.record.errors[-3:])
        return str(r.entity_id)

    def active(self) -> list[tuple[str, int]]:
        return [(a["release_id"], a["percent"]) for a in self.w.target._state(PRODUCTION)["active"]]

    def incident(self, release: str) -> dict[str, Any]:
        """The one incident of this release."""
        (i,) = [i for i in self.path.incidents() if i["release"] == release]
        return i

    # ------------------------------------------------------------------------------------------------ the four attacks
    def tell(self) -> dict[str, Any]:
        w, saw = self.w, self.saw
        w.product()
        self.machine = w.p.cp.release_machine
        self.tree = tree = self.machine.tree
        assert w.record.outcome == "DONE", w.record.blockers
        w.releases()
        w.declared()
        saw["first"] = first = self.new_release()
        assert self.state(first) == "DEPLOYED"
        late = self.compose_beside()

        w.break_production()
        saw["second"] = second = self.new_release(first)
        assert self.state(second) == "DEPLOYED"
        w.until(lambda: self.incident(first)["state"] == "CLOSED", turns=6)
        saw["late"] = late()                                                   # REL-b: the slower of two composed at once arrives now
        saw["older over newer"] = self.read(lambda v: tree.problems(v, first, PRODUCTION))

        w.agents.script = {**w.agents.script, "REPAIR": offer}
        saw["first incident"] = self.incident(first)
        saw["what the first contains"] = self.read(lambda v: tree.problems(v, first, PRODUCTION, tree_only=True))
        stopped = w.break_production()                                         # RB-a: the only release before it is one that failed
        saw["restore"] = self.read(lambda v: self.machine.rollback_target(v, second))
        served: set[str] = set()

        def canary() -> bool:
            served.update(r for r, _ in self.active())
            r = w.newest()
            return r.entity_id not in (first, second) and r.state in ("CANARY", *ENDED)
        w.until(canary)
        saw["third"] = third = str(w.newest().entity_id)
        saw["served after the second fault"], saw["second incident"] = served, self.incident(second)

        w.started_again(stopped)                                               # by a person: the harness never starts it again (CR-0112 point 5)
        saw["canary"] = (self.state(third), self.active())                    # CAN-a: what it breaks is agreed only now
        saw["about"] = self.agreed()
        w.until(lambda: self.state(third) in ENDED, turns=10)
        saw["canary's way"], saw["after the canary"] = self.path.way(third), self.active()
        # the release's own look or that of Operations sees it first; the second one says it in its incident
        saw["why it went back"] = [saw["canary's way"][-2][1]["reason"], *(x for i in self.path.incidents() if i["release"] == third for x in i.get("reasons") or ())]

        merges = len(self.read(lambda v: tree._merged(v, w.pid)))              # P13-c: the next change breaks it too, and is no part of that task
        w.break_production()
        w.until(lambda: len(self.read(lambda v: tree._merged(v, w.pid))) > merges, turns=20)
        saw["merged"] = len(self.read(lambda v: tree._merged(v, w.pid))) - merges
        saw["last turns"] = [w.round(), w.round()]
        try:
            saw["composed"] = tree.compose(w.pid)
        except AsmhError as e:
            saw["composed"] = list(e.extensions.get("failed") or [e.detail])
        saw["releases"] = {r.entity_id: r.state for r in self.path.all("release")}
        return saw

    def compose_beside(self) -> Any:
        """A second worker composes the next release at the same time as the plane, and its build takes longer: it ends when the returned function
        is called. What it says: why the release is refused, and the release's id."""
        composed, pipeline = self.tree.compose(self.w.pid), self.w.path.pipeline
        built = pipeline.build.build(composed, pipeline.runtime_manifest(composed)[1], pipeline.copied(composed.source_tree)["found"])

        def arrives() -> tuple[str, str | None]:
            known, real = {r.entity_id for r in self.path.all("release")}, pipeline.build
            pipeline.build = SimpleNamespace(build=lambda *_a: built)
            try:
                pipeline.create(composed, name="the slower one")
                why = "nobody refused it"
            except AsmhError as e:
                why = f"{e.detail} {e.extensions}"
            finally:
                pipeline.build = real
            return why, next((r.entity_id for r in self.path.all("release") if r.entity_id not in known), None)
        return arrives

    def agreed(self) -> str:
        """The owner agrees to a rule about the first merged task's change: the documents promise no trial offer. The constraint's id."""
        control, pid = self.w.p.cp.phase2.constraints, self.w.pid
        task = self.read(lambda v: self.tree._tasks(v, self.tree._merged(v, pid)))[0]
        cid = new_id("con")
        control.propose({"id": cid, "version": 1, "project_id": pid, "data_class": "SPEC", "created_at": self.w.clock.iso(), "created_by": dict(OWNER),
                         "statement": f"the documents promise no {WORDS}", "priority": "MANDATORY", "check_kind": "RULE", "evidence_type": "SOURCE",
                         "checker": {"name": "regex_match", "params": {"pattern": WORDS, "must_match": False, "paths": ["*.md"]}},
                         "applies_to": [{"id": task, "version": 1}]})
        control.step(pid)
        (asked,) = [a for a in self.path.all("approval") if (a.data.get("subject") or {}).get("id") == cid]
        self.w.p.grant(asked.entity_id, OWNER)
        assert {"action": "CONSTRAINT_ACCEPTED", "constraint": f"{cid}@1"} in control.step(pid)
        return cid


@pytest.fixture(scope="module")
def saw(tmp_path_factory):
    """The whole story once; its data profile and policy bundle are those of the fixtures phase6_data and phase4_registry, for a module."""
    from asmh.core import data_admission
    from tests.dev.policy_fixtures import signed_1_2_0
    at, real = tmp_path_factory.mktemp("r31"), data_admission.data_profile
    registry = signed_1_2_0()
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(data_admission, "data_profile", lambda phase: real(2 if phase in (3, 4, 5, 6) else phase))
        w = PathWorld(at / "world", policy_registry=registry, on_github=False)
        try:
            yield Story(w).tell()
        finally:
            w.close()
            registry.close()


@needs_grader
def test_rv30_rel_b_releases_reach_production_in_the_order_of_their_composition(saw):
    """RV30-REL-b: the slower of two composed at once is no candidate and never moves on; the older one may not go over the newer one."""
    why, slower = saw["late"]
    assert "compose it again" in why, why
    assert slower is not None and saw["releases"][slower] == "DRAFT"
    assert any("order of their composition" in p for p in saw["older over newer"]), saw["older over newer"]


@needs_grader
def test_rv30_rb_a_a_release_that_failed_and_was_repaired_is_not_restored(saw):
    """RV30-RB-a: its incident is closed and its tree is still allowed, so only the old failure speaks against it."""
    assert (saw["first incident"]["state"], saw["first incident"]["resolved_by_release"]) == ("CLOSED", saw["second"])
    assert saw["what the first contains"] == []
    assert saw["restore"] is None and saw["first"] not in saw["served after the second fault"]
    assert saw["second incident"]["state"] == "OPEN"


@needs_grader
def test_rv30_can_a_a_canary_that_is_refused_goes_back(saw):
    """RV30-CAN-a: it got its share of the traffic, then the decision about it changed; the release before it has all of it again."""
    state, active = saw["canary"]
    assert state == "CANARY" and {r for r, _ in active} == {saw["second"], saw["third"]}, saw["canary"]
    way = saw["canary's way"]
    assert [s for s, _ in way][-3:] == ["CANARY", "ROLLING_BACK", "ROLLED_BACK"], way
    assert any("constraints of" in x for x in saw["why it went back"]), (way[-2], saw["why it went back"])
    assert saw["after the canary"] == [(saw["second"], 100)]


@needs_grader
def test_rv30_p13_c_a_change_that_breaks_another_tasks_constraint_does_not_ship(saw):
    """RV30-P13-c: the change merges, because the constraint is not about its task; the tree is not composed to a release."""
    assert saw["merged"] == 1
    assert isinstance(saw["composed"], list) and any("constraints of" in p and "FAIL" in p for p in saw["composed"]), saw["composed"]
    assert set(saw["releases"]) == {saw["first"], saw["second"], saw["third"], saw["late"][1]}
