"""CR-0022 owner condition 12 (2026-12-17): "unroutable obligations must refuse test submission and escalate as a
verifier capability gap. Do not send an otherwise correct product design into repeated rework for an unsupported
verification capability."

* P07 (design_coverage_complete) refuses a design with an obligation no verifier route can observe (D's capability
  register), naming it as a capability gap;
* the design stage controller records the gap once per design digest and asks the owner (ESCALATION port); it opens
  no rework task;
* an obligation naming no interface of the design is a design defect, not a capability gap;
* without the escalation port the gap is still recorded and P07 still refuses (fail closed).
Test submission refusal is D's route_problem_for_test through A's compilation_of port (test_cr0022_envelope)."""
from __future__ import annotations

from asmh.arch.api import design_record_digest
from asmh.core.api import new_id
from asmh.sched import design_stage as DS

from tests.dev.test_design_stage import NOW, World, _no_request_in_these_fixtures, preds  # noqa: F401
from tests.dev.cp23_neutral_texts import NEUTRAL_TEXTS, NeutralTexts  # CP23 setup: approved, needless criterion texts


class Approvals:
    def __init__(self):
        self.requests = []

    def request(self, **kw):
        self.requests.append(kw)
        return new_id("apr")


def unroutable(w: World) -> dict:
    """The K5 example's shape the fixture used before: the tier-2 obligation is triggered by an EVENT, and phase 1 has
    no event bus the verifier can observe."""
    c = w.compilation()
    c["test_obligations"][0]["contract"] = dict(c["test_obligations"][0]["contract"], trigger={"kind": "EVENT", "ref": "x"})
    return c


def in_design(w: World):
    w.patch("project", w.prj, state="DESIGN")


def controller(w: World, escalations: list | None):
    def esc(pid, payload):
        # the port commits the owner's REQUESTED ESCALATION, as the plane's approvals.request does (checkpoint 23 pass 3
        # P3-ER-02: an ask that is absent or lapsed is asked again, so a fake id that names nothing is not an open ask)
        escalations.append((pid, payload))
        return w.grant("ESCALATION", payload["record"], "sha256:" + "e" * 64, state="REQUESTED")
    return DS.DesignStageController(w.engine, Approvals(), lambda: NOW,
                                    escalate=None if escalations is None else esc)


def tasks(w: World) -> list:
    from asmh.core.api import ReadView
    with w.store.read() as u:
        return list(ReadView(u).projections("task"))


def test_p07_refuses_an_unroutable_obligation_as_a_verifier_capability_gap():
    w = World()
    g = preds().design_coverage_complete
    rid, p = w.design(unroutable(w))
    ok, why = g(w.ctx())
    assert not ok and "verifier capability gap" in why and "TO-1" in why and "EVENT" in why
    w.design(w.compilation(), rid=rid, version=p.version)          # the same design with a routable trigger
    ok, why = g(w.ctx())
    assert "capability gap" not in why


def test_an_obligation_naming_no_interface_is_a_design_defect_not_a_capability_gap():
    w = World()
    c = w.compilation()
    c["test_obligations"][0]["interfaces"] = ["IF-NOWHERE"]
    tx = NeutralTexts.bound(c)            # CP23 setup: the World's compilation pins its requirement version
    assert DS.capability_gaps(c, criteria_texts=tx) == []
    assert DS.capability_gaps(unroutable(w), criteria_texts=tx) and DS.capability_gaps(w.compilation(), criteria_texts=tx) == []
    assert DS.capability_gaps(None, criteria_texts=NEUTRAL_TEXTS) == []


def test_the_gap_is_escalated_once_per_design_digest_and_no_rework_task_is_opened():
    w = World()
    in_design(w)
    rid, p = w.design(unroutable(w))
    esc: list = []
    ctl = controller(w, esc)
    done = ctl.step(w.prj)
    assert any("verifier capability gap escalated" in d for d in done), done
    assert len(esc) == 1
    pid, payload = esc[0]
    assert pid == w.prj and payload["reason"] == "VERIFIER_CAPABILITY_GAP" and payload["record"] == rid
    assert payload["digest"] == design_record_digest(p.data) and any("TO-1" in g for g in payload["gaps"])
    (rec,) = _records(w)
    assert rec.data["status"] == "ESCALATED" and rec.data["cause"] == "VERIFIER_CAPABILITY_GAP"
    assert not tasks(w)                                              # no rework task for a verifier gap
    ctl.step(w.prj)
    ctl.step(w.prj)
    assert len(esc) == 1 and len(_records(w)) == 1                   # idempotent per design digest
    # a new design version that is still unroutable is a new digest: one more record and request, still no task
    c2 = unroutable(w)
    c2["test_obligations"][0]["contract"] = dict(c2["test_obligations"][0]["contract"], trigger={"kind": "EVENT", "ref": "y"})
    w.design(c2, rid=rid, version=p.version)
    ctl.step(w.prj)
    assert len(esc) == 2 and len(_records(w)) == 2 and not tasks(w)


def test_a_routable_design_raises_no_gap():
    w = World()
    in_design(w)
    w.design(w.compilation())
    esc: list = []
    controller(w, esc).step(w.prj)
    assert esc == [] and _records(w) == []


def test_without_the_escalation_port_the_gap_is_recorded_and_p07_still_refuses():
    w = World()
    in_design(w)
    w.design(unroutable(w))
    controller(w, None).step(w.prj)
    assert len(_records(w)) == 1
    ok, why = preds().design_coverage_complete(w.ctx())
    assert not ok and "capability gap" in why


def test_no_gap_is_escalated_outside_the_design_stage():
    w = World()                                                       # project still in its initial state
    w.design(unroutable(w))
    esc: list = []
    controller(w, esc).step(w.prj)
    assert esc == [] and _records(w) == []


def _records(w: World) -> list:
    from asmh.core.api import ReadView
    with w.store.read() as u:
        return list(ReadView(u).projections(f"record:{DS.CAPABILITY_GAP_RECORD}"))
