"""A's cold internal review of checkpoint 21 (owner's standing rule), D items.

P2-4 (CP20-03): a restart need written anywhere in the contract (expected state changes, an assertion subject, inputs)
is found, not only in preconditions/sequence/fixtures/cleanup; and a journey (which only checks that named files exist
with the expected content) never verifies an effect that erases, truncates, overwrites or removes a file.
P2-10 (CP20-02): product qualification needs current PASS evidence for EVERY criterion an obligation covers, filed
under that obligation, not one good record per obligation."""
from __future__ import annotations

import pytest

from asmh.verify import product_qualification as PQ
from asmh.verify.capabilities import obligation_route
from tests.dev.test_cp20_capability_routes_complete import cli, comp, ob
from tests.dev.test_cp20_product_qualification_scope import q  # noqa: F401 (fixture)
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401
from tests.dev.cp23_neutral_texts import NEUTRAL_TEXTS  # CP23 setup: approved, needless criterion texts


@pytest.mark.parametrize("o", [
    ob(expected={"state_changes": ["the counter value persists after the service restarts"]}),
    ob(assertions=[{"subject": "count after restart", "operator": "EQUALS", "expected": 3}]),
    ob(inputs={"step": "reboot the candidate, then read"}),
    ob(tier=1, expected={"outputs": {"note": "same total after a cold start"}}),
    ob(tier=1, expected={"side_effects": ["creates out.json in the working directory"],
                         "state_changes": ["out.json is reloaded after a relaunch"]}),
], ids=["state_changes", "assertion-subject", "inputs", "tier1-outputs", "tier1-disk"])
def test_a_restart_need_anywhere_in_the_contract_is_found(o):
    route, why = obligation_route(o, comp(), criteria_texts=NEUTRAL_TEXTS)
    assert route is None and "restart" in why, (route, why)


@pytest.mark.parametrize("effect", ["erases export.csv in the working directory", "truncates export.csv",
                                    "overwrites export.csv in the working directory",
                                    "wipes the exports/ directory", "clears export.csv"])
def test_a_journey_never_verifies_erase_truncate_overwrite_or_wipe(effect):
    route, why = obligation_route(cli(expected={"side_effects": [effect]}), comp(), criteria_texts=NEUTRAL_TEXTS)
    assert route is None and ("before/after view" in why or "effect" in why), (route, why)


def test_a_journey_still_verifies_a_created_file():
    assert obligation_route(cli(expected={"side_effects": ["creates export.csv in the working directory"]}),
                            comp(), criteria_texts=NEUTRAL_TEXTS)[0] == "PRODUCT_JOURNEY"


def test_every_covered_criterion_needs_its_own_current_pass_record(q, monkeypatch):  # noqa: F811
    q.merge("a" * 40)
    q.system()
    assert q.scope()["qualifying"]
    extra = q.crit[:-1] + "9"                                    # a second criterion TO-ADD covers
    real_scope, real_crit = PQ.system_scope, PQ.in_scope_criteria

    def scope(comp_, criteria, **kw):
        sc = real_scope(comp_, tuple(c for c in criteria if c != extra), **kw)
        sc["obligation_criteria"]["TO-ADD"] = sc["obligation_criteria"]["TO-ADD"] + [extra]
        return sc

    monkeypatch.setattr(PQ, "system_scope", scope)
    monkeypatch.setattr(PQ, "in_scope_criteria", lambda view, pid: (lambda c, v: (c + (extra,), v))(*real_crit(view, pid)))
    s = q.scope()
    assert not s["qualifying"]
    assert any(f"TO-ADD: no current authenticated PASS evidence for covered criteria ['{extra}']" in p
               for p in s["problems"]), s["problems"]


def test_another_obligation_s_evidence_for_a_shared_criterion_does_not_replace_its_own(q, monkeypatch):  # noqa: F811
    """DEC28B-01: TO-ADD and TO-LIST both cover a second criterion and only TO-LIST has a PASS for it."""
    extra, real_scope = q.crit[:-1] + "9", PQ.system_scope

    def scope(comp_, criteria, **kw):
        sc = real_scope(comp_, criteria, **kw)
        sc["obligation_criteria"] = {o: [*cs, extra] for o, cs in sc["obligation_criteria"].items()}
        return sc

    q.merge("a" * 40)
    monkeypatch.setattr(PQ, "system_scope", scope)
    one = {("TO-ADD", q.crit): "PASS", ("TO-LIST", q.crit): "PASS", ("TO-LIST", extra): "PASS"}
    for outcomes, lacks in ((one, True), ({**one, ("TO-ADD", extra): "PASS"}, False)):
        assert q.system(outcomes)["outcome"] == "PASS"
        s = q.scope()
        assert s["qualifying"] is not lacks
        assert s["problems"] == ([f"TO-ADD: no current authenticated PASS evidence for covered criteria ['{extra}']"] if lacks else [])


def test_evidence_filed_under_another_obligation_does_not_count(q):  # noqa: F811
    from asmh.core.api import thaw
    from asmh.verify.jobs import CONTROLLER
    from asmh.verify.system import SYSTEM_RECORD
    q.merge("a" * 40)
    rec = q.system()
    data = {k: v for k, v in thaw(rec).items() if k != "id"}
    data["evidence"] = {"TO-ADD": rec["evidence"]["TO-ADD"], "TO-LIST": rec["evidence"]["TO-ADD"]}
    q.p.clock.advance(minutes=1)
    data["verified_at"] = q.p.clock.iso()
    q.p.eng.put_record(SYSTEM_RECORD, "art_01J0000000000000000000SYS9", data, project_id=q.p.prj,
                       actor=dict(CONTROLLER), idempotency_key="system:swap")
    s = q.scope()
    assert not s["qualifying"] and s["evidence"]["TO-LIST"] == []
    assert any("is filed under obligation TO-ADD" in p for p in s["problems"])
