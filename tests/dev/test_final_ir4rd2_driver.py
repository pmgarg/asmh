"""Final full review, the decision point and the trial driver: FR-12-1 (a policy server that ended), FR-18-1 (a failed protocol probe's
spend), FR-18-2 (a generation whose end was not kept) and FR-18-3 (every open human need, for the gate and the published counts)."""
from __future__ import annotations

import json
import os
import shutil
import signal
import threading

import pytest

from asmh.core.api import InMemoryStateStore
from asmh.policy import bundle as B
from asmh.policy.api import PolicyBundleRegistry, PolicyEngine
from tests.dev import kvm_real_model_trial as K
from tests.dev.acceptance_run import open_needs, public_summary
from tests.dev.kvm_real_protected_e05 import e05_gate
from tests.dev.policy_fixtures import action_input
from tests.dev.test_cp23_usage_completeness import Provider
from tests.dev.test_cp33_accounting import _rec
from tests.dev.test_p2_protocol_probe import answer, probe  # noqa: F401
from tests.dev.trial_accounting import accounting, earlier_generations, provider_total

pytestmark = pytest.mark.usefixtures("replay_gate_stand_in")
CALL = action_input("tool.call", "read_file", {"path": "src/a.py"})


# ---------------------------------------------------------------------------------------------- FR-12-1
@pytest.fixture
def pol(policy_trust, signed_base, tmp_path):
    root = tmp_path / "base"
    shutil.copytree(signed_base, root)
    reg = PolicyBundleRegistry(policy_trust)
    reg.load(root)
    yield reg, PolicyEngine(reg, InMemoryStateStore()), root
    reg.close()


def end(reg):
    p = reg._active[1]._proc
    os.kill(p.pid, signal.SIGKILL)
    p.wait(10)


def test_a_policy_server_that_ended_is_started_again_and_decides_as_before(pol):
    reg, eng, _root = pol
    before = eng.decide(CALL)
    assert before["decision"] == "ALLOW", before
    loaded = reg.active()[0]
    end(reg)
    assert eng.decide(CALL)["reasons"][0] == "fail_closed"              # AT-FR-POL-03: the decision that finds no server is a DENY
    after = eng.decide(CALL)
    assert (after["decision"], after["bundle"]) == ("ALLOW", before["bundle"]), after
    assert reg.active()[0] is loaded and reg.active()[1].alive()
    assert [h["result"] for h in reg.history] == ["ACTIVATED", "SERVER_RESTARTED"]


def test_loading_the_same_bundle_again_brings_its_server_back_at_once(pol):
    reg, _eng, root = pol
    end(reg)
    reg._next_start = B.time.monotonic() + 3600                         # an earlier start failed
    assert not reg.revive()
    reg.load(root)
    assert reg._active[1].alive()


@pytest.mark.parametrize("fault", ["no server", "changed copy"])
def test_while_no_server_starts_every_decision_is_a_denial_and_it_is_not_tried_at_every_call(pol, monkeypatch, fault):
    reg, eng, _root = pol
    tried = []
    if fault == "no server":
        monkeypatch.setattr(B, "OpaServer", lambda *a, **k: tried.append(a) or (_ for _ in ()).throw(OSError("no memory")))
    else:                                                               # never started over anything but the verified bundle
        f = next((reg.active()[0].serve_dir.parent / "b" / "policy").rglob("*.rego"))
        f.write_text(f.read_text() + "\n# changed\n")
        monkeypatch.setattr(B, "OpaServer", lambda *a, **k: pytest.fail("started over a changed bundle"))
    end(reg)
    for _ in range(4):
        d = eng.decide(CALL)
        assert d["decision"] == "DENY" and d["reasons"][0] == "fail_closed", d
    assert len(tried) <= 1 and [h["result"] for h in reg.history] == ["ACTIVATED", "SERVER_NOT_RESTARTED"]


def test_a_decision_never_waits_without_end_for_a_load_that_holds_the_registry(pol, monkeypatch):
    """The load records its activation in a transaction; a decision asked inside another transaction would wait for it for ever."""
    reg, eng, _root = pol
    monkeypatch.setattr(B, "RESTART_WAIT_S", 0.2)
    end(reg)
    got = []
    with reg._lock:
        t = threading.Thread(target=lambda: got.append(eng.decide(CALL)), daemon=True)
        t.start()
        t.join(10)
    assert got and got[0]["decision"] == "DENY"


# ---------------------------------------------------------------------------------------------- FR-18-1
def test_a_probe_that_failed_with_money_booked_is_counted_as_the_probes_spend(tmp_path, monkeypatch):
    report: dict = {}
    real = K.protocol_probe
    monkeypatch.setattr(K, "protocol_probe", lambda rm, calls, *, transports=None: real(rm, calls, transports=transports, kept=report))
    out, calls, _rm = probe(tmp_path, monkeypatch, Provider(answer(inference_geo="global", a_new_figure=7)))
    assert isinstance(out, RuntimeError)
    report.update(outcome="CRASHED", calls=[{"usd": r.charged_usd} for g in calls for r in g.records])
    kept = provider_total(report, None)
    assert kept["probe_usd"] == pytest.approx(kept["usd"]) and kept["usd"] > 0
    meta = {"history": [{"generation": 0, "ended": "STOPPED"}], "carried": {"provider": kept}}
    a = accounting({"r1": [_rec("r1/1", 0.01)]}, {"r1": "PROVIDER"}, budget_account_usd=0.01, gateway_calls=[{"usd": 0.001}, {"usd": 0.01}],
                   probe_usd=0.001, earlier=earlier_generations(meta))
    assert a["ok"], a["problems"]                                       # the resumed trial can end green


def test_the_driver_gives_the_probe_its_report():
    import inspect
    assert 'protocol_probe(agent_side["real_model"], gateways, kept=report)' in inspect.getsource(K)


# ---------------------------------------------------------------------------------------------- FR-18-2
def test_a_generation_whose_end_was_not_kept_is_no_orderly_end(tmp_path, monkeypatch):
    def full(*a, **k):
        raise OSError(28, "No space left on device")
    monkeypatch.setattr(K.TR, "finalize", full)
    rep = {"outcome": "AWAITING_HUMAN", "calls": [], "requirement_review": {"owner_steps": ["sign the map"]}}
    K._end_generation(rep, state=tmp_path, reservation="r:x", store=None, p=None, agents=None, carry_of=lambda *a: None, port=None)
    assert rep["resumable"] is False and "No space left" in rep["resume_blocked"]     # the field drive_trial refuses by
    with pytest.raises(AssertionError, match="not ended in order"):
        e05_gate(rep)


# ---------------------------------------------------------------------------------------------- FR-18-3
WAITS = [("requirement_steps_open", {"requirement_review": {"owner_steps": ["x"]}}), ("source_reviews_open", {"source_review": {"waiting": ["x"]}}),
         ("acceptance_open", {"acceptance": {"waiting": ["x"]}}), ("approval_reviews_open", {"approval_review": {"waiting": [{"subject": "a"}]}}),
         ("research_open", {"research_waiting": ["a"]}), ("pending_human", {"pending_human": [{"kind": "ESCALATION", "question": "Secret words?"}]})]


@pytest.mark.parametrize("place,more", WAITS)
def test_every_open_human_need_is_an_honest_wait_and_is_counted_in_public(place, more):
    rep = {"outcome": "AWAITING_HUMAN", "resumable": True, **more}
    assert e05_gate(rep).startswith("INTERMEDIATE") and f"{place} 1" in e05_gate(rep)
    s = public_summary(rep)
    assert {k: v for k, v in s["counts"].items() if v} == {place: 1} and "Secret" not in json.dumps(s)


def test_a_wait_that_names_nobody_is_still_red():
    from asmh.evals.conductor import UNREADABLE_NEED
    for more in ({}, {"pending_human": [{"kind": UNREADABLE_NEED, "action": "could not be read"}]}):
        assert not any(open_needs(more).values())
        with pytest.raises(AssertionError, match="names what the owner must sign"):
            e05_gate({"outcome": "AWAITING_HUMAN", **more})
