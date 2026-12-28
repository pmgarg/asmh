"""DEC28-06 (FR-GT-03, CR-0003, CR-0004): `gates.non_waivable_items` holds where a waiver is requested, granted and used; and no key of the
harness configuration can be handed to a control plane that does not enforce it."""
from __future__ import annotations

import re

import pytest

import tests.dev.test_integration_flow as IF
from asmh.core.api import InMemoryStateStore, PolicyDenied, ReadView, SqliteStateStore, ValidationError, closed_by, closed_items, config_model, new_id
from asmh.core.plane_config import ENFORCED
from asmh.evals.runner import EvalConfiguration
from asmh.gates.api import apply_profiles
from asmh.policy.api import ApprovalService
from tests.dev.config_fixture import BASE, NON_WAIVABLE
from tests.dev.test_approvals import PRJ, H, World, ask_waiver, guard_fails
from tests.dev.test_gate_service import REL, g, signing, waive  # noqa: F401

KEY = "gates.non_waivable_items"
CLOSED = {KEY: [*NON_WAIVABLE, "ARC-3"]}


def committed(store, project=PRJ):
    with store.read() as u:
        return closed_items(ReadView(u), project)


# ------------------------------------------------------------------------------------------------ the request and the decision
def test_a_waiver_of_an_item_the_configuration_closes_is_denied_by_the_rule():
    w = World(InMemoryStateStore(), waivers_enabled=True)
    w.svc.close_gate_items(PRJ, ["ARC-3"])
    rec = w.svc.record(ask_waiver(w), "waiver")
    assert rec["state"] == "DENIED" and rec["denial_rule"] == "non_waivable"
    other = w.svc.record(ask_waiver(w, gate="REGRESSION", items=["RGR-1"]), "waiver")          # another item stays open to a person
    assert other["state"] == "REQUESTED"


def test_a_request_that_was_open_before_is_denied_and_can_no_longer_be_granted():
    w = World(InMemoryStateStore(), waivers_enabled=True)
    rid = ask_waiver(w)
    assert w.svc.record(rid, "waiver")["state"] == "REQUESTED"
    w.svc.close_gate_items(PRJ, ["ARC-3"])
    assert w.svc.record(rid, "waiver")["state"] == "DENIED"


def test_the_grant_asks_too_when_the_items_were_closed_and_the_process_stopped_before_the_denial(monkeypatch):
    w = World(InMemoryStateStore(), waivers_enabled=True)
    rid = ask_waiver(w)

    def stop(*_a):
        raise KeyboardInterrupt
    with monkeypatch.context() as m:
        m.setattr(ApprovalService, "_deny_by_rule", stop)
        with pytest.raises(KeyboardInterrupt):
            w.svc.close_gate_items(PRJ, ["ARC-3"])
    with guard_fails("non-waivable items"):
        w.svc.grant(rid, H("wally"), w.svc.record(rid, "waiver")["binds_digest"], machine="waiver")
    w.svc.close_gate_items(PRJ, [])                                 # the next start finishes the open half
    assert w.svc.record(rid, "waiver")["state"] == "DENIED"


def test_items_are_only_added_and_belong_to_one_project():
    w = World(InMemoryStateStore())
    w.svc.close_gate_items(PRJ, ["ARC-3"])
    assert w.svc.close_gate_items(PRJ, ["RGR-1"]) == {"ARC-3", "RGR-1"} == w.svc.close_gate_items(PRJ, [])
    assert committed(w.store) == {"ARC-3", "RGR-1"} and committed(w.store, new_id("prj")) == set()


# ------------------------------------------------------------------------------------------------ the gate
def test_a_granted_waiver_stops_counting_when_its_item_is_closed(g):  # noqa: F811
    g.add("ARC-1")
    g.add("ARC-2")
    g.add("ARC-3", "FAIL")
    waive(g)
    assert g.svc.record(REL, "ARCHITECTURE")[0].state == "WAIVED"
    g.w.svc.close_gate_items(PRJ, ["ARC-3"])
    ev, _ = g.svc.record(REL, "ARCHITECTURE")
    assert ev.state == "FAIL" and any("non-waivable" in r for r in ev.reasons)
    assert g.svc.status(REL)["gates"]["ARCHITECTURE"]["state"] == "FAIL"


def test_the_effective_profile_carries_what_its_configuration_closes():
    items = {i.id: i for i in apply_profiles({**BASE, **CLOSED}).catalogue.items}
    assert not items["ARC-3"].waivable and items["RGR-1"].waivable
    assert {i.id: i for i in apply_profiles(BASE).catalogue.items}["ARC-3"].waivable


# ------------------------------------------------------------------------------------------------ the composed plane
def _plane(store, **kw):
    return IF.Platform(store, **kw)


def _ask(p, items=("ARC-3",)):
    rel = new_id("rel")
    rid = p.approvals.request(project_id=p.prj, kind="WAIVER", scope={"action": "waive", "target": f"release/{rel}"},
                              binds={"evidence_ids": [new_id("evd")]}, subject=("release", rel), requested_by=IF.SVC, expires_in_s=3600,
                              waiver={"gate": "ARCHITECTURE", "items": list(items), "authority": "waiver_authority", "reason": "r",
                                      "risk_accepted": "r", "compensating_controls": ["c"]})
    return p.approvals.record(rid, "waiver")["state"]


def test_the_plane_enforces_the_settings_it_is_started_with(tmp_path):
    store = SqliteStateStore(tmp_path / "s.db")
    p = _plane(store, configuration=CLOSED)
    IF.to_requirements(p)
    assert _ask(p) == "DENIED"
    svc = p.cp.gates(p.prj, inputs=lambda _s: None, evidence_store=_Evidence())
    assert not {i.id: i for i in svc._catalogue().items}["ARC-3"].waivable
    assert committed(store, p.prj) == set(CLOSED[KEY])                # a later process that has no settings still knows them
    store.close()


def test_the_start_commits_the_settings_for_the_projects_that_exist(tmp_path):
    store = SqliteStateStore(tmp_path / "s.db")
    p = _plane(store)
    IF.to_requirements(p)
    assert _ask(p) == "REQUESTED"
    p.cp.approvals.closed_by_plane = p.cp._closed_gate_items = closed_by(CLOSED)
    p.cp.start()
    assert committed(store, p.prj) == set(CLOSED[KEY])
    with store.read() as u:
        assert [x.state for x in u.projections.list("waiver")] == ["DENIED"]
    store.close()


class _Evidence:
    def on_revocation(self, _fn):
        pass


# ------------------------------------------------------------------------------------------------ every key is enforced or refused
@pytest.mark.parametrize("key", sorted(config_model().keys))
def test_every_key_of_the_configuration_is_enforced_or_refused_by_name(key):
    """A new key, or one that somebody wants to set, needs its enforcement first: then it goes into ENFORCED with a test of its own."""
    if key in ENFORCED:
        assert key == KEY and closed_by(CLOSED) == set(CLOSED[KEY])   # what it does is shown above
        return
    with pytest.raises(ValidationError, match=f"does not enforce .*{re.escape(key)}"):
        closed_by({key: BASE.get(key, 1)})


@pytest.mark.parametrize("bad", [["ARC-3"], [*NON_WAIVABLE, "NOPE-1"], "ARC-3"])
def test_a_list_that_opens_an_item_or_names_an_unknown_one_is_refused(bad):
    with pytest.raises(ValidationError):
        closed_by({KEY: bad})


def test_a_plane_does_not_start_with_a_setting_it_ignores():
    with pytest.raises((ValidationError, PolicyDenied), match="does not enforce"):
        _plane(InMemoryStateStore(), configuration={**CLOSED, "approvals.required_kinds": [*BASE["approvals.required_kinds"], "MERGE"]})


def test_an_evaluated_configuration_cannot_claim_an_item_that_no_gate_of_its_runs_closes():
    EvalConfiguration("a", "PLAIN_AGENT", "m", 5.0, BASE)
    with pytest.raises(ValidationError, match="ARC-3"):
        EvalConfiguration("a", "PLAIN_AGENT", "m", 5.0, {**BASE, **CLOSED})


def test_no_settings_change_nothing():
    assert closed_by(None) == closed_by({}) == frozenset()
    w = World(InMemoryStateStore())
    assert w.svc.record(ask_waiver(w), "waiver")["state"] == "REQUESTED"
    with w.store.read() as u:
        assert u.projections.list("record:gate_restrictions") == []
