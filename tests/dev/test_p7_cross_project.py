"""Phase 7, S7.2.2 (NFR-MT-03; AT-NFR-MT-03: "the cross-project report reconciles with per-project ledgers"): bookings made by the real
ledger, and records that say something else than what was booked."""
from __future__ import annotations

from datetime import timedelta

import pytest

from asmh.core.api import PolicyDenied, new_id, reserve_separate, settle_separate, thaw
from asmh.core.budget import project_account_id
from asmh.evals.api import cross_project_report
from asmh.policy.api import Directory
from tests.dev.test_p7_organisation import CALL, OLA, ORG, OTHER, POLICY, PRJ, PRJ2, SVC, Plane, p  # noqa: F401 (fixture)

READERS = Directory({"ada": {"kind": "human", "roles": ["org_admin", "platform_admin"]},
                     "aud": {"kind": "human", "roles": ["auditor", "platform_admin"]},
                     "ola": {"kind": "human", "roles": ["owner"]}, "bot": {"kind": "service", "roles": ["auditor"]}})


def report(p, by="ada", **kw):  # noqa: F811
    return cross_project_report(p.store, directory=READERS, by=by, **kw)


def rows(r):
    return {x["project"]: x for g in r["organisations"] for x in g["projects"]}


def record(p, kind, rid, data, project, **kw):  # noqa: F811
    return p.eng.put_record(kind, rid, data, project_id=project, actor=SVC, idempotency_key=new_id("art"), **kw)


@pytest.fixture
def busy(p):  # noqa: F811
    """Two projects of one organisation and one of none, with open, settled and released bookings over two months."""
    p.join(PRJ, PRJ2)
    p.quota({"cost_usd": 3})
    p.quota({"cost_usd": 2}, owner=PRJ)
    a, b, c = p.running(PRJ), p.running(PRJ2), p.running(OTHER)
    led = p.ctl.ledger
    r1 = led.reserve(a, CALL, purpose="model", idempotency_key="1")
    led.settle(r1, {"cost_usd": 0.11, "tokens": 300, "wall_seconds": 7})
    led.release(led.reserve(a, CALL, purpose="model", idempotency_key="2"))
    led.reserve(b, CALL, purpose="model", idempotency_key="1")
    led.reserve(c, CALL, purpose="model", idempotency_key="1")
    p.now += timedelta(days=5)
    led.reserve(a, CALL, purpose="model", idempotency_key="3")
    return p


def test_at_nfr_mt_03_the_report_reconciles_with_the_ledger_of_every_project_and_quota(busy):
    """AT-NFR-MT-03: figures added up from the single bookings agree with every project's account and every quota, in both months."""
    r = report(busy)
    assert r["state"] == "RECONCILED" and r["problems"] == []
    by = rows(r)
    assert by[PRJ]["cost"]["account"]["cost_usd"] == pytest.approx(0.41) and by[PRJ2]["cost"]["account"]["cost_usd"] == 0.3
    org = next(g for g in r["organisations"] if g["organisation"] == ORG)
    assert {(q["scope"], q["in_period"]): round(q["account"]["cost_usd"], 2) for q in org["quotas"]} == {
        ("organisation", "2027-01"): 0.41, ("organisation", "2027-02"): 0.3, ("project", "2027-01"): 0.11, ("project", "2027-02"): 0.3}
    assert org["cost"]["cost_usd"] == pytest.approx(0.71) and org["policy_version"] == 1
    assert by[PRJ]["owner"] == OLA["id"] and by[PRJ]["live_runs"] == 1
    assert {x["project"] for x in report(busy, organisation=ORG)["organisations"][0]["projects"]} == {PRJ, PRJ2}


def test_an_account_that_says_something_else_is_named_with_the_difference(busy):
    account = busy.get("record:budget_account", project_account_id(PRJ2))
    d = {k: v for k, v in thaw(account.data).items() if k != "project_id"}
    record(busy, "budget_account", account.entity_id, {**d, "reserved": {**d["reserved"], "cost_usd": 0.1}}, PRJ2, expected_version=account.version)
    r = report(busy)
    assert r["state"] == "NOT_RECONCILED" and r["problems"] == [f"{PRJ2}: cost NOT_RECONCILED"]
    assert rows(r)[PRJ2]["cost"]["difference"] == {"cost_usd": -0.2} and rows(r)[PRJ]["cost"]["state"] == "RECONCILED"


def test_an_experiments_grant_is_found_and_one_that_no_experiment_has_is_not_believed(busy):
    grant = {"cost_usd": 0.5}
    record(busy, "experiment_budget", new_id("art"), {"grant": grant, "state": "RESERVED"}, PRJ, then=lambda ctx: reserve_separate(ctx, PRJ, grant))
    assert report(busy)["state"] == "RECONCILED"                                         # open on the project, booked on the quota
    record(busy, "note", new_id("art"), {}, PRJ, then=lambda ctx: settle_separate(ctx, PRJ, grant))
    assert report(busy)["state"] == "RECONCILED"
    record(busy, "note", new_id("art"), {}, PRJ, then=lambda ctx: reserve_separate(ctx, PRJ, {"cost_usd": 0.25}))
    r = report(busy)
    assert f"{PRJ}: cost NOT_RECONCILED" in r["problems"] and any("quota" in x for x in r["problems"])


def test_gates_incidents_and_capabilities_stand_in_the_row_and_one_bad_record_spoils_only_its_own(busy):
    record(busy, "gate_status", new_id("art"), {"gates": {"G-1": {"state": "PASS"}, "G-2": {"state": "STALE", "evaluated_at": "2027-01-01T00:00:00Z"}}}, PRJ)
    for state, sev in (("OPEN", "SEV2"), ("RESOLVED", "SEV1")):
        record(busy, "incident", new_id("inc"), {"state": state, "severity": sev, "kind": "HEALTH_FAILURE", "title": "down", "fingerprint": "sha256:" + "0" * 64, "data_class": "EVIDENCE_AUDIT",
                                                 "created_at": "2027-01-02T00:00:00.000Z", "created_by": {"id": "ops", "kind": "service"}}, PRJ)
    record(busy, "capability_register", PRJ, {"capabilities": [{"status": "VERIFIED"}, {"status": "REGRESSED"}], "convergence": {"state": "STALLED"}}, PRJ)
    record(busy, "gate_status", new_id("art"), {"gates": "gone"}, PRJ2)
    r = report(busy, by="aud")
    a, b = rows(r)[PRJ], rows(r)[PRJ2]
    assert a["gates"]["states"] == {"PASS": 1, "STALE": 1} and [g["gate"] for g in a["gates"]["open"]] == ["G-2"]
    assert a["incidents"]["total"] == 2 and [i["severity"] for i in a["incidents"]["open"]] == ["SEV2"]
    assert a["capabilities"] == {"states": {"REGRESSED": 1, "VERIFIED": 1}, "convergence": "STALLED"}
    assert b["gates"]["state"] == "UNREADABLE" and b["cost"]["state"] == "RECONCILED" and r["problems"] == [f"{PRJ2}: gates UNREADABLE"]


@pytest.mark.parametrize("who", ["ola", "bot", "nobody", None])
def test_who_looks_beyond_one_project_is_a_person_with_the_role(busy, who):
    with pytest.raises(PolicyDenied, match="auditor or org_admin"):
        report(busy, by=who)
