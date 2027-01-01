"""Phase 7, S7.2.2 (NFR-MT-03; AT-NFR-MT-03 in part): quotas, organisation policy, ownership and approved exceptions.

One administration project `ORG` is the organisation. Every change goes through a real approval of the transition engine."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from asmh.core.api import (BudgetExhausted, Conflict, PolicyDenied, PreconditionFailed, ReadView, ValidationError, budget_account, budget_headroom, new_id, quotas,
                           reserve_separate, separate_refused, settle_separate, thaw)
from asmh.core.store import InMemoryStateStore, SqliteStateStore
from asmh.core.transitions import Command, rebuild
from asmh.policy.api import (ORGANISATION_CHANGE, ORGANISATION_TRANSFER, ApprovalGuards, ApprovalService, Directory, Organisations, change_binds, organisation_rules,
                             transfer_binds)
from asmh.sched.budget import BudgetControl
from tests.dev.test_task_run_machines import PRJ, World

ORG, OTHER, PRJ2 = new_id("prj"), new_id("prj"), new_id("prj")
ADA, SAM, OLA, GIL, TIA = ({"id": f"{n}@example.test", "kind": "human"} for n in ("ada", "sam", "ola", "gil", "tia"))    # GIL decides for ORG, TIA for OTHER
PEOPLE = Directory({ADA["id"]: {"kind": "human", "roles": ["org_admin", "security_approver", "platform_admin"]}, SAM["id"]: {"kind": "human", "roles": ["security_approver", "platform_admin"]},
                    OLA["id"]: {"kind": "human", "roles": ["owner"]}, "asmh-bot": {"kind": "service"},
                    **{w["id"]: {"kind": "human", "roles": ["security_approver"]} for w in (GIL, TIA)}})
SVC = {"id": "asmh-control-plane", "kind": "service"}
HOST = "models.scripted.invalid"
BUNDLE = {"version": "1.1.0", "digest": "sha256:" + "b" * 64}
RULE = {"data_class": "SOURCE_CODE", "allowed_providers": ["anthropic", HOST], "private_only": False, "residency": "ANY"}
POLICY = {"approved_registries": ["python:pypi.org"], "model_rules": [RULE], "security_rules_bundle": BUNDLE}
BUDGET = {"tokens": 1000, "cost_usd": 1.0, "wall_seconds": 600}
CALL = {"tokens": 400, "cost_usd": 0.3, "wall_seconds": 60}


class Plane(World):
    """The engine, the real approvals and the real budget ledger over one store, at `phase`."""

    def __init__(self, store, phase=7):
        super().__init__(store)
        self.now = datetime(2027, 1, 30, 12, tzinfo=timezone.utc)
        store.now = lambda: self.now
        self.eng.platform_person = PEOPLE.is_platform_person
        self.eng.enabled_phase = phase
        self.guards = ApprovalGuards(PEOPLE, {ORGANISATION_CHANGE: change_binds, ORGANISATION_TRANSFER: transfer_binds}, clock=lambda: self.now, enabled_phase=phase)
        self.eng.guards.update(self.guards.guards())
        self.ctl = BudgetControl(self.eng)
        self.eng.guards.update(self.ctl.guards())
        self.approvals = ApprovalService(self.eng, clock=lambda: self.now)
        self.orgs = Organisations(self.eng, self.approvals, self.guards, PEOPLE)
        for p in (ORG, OTHER, PRJ, PRJ2):
            self.put("project", p, "IMPLEMENTATION", {"budget": {"tokens": 5000, "cost_usd": 5.0, "wall_seconds": 3600}}, project=p)

    def ask(self, what, body, org=ORG, by=ADA):
        return self.orgs.propose(org, what, body, by=by, reason="the board decided it")

    def do(self, what, body, org=ORG):
        c = self.ask(what, body, org)
        self.agree(c) if "acceptance" in c else self.say(c["approval"])
        return self.orgs.apply(c["change"])

    def agree(self, c, org=ORG, to=OTHER):
        """Both organisations approve the transfer, each by one of its own people."""
        for o, who, rid in ((org, GIL, c["approval"]), (to, TIA, c["acceptance"])):
            self.people(who, org=o)
            self.say(rid, who)

    def say(self, rid, who=SAM):
        return self.approvals.grant(rid, who, self.get("approval", rid).data["binds_digest"])

    def people(self, *who, org=ORG, member=True):
        for w in who:
            self.do("PERSON", {"person": w["id"], "member": member}, org=org)

    def policy(self, org=ORG):
        if self.get("record:organisation_policy", org) is None:
            self.do("POLICY", POLICY, org=org)

    def join(self, *projects):
        self.policy()
        self.people(OLA)
        for p in projects:
            self.do("MEMBER", {"project": p, "owner": OLA["id"]})

    def quota(self, limits, owner=ORG, cap=None, period="MONTH"):
        return self.do("QUOTA", {"scope": "organisation" if owner == ORG else "project", "owner_id": owner, "limits": limits, "period": period,
                                 "max_live_runs": cap})

    def running(self, project=PRJ):
        t = self.task("RUNNING", "RUNNING", project=project, lease_token=1, lease_id="x#1", lease_expires=2e9, budget=BUDGET)
        return self.get("task", t).data["current_run_id"]

    def end(self, project):
        """Every live run of the project is over."""
        with self.store.read() as u:
            live = [t for t in u.projections.list("task") if t.state in ("LEASED", "RUNNING") and t.data["project_id"] == project]
        for t in live:
            with self.store.transaction() as u:
                self.eng._write_entity(u, Command("task", t.entity_id, "", 0, SVC, "", project), "task", t.entity_id, "READY",
                                       {k: v for k, v in thaw(t.data).items() if not k.startswith("lease")}, t.version, causation_id=None, note="fixture")

    def account(self, project):
        with self.store.read() as u:
            v = ReadView(u)
            return [thaw(v.projection("record:quota_account", q["account"]).data) for q in quotas.quotas_of(v, project)]

    def room(self, task, need=CALL):
        with self.store.read() as u:
            return budget_headroom(ReadView(u), u.projections.get("task", task), need)


@pytest.fixture(params=["memory", "sqlite"])
def p(request, tmp_path, phase7_data):
    s = InMemoryStateStore() if request.param == "memory" else SqliteStateStore(tmp_path / "s.db")
    yield Plane(s)
    s.close()


# ------------------------------------------------------------------------------------------------ quotas
def test_at_nfr_mt_03_over_quota_there_is_no_new_run_and_no_new_call(p):
    """AT-NFR-MT-03: two projects share the organisation's quota; what one spends the other has no more."""
    p.join(PRJ, PRJ2)
    p.quota({"cost_usd": 0.5})
    a, b = p.running(PRJ), p.running(PRJ2)
    p.ctl.ledger.reserve(a, CALL, purpose="model", idempotency_key="1")
    with pytest.raises(BudgetExhausted, match=r"organisation quota \(2027-01\): cost_usd 0.6 > 0.5"):
        p.ctl.ledger.reserve(b, CALL, purpose="model", idempotency_key="1")
    with p.store.read() as u:
        assert budget_account(ReadView(u), "project", PRJ2) is None                      # the refusal wrote nothing
    waiting = p.task("READY", project=PRJ2, budget=BUDGET)
    assert any("organisation quota" in w for w in p.room(waiting))
    assert p.room(waiting, {"cost_usd": 0.1}) == []                                      # what still fits is not refused


def test_a_reservation_is_settled_where_and_when_it_was_made_even_after_the_month_and_a_transfer(p):
    p.join(PRJ)
    p.quota({"cost_usd": 1})
    run = p.running()
    r = p.ctl.ledger.reserve(run, CALL, purpose="model", idempotency_key="1")
    assert p.ctl.ledger.reserve(run, CALL, purpose="model", idempotency_key="1") == r
    january = p.account(PRJ)[0]
    p.now += timedelta(days=5)                                                           # February: a new account, January's still open
    assert p.ctl.ledger.reserve(run, CALL, purpose="model", idempotency_key="1") == r    # the same call, asked again in February
    p.do("POLICY", POLICY, org=OTHER)
    p.people(OLA, org=OTHER)
    p.end(PRJ)
    p.do("MEMBER", {"project": PRJ, "owner": OLA["id"], "to": OTHER})
    p.ctl.ledger.settle(r, {"cost_usd": 0.2, "tokens": 100, "wall_seconds": 5})
    with p.store.read() as u:
        accounts = [thaw(x.data) for x in u.projections.list("record:quota_account")]
    assert january["reserved"]["cost_usd"] == 0.3 and len(accounts) == 1
    assert accounts[0]["in_period"] == "2027-01" and accounts[0]["spent"]["cost_usd"] == 0.2 and accounts[0]["reserved"]["cost_usd"] == 0
    with p.store.read() as u:
        live = u.projections.digest()
        assert quotas.organisation_of(ReadView(u), PRJ) == OTHER and quotas.quotas_of(ReadView(u), PRJ) == []
    assert rebuild(p.store) == live


def test_a_new_month_gives_new_room_and_a_quota_without_a_period_does_not(p):
    p.join(PRJ)
    p.quota({"cost_usd": 0.3})
    p.quota({"cost_usd": 0.5}, owner=PRJ, period="ALWAYS")
    run = p.running()
    p.ctl.ledger.reserve(run, CALL, purpose="model", idempotency_key="1")
    with pytest.raises(BudgetExhausted, match="organisation quota"):
        p.ctl.ledger.reserve(run, {"cost_usd": 0.1}, purpose="model", idempotency_key="2")
    p.now += timedelta(days=5)
    p.ctl.ledger.reserve(run, {"cost_usd": 0.1}, purpose="model", idempotency_key="3")
    with pytest.raises(BudgetExhausted, match=r"project quota \(ALWAYS\): cost_usd 0.7 > 0.5"):
        p.ctl.ledger.reserve(run, CALL, purpose="model", idempotency_key="4")


def test_the_number_of_live_runs_is_limited_over_all_projects_and_a_running_one_goes_on(p):
    p.join(PRJ, PRJ2)
    p.quota({}, cap=1)
    run = p.running(PRJ)
    assert any("1 runs live, 1 allowed" in w for w in p.room(p.task("READY", project=PRJ2, budget=BUDGET)))
    p.ctl.ledger.reserve(run, CALL, purpose="model", idempotency_key="1")                # the live run is not a new one


def test_an_experiments_separate_grant_counts_on_the_quota(p):
    p.join(PRJ)
    p.quota({"cost_usd": 0.5})
    grant = {"cost_usd": 0.4}
    for act in (reserve_separate, settle_separate):
        p.eng.put_record("note_" + act.__name__, new_id("art"), {}, project_id=PRJ, actor=SVC, idempotency_key="x",
                         then=lambda ctx, act=act: act(ctx, PRJ, grant))
    assert p.account(PRJ)[0]["spent"]["cost_usd"] == 0.4
    with p.store.read() as u:
        assert any("quota" in w for w in separate_refused(ReadView(u), PRJ, grant))
    with pytest.raises(BudgetExhausted, match="quota"):
        p.eng.put_record("note_more", new_id("art"), {}, project_id=PRJ, actor=SVC, idempotency_key="x",
                         then=lambda ctx: reserve_separate(ctx, PRJ, grant))


def test_a_project_of_no_organisation_has_no_quota_account(p):
    p.ctl.ledger.reserve(p.running(), CALL, purpose="model", idempotency_key="1")
    with p.store.read() as u:
        assert u.projections.list("record:quota_account") == []


# ------------------------------------------------------------------------------------------------ changes and their approval
def test_a_change_needs_the_approval_of_someone_who_did_not_propose_it(p):
    c = p.ask("POLICY", POLICY)
    with pytest.raises(PolicyDenied, match="no approval in force"):
        p.orgs.apply(c["change"])
    with pytest.raises(Exception, match="separation|author|requester|guard"):
        p.say(c["approval"], ADA)                                                       # ada holds the role and proposed it
    with pytest.raises(Exception):
        p.say(c["approval"], OLA)                                                       # an owner is no security approver
    with pytest.raises(PolicyDenied):
        p.orgs.apply(c["change"])
    p.say(c["approval"])
    done = p.orgs.apply(c["change"])
    assert done["approver"]["id"] == SAM["id"] and p.orgs.apply(c["change"]) == done      # asked again: the same answer, nothing twice
    assert p.get("record:organisation_policy", ORG).version == 1


def test_an_approved_change_is_void_once_what_it_replaces_has_changed(p):
    first, second = p.ask("POLICY", POLICY), p.ask("POLICY", {**POLICY, "approved_tools": ["read_file"]})
    p.say(first["approval"])
    p.say(second["approval"])
    p.orgs.apply(first["change"])
    with pytest.raises(Conflict, match="propose it again"):
        p.orgs.apply(second["change"])
    assert "approved_tools" not in p.get("record:organisation_policy", ORG).data


def test_an_approval_that_ran_out_applies_nothing(p):
    c = p.ask("POLICY", POLICY)
    p.say(c["approval"])
    p.now += timedelta(days=8)
    with pytest.raises(PolicyDenied):
        p.orgs.apply(c["change"])


@pytest.mark.parametrize("what, body, why", [
    ("POLICY", {k: v for k, v in POLICY.items() if k != "model_rules"}, "model_rules"),
    ("POLICY", {**POLICY, "prefer_green": True}, "nothing would read it"),
    ("POLICY", {**POLICY, "approved_registries": ["pypi.org"]}, "<ecosystem>:<registry>"),
    ("POLICY", {**POLICY, "model_rules": [RULE, RULE]}, "one model rule"),
    ("POLICY", {**POLICY, "model_rules": [{**RULE, "data_class": "GOSSIP"}]}, "model_rules"),
    ("QUOTA", {"scope": "organisation", "owner_id": ORG, "limits": {"cost_usd": -1}, "period": "MONTH"}, "non-negative"),
    ("QUOTA", {"scope": "organisation", "owner_id": ORG, "limits": {"coffee": 1}, "period": "MONTH"}, "coffee"),
    ("QUOTA", {"scope": "project", "owner_id": PRJ2, "limits": {}, "period": "MONTH"}, "not of organisation"),
    ("MEMBER", {"project": PRJ, "owner": "asmh-bot"}, "no person"),
    ("OVERRIDE", {"project": PRJ2, "rule": "approved_tools", "value": [], "expires_at": "2027-02-01T00:00:00Z"}, "not of organisation"),
    ("PARTY", {}, "a change is one of")])
def test_a_change_that_nothing_could_enforce_is_refused_when_it_is_proposed(p, what, body, why):
    with pytest.raises(ValidationError, match=why):
        p.ask(what, body)


def test_only_a_person_proposes_and_nothing_before_phase_7(p):
    with pytest.raises(PolicyDenied):
        p.ask("POLICY", POLICY, by={"id": "asmh-bot", "kind": "service"})
    p.eng.enabled_phase = 6
    with pytest.raises(PolicyDenied, match="until phase 7"):
        p.ask("POLICY", POLICY)


def test_a_project_is_transferred_only_by_the_organisation_it_is_in(p):
    p.join(PRJ)
    with pytest.raises(PolicyDenied, match="another organisation"):
        p.ask("MEMBER", {"project": PRJ, "owner": OLA["id"]}, org=OTHER)
    with pytest.raises(ValidationError, match="has no policy"):
        p.ask("MEMBER", {"project": PRJ, "owner": OLA["id"], "to": OTHER})


GO = {"project": PRJ, "owner": TIA["id"], "to": OTHER}


def sold(p):
    """A transfer of PRJ to TIA of OTHER, proposed; GIL is of ORG, TIA and SAM are of OTHER."""
    p.join(PRJ)
    p.people(GIL)
    p.do("POLICY", POLICY, org=OTHER)
    p.people(TIA, SAM, org=OTHER)
    return p.ask("MEMBER", GO)


def owner_of(p, project=PRJ):
    m = p.get(f"record:{quotas.MEMBER}", quotas.member_id(project))
    return m.data["organisation"], m.data["owner"], m.version


def test_a_transfer_needs_both_organisations_bound_to_the_same_terms(p):
    """CR-0191 point 5, the reviewer's sentence: approvals from both, bound to the same project, destination, proposed owner and version."""
    c = sold(p)
    t = thaw(p.get("record:organisation_transfer", c["change"]).data)
    assert {k: t[k] for k in ("project", "from", "to", "owner", "version", "project_id")} == {
        "project": PRJ, "from": ORG, "to": OTHER, "owner": TIA["id"], "version": 2, "project_id": OTHER}           # the receiver reads it in its own chain
    assert t["receiving_policy"]["version"] == 1 and t["receiving_quota"] is None
    for one, who in ((c["approval"], GIL), (c["acceptance"], SAM)):
        with pytest.raises(PolicyDenied, match="no approval in force"):
            p.orgs.apply(c["change"])
        assert owner_of(p) == (ORG, OLA["id"], 1)
        p.say(one, who)
    done = p.orgs.apply(c["change"])
    assert owner_of(p) == (OTHER, TIA["id"], 2) and (done["approver"]["id"], done["accepted_by"]["id"]) == (GIL["id"], SAM["id"])
    assert p.orgs.apply(c["change"]) == done


@pytest.mark.parametrize("side", ["approval", "acceptance"])
@pytest.mark.parametrize("how", ["denied", "revoked", "expired", "never"])
def test_a_transfer_is_applied_only_while_both_approvals_hold(p, side, how):
    c = sold(p)
    for s, who in (("approval", GIL), ("acceptance", SAM)):
        if s != side or how in ("revoked", "expired"):
            p.say(c[s], who)
        elif how == "denied":
            p.approvals.deny(c[s], who)
    if how == "revoked":
        p.approvals.revoke(c[side], GIL if side == "approval" else SAM)
    if how == "expired":
        p.now += timedelta(days=8)
    with pytest.raises((PolicyDenied, Conflict)):
        p.orgs.apply(c["change"])
    assert owner_of(p) == (ORG, OLA["id"], 1) and p.get("record:organisation_change", c["change"]).data["state"] == "PROPOSED"


@pytest.mark.parametrize("side", ["approval", "acceptance"])
def test_an_approval_taken_back_while_the_transfer_is_carried_out_stops_it(p, side, monkeypatch):
    """Between the look at both approvals and the transaction that writes, one is revoked: the transaction looks again itself."""
    c = sold(p)
    p.say(c["approval"], GIL)
    p.say(c["acceptance"], SAM)
    real = p.orgs.engine.put_record

    def put(*a, **k):
        monkeypatch.setattr(p.orgs.engine, "put_record", real)
        p.approvals.revoke(c[side], GIL if side == "approval" else SAM)
        return real(*a, **k)
    monkeypatch.setattr(p.orgs.engine, "put_record", put)
    with pytest.raises(Conflict, match="no longer in force on both sides"):
        p.orgs.apply(c["change"])
    assert owner_of(p) == (ORG, OLA["id"], 1) and p.get("record:organisation_change", c["change"]).data["state"] == "PROPOSED"


@pytest.mark.parametrize("what", ["the receiver's policy", "the receiver's quota", "the owner"])
def test_a_transfer_falls_when_what_was_approved_is_another_now(p, what):
    c = sold(p)
    p.say(c["approval"], GIL)
    p.say(c["acceptance"], SAM)
    if what == "the owner":
        p.people(GIL)
        p.do("MEMBER", {"project": PRJ, "owner": GIL["id"]})
    elif what == "the receiver's policy":
        p.do("POLICY", {**POLICY, "licence_allowlist": ["MIT"]}, org=OTHER)
    else:
        p.do("QUOTA", {"scope": "organisation", "owner_id": OTHER, "limits": {"cost_usd": 1}, "period": "MONTH"}, org=OTHER)
    before = owner_of(p)
    with pytest.raises(Conflict, match="again"):
        p.orgs.apply(c["change"])
    assert owner_of(p) == before


def test_each_side_of_a_transfer_is_decided_by_another_person_of_its_own(p):
    c = sold(p)
    p.people(SAM)                                                                          # SAM is of both now
    p.say(c["approval"], SAM)
    p.say(c["acceptance"], SAM)
    with pytest.raises(PolicyDenied, match="for both organisations"):
        p.orgs.apply(c["change"])
    c = p.ask("MEMBER", GO)
    p.people(SAM, member=False)
    p.say(c["approval"], SAM)                                                              # the platform grant lets SAM decide there, not stand for its people
    p.say(c["acceptance"], TIA)
    with pytest.raises(PolicyDenied, match="is not its person"):
        p.orgs.apply(c["change"])
    with pytest.raises(PreconditionFailed):
        p.say(p.ask("MEMBER", GO, by=GIL)["approval"], GIL)                                 # who proposes it approves neither side
    assert owner_of(p) == (ORG, OLA["id"], 1)


# ------------------------------------------------------------------------------------------------ the policy in force
def in_force(p, project=PRJ):
    with p.store.read() as u:
        return organisation_rules(ReadView(u), project)


def test_members_inherit_the_policy_and_an_exception_is_approved_ends_and_falls_with_its_rule(p):
    p.join(PRJ, PRJ2)
    p.do("POLICY", {**POLICY, "licence_allowlist": ["MIT"]})
    wider = {"project": PRJ, "rule": "licence_allowlist", "value": ["MIT", "MPL-2.0"], "expires_at": "2027-02-10T00:00:00Z"}
    assert in_force(p)["rules"]["licence_allowlist"] == ["MIT"] == in_force(p, PRJ2)["rules"]["licence_allowlist"]
    c = p.ask("OVERRIDE", wider)
    assert in_force(p)["overrides"] == []                                               # proposed is not approved
    p.say(c["approval"])
    p.orgs.apply(c["change"])
    assert in_force(p)["rules"]["licence_allowlist"] == ["MIT", "MPL-2.0"] and in_force(p, PRJ2)["rules"]["licence_allowlist"] == ["MIT"]
    p.do("POLICY", {**POLICY, "licence_allowlist": ["MIT"], "approved_tools": ["read_file"]})       # another rule: the exception stays
    assert in_force(p)["overrides"] == ["licence_allowlist"]
    p.do("POLICY", {**POLICY, "licence_allowlist": ["Apache-2.0"]})
    assert in_force(p)["rules"]["licence_allowlist"] == ["Apache-2.0"]
    p.do("OVERRIDE", wider)
    p.now += timedelta(days=30)
    assert in_force(p)["rules"]["licence_allowlist"] == ["Apache-2.0"]


def test_an_exception_is_withdrawn_before_its_time(p):
    p.join(PRJ)
    p.do("POLICY", {**POLICY, "approved_tools": ["read_file"]})
    p.do("OVERRIDE", {"project": PRJ, "rule": "approved_tools", "value": ["read_file", "shell"], "expires_at": "2027-03-01T00:00:00Z"})
    assert in_force(p)["overrides"] == ["approved_tools"]
    p.do("OVERRIDE", {"project": PRJ, "rule": "approved_tools", "withdrawn": True})
    assert in_force(p)["overrides"] == []


# ------------------------------------------------------------------------------------------------ where it is enforced
def test_model_routes_are_narrowed_by_provider_privacy_and_place(p):
    from types import SimpleNamespace as R
    p.join(PRJ)
    host = R(upstream_host=HOST)
    public, private = R(private=False, residency="US", gateway=host), R(private=True, residency="EU", gateway=host)
    elsewhere = R(private=True, residency="EU", gateway=R(upstream_host="models.other.invalid"))
    assert p.orgs.narrow_routes(PRJ, [public, private], ["SOURCE_CODE"], "anthropic") == (public, private)   # no policy yet
    p.do("POLICY", {**POLICY, "model_rules": [RULE, {"data_class": "SPEC", "allowed_providers": ["anthropic", HOST], "private_only": True, "residency": "EU"}]})
    assert p.orgs.narrow_routes(PRJ, [public, private], ["SOURCE_CODE"], "anthropic") == (public, private)
    assert p.orgs.narrow_routes(PRJ, [public, private], ["SOURCE_CODE", "SPEC"], "anthropic") == (private,)
    with pytest.raises(PolicyDenied, match="not to models.other.invalid"):
        p.orgs.narrow_routes(PRJ, [elsewhere], ["SOURCE_CODE"], "anthropic")            # the right name, another receiver
    for provider, classes, why in (("other", ["SOURCE_CODE"], "not to other"), ("anthropic", ["TEST_DATA"], "no model rule for TEST_DATA"),
                                   (None, ["SOURCE_CODE"], "not to None")):
        with pytest.raises(PolicyDenied, match=why) as e:
            p.orgs.narrow_routes(PRJ, [public, private], classes, provider)
        assert "security approver" in str(e.value)                                      # every refusal says what helps
    assert p.orgs.narrow_routes(PRJ2, [public], ["TEST_DATA"], "other") == (public,)      # of no organisation


def test_the_routing_table_falls_back_to_a_provider_the_organisation_allows(p):
    from asmh.router.api import RoutedModels
    p.join(PRJ)
    p.do("POLICY", POLICY)

    def entry(provider, **kw):
        return {"provider": provider, "model_id": "m", "model_version": "1", "model_profile": {"ref": "r", "digest": "sha256:" + "1" * 64}, **kw}
    table = {"entries": {"IMPLEMENTATION": entry("other", alternatives=[entry("anthropic")])},
             "data_class_providers": {"SOURCE_CODE": ["other", "anthropic"]}}
    models = RoutedModels(table, data_classes_of=lambda t: ["SOURCE_CODE"], organisation=p.orgs)
    assert models.decision({"kind": "IMPLEMENTATION", "project_id": PRJ2}).provider == "other"
    assert models.decision({"kind": "IMPLEMENTATION", "project_id": PRJ}).provider == "anthropic"


def test_a_run_is_offered_only_approved_tools_and_runs_under_the_organisations_bundle(p):
    p.join(PRJ)
    p.do("POLICY", {**POLICY, "approved_tools": ["read_file", "search"]})
    names = {"view": ("read_file",), "shell": ("shell",)}
    assert p.orgs.run_terms(PRJ, ["view", "shell", "ghost"], BUNDLE, lambda t: names.get(t, ())) == ["view"]
    with pytest.raises(PolicyDenied, match="none of the run's tools"):
        p.orgs.run_terms(PRJ, ["shell"], BUNDLE, lambda t: names[t])
    with pytest.raises(PolicyDenied, match="activate that bundle"):
        p.orgs.run_terms(PRJ, ["view"], {"version": "9", "digest": "sha256:" + "9" * 64}, lambda t: names[t])
    assert p.orgs.run_terms(PRJ2, ["shell"], {}, lambda t: names[t]) == ["shell"]


def test_dependency_admission_reads_the_organisations_registries_and_licences(p):
    from dataclasses import replace

    from asmh.security.admission import admit
    from tests.dev.test_dependency_admission import DOC, ORG as INPUTS, dep, facts
    org = replace(INPUTS, organisation=lambda: p.orgs.dependency_rules(PRJ))
    before = admit(dep(), facts(), org, DOC)
    assert before.decision == "ALLOW"                                                   # of no organisation: as before
    p.join(PRJ)
    registry = f"{before.ecosystem}:{before.source}"
    p.do("POLICY", {**POLICY, "approved_registries": [registry], "licence_allowlist": ["Zlib"]})
    assert admit(dep(), facts(), org, DOC).rules == ("LICENCE_NOT_PERMITTED",)
    p.do("POLICY", {**POLICY, "approved_registries": ["python:mirror.example"]})
    assert admit(dep(), facts(), org, DOC).rules == ("UNAPPROVED_SOURCE",)
    p.do("POLICY", {**POLICY, "approved_registries": [registry]})
    assert admit(dep(), facts(), org, DOC).decision == "ALLOW"


# ------------------------------------------------------------------------------------------------ on the composed control plane
def test_at_nfr_mt_03_the_composed_plane_asks_the_policy_at_every_model_call_and_dependency(tmp_path, phase7_data, replay_gate_stand_in):
    """AT-NFR-MT-03 (inheritance, one exception with its approval) on the real control plane over SQLite: a committed run's gateway, built by
    the plane, follows the organisation's rule as it stands at each call."""
    from tests.dev import test_integration_flow as IF
    from tests.dev.test_at_model_inventory_composed import _call, _gateway_for, _plane

    people = {**IF.DIRECTORY.principals, **{w: {"kind": "human", "roles": [*IF.DIRECTORY.principals.get(w, {}).get("roles", ()), *roles, "platform_admin"]}
                                            for w, roles in (("sam", ["security_approver"]), (IF.OWNER["id"], []))}}
    plane, run = _plane(tmp_path, directory=Directory(people))
    plane.cp.engine.enabled_phase = 7
    plane.cp.subject_binds[ORGANISATION_CHANGE] = change_binds                          # as the plane composes it from phase 7
    plane.cp.approval_guards.subject_binds[ORGANISATION_CHANGE] = change_binds
    orgs, org, prj = plane.cp.organisations, new_id("prj"), plane.prj
    plane.cp.engine.create("project", org, project_id=org, actor=IF.OWNER, idempotency_key="org", 
                           data=IF.k5_project(project_id=org, owner="olivia", risk_class="LOW", budget=IF.PROJECT_BUDGET))

    def do(what, body):
        c = orgs.propose(org, what, body, by=IF.OWNER, reason="the board decided it")
        plane.cp.approvals.grant(c["approval"], {"id": "sam", "kind": "human"}, plane.proj("approval", c["approval"]).data["binds_digest"])
        return orgs.apply(c["change"])
    forwarded = []
    build = _gateway_for(plane, forwarded, {"version": "2026-10-01"})
    gw = build({"run_id": run})
    assert _call(gw) == 200                                                             # of no organisation: as before
    do("PERSON", {"person": IF.OWNER["id"], "member": True})
    do("POLICY", {**POLICY, "model_rules": [{**RULE, "private_only": True}]})
    do("MEMBER", {"project": prj, "owner": IF.OWNER["id"]})
    with pytest.raises(PolicyDenied, match="only on a private route"):
        _call(gw)                                                                       # the gateway was built before the rule
    with pytest.raises(PolicyDenied, match="only on a private route"):
        build({"run_id": run})
    assert len(forwarded) == 1
    do("OVERRIDE", {"project": prj, "rule": "model_rules", "value": [RULE], "expires_at": "2027-06-01T00:00:00Z"})
    assert _call(build({"run_id": run})) == 200 and len(forwarded) == 2
