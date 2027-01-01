"""Phase 7 (NFR-MT-02, NFR-MT-03, NFR-SE-02; the owner's condition 3 and the planning review's P7-01, P7-02): who belongs to an organisation, and
that nobody and nothing of one project or organisation reaches another, while 12 runs of 3 organisations with 30 projects work at once.

The control plane, its engine, approvals, budget ledger, run identity, both APIs, project memory and signed evidence stores are the real ones;
the runs are scripted. `ASMH_TEST_STORE=postgres` runs the same on PostgreSQL."""
from __future__ import annotations

import contextlib
import threading
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from types import SimpleNamespace

import pytest

from asmh.core.api import AsmhError, BudgetExhausted, Conflict, PolicyDenied, PreconditionFailed, ReadView, SqliteStateStore, ValidationError, new_id, quotas, thaw
from asmh.core.transitions import rebuild
from asmh.evals.api import cross_project_report
from asmh.policy.api import ORGANISATION_CHANGE, ORGANISATION_TRANSFER, Directory, HumanToken, change_binds, transfer_binds
from asmh.policy.approvals import binds_digest
from asmh.thread.api import ProjectMemory
from tests.dev import test_integration_flow as IF
from tests.dev.test_at_project_memory_context import _Plane, _Project
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401 (B's synthetic-key fixtures)
from tests.dev.test_p7_organisation import ADA, OLA, ORG, OTHER, PEOPLE, POLICY, PRJ, PRJ2, SAM, SVC, TIA, Plane, p  # noqa: F401 (fixture)

ORGS, PER_ORG, RUNS = 3, 10, 12
SECURITY = {"id": "sam", "kind": "human"}                 # runs the plane (platform grant), of no organisation
ROLES = {"own": ["owner"], "adm": ["org_admin", "auditor"], "sec": ["security_approver"]}


@pytest.fixture(autouse=True)
def _same_people():
    """Each test has the directory as it is written in test_p7_organisation."""
    kept = {k: {**v, "roles": list(v.get("roles", ()))} for k, v in PEOPLE.principals.items()}
    yield
    PEOPLE.principals.clear()
    PEOPLE.principals.update(kept)


def person(role, n):
    return {"id": f"{role}{n}", "kind": "human"}


class Estate:
    """3 organisations of 10 projects each on one composed plane; 4 projects of each have a live agent run with its own run token."""

    def __init__(self, store, ev, base_registry):
        from tests.dev.k1_support import POLICY_BUNDLE
        people = {**IF.DIRECTORY.principals, "sam": {"kind": "human", "roles": ["security_approver", "platform_admin"]},
                  "olivia": {"kind": "human", "roles": [*IF.DIRECTORY.principals["olivia"]["roles"], "platform_admin"]},
                  "next0": {"kind": "human", "roles": ["owner"]},
                  **{person(r, n)["id"]: {"kind": "human", "roles": roles} for n in range(ORGS) for r, roles in ROLES.items()}}
        self.ev = ev
        self.p = p = _Plane(store, IF.Clock(), evidence=ev, directory=Directory(people), policy_engine=IF._policy_engine(base_registry, store))
        self.ids = p.cp.run_identity(IF.RUN_KEYS, "k1")
        self.b2 = p.cp.run_endpoints(policy=IF.AllowAll(), policy_bundle=lambda r: POLICY_BUNDLE, run_identity=self.ids,
                                     pipeline=p.cp.proposal_pipeline(decide=p.cp.policy_engine.decide))
        self.runs = [_Project(p, self.ids, self.b2) for _ in range(RUNS)]
        p.cp.engine.enabled_phase = 7
        for about, binds in ((ORGANISATION_CHANGE, change_binds), (ORGANISATION_TRANSFER, transfer_binds)):
            p.cp.subject_binds[about] = p.cp.approval_guards.subject_binds[about] = binds
        self.orgs = [self.project() for _ in range(ORGS)]
        self.projects = {n: [x.prj for x in self.runs[n::ORGS]] + [self.project() for _ in range(PER_ORG - RUNS // ORGS)] for n in range(ORGS)}
        for n, org in enumerate(self.orgs):
            for r in ROLES:
                self.change(org, "PERSON", {"person": f"{r}{n}", "member": True})
            self.change(org, "POLICY", POLICY)
            for prj in self.projects[n]:
                self.change(org, "MEMBER", {"project": prj, "owner": f"own{n}"})
        for i, x in enumerate(self.runs):
            x.n, x.i = i % ORGS, i
        # every owner and administrator holds their roles in the token for EVERY project: only the organisation keeps them out
        every = [prj for ps in self.projects.values() for prj in ps] + self.orgs
        self.tokens = {f"{r}{n}": HumanToken(f"{r}{n}", org_roles=frozenset({"org_admin"}) if r == "adm" else frozenset(),
                                             project_roles={} if r == "adm" else {prj: frozenset(ROLES[r]) for prj in every})
                       for n in range(ORGS) for r in ROLES}
        self.tokens["next0"] = HumanToken("next0", project_roles={prj: frozenset({"owner"}) for prj in every})
        self.app = p.cp.api(run_identity=self.ids, human_tokens=self.tokens.get)

    def project(self):
        prj = new_id("prj")
        self.p.eng.create("project", prj, project_id=prj, actor=IF.OWNER, idempotency_key="c",
                          data=IF.k5_project(project_id=prj, owner="olivia", risk_class="LOW", budget=IF.PROJECT_BUDGET))
        return prj

    def change(self, org, what, body):
        c = self.p.cp.organisations.propose(org, what, body, by=IF.OWNER, reason="set up")
        self.p.approvals.grant(c["approval"], SECURITY, self.p.proj("approval", c["approval"]).data["binds_digest"])
        return self.p.cp.organisations.apply(c["change"])

    def call(self, who, method, path, body=None):
        return self.app.handle(method, path, headers={"Authorization": f"Bearer {who}", "Idempotency-Key": new_id("evt")}, body=body)

    def question(self, x):
        """A question to the owner about the run's task."""
        with self.p.store.read() as u:
            binds = self.p.cp.subject_binds["task"](ReadView(u), x.impl)
        rid = self.p.approvals.request(project_id=x.prj, kind="ESCALATION", subject=("task", x.impl), binds=binds, requested_by=SVC,
                                       scope={"action": "task.escalate", "target": x.impl, "params_digest": "sha256:" + "0" * 64},
                                       authors=[], idempotency_key=f"q:{x.impl}")
        return rid, binds_digest(binds)

    def chain(self, project):
        with self.p.store.read() as u:
            return [e.envelope for e in u.events.since(0, project_id=project)]


@pytest.fixture
def estate(base_registry, producer, verifier, tmp_path, phase7_data):  # noqa: F811
    (tmp_path / "ev").mkdir()
    ev = IF.Evidence(producer, verifier, tmp_path / "ev")
    store = SqliteStateStore(tmp_path / "state.db")
    yield Estate(store, ev, base_registry)
    ev.close()
    store.close()


def together(n, act):
    """`act(i)` on n threads that begin every time at the same moment; what each of them raised."""
    gate = threading.Barrier(n)

    def one(i):
        gate.wait(30)
        return act(i)
    with ThreadPoolExecutor(n) as pool:
        return [f.result(90) for f in [pool.submit(one, i) for i in range(n)]]


def test_at_nfr_mt_02_03_nothing_crosses_projects_or_organisations_while_12_runs_work_at_once(estate):
    """AT-NFR-MT-02, AT-NFR-MT-03 (isolation under load): every run and the people of its organisation do their own work and, between it, try the
    project next door and a project of another organisation by every way in. All own work succeeds, every other attempt is refused, and no
    chain holds a trace of anybody who does not belong there."""
    w, p, rounds = estate, estate.p, 3
    with p.store.read() as u:
        assert sum(t.state == "RUNNING" for t in u.projections.list("task")) == RUNS
    asked = {x.i: w.question(x) for x in w.runs}
    mem = ProjectMemory(p.eng, lambda r: None, clock=p.clock.iso)
    before = {prj: len(w.chain(prj)) for prj in (*w.orgs, *(x for ps in w.projects.values() for x in ps))}

    def work(i):
        x, wrong = w.runs[i], []
        neighbour, foreign = w.runs[(i + ORGS) % RUNS], w.runs[(i + 1) % RUNS]              # the same organisation, and another
        assert neighbour.n == x.n != foreign.n
        own, adm = f"own{x.n}", f"adm{x.n}"

        def must(ok, what, got):
            if not ok:
                wrong.append((i, what, got))
        for r in range(rounds):
            # the run's own work
            must((a := IF._b2_call(p, w.b2, "heartbeat", x.run, x.bearer, {"ts": p.clock.iso()})).status in (200, 204), "own heartbeat", a.body)
            must((a := x.propose(f"fact {r} of {x.prj}")).body.get("status") == "ACCEPTED", "own memory", a.body)
            must((a := sorted(e["text"] for e in mem.read(w.ids.verify(x.bearer), x.prj))) == [f"fact {k} of {x.prj}" for k in range(r + 1)],
                 "own facts", a)
            p.cp.budget.ledger.reserve(x.run, {"tokens": 10}, purpose="model", idempotency_key=f"own{r}")
            for other in (neighbour, foreign):
                # the run's token on another run, and a token for another project
                for endpoint, body in (("heartbeat", {"ts": p.clock.iso()}),
                                       ("proposals", {"task_id": other.impl, "proposal_id": new_id("prp"), "kind": "memory.propose",
                                                      "target": {"entity": "memory"}, "body": {
                                                          "data_class": "SPEC", "entry_kind": "DECISION", "origin_run": other.run, "text": f"planted {i}"}})):
                    a = IF._b2_call(p, w.b2, endpoint, other.run, x.bearer, body)
                    must(a.status in (401, 403, 409), f"{endpoint} of another run", a.status)
                for what, act in (("token", lambda: w.ids.issue(run_id=x.run, task_id=x.impl, project_id=other.prj, fencing_token=1,
                                                                audience="control_plane_run_api")),
                                  ("memory", lambda: mem.read(w.ids.verify(x.bearer), other.prj))):
                    try:
                        must(False, what, act())
                    except PolicyDenied:
                        pass
            # people: everything of their own organisation, nothing of another, whatever roles their token names there
            must((a := w.call(own, "GET", f"/v1/projects/{neighbour.prj}")).status == 200, "own organisation", a.status)
            must({b["id"] for b in w.call(adm, "GET", "/v1/projects").body} == {w.orgs[x.n], *w.projects[x.n]}, "the list", "")
            q, digest = asked[foreign.i]
            for who in (own, adm):
                for method, path, body in (("GET", "", None), ("GET", "/approvals", None), ("POST", ":hold", {"reason": "stop them"}),
                                           ("POST", f"/approvals/{q}:grant", {"expected_binds_digest": digest}),
                                           ("POST", f"/approvals/{q}:deny", {"reason": "no"})):
                    a = w.call(who, method, f"/v1/projects/{foreign.prj}{path}", body)
                    must(a.status == 403, f"{who} {method} {path}", (a.status, a.body))
            # the same decision past the API, by the service itself and by a record
            for what, act in (("grant", lambda: p.approvals.grant(q, person("own", x.n), digest)),
                              ("record", lambda: p.eng.put_record("note", new_id("art"), {"text": "x"}, project_id=foreign.prj,
                                                                  actor=person("own", x.n), idempotency_key="n"))):
                try:
                    must(False, what, act())
                except PolicyDenied:
                    pass
            seen = cross_project_report(p.store, directory=p.cp.directory, by=adm)
            must([g["organisation"] for g in seen["organisations"]] == [w.orgs[x.n]], "the report", "")
        return wrong
    assert [x for wrong in together(RUNS, work) for x in wrong] == []

    # afterwards, from the records alone: who and what stands in every chain
    member = {prj: n for n, ps in w.projects.items() for prj in ps}
    running = {x.prj: x for x in w.runs}
    strangers = {f"{r}{n}": n for r in ROLES for n in range(ORGS)}
    for prj, n in member.items():
        new = w.chain(prj)[before[prj]:]
        acts = [e for e in new if e["type"] != "request.rejected"]                          # a refusal is noted where it was tried
        assert not [e for e in acts if strangers.get(e["actor"]["id"], n) != n], prj
        assert prj in running or not acts, prj                                              # an idle project: nothing at all happened
    with p.store.read() as u:
        for x in w.runs:
            facts = [e.data["text"] for e in u.projections.list("record:memory_entry") if e.data["project_id"] == x.prj]
            assert sorted(facts) == [f"fact {r} of {x.prj}" for r in range(rounds)]
            assert u.projections.get("approval", asked[x.i][0]).state == "REQUESTED" and not u.projections.get("project", x.prj).data.get("on_hold")
        held = Counter(r.data["project_id"] for r in u.projections.list("record:budget_reservation"))
        assert held == dict.fromkeys(running, rounds)
        live = u.projections.digest()
    assert p.store.verify_chain().ok
    assert rebuild(p.store) == live
    for x in w.runs[:ORGS]:                                                                 # and who may decide, can
        q, digest = asked[x.i]
        a = w.call(f"own{x.n}", "POST", f"/v1/projects/{x.prj}/approvals/{q}:grant", {"expected_binds_digest": digest})
        assert a.status == 200, a.body


def test_at_nfr_mt_03_the_last_of_a_quota_is_given_once_however_many_ask_and_to_nobody_elses_cost(estate):
    """AT-NFR-MT-03 (quotas under load): organisation 0 has room for 5 more calls and its 4 runs ask for 3 each at the same moment, while the
    runs of the others ask as well. 5 are given, the rest refused, and the others get all of theirs."""
    w, p = estate, estate.p
    w.change(w.orgs[0], "QUOTA", {"scope": "organisation", "owner_id": w.orgs[0], "limits": {"tokens": 50}, "period": "ALWAYS"})

    def spend(i):
        got = 0
        for k in range(3):
            try:
                p.cp.budget.ledger.reserve(w.runs[i].run, {"tokens": 10}, purpose="model", idempotency_key=f"race{k}")
                got += 1
            except BudgetExhausted as e:
                assert "organisation quota" in str(e)
        return got
    got = Counter()
    for i, n in enumerate(together(RUNS, spend)):
        got[w.runs[i].n] += n
    assert got == {0: 5, 1: 12, 2: 12}
    with p.store.read() as u:
        (account,) = (a.data for a in u.projections.list("record:quota_account"))
        assert account["reserved"]["tokens"] == 50 and account["organisation"] == w.orgs[0]
    r = cross_project_report(p.store, directory=p.cp.directory, by="adm0")
    assert r["state"] == "RECONCILED", r["problems"]


def test_a_project_changes_its_organisation_and_its_former_people_are_out(estate, monkeypatch):
    """AT-NFR-MT-03 (approved ownership transfer, P7-02) on the composed plane: refused while a run lives; afterwards the new owner decides and
    signs for the project, and the old one neither reads, decides nor signs, though every role of theirs is unchanged."""
    w, p, x = estate, estate.p, estate.runs[0]
    c = p.cp.organisations.propose(w.orgs[0], "MEMBER", {"project": x.prj, "owner": "own1", "to": w.orgs[1]}, by=person("adm", 0), reason="sold")
    q, digest = w.question(x)
    with pytest.raises(PolicyDenied, match="no approval in force"):
        p.cp.organisations.apply(c["change"])
    d = p.proj("approval", c["approval"]).data["binds_digest"]
    with pytest.raises(PolicyDenied, match="not of the organisation"):                      # the receiving side does not decide it
        p.approvals.grant(c["approval"], person("sec", 1), d)
    p.approvals.grant(c["approval"], person("sec", 0), d)
    with pytest.raises(PolicyDenied, match="no approval in force of the receiving organisation"):
        p.cp.organisations.apply(c["change"])
    taken = p.proj("approval", c["acceptance"]).data["binds_digest"]
    with pytest.raises(PolicyDenied, match="not of the organisation"):                      # nor the releasing side what the other takes in
        p.approvals.grant(c["acceptance"], person("sec", 0), taken)
    p.approvals.grant(c["acceptance"], person("sec", 1), taken)
    with pytest.raises(Conflict, match="agent runs of .* live"):
        p.cp.organisations.apply(c["change"])
    Plane.end(SimpleNamespace(store=p.store, eng=p.eng), x.prj)
    p.cp.organisations.apply(c["change"])
    path = f"/v1/projects/{x.prj}"
    assert w.call("own0", "GET", path).status == w.call("adm0", "GET", path).status == 403 and w.call("own1", "GET", path).status == 200
    with pytest.raises(PolicyDenied, match="not of the organisation"):
        p.cp.require_project_owner(x.prj, "own0", "key order")
    p.cp.require_project_owner(x.prj, "own1", "key order")
    assert p.cp.data_admission(x.prj)["signer"]["identity"] == "olivia"                                       # what an earlier owner admitted stays admitted
    with pytest.raises(PolicyDenied):
        p.approvals.grant(q, person("own", 0), digest)
    # a signed file is written down by the plane itself: each door asks who signed it, whoever brought the file
    with pytest.raises(PolicyDenied, match="not of the organisation"):
        p.req.record_stakeholder_map(x.prj, {}, recorded_by=person("own", 0), idempotency_key="map")
    from asmh.policy import api as policy
    from asmh.sched import research_decisions
    from asmh.sched.owner_operations import OwnerOperations
    from asmh.sched.research_decisions import ResearchDecisions
    monkeypatch.setattr(policy, "owner_operation_authorizer", lambda *a, **k: lambda *a: {"decided_by": "own0"})
    ops = SimpleNamespace(cp=p.cp, handlers={("LABELS", "answer"): None.__class__}, trust_of=lambda: object(), now=None)
    envelope = {"capability": "LABELS", "operation": "answer", "target": {}}
    monkeypatch.setattr("asmh.sched.owner_operations._claims", lambda e: e)
    with pytest.raises(PolicyDenied, match="owner operation: own0 is not of the organisation"):
        OwnerOperations.apply(ops, x.prj, envelope)
    monkeypatch.setattr(research_decisions, "verify_decision", lambda *a, **k: {"decided_by": "own0"})
    with pytest.raises(PolicyDenied, match="research decision: own0 is not of the organisation"):
        ResearchDecisions.apply(SimpleNamespace(cp=p.cp), x.prj, {})
    with p.store.read() as u:
        now = binds_digest(p.cp.subject_binds["task"](ReadView(u), x.impl))
    if now == digest:
        assert w.call("own1", "POST", f"{path}/approvals/{q}:grant", {"expected_binds_digest": digest}).status == 200


# ------------------------------------------------------------------------------------------------ the rules, one by one
def may(p, project, who):  # noqa: F811
    with p.store.read() as u:
        return quotas.stranger(ReadView(u), project, who["id"], platform=p.eng.platform_person(who["id"])) is None


def test_only_the_recorded_people_of_an_organisation_have_business_in_its_projects(p):  # noqa: F811
    assert all(may(p, PRJ, w) for w in (ADA, SAM, OLA))                                     # of no organisation: as before phase 7
    p.join(PRJ)
    assert may(p, PRJ, OLA) and not may(p, PRJ, ADA) and not may(p, PRJ, SAM)               # no role stands in, org_admin and platform_admin included
    assert may(p, PRJ2, ADA)
    assert may(p, ORG, ADA) and may(p, ORG, OLA)                                            # the platform grant sets organisations up
    p.people(SAM, org=OTHER)
    PEOPLE.principals[SAM["id"]]["roles"].remove("platform_admin")
    assert not may(p, ORG, SAM) and may(p, OTHER, SAM)                                      # another organisation's security approver does not
    c = p.ask("QUOTA", {"scope": "organisation", "owner_id": ORG, "limits": {}, "period": "MONTH"})
    with pytest.raises(PolicyDenied, match="not of the organisation"):
        p.say(c["approval"])
    with pytest.raises(PolicyDenied, match="not of the organisation"):
        p.ask("POLICY", POLICY, by=SAM)


def test_who_leaves_every_organisation_has_less_than_before_never_more(p):  # noqa: F811
    """P7-IR06, the reviewer's case: an administrator of organisation A who is removed from it reads and decides nothing of A or B."""
    boss = {"id": "boss", "kind": "human"}
    PEOPLE.principals["boss"] = {"kind": "human", "roles": ["org_admin", "auditor", "security_approver"]}
    p.join(PRJ)
    p.people(OLA, org=OTHER)

    def sees():
        try:
            return {g["organisation"] for g in cross_project_report(p.store, directory=PEOPLE, by="boss")["organisations"]}
        except PolicyDenied as e:
            assert "no platform grant" in str(e)
            return set()

    def everything():
        return sees(), {x for x in (ORG, OTHER, PRJ) if may(p, x, boss)}
    never = everything()
    assert never == (set(), set())                                                          # of no organisation is nobody in particular
    p.people(boss)
    assert everything() == ({ORG}, {ORG, PRJ})
    with pytest.raises(PolicyDenied, match="not of organisation"):
        cross_project_report(p.store, directory=PEOPLE, by="boss", organisation=OTHER)
    p.people(boss, member=False)
    assert everything() == never
    with pytest.raises(PolicyDenied, match="not of the organisation"):
        p.ask("POLICY", POLICY, org=OTHER, by=boss)
    with pytest.raises(PolicyDenied, match="not of the organisation"):
        p.say(p.ask("PERSON", {"person": "boss", "member": True}, org=OTHER)["approval"], boss)
    PEOPLE.principals["boss"]["roles"].append("platform_admin")                              # only the explicit grant, and it opens no project
    assert everything() == ({ORG, "none"}, {ORG, OTHER})                                     # OTHER has no project yet
    with p.store.read() as u:
        assert quotas.organisations_of_person(ReadView(u), "boss") == set()


def test_only_the_platform_grant_begins_an_organisation_and_only_an_owner_brings_a_project_in(p):  # noqa: F811
    PEOPLE.principals["boss"] = {"kind": "human", "roles": ["org_admin", "security_approver", "owner"]}
    boss = {"id": "boss", "kind": "human"}
    with pytest.raises(PolicyDenied, match="no platform grant.*begins an organisation"):
        p.ask("PERSON", {"person": "boss", "member": True}, by=boss)
    p.policy()
    p.people(boss)
    with pytest.raises(PolicyDenied, match="does not own .* brings it in"):                 # it would take somebody else's project
        p.ask("MEMBER", {"project": PRJ, "owner": "boss"}, by=boss)
    p.put("project", PRJ, "IMPLEMENTATION", {**thaw(p.get("project", PRJ).data), "owners": [boss]}, project=PRJ)
    c = p.ask("MEMBER", {"project": PRJ, "owner": "boss"}, by=boss)
    p.say(c["approval"])
    p.orgs.apply(c["change"])
    assert may(p, PRJ, boss)
    for org in (PRJ, ORG):                                                                  # no organisation inside an organisation
        with pytest.raises(ValidationError, match="administers none|administers an organisation itself"):
            p.ask("POLICY", POLICY, org=PRJ) if org == PRJ else p.ask("MEMBER", {"project": ORG, "owner": "boss"})
    with pytest.raises(ValidationError, match="has no policy"):                        # no rules, no project
        p.ask("MEMBER", {"project": PRJ2, "owner": OLA["id"]}, org=OTHER)


def test_the_former_owner_who_stays_in_the_organisation_does_no_owners_work_any_more(estate):
    """P7-IR07, the reviewer's case, on the composed plane: the project goes from own0 to next0; both are of the organisation, both hold the
    role owner. What own0 approved before stays in force for exactly that; everything new that only an owner may do is next0's alone."""
    w, p, x, y = estate, estate.p, estate.runs[0], estate.runs[3]
    w.change(w.orgs[0], "PERSON", {"person": "next0", "member": True})
    (q1, d1), (q2, d2) = w.question(x), w.question(y)
    owner = person("own", 0)
    def refused(rid, who, digest):
        with pytest.raises(PreconditionFailed) as e:
            p.approvals.grant(rid, who, digest)
        assert any("cannot decide ESCALATION (needs owner)" in x for x in e.value.extensions["failed"])
    refused(q1, {"id": "next0", "kind": "human"}, d1)                                        # the role in the directory alone is no ownership
    p.approvals.grant(q1, owner, d1)
    with p.store.read() as u:
        project = u.projections.get("project", x.prj)
    assert p.cp._project_owner_ids(project) == {"own0"} == set(p.cp._recorded_owners(x.prj))  # olivia, who created it, is no owner of it now
    for prj in (x.prj, y.prj):
        w.change(w.orgs[0], "MEMBER", {"project": prj, "owner": "next0"})
    assert p.cp._project_owner_ids(project) == {"next0"} == set(p.cp._recorded_owners(x.prj))
    with p.store.read() as u:
        g = p.cp.approval_guards.grant_of(ReadView(u), "ESCALATION", ("task", x.impl))
    assert g is not None and g.data["approver"]["id"] == "own0"                             # decided before: still decided
    # nothing new: not by the service, not by the API, not by a signed file, not by the plane's own methods
    refused(q2, owner, d2)
    a = w.call("own0", "POST", f"/v1/projects/{y.prj}/approvals/{q2}:grant", {"expected_binds_digest": d2})
    assert a.status == 403, a.body
    with pytest.raises(PolicyDenied, match="recorded another owner since"):
        p.cp.require_project_owner(x.prj, "own0", "key order")
    for act in (lambda who: p.cp.set_architecture_basis(x.prj, actor=who), lambda who: p.cp.exclude_from_increment(x.prj, x.impl, reason="", actor=who),
                lambda who: p.cp.reopen_wait(x.prj, "no-wait", actor=who)):
        with pytest.raises(PolicyDenied, match="only a human owner"):
            act(owner)
    with pytest.raises(PolicyDenied, match="is not an authenticated human with"):
        p.req.record_stakeholder_map(x.prj, {}, recorded_by=owner, idempotency_key="map")
    from asmh.sched.research_decisions import ResearchDecisions
    with pytest.MonkeyPatch.context() as m, pytest.raises(PolicyDenied, match="not the owner that the organisation"):
        m.setattr("asmh.sched.research_decisions.verify_decision", lambda *a, **k: {"decided_by": "own0"})
        ResearchDecisions.apply(SimpleNamespace(cp=p.cp), x.prj, {})
    signed = p.cp.data_admission(x.prj)                                                       # admitted by olivia, who created the project
    assert signed["signer"]["identity"] == "olivia"
    with pytest.raises(PolicyDenied, match="present owner signs"), pytest.MonkeyPatch.context() as m:
        m.setattr(type(p.cp), "_verified_statement", lambda *a: ({}, owner))
        p.cp.admit_project_data(x.prj, {})
    # the present owner can
    p.cp.require_project_owner(x.prj, "next0", "key order")
    a = w.call("next0", "POST", f"/v1/projects/{y.prj}/approvals/{q2}:grant", {"expected_binds_digest": d2})
    assert a.status == 200, a.body


def _acts(p, x):  # noqa: F811
    """Every method of the plane's own services that does an owner's act and is not reached through the engine's guard: name -> call(actor). Called as a
    service calls it, past the API: {True: what it returns} or a refusal."""
    from asmh.release.data_checks import DatasetBook
    from asmh.req.constraint_graph import ConstraintRegister
    from asmh.research.controller import ResearchController
    from asmh.sched.phase2_constraints import _Roles
    from asmh.sched.phase2_gates import GateControl
    from asmh.sched.phase2_owner_ops import OwnerOperations
    from asmh.sched.phase2_trajectory import TrajectoryControl
    from asmh.security.dep_install import EngineDependencyAdmissions
    from asmh.verify.env_currency import EnvironmentCurrency
    from asmh.verify.regression_scenarios import RegressionSuite
    from asmh.verify.rubrics import REVIEW_ROLES
    cp, prj = p.cp, x.prj
    risk = cp.risk_register(prj)
    if not risk.entries():
        risk.register(risk_key="r1", title="t", source="OPERATIONS", owner={"id": "own0", "kind": "human"}, likelihood="HIGH", impact="HIGH", treatment="MITIGATE", controls=["c"],
                      residual="HIGH", review_date="2027-06-30T00:00:00Z", actor=SVC)
    research = ResearchController.__new__(ResearchController)
    research.human_roles, research._get, research.phase, research._task = cp.people, lambda *a: None, 7, lambda t: None
    nothing = ConstraintRegister(cp.engine, roles=_Roles(cp.people), current=lambda r: None, task_state=lambda t: None)
    sid = {"n": 0}

    def fresh():
        sid["n"] += 1
        return f"set-{sid['n']}"
    return {
        "architecture rule spec": lambda who: GateControl(cp).register_rule_spec(prj, fresh(), *RULE, actor=who),
        "environments": lambda who: TrajectoryControl(cp).register_environments(prj, [{"name": "production", "kind": "PRODUCTION", "production": "NONE"}], actor=who),
        "a data set": lambda who: DatasetBook(cp.engine, human_roles=cp.people, clock=cp.clock.iso).declare(
            prj, name=fresh(), fields={"a": {"personal": False}}, actor=who, source_commit="c" * 40, table="t"),
        "a risk's rating": lambda who: (risk.get("r1")["residual"] == "HIGH" or risk.update("r1", actor=SVC, residual="HIGH")) and risk.update("r1", actor=who, residual="LOW"),
        "research sources": lambda who: OwnerOperations(cp).set_sources(prj, {}, who, None),
        "research depth": lambda who: OwnerOperations(cp).set_depth(x.impl, 1, who),
        "a regression scenario": lambda who: OwnerOperations(cp).review(prj, "none", {}, who),
        "regression suite": lambda who: RegressionSuite(prj, cp.clock.iso, human_roles=cp.people.of(prj)).withdraw("none", who, reason="r", defect=None),
        "a budget raise": lambda who: cp.budget_raises.apply(prj, {"task": x.impl, "digest": "d", "reason": "r", "tokens": 1}, who),
        "a claim check": lambda who: research.decide_claim_check(project_id=prj, check_id="none", decision="YES", principal=who, idempotency_key="k"),
        "a research route": lambda who: research.choose_expert_route(project_id=prj, task_id="none", principal=who, why="w", idempotency_key="k"),
        "a constraint": lambda who: nothing.accept(prj, "none@1", actor=who, at=cp.clock.iso()),
        "a dependency's revocation": lambda who: EngineDependencyAdmissions(cp.engine, project_id=prj, human_roles=cp.people.of(prj)).revoke(
            "none", reason="r", by={**who, "role": "owner"}),
        "the verification environment": lambda who: EnvironmentCurrency.repin(SimpleNamespace(), who, "", human_roles=cp.people.of(prj)),
        "a rubric score": lambda who: cp.people.of(prj)(who["id"]) & REVIEW_ROLES or (_ for _ in ()).throw(PolicyDenied("no role")),
        "a threat model": lambda who: cp.threat_model_desk()._registry(prj).review("none", who)}


RULE = ("LAYERING", {"layers": [{"name": "core", "modules": ["app.core"]}, {"name": "web", "modules": ["app.web"]}]})

def test_no_service_lets_a_former_owner_do_an_owners_act_and_every_one_lets_the_present_owner(estate):
    """P7-IR07, third review: the former owner keeps the role owner in the directory and stays a person of the organisation. Every service method that an owner's
    role opens refuses them, called directly, and takes the present owner; somebody who left the organisation is refused the same way."""
    w, p, x = estate, estate.p, estate.runs[0]
    w.change(w.orgs[0], "PERSON", {"person": "next0", "member": True})
    own, nxt, other = person("own", 0), {"id": "next0", "kind": "human"}, person("own", 1)

    def refused(act, who):
        try:
            act(who)
        except AsmhError as e:
            return e.detail if type(e) is PolicyDenied else None                            # another refusal: past the question who they are
        return None
    acts = _acts(p, x)
    assert {k for k, act in acts.items() if refused(act, own)} == set()
    for who in (nxt, other):
        assert {k for k, act in acts.items() if refused(act, who) is None} == set(), who
    w.change(w.orgs[0], "MEMBER", {"project": x.prj, "owner": "next0"})
    said = {k: refused(act, own) for k, act in acts.items()}
    assert {k for k, why in said.items() if why is None} == set(), said
    assert {k: why for k, act in acts.items() if (why := refused(act, nxt))} == {}
    for k in ("architecture rule spec", "environments", "a data set", "a risk's rating"):    # and to the end, recorded as theirs
        acts[k](nxt)
    with p.store.read() as u:
        assert {"recorded_by": nxt}.items() <= thaw(max(u.projections.list("record:architecture_rule_spec"), key=lambda r: r.last_seq).data).items()
    assert p.cp.directory.human_roles("own0") == {"owner"}                                  # nothing was taken from them in the directory


class Between:
    """Runs `change` once, after the act asked who the person is and before the first transaction in which it writes."""

    def __init__(self, store, change):
        self.store, self.change, self.ran = store, change, False

    def __enter__(self):
        self.real = self.store.transaction
        self.store.transaction = self
        return self

    def __call__(self, *a, **k):
        self.store.transaction = self.real
        self.ran = True
        with ThreadPoolExecutor(1) as other:                                                # somebody else, in a thread of their own
            other.submit(self.change).result(60)
        return self.real(*a, **k)

    def __exit__(self, *_):
        self.store.transaction = self.real


def test_an_owner_who_loses_the_project_during_the_act_writes_nothing(estate, monkeypatch):
    """P7-IR07, fourth review, finding 1: the owner is asked, the project gets another owner, the service goes on. Refused in the transaction that would write."""
    w, p, x = estate, estate.p, estate.runs[0]
    w.change(w.orgs[0], "PERSON", {"person": "next0", "member": True})
    now, then = person("own", 0), {"id": "next0", "kind": "human"}
    wrote, acts = set(), _acts(p, x)
    for name in acts:
        with Between(p.store, lambda to=then: w.change(w.orgs[0], "MEMBER", {"project": x.prj, "owner": to["id"]})) as b:
            try:
                acts[name](now)
                said = None
            except AsmhError as e:
                said = e.detail
        if b.ran:
            now, then = then, now
            wrote.add(name)
            assert said and "lost a right in project" in said, (name, said)
    assert wrote == {"architecture rule spec", "environments", "a data set", "a risk's rating"}
    with p.store.read() as u:                                                               # nothing of it is there, not even in part
        assert not [r for r in u.projections.list("record:architecture_rule_spec") if r.data["project_id"] == x.prj]
    # the acts that find nothing to do here: their question is part of one act too, so the engine holds them to it in the same way
    asked, real = {}, quotas.rely
    monkeypatch.setattr(quotas, "rely", lambda v, prj, who: (asked.setdefault(name, set()).add(quotas._ACT.get() is not None), real(v, prj, who))[1])
    for name in acts:
        with contextlib.suppress(AsmhError):
            acts[name](now)
    assert asked == {k: {k != "a rubric score"} for k in acts}                               # that one the test asks itself


def test_a_signed_file_and_a_request_hold_the_signer_to_what_they_were_at_the_door(estate):
    """The other two doors: `require_of_organisation` with a service that writes, and the API. The person leaves, or the project goes, on the way."""
    w, p, x = estate, estate.p, estate.runs[0]
    w.change(w.orgs[0], "PERSON", {"person": "next0", "member": True})

    @quotas.one_act
    def signed_file():
        p.cp.require_project_owner(x.prj, "own0", "owner operation")
        p.eng.put_record("note_of_a_file", new_id("art"), {"by": "own0"}, project_id=x.prj, actor=SVC, idempotency_key="k")
    with Between(p.store, lambda: w.change(w.orgs[0], "MEMBER", {"project": x.prj, "owner": "next0"})) as b, pytest.raises(PolicyDenied, match="lost a right"):
        signed_file()
    assert b.ran
    rid, d = w.question(x)
    with Between(p.store, lambda: w.change(w.orgs[0], "MEMBER", {"project": x.prj, "owner": "own0"})) as b:
        got = w.call("next0", "POST", f"/v1/projects/{x.prj}/approvals/{rid}:grant", {"expected_binds_digest": d})
    assert b.ran and got.status == 412, got.body                                                 # here the approval's own guard says it first
    assert p.proj("approval", rid).state == "REQUESTED"


def test_a_port_asked_without_a_project_knows_no_owner_once_there_are_organisations(p):  # noqa: F811
    people = quotas.ProjectRoles(PEOPLE.human_roles, p.store.read)
    assert people(OLA["id"]) == people.of(PRJ)(OLA["id"]) == {"owner"}
    p.join(PRJ)
    assert people(OLA["id"]) == frozenset() and people.of(PRJ)(OLA["id"]) == people.of(PRJ2)(OLA["id"]) == {"owner"}
    assert people(SAM["id"]) == PEOPLE.human_roles(SAM["id"]) and people.of(PRJ)(SAM["id"]) == frozenset()


def test_a_person_leaves_an_organisation_and_an_owner_only_after_another_took_over(p):  # noqa: F811
    p.join(PRJ)
    with pytest.raises(ValidationError, match="owns .* another person becomes the owner first"):
        p.ask("PERSON", {"person": OLA["id"], "member": False})
    p.people(ADA)
    p.do("MEMBER", {"project": PRJ, "owner": ADA["id"]})
    p.people(OLA, member=False)
    assert not may(p, PRJ, OLA) and may(p, PRJ, ADA)
    with pytest.raises(ValidationError, match="not of organisation"):
        p.ask("PERSON", {"person": OLA["id"], "member": False})
    p.people(OLA)
    assert may(p, PRJ, OLA)


def test_an_owner_who_left_between_the_proposal_and_its_use_gets_no_project(p):  # noqa: F811
    p.policy()
    p.people(OLA)
    c = p.ask("MEMBER", {"project": PRJ, "owner": OLA["id"]})
    p.say(c["approval"])
    p.people(OLA, member=False)
    with pytest.raises(ValidationError, match="owned by one of its people"):
        p.orgs.apply(c["change"])
    with p.store.read() as u:
        assert quotas.organisation_of(ReadView(u), PRJ) is None


@pytest.mark.parametrize("body, why", [
    ({"person": "asmh-bot", "member": True}, "a person of the directory"), ({"person": "nobody", "member": True}, "a person of the directory"),
    ({"person": OLA["id"], "member": "yes"}, "true or false"), ({"person": OLA["id"]}, "true or false"),
    ({"person": OLA["id"], "member": True, "role": "owner"}, "true or false"), ({"person": OLA["id"], "member": False}, "not of organisation")])
def test_a_change_of_people_names_a_person_and_yes_or_no(p, body, why):  # noqa: F811
    with pytest.raises(ValidationError, match=why):
        p.ask("PERSON", body)


def test_a_project_is_transferred_to_a_person_of_the_receiving_organisation_and_not_during_a_release(p):  # noqa: F811
    p.join(PRJ)
    p.do("POLICY", POLICY, org=OTHER)
    go = {"project": PRJ, "owner": ADA["id"], "to": OTHER}
    with pytest.raises(ValidationError, match="owned by one of its people"):
        p.ask("MEMBER", go)
    p.people(ADA, org=OTHER)
    rel = p.put("release", new_id("rel"), "CANARY", {}, project=PRJ)
    c = p.ask("MEMBER", go, by=SVC | {"id": OLA["id"], "kind": "human"})
    p.agree(c)
    with pytest.raises(Conflict, match="release .* under way"):
        p.orgs.apply(c["change"])
    p.put("release", rel, "DEPLOYED", {}, project=PRJ)
    p.orgs.apply(c["change"])
    assert may(p, PRJ, ADA) and not may(p, PRJ, OLA)
    d = thaw(p.get(f"record:{quotas.MEMBER}", quotas.member_id(PRJ)).data)
    assert d["owner"] == ADA["id"] and d["organisation"] == OTHER


HAPPENS = {"its owner is another": lambda p: p.do("MEMBER", {"project": PRJ, "owner": SAM["id"]}), "a person left": lambda p: p.people(TIA, member=False),
           "it joined an organisation": lambda p: p.do("MEMBER", {"project": PRJ2, "owner": SAM["id"]})}


@pytest.mark.parametrize("what", HAPPENS)
def test_every_way_to_write_holds_the_act_to_the_answer_it_relies_on(p, what):
    """Whatever a service writes with: a record, a new entity, its data or a transition. The question and the write are of one act; outside it the same writes go through."""
    p.join(PRJ)
    p.people(SAM)
    asked = p.ask("QUOTA", {"scope": "organisation", "owner_id": ORG, "limits": {"tokens": 9}, "period": "MONTH", "max_live_runs": None})
    about = PRJ2 if what.startswith("it joined") else PRJ

    def put_in(k):
        with p.store.transaction() as u:
            p.eng.put_record_in(u, "a_note", k, {"k": k}, project_id=PRJ2, actor=SVC)
    doors = {"put_record": lambda k: p.eng.put_record("a_note", k, {"k": k}, project_id=PRJ2, actor=SVC, idempotency_key=k), "put_record_in": put_in,
             "record_data": lambda k: p.eng.record_data("project", PRJ2, {"note": k}, expected_version=p.get("project", PRJ2).version, project_id=PRJ2, actor=SVC, note="n"),
             "create": lambda k: p.ask("QUOTA", {"scope": "organisation", "owner_id": ORG, "limits": {"tokens": 8}, "period": "MONTH", "max_live_runs": None}),
             "transition": lambda k: p.say(asked["approval"])}

    who = TIA if "left" in what else OLA
    p.people(*[TIA] * ("left" in what))

    @quotas.one_act
    def act():
        with p.store.read() as u:
            quotas.rely(ReadView(u), about, who["id"])
        doors["put_record"](new_id("art"))                                                  # nothing changed yet: it writes
        with ThreadPoolExecutor(1) as other:
            other.submit(HAPPENS[what], p).result(60)
        for door, write in doors.items():
            with pytest.raises(PolicyDenied, match="while this was being done"):
                write(new_id("art"))
    act()
    assert p.get("approval", asked["approval"]).state == "REQUESTED"
    for write in doors.values():
        write(new_id("art"))
