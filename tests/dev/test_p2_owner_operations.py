"""Phase 2 owner decisions 12 and 13 (2026-12-24): the K4 operations for research sources, research depth, environments and the
review of a regression scenario, through the HTTP API and the CLI of the composed phase 2 plane.

The overlay CR-0054 is in force as CR-0040 is: name and pinned bytes in asmh.policy.authz. The first test withdraws it: then the
operations do not exist. The last one runs a phase 1 plane, which has the paths and answers none of them.

What the checks trust: the identity the API verified, the plane's own directory for the role, and for a stored catalogue the
hash-chained event that wrote it. Only plane code writes that event. Probed: the operation absent; a token role the directory does
not give; an agent's token; no, a stale and a used If-Match; a catalogue record altered, older, written by a service, in somebody's
name, for a person who is no longer an owner, and one read after the overlay is withdrawn; a task of another project."""
from __future__ import annotations

import hashlib
import io
import json
from pathlib import Path

import pytest

from asmh.api.cli import COMMANDS, main as cli
from asmh.api.http import serve_in_thread
from asmh.core.api import AsmhError, InMemoryStateStore, ValidationError, new_id, thaw
from asmh.policy import authz as A
from asmh.policy.api import Directory, HumanToken, RunToken
from asmh.sched.phase2_product import ProductDefects
from asmh.sched.research_decisions import CATALOG_RECORD, catalog_id, owner_catalog
from tests.dev import test_integration_flow as IF
from tests.dev import test_product_validation as TPV
from tests.dev.phase2_research_world import PG_DOC, settings
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401
from tests.dev.test_p2_statements_composed import maintain
from tests.dev.test_phase2_research import plane  # noqa: F401
from tests.dev.test_structural_conformance import state_digest
from tests.dev.test_phase2_research_sources import ORG, OWN, desk, in_force  # noqa: F401

V1, V2, V3, V4 = "1" * 40, "2" * 40, "3" * 40, "4" * 40  # the builds: a session names a full source commit

NAME, WITHDRAW = "CR-0054.k4-owner-operations.json", "CR-0068.k4-withdraw-regression.json"
PATHS = {("GET", "/v1/projects/{projectId}/research/sources"), ("PUT", "/v1/projects/{projectId}/research/sources"),
         ("POST", "/v1/projects/{projectId}/tasks/{id}:research-depth"), ("PUT", "/v1/projects/{projectId}/environments"),
         ("GET", "/v1/projects/{projectId}/regression-scenarios"), ("POST", "/v1/projects/{projectId}/regression-scenarios/{id}:review"),
         ("POST", "/v1/projects/{projectId}/regression-scenarios/{id}:withdraw")}                # the last one by CR-0068
NO_PROD = [{"name": "production", "kind": "PRODUCTION", "production": "NONE"}]
PROD = [{"name": "production", "kind": "PRODUCTION", "hosts": ["app.example.com"]}]
# mallory: an authentic token claiming roles that the plane's directory does not give
ROLES = {"olivia": {"owner"}, "rita": {"reviewer"}, "pat": {"product_owner"}, "sam": {"security_approver"},
         "mallory": {"owner", "reviewer", "security_approver"}}


@pytest.fixture
def withdrawn(monkeypatch):
    monkeypatch.setattr(A, "K4_OVERLAYS", tuple(n for n in A.K4_OVERLAYS if n not in (NAME, WITHDRAW)))
    A.enforced_cache_clear()
    yield
    monkeypatch.undo()
    A.enforced_cache_clear()


class Terminal:
    def __init__(self, cp, prj):
        cp.directory.principals.setdefault("sam", {"kind": "human", "roles": ["security_approver"]})
        self.prj = prj
        tokens = {n: HumanToken(n, project_roles={prj: frozenset(r)}) for n, r in ROLES.items()}
        tokens["agent"] = RunToken("run_01J00000000000000000000001", prj, 1)
        self.srv, self.url = serve_in_thread(cp.api(verify_token=tokens.get))

    def __call__(self, who, group, verb, *ids, body=None, **opts):
        out = io.StringIO()
        argv = ["--url", self.url, "--token", who, group, verb, self.prj, *ids]
        argv += [] if body is None else ["--body", json.dumps(body)]
        for k, v in opts.items():
            argv += [f"--{k.replace('_', '-')}", v]
        code = cli(argv, out=out)
        r = json.loads(out.getvalue())
        return r if code == 0 else r["status"]


@pytest.fixture
def terminal():
    made = []

    def make(cp, prj):
        made.append(Terminal(cp, prj))
        return made[-1]
    yield make
    for t in made:
        t.srv.shutdown()
        t.srv.server_close()


# ---------------------------------------------------------------------------------------------------- in force or not
def test_without_the_overlay_no_operation_exists_and_a_catalogue_recorded_this_way_opens_nothing(withdrawn, desk, terminal):  # noqa: F811
    assert NAME not in A.K4_OVERLAYS and not PATHS & {(o.method, o.path) for o in A.operations()}
    assert PATHS <= set(COMMANDS.values())
    f, res, _ = desk()
    t = terminal(f.cp, f.prj)
    assert t("olivia", "research", "sources") == 404
    assert t("olivia", "research", "set-sources", body=OWN, if_match='"0"') == 404
    assert t("olivia", "research", "depth", res, body={"level": 3}) == 404
    assert t("olivia", "environments", "set", body={"environments": NO_PROD}) == 404
    assert t("olivia", "regressions", "list") == 404
    assert t("olivia", "regressions", "decide", "x", body={"decision": "REJECT", "reason": "no"}) == 404
    assert t("olivia", "regressions", "withdraw", "x", body={"reason": "no"}) == 404
    body = {"project_id": f.prj, "decision": "CATALOG", "replaces": {"version": 0, "digest": None},
            "content": {"catalog": OWN["catalog"], "extra_allow": []}, "decided_by": "olivia", "decided_at": "2026-12-24T00:00:00Z"}
    f.p.eng.put_record(CATALOG_RECORD, catalog_id(f.prj), {"api": body}, project_id=f.prj, actor={"id": "olivia", "kind": "human"},
                       idempotency_key="past-the-api")
    assert owner_catalog(f.cp, f.prj) == (True, None) and in_force(f) == {}


@pytest.mark.parametrize("name, paths, schemas", [(NAME, {x for x in PATHS if not x[1].endswith(":withdraw")}, 4),
                                                  (WITHDRAW, {x for x in PATHS if x[1].endswith(":withdraw")}, 1)])
def test_each_overlay_adds_only_these_human_operations(name, paths, schemas):
    raw = (Path(A.__file__).parents[1] / "core/overlays" / name).read_bytes()
    ov = json.loads(raw)
    doc, added = A.apply_k4_overlay(A.openapi(), ov)
    base = A.openapi()["paths"]
    assert {k: v for k, v in doc["paths"].items() if k in base} == base
    got = {(o.method, o.path): o for o in A.operations(doc) if o.path in ov["add_paths"]}
    assert set(got) == paths and all(o.principal == "human" for o in got.values()) and len(added) == schemas
    assert paths <= {(o.method, o.path) for o in A.operations()}
    # only the pinned bytes, and only on the frozen document they name
    assert hashlib.sha256(raw).hexdigest() == A.K4_OVERLAY_SHA256[name] and A.read_k4_overlay(name) == ov
    with pytest.raises(ValidationError):
        A.apply_k4_overlay(A.openapi(), {**ov, "base_sha256": "0" * 64})


# ---------------------------------------------------------------------------------------------------- 12: research
def test_the_owner_opens_the_web_with_the_operation_and_the_signed_file_still_works(desk, terminal):  # noqa: F811
    f, res, d = desk()
    t = terminal(f.cp, f.prj)
    run, tok = f.start(res)
    first = t("olivia", "research", "sources")
    assert first["replaces"] == {"version": 0, "digest": None} and first["in_force"]["catalog"] == {}
    for who in ("rita", "pat", "mallory", "agent"):
        assert t(who, "research", "sources") == 403
        assert t(who, "research", "set-sources", body=OWN, if_match=first["etag"]) == 403
    assert t("olivia", "research", "set-sources", body=OWN) == 400                                  # no If-Match
    assert t("olivia", "research", "set-sources", body=OWN, if_match='"1"') == 412
    assert t("olivia", "research", "set-sources", body={**OWN, "decided_by": "olivia"}, if_match=first["etag"]) == 400
    metadata = {"catalog": {"X": {"quality": "PRIMARY_OFFICIAL", "domains": ["169.254.169.254"]}}}
    assert t("olivia", "research", "set-sources", body=metadata, if_match=first["etag"]) == 400
    assert owner_catalog(f.cp, f.prj) == (False, None)                                              # nothing so far
    signed_before = d.catalog({"catalog": {}})                                                      # signed on version 0
    second = t("olivia", "research", "set-sources", body=OWN, if_match=first["etag"])
    assert set(second["in_force"]["catalog"]) == {ORG} and second["etag"] != first["etag"]
    assert "lost updates" in f.research.fetch(run, tok, PG_DOC)                                     # the run reads it now
    assert t("olivia", "research", "set-sources", body={"catalog": {}}, if_match=first["etag"]) == 412    # a used ETag
    # the signed file and the operation replace each other, each only on the state it was taken on
    assert "refused" in d.place(signed_before)[0] and set(in_force(f)) == {ORG}
    d.job()
    assert d.place(d.catalog({"catalog": {}}))[0] == "applied decision.json" and in_force(f) == {}
    assert t("olivia", "research", "set-sources", body=OWN, if_match=second["etag"]) == 412
    now = t("olivia", "research", "sources")
    assert now["replaces"]["version"] == 2
    assert t("olivia", "research", "set-sources", body=OWN, if_match=now["etag"])["replaces"]["version"] == 3


def test_a_stored_catalogue_that_is_not_the_owners_own_committed_write_opens_nothing(desk, terminal):  # noqa: F811
    f, res, _ = desk(settings())                                            # a deployment catalogue exists: no fallback to it
    t = terminal(f.cp, f.prj)
    t("olivia", "research", "set-sources", body=OWN, if_match=t("olivia", "research", "sources")["etag"])
    assert set(in_force(f)) == {ORG}
    rid = catalog_id(f.prj)

    def record():
        with f.p.store.read() as u:
            return u.projections.get(f"record:{CATALOG_RECORD}", rid)
    good = thaw(record().data)["api"]
    olivia = {"id": "olivia", "kind": "human"}
    evil = {"catalog": {"Evil": {"quality": "PRIMARY_OFFICIAL", "domains": ["evil.example.com"]}}, "extra_allow": []}

    def put(body, actor, **more):
        p = record()
        now = {"version": p.version, "digest": None}
        f.p.eng.put_record(CATALOG_RECORD, rid, {"api": {**body, "replaces": body.get("replaces") or now}, **more}, project_id=f.prj,
                           actor=actor, idempotency_key=f"t:{p.version}", expected_version=p.version)
    fresh = {k: v for k, v in good.items() if k != "replaces"}
    for body, actor, more in (({**fresh, "content": evil}, IF.SVC, {}),                              # in the owner's name
                              ({**fresh, "content": evil}, {"id": "pat", "kind": "human"}, {}),
                              ({**fresh, "decided_by": "pat"}, {"id": "pat", "kind": "human"}, {}),  # a person who is no owner
                              (good, olivia, {}),                                                    # the older one, put back
                              ({**fresh, "project_id": "prj_01J00000000000000000000000"}, olivia, {}),
                              (fresh, olivia, {"signed": {}})):
        put(body, actor, **more)
        assert owner_catalog(f.cp, f.prj) == (True, None) and in_force(f) == {}, (body, actor)
    put(fresh, olivia)
    assert set(in_force(f)) == {ORG}
    f.cp.directory.principals["olivia"] = {"kind": "human", "roles": ["reviewer"]}                  # no owner any more
    try:
        assert in_force(f) == {}
    finally:
        f.cp.directory.principals["olivia"] = {"kind": "human", "roles": ["owner"]}
    assert set(in_force(f)) == {ORG}


def test_the_depth_is_raised_at_once_and_lowered_only_after_the_review(plane, terminal):  # noqa: F811
    f = plane()
    res = f.new_product()
    f.step()
    t = terminal(f.cp, f.prj)
    for who in ("rita", "mallory", "agent"):
        assert t(who, "research", "depth", res, body={"level": 3}) == 403
    assert t("olivia", "research", "depth", res, body={"level": 4}) == 400 and t("olivia", "research", "depth", res) == 400
    assert t("olivia", "research", "depth", new_id("tsk"), body={"level": 3}) == 404
    assert t("olivia", "research", "depth", res, body={"level": 1}) == {"status": "REVIEW_REQUESTED", "level": 2}
    assert f.depth(res)["level"] == 2
    (apr,) = [a for a in f.p.listing("approval") if a.data.get("kind") == "REVIEW" and a.state == "REQUESTED"]
    f.p.grant(apr.entity_id, IF.REVIEWER)
    assert t("olivia", "research", "depth", res, body={"level": 1}) == {"status": "APPLIED", "level": 1}
    assert f.depth(res)["override"]["by"] == {"id": "olivia", "kind": "human"}
    assert t("olivia", "research", "depth", res, body={"level": 3}) == {"status": "APPLIED", "level": 3}


def test_who_asked_for_a_lower_depth_never_grants_its_review(plane, terminal):  # noqa: F811
    """Review 4, R4B-1: a person who is owner and reviewer asks and then grants their own REVIEW through the plane."""
    f = plane()
    res = f.new_product()
    f.step()
    t = terminal(f.cp, f.prj)
    f.cp.directory.principals["olivia"] = {"kind": "human", "roles": ["owner", "reviewer"]}
    try:
        assert t("olivia", "research", "depth", res, body={"level": 1})["status"] == "REVIEW_REQUESTED"
        (apr,) = [a for a in f.p.listing("approval") if a.data.get("kind") == "REVIEW" and a.state == "REQUESTED"]
        assert len(f.p.listing("record:research_depth_request")) == 1 and tuple(apr.data["authors"]) == ("olivia",)
        with pytest.raises(AsmhError) as e:
            f.p.grant(apr.entity_id, IF.OWNER)
        assert "requester or an author" in f"{e.value} {getattr(e.value, 'extensions', '')}"
        assert t("olivia", "research", "depth", res, body={"level": 1}) == {"status": "REVIEW_REQUESTED", "level": 2}
        f.p.grant(apr.entity_id, IF.REVIEWER)                                                        # another person may
        assert t("olivia", "research", "depth", res, body={"level": 1}) == {"status": "APPLIED", "level": 1}
    finally:
        f.cp.directory.principals["olivia"] = {"kind": "human", "roles": ["owner"]}


def test_the_depth_needs_the_owners_role_in_the_planes_directory(plane, terminal):  # noqa: F811
    """Review 4, R4B-2: the token says owner, the directory says architect or expert (C09.1 lets both raise a depth, CR-0054
    gives this operation to the owner)."""
    f = plane()
    res = f.new_product()
    f.step()
    t = terminal(f.cp, f.prj)
    try:
        for role in ("architect", "expert", "reviewer"):
            f.cp.directory.principals["mallory"] = {"kind": "human", "roles": [role]}
            for level in (1, 3):
                assert t("mallory", "research", "depth", res, body={"level": level}) == 403
    finally:
        del f.cp.directory.principals["mallory"]
    assert f.depth(res)["level"] == 2 and f.p.listing("record:research_depth_request") == []


# ---------------------------------------------------------------------------------------------------- 13: environments, scenarios
def test_the_owner_or_a_security_approver_states_the_environments(terminal):
    p = IF.Platform(InMemoryStateStore(), directory=Directory({k: dict(v) for k, v in IF.DIRECTORY.principals.items()}), deployed_phase=2)
    IF.to_requirements(p)
    t = terminal(p.cp, p.prj)
    for who in ("rita", "pat", "mallory", "agent"):
        assert t(who, "environments", "set", body={"environments": NO_PROD}) == 403
    for bad in ([], [{"name": "test", "kind": "TEST"}], NO_PROD + PROD):
        assert t("olivia", "environments", "set", body={"environments": bad}) == 400
    assert t("olivia", "environments", "set", body={"environments": NO_PROD})["recorded_by"] == {"id": "olivia", "kind": "human"}
    assert p.cp.phase2.trajectory.production_hosts(p.prj) == []
    assert t("sam", "environments", "set", body={"environments": PROD})["recorded_by"]["id"] == "sam"
    assert p.cp.phase2.trajectory.production_hosts(p.prj) == ["app.example.com"]


def test_a_reviewer_lists_and_decides_regression_scenarios(terminal):
    from tests.dev import test_p2_product_defects as TD
    p = TD.world(InMemoryStateStore())
    for who, role in (("olivia", "owner"), ("rita", "reviewer"), ("pat", "product_owner")):
        p.cp.directory.principals.setdefault(who, {"kind": "human", "roles": [role]})
    s = TD.service(p, {V1: ["DEAD_CONTROL:add-expense", "BROKEN_OP:list_expenses"]})
    s.validate(TPV.Snap(V1), "INCREMENT", TD.REQV, environment=TD.ENV)
    maintain(p)
    t = terminal(p.cp, p.prj)
    for who in ("pat", "mallory", "agent"):
        assert t(who, "regressions", "list") == 403
        assert t(who, "regressions", "decide", "x", body={"decision": "REJECT", "reason": "no"}) == 403
    items = t("rita", "regressions", "list")["items"]
    first, second = (i["id"] for i in items[:2])
    assert {i["status"] for i in items} == {"PROPOSED"} and items[0]["defect"] and TD.binding(p) in items[0]["bindings"]
    ok = {"decision": "ACCEPT", "reason": "a defect of this criterion", **items[0]["bindings"][0]}
    for sid, bad, status in ((first, {**ok, "criterion": "req_other.AC1"}, 400), (first, {**ok, "reason": " "}, 400),
                             (first, {**ok, "by": "olivia"}, 400), (first, {"decision": "MAYBE", "reason": "x"}, 400), ("nothing", ok, 404)):
        assert t("rita", "regressions", "decide", sid, body=bad) == status, bad
    assert ProductDefects(p.cp, p.prj).phase2.suite(p.prj).entries[first].status == "PROPOSED"
    done = t("rita", "regressions", "decide", first, body=ok)
    assert done["review"]["by"]["id"] == "rita" and done["status"] != "PROPOSED"
    assert t("olivia", "regressions", "decide", second, body={"decision": "SPEC_GAP", "reason": "not required"})["status"] == "REJECTED"
    assert t("olivia", "regressions", "decide", second, body=ok) == 400                    # decided once


def test_a_reviewer_withdraws_an_admitted_regression_test(terminal):
    """CR-0068 over the API: the roles, the reason, the state of the test and of the defect."""
    from tests.dev import test_p2_product_defects as TD
    p = TD.world(InMemoryStateStore())
    for who, role in (("olivia", "owner"), ("rita", "reviewer"), ("pat", "product_owner")):
        p.cp.directory.principals.setdefault(who, {"kind": "human", "roles": [role]})
    s = TD.service(p, {V1: ["DEAD_CONTROL:add-expense"], V3: ["DEAD_CONTROL:add-expense"]})
    _d, sid, _f, _l = TD.cycle(p, s, TPV.Snap(V1), TPV.Snap(V2), "INCREMENT")
    t, why = terminal(p.cp, p.prj), {"reason": "the button was removed on purpose"}
    for who in ("pat", "mallory", "agent"):
        assert t(who, "regressions", "withdraw", sid, body=why) == 403
    for bad in ({}, {"reason": ""}, {"reason": " "}, {**why, "by": "olivia"}, {**why, "defect": "CLOSED"}):
        assert t("rita", "regressions", "withdraw", sid, body=bad) == 400, bad
    assert t("rita", "regressions", "withdraw", "nothing", body=why) == 404
    assert s.validate(TPV.Snap(V3), "INCREMENT", TD.REQV, environment=TD.ENV).verdict == "FAIL"
    assert t("rita", "regressions", "withdraw", sid, body=why) == 409                       # the defect came back: open again
    assert s.validate(TPV.Snap(V4), "INCREMENT", TD.REQV, environment=TD.ENV).verdict == "PASS"
    done = t("rita", "regressions", "withdraw", sid, body=why)
    assert done["status"] == "WITHDRAWN" and done["withdrawal"]["by"]["id"] == "rita" and done["withdrawal"]["reason"] == why["reason"]
    assert t("olivia", "regressions", "withdraw", sid, body=why) == 400                     # once


def test_a_claim_check_is_not_decided_by_the_api(plane, terminal):  # noqa: F811
    """CR-0067: that operation shows no claim and no quote. The signed packet stays the way (test_reviewer_cli)."""
    from tests.dev.test_phase2_research_level2 import first_run, node, plan_of
    f = plane()
    first_run(f, plan_of(f, node("ST-1", status="SUCCEEDED")), [f.bodies().pg_claim(subtasks=["ST-1"])])
    f.step()
    job = f.check_job()
    f.cp.directory.principals["quinn"] = {"kind": "human", "roles": ["qa"]}
    before, t = state_digest(f.p.store), terminal(f.cp, f.prj)
    for verdict in ("PASS", "FAIL"):
        assert t("rita", "verification", "decide", job, body={"verdict": verdict, "rationale": "looks right"}) == 412
    assert state_digest(f.p.store) == before


def test_phase_1_answers_none_of_them_and_nothing_changes(terminal):
    p = IF.Platform(InMemoryStateStore(), deployed_phase=1)
    IF.to_requirements(p)
    t = terminal(p.cp, p.prj)
    before = state_digest(p.store)
    asked = [(("research", "sources"), {}), (("research", "set-sources"), {"body": OWN, "if_match": '"0"'}),
             (("research", "depth", p.prj.replace("prj_", "tsk_")), {"body": {"level": 3}}),
             (("environments", "set"), {"body": {"environments": NO_PROD}}), (("regressions", "list"), {}),
             (("regressions", "decide", "x"), {"body": {"decision": "REJECT", "reason": "no"}}),
             (("regressions", "withdraw", "x"), {"body": {"reason": "no"}})]
    assert len(asked) == len(PATHS)
    for argv, opts in asked:
        assert t("olivia", *argv, **opts) == 503, argv
        assert t("mallory" if argv[0] != "research" else "rita", *argv, **opts) in (403, 503), argv
    assert state_digest(p.store) == before
