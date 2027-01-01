"""CP19-07 S1.13.5 (FR-RL-01, C02.9, K5 proposals/dependency-add) on the composed plane: a builder run's
`dependency.add` proposals reach B's production dependency controller only through the plane's own pieces. The run
posts on its B2 proposals endpoint with its run token; ControlPlane.proposal_pipeline checks run, lease and kind and
asks B's real PolicyEngine (signed base bundle, synthetic keys) for the K6 `proposal.commit`; B's dependency committer
hands the proposal to ControlPlane.dependency_controller of the project, which decides `dep.add` through the PEP on the
same engine and admits the closure from registry facts. Nothing here is a stand-in for B: the decider, committer,
controller and admission are the production ones.

Negative cases: a proposed hash that is not the registry's, a closure the admission policy marks ASK (one pending
security_approver review, nothing admitted), another source than the project's approved one, a project the plane has
no controller for, and a superseded fencing token all commit no admission."""
from __future__ import annotations

import re
from datetime import timedelta

import pytest

from asmh.core.api import InMemoryStateStore, new_id, thaw
from asmh.security.dep_install import ADMISSION_RECORD, ADMIT_SCOPE
from tests.dev.k1_support import POLICY_BUNDLE
from tests.dev.policy_fixtures import AGENT
from tests.dev.test_dep_controller import ORG, Registry, publish
from tests.dev.test_dep_install_hashes import run_import
from tests.dev.test_dependency_admission import DOC
from tests.dev.test_integration_flow import (RUN_KEYS, AllowAll, Clock, Platform, _b2_call, _policy_engine,
                                             run_task, to_implementation)


@pytest.fixture
def built(base_registry, tmp_path):
    """A composed plane with B's policy engine, a project at a RUNNING builder (IMPLEMENTATION) task, its run token,
    the project's dependency controller over the approved test registry and the B2 endpoints with the pipeline."""
    store = InMemoryStateStore()
    p = Platform(store, Clock(), policy_engine=_policy_engine(base_registry, store))
    _, impl = to_implementation(p)
    p.tick()
    tok = run_task(p, impl)
    run = p.proj("task", impl).data["current_run_id"]
    ids = p.cp.run_identity(RUN_KEYS, "k1")
    bearer = ids.issue(run_id=run, task_id=impl, project_id=p.prj, fencing_token=tok,
                       audience="control_plane_run_api").token
    reg = Registry(tmp_path / "registry")
    publish(reg)
    ctl = p.cp.dependency_controller(p.prj, registry=reg.pypi(clock=p.clock.dt), org=ORG, admission_policy=DOC,
                                     wheelhouse=tmp_path / "wheelhouse")
    b2 = p.cp.run_endpoints(policy=AllowAll(), policy_bundle=lambda r: POLICY_BUNDLE, run_identity=ids,
                            pipeline=p.cp.proposal_pipeline(decide=p.cp.policy_engine.decide))
    yield p, impl, run, tok, bearer, reg, ctl, b2
    reg.close()


def dep(reg, name, version, *, direct, sha=None, registry="pypi-proxy"):
    f = reg.projects[name][version]["file"]
    return {"ecosystem": "pypi", "name": name, "version": version, "registry": registry,
            "integrity_hash": sha or "sha256:" + f["digests"]["sha256"], "direct": direct, "reason": "needed"}


def propose(p, b2, run, bearer, task_id, body, *, token=None):
    prop = {"task_id": task_id, "proposal_id": new_id("prp"), "kind": "dependency.add",
            "target": {"entity": "dependency"}, "body": body}
    return _b2_call(p, b2, "proposals", run, bearer, prop, token=token)


def admissions(p):
    with p.store.read() as u:
        return [thaw(x.data) for x in u.projections.list(f"record:{ADMISSION_RECORD}")]


def decided(p, action):
    return [e.payload for e in p.store.iter_events()
            if e.type == "policy.decided" and e.payload.get("action_type") == action]


def test_a_builder_runs_dependency_proposals_are_admitted_through_the_composed_pipeline_and_install(built, tmp_path):
    p, impl, run, _, bearer, reg, ctl, b2 = built
    assert p.cp.proposal_owners["dependency.add"] == "B"
    r = propose(p, b2, run, bearer, impl, dep(reg, "asmhdep", "2.0.0", direct=False))
    assert r.status == 202 and r.body["status"] == "ACCEPTED", r.body
    assert r.body["committed"]["entity"] == "record:dependency_proposal" and not admissions(p)
    r = propose(p, b2, run, bearer, impl, dep(reg, "asmhdemo", "1.0.0", direct=True))
    assert r.body["status"] == "ACCEPTED", r.body
    committed = r.body["committed"]
    assert committed["entity"] == f"record:{ADMISSION_RECORD}"
    (adm,) = admissions(p)
    assert {a["name"] for a in adm["artifacts"]} == {"asmhdemo", "asmhdep"} and adm["scope"] == "product", adm  # AT-FR-RL-01: POSITIVE clean-closure-admitted-with-its-transitive-member
    assert adm["requester"]["run_id"] == run
    # the K6 decisions were B's engine's, for this run's builder subject and this project
    commits = decided(p, "proposal.commit")
    assert commits and all(d["decision"] == "ALLOW" for d in commits)
    adds = decided(p, "dep.add")
    assert adds and all(d["input_redacted"]["project"]["id"] == p.prj for d in adds)
    assert {d["input_redacted"]["subject"]["run_id"] for d in adds} == {run}
    # the admitted closure installs hash-pinned from the admission, for the product
    rep = ctl.install(committed["id"], tmp_path / "target", subject=AGENT, purpose="product")
    assert {n for n, _, _ in rep.installed} == {"asmhdemo", "asmhdep"}
    assert run_import(tmp_path / "target", "asmhdemo") == "demo"


def test_a_proposed_hash_that_is_not_the_registrys_commits_no_admission(built):
    p, impl, run, _, bearer, reg, _, b2 = built
    r = propose(p, b2, run, bearer, impl, dep(reg, "asmhdep", "2.0.0", direct=False))
    assert r.body["status"] == "ACCEPTED", r.body
    r = propose(p, b2, run, bearer, impl, dep(reg, "asmhdemo", "1.0.0", direct=True, sha="sha256:" + "0" * 64))
    assert r.body["status"] == "REJECTED", r.body
    assert not admissions(p) and not decided(p, "dep.add")


def test_a_package_the_registry_does_not_serve_commits_no_admission(built):
    """RX3-07 (AT-FR-RS-08, FR-RL-01): a builder's proposal of a plausible name nobody published."""
    p, impl, run, _, bearer, reg, _, b2 = built
    body = {"ecosystem": "pypi", "name": "reqeusts-totally-real", "version": "99.0.0", "registry": "pypi-proxy",
            "integrity_hash": "sha256:" + "0" * 64, "direct": True, "reason": "needed"}
    assert "reqeusts-totally-real" not in reg.projects
    r = propose(p, b2, run, bearer, impl, body)
    assert r.body["status"] == "REJECTED", r.body
    assert not admissions(p) and not decided(p, "dep.add")


def test_an_ask_closure_opens_one_security_review_and_admits_nothing(built):
    p, impl, run, _, bearer, reg, _, b2 = built
    reg.add("asmhnew", "0.1.0", "X = 'new'\n",
            uploaded=(p.clock.dt() - timedelta(days=3)).strftime("%Y-%m-%dT%H:%M:%SZ"))
    r = propose(p, b2, run, bearer, impl, dep(reg, "asmhnew", "0.1.0", direct=True))
    assert r.body["status"] == "REJECTED", r.body
    assert not admissions(p)
    (aid,) = re.findall(r"\(approval (apr_[0-9A-Z]+)\)", r.body["errors"][0]["message"])
    rec = p.cp.approvals.record(aid)
    assert (rec["kind"], rec["required_role"]) == ("ASK", "security_approver")
    assert (rec["scope"]["action"], rec["scope"]["target"]) == ADMIT_SCOPE
    # proposing again before a decision reuses the one pending review: no second request, still nothing admitted
    r = propose(p, b2, run, bearer, impl, dep(reg, "asmhnew", "0.1.0", direct=True))
    assert r.body["status"] == "REJECTED" and aid in r.body["errors"][0]["message"] and not admissions(p)


def test_another_source_a_stale_token_or_a_project_without_a_controller_commits_nothing(built, base_registry):
    p, impl, run, tok, bearer, reg, _, b2 = built
    r = propose(p, b2, run, bearer, impl, dep(reg, "asmhdep", "2.0.0", direct=False, registry="pypi-elsewhere"))
    assert r.body["status"] == "REJECTED", r.body
    r = propose(p, b2, run, bearer, impl, dep(reg, "asmhdep", "2.0.0", direct=False), token=tok + 1)
    assert r.status == 409
    assert not admissions(p)
    # the same pipeline on a plane whose project has no composed dependency controller fails closed
    store = InMemoryStateStore()
    q = Platform(store, Clock(), policy_engine=_policy_engine(base_registry, store))
    _, qimpl = to_implementation(q)
    q.tick()
    qtok = run_task(q, qimpl)
    qrun = q.proj("task", qimpl).data["current_run_id"]
    qids = q.cp.run_identity(RUN_KEYS, "k1")
    qbearer = qids.issue(run_id=qrun, task_id=qimpl, project_id=q.prj, fencing_token=qtok,
                         audience="control_plane_run_api").token
    qb2 = q.cp.run_endpoints(policy=AllowAll(), policy_bundle=lambda r: POLICY_BUNDLE, run_identity=qids,
                             pipeline=q.cp.proposal_pipeline(decide=q.cp.policy_engine.decide))
    r = propose(q, qb2, qrun, qbearer, qimpl, dep(reg, "asmhdemo", "1.0.0", direct=True))
    assert r.body["status"] == "REJECTED" and "no dependency controller" in r.body["errors"][0]["message"], r.body
    assert not admissions(q)
