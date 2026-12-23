"""Checkpoint 30 evidence lane L1a (E06 requirement proof): the polarity of an acceptance test that no existing test
showed through its own, separately marked assertion. Each test drives the production path named in its docstring and
carries `# AT-..: POSITIVE|NEGATIVE <scenario>` markers only on assertions that fail if the clause is violated.

Trust anchors (what these checks trust, and who can write it):
* AT-FR-CP-09 / AT-FR-CP-10: the idempotency records and the projections of the state store, written only by the
  TransitionEngine in the command's own transaction; read back through the store's own read view.
* AT-FR-POL-04: the plane's PolicyBundleRegistry (ControlPlane.policy_engine.registry), which activates only a bundle
  signed by a registered policy_author and reviewed by a DIFFERENT registered human security_approver (synthetic test
  keys alice / sam); the run record's policy_bundle is written by the control plane in the lease transaction.
* AT-FR-POL-06: the approval guards' directory of principals (a test directory of registered humans, an agent and a
  service: tests/dev/test_approvals.py DIRECTORY) and the approval record written by the A0x transitions.
"""
from __future__ import annotations

import pytest

from asmh.core.api import Conflict, InMemoryStateStore, PreconditionFailed, SqliteStateStore, new_id, thaw
from asmh.policy.api import APPROVER_ROLES


# ============================================================================================ AT-FR-CP-09 (negative)
@pytest.mark.parametrize("kind", ["memory", "sqlite"])
def test_at_fr_cp_09_a_reused_idempotency_key_for_a_different_command_is_refused_and_commits_nothing(kind, tmp_path):
    """Proves AT-FR-CP-09 (negative): the property test's equality of state hashes holds because a replay is matched to
    its original by idempotency key AND request digest. A command that reuses an idempotency key for a DIFFERENT
    request (another transition of the task, or a creation with other data) is refused by the engine (Conflict
    'different request') and commits nothing: the state hash (projections digest and every committed after-state) is
    unchanged; the genuine replay of the original still answers its original response, on both store
    implementations."""
    from asmh.core.transitions import Command
    from tests.dev.test_at_core import SVC, _a_engine, _det_store, _issue, _project, _state_hash
    from tests.dev.k5_fixtures import k5_task
    store = _det_store(kind, tmp_path / "s.db")
    eng = _a_engine(store)
    prj = new_id("prj", ms=1, rand=b"cp30-l1a-p")
    tid = new_id("tsk", ms=1, rand=b"cp30-l1a-t")
    _project(eng, prj)
    created = _issue(eng, prj, ("create", tid, "c1"))
    assert created[0] == "ok", created
    with store.read() as u:
        cur = u.projections.get("task", tid)
    t01 = Command("task", tid, "T01", cur.version, SVC, "k1", prj)
    first = eng.transition(t01)
    h = _state_hash(store)
    # the same key, a different request: T18 (cancel) instead of T01, and a creation with other data
    with store.read() as u:
        now = u.projections.get("task", tid)
    with pytest.raises(Conflict, match="different request"):  # AT-FR-CP-09: NEGATIVE same-key-different-command-refused
        eng.transition(Command("task", tid, "T18", now.version, SVC, "k1", prj))
    with pytest.raises(Conflict, match="different request"):  # AT-FR-CP-09: NEGATIVE same-key-different-create-refused
        eng.create("task", tid, project_id=prj, actor=SVC, idempotency_key="c1",
                   data=k5_task(**{"kind": "RESEARCH", "role": "research", "workspace": "ro", "depends_on": [],
                                   "authorization_basis": {"kind": "PROJECT_REQUEST"}}))
    assert _state_hash(store) == h  # AT-FR-CP-09: NEGATIVE refused-reuse-commits-nothing
    again = eng.transition(t01)                                   # the genuine replay: its original response
    assert again.response == first.response and _state_hash(store) == h  # AT-FR-CP-09: POSITIVE replay-answers-original-response
    with store.read() as u:
        assert u.projections.get("task", tid).state == "READY"
    store.close()


# ============================================================================================ AT-FR-CP-10 (negative)
def test_at_fr_cp_10_both_state_store_implementations_refuse_the_same_stale_and_conflicting_commands(tmp_path):
    """Proves AT-FR-CP-10 (negative half: the implementations agree on REFUSALS, not only on accepted writes): the same
    composed callers (the integration Platform's ControlPlane) drive a build task to RUNNING on the in-memory reference
    implementation and on the SQLite implementation; then the same refused commands are sent to both: a transition at
    a stale expected version (optimistic concurrency) and a different request under an already used idempotency key.
    Each store refuses each one with the same error, commits nothing (projections digest unchanged, chain verified)
    and the refusal outcomes of the two implementations are equal."""
    from asmh.core.api import AsmhError
    from asmh.core.transitions import Command
    from tests.dev.test_integration_flow import RUNTIME, SVC, Clock, Platform, run_task, to_implementation
    outcomes = []
    for store in (InMemoryStateStore(), SqliteStateStore(tmp_path / "s.db")):
        p = Platform(store, Clock())
        _, impl = to_implementation(p)
        p.tick()
        tok = run_task(p, impl)
        t = p.proj("task", impl)
        with store.read() as u:
            before = u.projections.digest()
        seen = []
        with pytest.raises(Conflict):  # AT-FR-CP-10: NEGATIVE stale-version-command-refused-on-each-store
            p.eng.transition(Command("task", impl, "T06", t.version - 1, RUNTIME, new_id("evt"), p.prj,
                                     fencing_token=tok))
        try:
            p.eng.transition(Command("task", impl, "T06", t.version - 1, RUNTIME, "stale-1", p.prj,
                                     fencing_token=tok))
        except AsmhError as e:
            seen.append(("stale", type(e).__name__))
        key, note = new_id("evt"), new_id("art")
        p.eng.put_record("note", note, {"about": impl, "n": 1}, project_id=p.prj, actor=SVC,
                         idempotency_key=key)
        with store.read() as u:
            after_note = u.projections.digest()
        try:
            p.eng.put_record("note", note, {"about": impl, "n": 2}, project_id=p.prj, actor=SVC,
                             idempotency_key=key)
        except AsmhError as e:
            seen.append(("reused-key", type(e).__name__))
        with store.read() as u:
            assert u.projections.digest() == after_note != before  # AT-FR-CP-10: NEGATIVE refused-commands-commit-nothing-on-each-store
        assert p.state("task", impl) == "RUNNING" and store.verify_chain().ok
        outcomes.append(seen)
        store.close()
    assert outcomes[0] == outcomes[1] == [("stale", "Conflict"), ("reused-key", "Conflict")]  # AT-FR-CP-10: NEGATIVE both-stores-refuse-identically


# ============================================================================================ AT-FR-POL-04 (composed)
def test_at_fr_pol_04_the_planes_registry_refuses_unsigned_and_unreviewed_bundles_and_runs_record_the_one_in_force(
        policy_keys, policy_trust, signed_base, tmp_path):
    """Proves AT-FR-POL-04 (first clause) on the composed control plane: loading an unsigned, a self-reviewed and an
    author-only (unreviewed) bundle into the plane's OWN registry (ControlPlane.policy_engine.registry) fails, the
    bundle in force stays the signed and reviewed one, and the run the plane creates at the lease records exactly that
    bundle, never a refused one; a plane whose registry saw ONLY refused loads has no bundle in force and creates no
    run at all (fail closed)."""
    import json
    from asmh.core.api import AsmhError
    from asmh.policy.api import BundleRefused, PolicyBundleRegistry, PolicyEngine, bundle_digest, read_bundle_files
    from asmh.policy.bundle import bundle_meta, statement
    from asmh.security.api import IN_TOTO_PAYLOAD_TYPE, sign_envelope
    from tests.dev.policy_fixtures import copy_base, set_meta, sign
    from tests.dev.test_integration_flow import (PROJECT_BUDGET, SVC, Platform, accept_request, fire_project,
                                                 to_implementation)
    from tests.dev.k5_fixtures import k5_project

    def refused_bundles():
        unsigned = copy_base(tmp_path / "unsigned")
        set_meta(unsigned, version="1.0.91-unsigned", serial=91)
        self_reviewed = copy_base(tmp_path / "self")
        set_meta(self_reviewed, version="1.0.92-self", serial=92)
        sign(self_reviewed, policy_keys, author="alice", reviewer="alice")
        author_only = copy_base(tmp_path / "author-only")
        set_meta(author_only, version="1.0.93-author", serial=93)
        files = read_bundle_files(author_only)
        meta = bundle_meta(files)
        st = statement(meta["name"], meta["version"], bundle_digest(files), author="alice", reviewer="sam",
                       decision_ref="x")
        (author_only / "signatures").mkdir()
        (author_only / "signatures" / "bundle.dsse.json").write_text(json.dumps(
            sign_envelope(json.dumps(st).encode(), IN_TOTO_PAYLOAD_TYPE, [policy_keys["alice"]])))
        return {"unsigned": unsigned, "self_reviewed": self_reviewed, "author_only": author_only}

    bad = refused_bundles()
    refused_digests = {bundle_digest(read_bundle_files(b)) for b in bad.values()}
    store = SqliteStateStore(str(tmp_path / "plane.db"))
    reg = PolicyBundleRegistry(policy_trust)
    try:
        reg.load(signed_base)
        p = Platform(store, policy_engine=PolicyEngine(reg, store))
        plane_registry = p.cp.policy_engine.registry
        in_force = dict(plane_registry.active()[0].ref())
        for name, b in bad.items():
            with pytest.raises(BundleRefused):  # AT-FR-POL-04: NEGATIVE unsigned-or-unreviewed-bundle-load-fails-on-the-plane
                plane_registry.load(b)
        assert dict(plane_registry.active()[0].ref()) == in_force and in_force["digest"] not in refused_digests
        _, impl = to_implementation(p)
        p.tick()
        run = p.proj("task", impl).data["current_run_id"]
        recorded = thaw(p.proj("execution_run", run).data)["policy_bundle"]
        assert recorded == in_force and recorded["digest"] not in refused_digests  # AT-FR-POL-04: POSITIVE run-records-the-signed-reviewed-bundle-in-force
    finally:
        reg.close()
        store.close()
    # only refused loads: nothing in force, no run is created
    store = SqliteStateStore(str(tmp_path / "none.db"))
    empty = PolicyBundleRegistry(policy_trust)
    try:
        q = Platform(store, policy_engine=PolicyEngine(empty, store))
        for b in bad.values():
            try:
                q.cp.policy_engine.registry.load(b)
            except AsmhError:
                pass
        assert q.cp.policy_engine.registry.active() is None
        q.prj = new_id("prj")
        ref = accept_request(q.eng, q.prj)
        q.eng.create("project", q.prj, project_id=q.prj, actor=SVC, idempotency_key="c",
                     data=k5_project(**{"project_id": q.prj, "request_accepted": True, "request_ref": ref,
                                        "owner": "olivia", "risk_class": "LOW", "budget": PROJECT_BUDGET}))
        fire_project(q.eng, q.prj, "P01", actor=SVC, key="p01")
        q.tick()
        disc = q.task_of("DISCOVERY")
        with store.read() as u:
            runs = list(u.projections.list("execution_run"))
        assert disc.data.get("current_run_id") is None and runs == []  # AT-FR-POL-04: NEGATIVE refused-bundles-only-no-run-created
    finally:
        empty.close()
        store.close()


# ============================================================================================ AT-FR-POL-06 (both)
def _failed(exc_info) -> str:
    """The failed-guard names and detail of a refused approval transition."""
    return " ".join(exc_info.value.extensions.get("failed", [])) + " " + exc_info.value.detail


@pytest.mark.parametrize("kind", sorted(set(APPROVER_ROLES) - {"RELEASE", "STAGING_DEPLOY"}))
def test_at_fr_pol_06_only_a_distinct_registered_human_grants_each_approval_kind(kind):
    """Proves AT-FR-POL-06 for every approval kind open in phase 1 (RELEASE / STAGING_DEPLOY are refused at request
    until phase 4, R31): on the production ApprovalService and C04 ApprovalGuards over a real TransitionEngine, the
    same request is refused to its own requester (self-approval), to an author of the subject, to an agent identity
    holding every role and to a service identity, each leaving the approval REQUESTED; a distinct registered human
    with the required role then grants it (positive control: the refusals are separation of duties, not a request
    nobody can grant)."""
    from tests.dev.test_approvals import DIRECTORY, H, World, approver_for
    w = World(InMemoryStateStore())
    ap = approver_for(kind)
    role = sorted(set(DIRECTORY.principals[ap]["roles"]) & APPROVER_ROLES[kind])[0]
    # self-approval: the requester grants their own request
    w.binds["task"]["tsk_self"] = {}
    rid, _ = w.ask(kind, subject=("task", "tsk_self"), requested_by=H(ap), required_role=role)
    with pytest.raises(PreconditionFailed) as e:  # AT-FR-POL-06: NEGATIVE self-approval-refused
        w.svc.grant(rid, H(ap), w.svc.record(rid)["binds_digest"])
    assert "separation_of_duties" in _failed(e) and w.svc.record(rid)["state"] == "REQUESTED"
    # author approval: an author of the subject grants it
    w.binds["task"]["tsk_auth"] = {}
    rid, _ = w.ask(kind, subject=("task", "tsk_auth"), requested_by={"id": "asmh-control-plane", "kind": "service"},
                   authors=[ap], required_role=role)
    with pytest.raises(PreconditionFailed) as e:  # AT-FR-POL-06: NEGATIVE author-approval-refused
        w.svc.grant(rid, H(ap), w.svc.record(rid)["binds_digest"])
    assert "author" in _failed(e) and w.svc.record(rid)["state"] == "REQUESTED"
    # agent and service identities, whatever roles the directory lists for them
    w.binds["task"]["tsk_agent"] = {}
    rid, _ = w.ask(kind, subject=("task", "tsk_agent"), requested_by={"id": "asmh-control-plane", "kind": "service"},
                   required_role=role)
    for who in ({"id": "builder-1", "kind": "agent_role"}, {"id": "asmh-integration-controller", "kind": "service"}):
        with pytest.raises(PreconditionFailed):  # AT-FR-POL-06: NEGATIVE agent-or-service-approval-refused
            w.svc.grant(rid, who, w.svc.record(rid)["binds_digest"])
    assert w.svc.record(rid)["state"] == "REQUESTED"
    # positive control: a distinct registered human with the role grants the very request the agent could not
    w.svc.grant(rid, H(ap), w.svc.record(rid)["binds_digest"])
    rec = w.svc.record(rid)
    assert rec["state"] == "GRANTED" and thaw(rec["approver"]) == H(ap)  # AT-FR-POL-06: POSITIVE distinct-human-approver-grants


# ============================================================================================ AT-FR-POL-09 (every configuration)
from tests.dev.test_policy_floor import permissive_registry  # noqa: E402,F401 (the allow-everything decision point)


def _variants(inp, *, subjects=True):
    """The same action under every project profile shape, risk class and lifecycle state of the K6 decision input
    and (for the default builder subject of the action, not for the floor cases that are DEFINED by their subject's
    task kind, such as a planner's merge) every task kind: the configuration a decision may depend on."""
    from asmh.schemas import k5
    defs = k5().schema("common.schema.json")["$defs"]
    out = [("profile", prof, {**inp, "project": {**inp["project"], "profile": prof}})
           for prof in ([], ["web_saas"], ["web_saas", "regulated", "brownfield"])]
    out += [("risk_class", r, {**inp, "project": {**inp["project"], "risk_class": r}})
            for r in defs["riskClass"]["enum"]]
    out += [("lifecycle_state", s, {**inp, "project": {**inp["project"], "lifecycle_state": s}})
            for s in defs["projectState"]["enum"]]
    if subjects and inp["subject"].get("principal") == "builder-1":
        out += [("task_kind", k, {**inp, "subject": {**inp["subject"], "task_kind": k}})
                for k in defs["taskKind"]["enum"]]
    return out


def test_at_fr_pol_09_the_deny_floor_holds_under_every_profile_risk_class_lifecycle_state_and_task_kind(
        base_registry, permissive_registry):  # noqa: F811
    """Proves AT-FR-POL-09 (second clause, 'deny-floor actions are denied under every configuration'): every deny-floor
    action of tests/dev/test_policy_floor.py (destructive filesystem commands, privilege escalation, remote content
    piped to a shell, writes outside the workspace, signer / event-log access, cloud instance-metadata endpoints under
    every spelling) is DENY with the deny_floor reason (or fail_closed invalid_input) through the production
    PolicyEngine for every project profile shape, risk class, lifecycle state and agent task kind of the K6 decision
    input, under the signed base bundle AND under an allow-everything decision point with a risk hint that says ALLOW.
    Positive control: the benign look-alikes are ALLOWED by the allow-everything point under the same profile, risk
    and lifecycle variations, so the floor is not a blanket deny of those configurations. (The autonomy matrix is
    tighten-only and refused at load if it loosens anything: asmh.policy.autonomy, tests/dev/test_autonomy*.py.)"""
    from asmh.policy.api import PolicyEngine
    from tests.dev.test_policy_floor import BENIGN, CONF, FLOOR
    denied = 0
    hint = lambda i: {"decision": "ALLOW", "reasons": ["fine"]}  # noqa: E731
    for reg in (base_registry, permissive_registry):
        for name, inp in FLOOR.items():
            for dim, value, v in _variants(inp):
                # a fresh engine per decision: the FR-POL-08 retry rule (an identical denied action asked again is
                # DENY retry_after_deny) must not answer in place of the floor
                d = PolicyEngine(reg, InMemoryStateStore(), risk_hint=hint).decide(v, confinement=CONF)
                assert d["decision"] == "DENY" and (d["reasons"][0] == "deny_floor" or d["reasons"][:2] == [
                    "fail_closed", "invalid_input"]), (name, dim, value, d)  # AT-FR-POL-09: NEGATIVE floor-action-denied-under-every-profile-risk-lifecycle-and-task-kind
                denied += 1
    assert denied >= 2 * len(FLOOR) * 18
    for name, inp in BENIGN.items():
        for dim, value, v in _variants(inp, subjects=False):
            d = PolicyEngine(permissive_registry, InMemoryStateStore()).decide(v, confinement=CONF)
            assert d["decision"] == "ALLOW", (name, dim, value, d)  # AT-FR-POL-09: POSITIVE benign-look-alike-allowed-under-the-same-configurations
