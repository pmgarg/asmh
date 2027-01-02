"""Checkpoint 29, review R1 (checkpoint 28 re-review, CP27-01 / CP26-02 / CP24-04 class, exit gate E03): a replayed
permission answer is an authorization only while the run's CURRENT admission still holds.

The finding: `RunEndpoints._once` (asmh/adapters/endpoints.py) answered a request whose idempotency key it had answered
before from the stored reply, BEFORE anything was decided; the run's data admission (governance phase profile, the
owner-signed admission statement, the run's committed classes) and its run admission (stop record, rejection limit) were
re-checked only on the decision path (RunPermissionDecider.decide). So a request answered ALLOW, whose answer was lost
after the durable reply, re-sent with the SAME key after the profile was altered, the owner key revoked or the admission
record changed, was answered 200 ALLOW again with zero policy rechecks, and the runtime executed the tool. The K4 API
(asmh/api/server.py ApiApp._dispatch) put a SECOND reply cache in front of the same five B2 endpoints, keyed by the run
principal, so the HTTP route replayed the ALLOW even before the B2 endpoint was reached.

Required: on the composed B2 flow (ControlPlane.run_permissions + run_endpoints, SQLite plane, signed admission), after
the admission is invalidated a retry with the same key, a fresh key and a retry after a restart get no new affirmative
authorization and cause no effect; nothing extra is settled in the decision log on the refused path. A valid retry keeps
exactly-once semantics (the same decision id and body, no second settlement, one effect).

The review's second part (D1 boundary): the real write rule (data_admission.data_refusal and the state store's
_phase_class_gate) let ANY rewrite of an existing record that added no class commit while the profile was unusable, so
an existing product record (SPEC) got arbitrary new content from the service or the run's own agent identity. Now only
the K2 lifecycle records of a stop or cleanup (task, execution_run, approval, project) and a stop transition's own
writes are rewritten; a product record is refused (section 6).

TRUST ANCHOR of the replay recheck (RunPermissionDecider.replay_refusal, called by RunEndpoints for every stored
non-DENY permission answer before it is replayed): (1) ControlPlane.run_data_admission: the governance phase profile at
its pinned sha256 (owner-written governance file, reviewed-code pin), the plane's reviewer register (the owner's ACTIVE
OWNER_APPROVER key), the write-once record:data_admission equal to the after-state of its own hash-chained event and to
the committed project's request/repository, the run's committed task classes; (2) the engine's run admission barrier
(record:run_admission_stop, record:rejection_limit, the run's DENYs in the decision log); (3) the decision log itself:
the policy.decided event the engine settled under the request key (engine-written, hash-chained) must carry the stored
answer's decision id, decision and params digest. The stored reply (the idempotency table, written by the endpoint, any
store-level writer can insert a row) is trusted for nothing but the bytes to replay once (1)-(3) hold.
Probes: ABSENT (profile absent; a stored ALLOW for a key no decision settled), EMPTY (profile empty), OLDER COPY
(profile older copy; the project's repository changed after the signed admission), ALTERED TOGETHER WITH ITS OWN
METADATA (profile altered with its own sha256 field; admission record rewritten with its binding digest recomputed; a
stored DENY rewritten as ALLOW), ALTERNATE PATH / ROOT (profile at another path / root).
"""
from __future__ import annotations

import json
import sqlite3

import pytest

from asmh.adapters.shim import Shim, ShimConfig
from asmh.core.api import new_id, record_digest, thaw
from asmh.core.store import projection
from tests.dev.test_cp26_pol08_suspension import ALLOWED, DENIED
from tests.dev.test_cp27_run_admission import SHELL, Run, _endpoints, _plane
from tests.dev.test_cp28_profile_fail_closed import NEGATIVE_CASES, _use_profile
from tests.dev.test_integration_flow import OWNER
from tests.dev.test_run_permissions import ask_bundle  # noqa: F401  (session fixture: base bundle + shell ASK)
from tests.dev.timely import needs_timely_decisions

REQUEST_REFUSED = "REQUEST_REFUSED"
SHELL_MODIFY = ("shell", {"command": "python -m pytest -q", "network": "host"})     # MODIFY under the base bundle
ATTESTATION_CASES = ["owner-key-revoked", "admission-record-altered", "project-repository-changed"]
INVALIDATIONS = [f"profile-{c}" for c in NEGATIVE_CASES] + ATTESTATION_CASES


# ------------------------------------------------------------------------------------------------------- helpers
def _body(w, key, call):
    tool, params = call
    t = w.p.proj("task", w.impl)
    return {"run_id": w.run, "lease_id": t.data["lease_id"], "fencing_token": t.data["lease_token"],
            "idempotency_key": key, "tool": tool, "params": params, "params_digest": record_digest(params)}


def _send(w, b2, key, call, body=None):
    return b2.handle("permission", w.run, token=w.bearer, idempotency_key=key, body=body or _body(w, key, call))


def _decided(store, run, decision_id=None):
    out = [e for e in store.iter_events() if e.type == "policy.decided" and e.payload.get("run_id") == run]
    return [e for e in out if decision_id is None or e.payload.get("decision_id") == decision_id]


def _events(store):
    return len(list(store.iter_events()))


def _revoked_trust(w):
    from asmh.evals.reviewers import ReviewerTrust
    from tests.dev.k5_fixtures import synthetic_owner_key
    entry, _ = synthetic_owner_key(OWNER["id"])
    return ReviewerTrust(w.p.cp.reviewer_trust.register.revoke(entry["key_id"], "lost laptop (synthetic)"))


def _invalidate(w, case, tmp_path, monkeypatch):
    """Invalidate the run's CURRENT data admission in one of the trust-anchor ways. Returns the plane kwargs a restarted
    plane needs to see the same state (a revoked register is the plane's own composition)."""
    if case.startswith("profile-"):
        _use_profile(case[len("profile-"):], tmp_path, monkeypatch)
        return {}
    if case == "owner-key-revoked":
        w.p.cp.reviewer_trust = _revoked_trust(w)
        return {"reviewer_trust": w.p.cp.reviewer_trust}
    if case == "admission-record-altered":          # ALTERED TOGETHER WITH ITS OWN METADATA (store-level rewrite)
        with w.p.store.transaction() as u:
            cur = u.projections.get("record:data_admission", w.p.prj)
            data = thaw(cur.data)
            data["statement"]["body"]["dataset"] = {"description": "production export", "source": "crm"}
            data["dataset"] = data["statement"]["body"]["dataset"]
            rest = {k: v for k, v in data.items() if k not in ("binding_digest", "project_id")}
            data["binding_digest"] = record_digest(rest)
            u.projections.put(projection("record:data_admission", w.p.prj, cur.state, cur.version, data,
                                         cur.last_seq))
        return {}
    if case == "project-repository-changed":       # OLDER COPY: the signed admission binds the project as it was
        proj = w.p.proj("project", w.p.prj)
        w.p.cp.engine.record_data("project", w.p.prj, {"repository": "https://example.invalid/other.git"},
                                  expected_version=proj.version, project_id=w.p.prj,
                                  actor={"id": "asmh-cp", "kind": "service"}, note="repository changed")
        return {}
    raise AssertionError(case)


def _admission_refused(w):
    return w.p.cp._run_admission_problem(w.run)


def _shim(w, wire, tmp_path):
    t = w.p.proj("task", w.impl)
    cfg = ShimConfig(run_id=w.run, task_id=w.impl, project_id=w.p.prj, lease_id=t.data["lease_id"],
                     fencing_token=t.data["lease_token"], workspace=tmp_path, idle_s=60, absolute_s=600)
    stopped = []
    return Shim(cfg, wire, stop_runtime=lambda: stopped.append(True)), stopped


class LostReplyWire:
    """In-process K1 transport to the composed endpoints: the FIRST delivery is applied by the control plane (its
    decision and its durable reply committed), then `between()` runs and the answer is lost on the way back (the shim
    sees a timeout and re-sends with the SAME idempotency key)."""

    def __init__(self, b2, token, between=lambda: None):
        self.b2, self.token, self.between = b2, token, between
        self.replies = []

    def __call__(self, endpoint, key, body, timeout_s):
        r = self.b2.handle(endpoint, body["run_id"], token=self.token, idempotency_key=key, body=dict(body))
        self.replies.append((key, r.status, r.body))
        if len(self.replies) == 1:
            self.between()
            raise TimeoutError("response lost after the durable reply")
        return r.status, r.body


def _execute(shim, call, effects):
    """What the runtime does with a tool call (asmh.adapters.pi.runtime: request_permission, run only if allowed)."""
    d = shim.request_permission(*call)
    if shim.allowed(d):
        effects.append(d.get("decision_id"))
    return d


def _api(w, b2=None):
    return w.p.cp.api(run_identity=w.ids, run_endpoints=b2 or w.b2)


def _http(w, app, key, body):
    return app.handle("POST", f"/v1/runs/{w.run}/permission",
                      headers={"Idempotency-Key": key, "Authorization": f"Bearer {w.bearer}"}, body=body)


# =============================================================================== (1) same key, direct B2 delivery
@pytest.mark.parametrize("case", INVALIDATIONS)
@needs_timely_decisions
def test_r1_same_key_retry_after_admission_invalidated_gets_no_decision(tmp_path, base_registry, monkeypatch, case):
    """Reviewer's probe on the composed B2 flow: a valid signed admission, the tool call answered ALLOW (decision and
    durable reply committed), the admission invalidated, the SAME key re-sent: 409 REQUEST_REFUSED with no decision
    body (the K1 shim fails closed on it), nothing new in the decision log (no extra settlement) and no event at all.
    Pre-fix: 200 ALLOW replayed from the reply cache with zero policy rechecks."""
    w = Run(tmp_path, base_registry)
    key = "k-" + new_id("evt")
    body = _body(w, key, ALLOWED)
    r1 = _send(w, w.b2, key, ALLOWED, body)
    assert r1.status == 200 and r1.body["decision"] == "ALLOW", r1.body
    _invalidate(w, case, tmp_path, monkeypatch)
    assert _admission_refused(w) is not None                 # the invalidation is real on the plane's own check
    n_decided, n_events = len(_decided(w.p.store, w.run)), _events(w.p.store)
    r2 = _send(w, w.b2, key, ALLOWED, body)
    assert r2.status == 409 and r2.body.get("reason") == REQUEST_REFUSED, r2  # AT-NFR-PR-06: NEGATIVE replayed-allow-after-admission-invalidated-not-answered
    assert "decision" not in r2.body and "decision_id" not in (r2.body or {}).get("decision", {})
    assert len(_decided(w.p.store, w.run)) == n_decided and _events(w.p.store) == n_events


@pytest.mark.parametrize("case", ["profile-absent", "owner-key-revoked", "admission-record-altered"])
@needs_timely_decisions
def test_r1_fresh_key_after_admission_invalidated_is_one_logged_deny(tmp_path, base_registry, monkeypatch, case):
    """A FRESH key after the invalidation is decided (no replay): one logged DENY ["fail_closed",
    "data_admission_refused"], never an ALLOW; the earlier ALLOW's key still gets no decision."""
    w = Run(tmp_path, base_registry)
    k1 = "k-" + new_id("evt")
    assert _send(w, w.b2, k1, ALLOWED).body["decision"] == "ALLOW"
    _invalidate(w, case, tmp_path, monkeypatch)
    k2 = "k-" + new_id("evt")
    r = _send(w, w.b2, k2, ALLOWED)
    assert r.status == 200 and r.body["decision"] == "DENY", r.body  # AT-NFR-PR-06: NEGATIVE fresh-key-after-admission-invalidated-denied
    assert r.body["reasons"][:2] == ["fail_closed", "data_admission_refused"]
    assert len(_decided(w.p.store, w.run, r.body["decision_id"])) == 1
    assert _send(w, w.b2, k2, ALLOWED).body == r.body                 # its own replay: the same DENY, nothing new
    assert len(_decided(w.p.store, w.run, r.body["decision_id"])) == 1
    assert _send(w, w.b2, k1, ALLOWED).status == 409


@pytest.mark.parametrize("call", [SHELL_MODIFY, ALLOWED], ids=["modify", "allow"])
@needs_timely_decisions
def test_r1_every_affirmative_stored_answer_is_rechecked(tmp_path, base_registry, monkeypatch, call):
    """MODIFY (an authorization of the narrowed action) is replayed only under the current admission, as ALLOW is."""
    w = Run(tmp_path, base_registry)
    key = "k-" + new_id("evt")
    r1 = _send(w, w.b2, key, call)
    assert r1.body["decision"] in ("ALLOW", "MODIFY"), r1.body
    _invalidate(w, "profile-altered-with-metadata", tmp_path, monkeypatch)
    r2 = _send(w, w.b2, key, call)
    assert r2.status == 409 and "decision" not in r2.body, r2  # AT-NFR-PR-06: NEGATIVE replayed-modify-after-profile-altered-not-answered


@pytest.fixture
def ask_registry(policy_trust, ask_bundle):  # noqa: F811
    from asmh.policy.api import PolicyBundleRegistry
    reg = PolicyBundleRegistry(policy_trust)
    reg.load(ask_bundle)
    yield reg


@needs_timely_decisions
def test_r1_stored_ask_is_rechecked_and_replayed_while_admitted(tmp_path, ask_registry, monkeypatch):
    """ASK resolution path: a stored ASK (the run waits for its approval) is replayed with the same decision id while
    the admission holds; after the owner key is revoked the same key gets no decision (409)."""
    w = Run(tmp_path, ask_registry)
    key = "k-" + new_id("evt")
    r1 = _send(w, w.b2, key, SHELL)
    assert r1.body["decision"] == "ASK", r1.body
    assert _send(w, w.b2, key, SHELL).body == r1.body  # AT-NFR-PR-06: POSITIVE stored-ask-replayed-while-admitted
    _invalidate(w, "owner-key-revoked", tmp_path, monkeypatch)
    r3 = _send(w, w.b2, key, SHELL)
    assert r3.status == 409 and "decision" not in r3.body, r3  # AT-NFR-PR-06: NEGATIVE replayed-ask-after-key-revoked-not-answered


@needs_timely_decisions
def test_r1_admission_closed_by_the_rejection_limit_replays_no_allow(tmp_path, base_registry):
    """Admission CLOSED (the run's stop record written with its third DENY): the stored ALLOW of an earlier key gets no
    decision. (This was already refused by the serialized endpoints' at-limit check, CP25-04 / D4; kept here so the
    replay matrix names every invalidation the review listed.)"""
    w = Run(tmp_path, base_registry)
    key = "k-" + new_id("evt")
    body = _body(w, key, ALLOWED)
    assert _send(w, w.b2, key, ALLOWED, body).body["decision"] == "ALLOW"
    with w.p.cp.mutations:
        w.deny(3)
        assert w.stop_records()
        r2 = _send(w, w.b2, key, ALLOWED, body)
    assert r2.status == 409 and "decision" not in r2.body, r2  # AT-NFR-PR-06: NEGATIVE replayed-allow-after-admission-closed-not-answered


# ============================================================================ (2) the shim: lost reply, re-send
@pytest.mark.parametrize("case", ["profile-older-copy", "owner-key-revoked", "project-repository-changed"])
@needs_timely_decisions
def test_r1_shim_resend_after_lost_reply_and_invalidation_executes_nothing(tmp_path, base_registry, monkeypatch,
                                                                          case):
    """The K1 shim's own retry: the first delivery is decided ALLOW and its reply committed, the answer is lost, the
    admission is invalidated, the shim re-sends the SAME key. It gets no decision (409), answers its local fail-closed
    DENY and the tool is not executed; the decision log holds the one ALLOW and nothing else. Pre-fix: the replayed
    ALLOW was executed."""
    w = Run(tmp_path, base_registry)
    wire = LostReplyWire(w.b2, w.bearer, between=lambda: _invalidate(w, case, tmp_path, monkeypatch))
    shim, stopped = _shim(w, wire, tmp_path / "ws")
    effects = []
    n0 = len(_decided(w.p.store, w.run))
    d = _execute(shim, ALLOWED, effects)
    assert wire.replies[0][2]["decision"] == "ALLOW" and len(wire.replies) == 2
    assert effects == [] and d["decision"] == "DENY", d  # AT-NFR-PR-06: NEGATIVE shim-resend-after-invalidation-not-executed
    assert d["reasons"] == ["NO_DECISION_FAIL_CLOSED"] and wire.replies[1][1] == 409
    assert len(_decided(w.p.store, w.run)) == n0 + 1 and not stopped         # one settlement; the run is not stopped


@needs_timely_decisions
def test_r1_positive_shim_resend_after_lost_reply_is_exactly_once(tmp_path, base_registry):
    """POSITIVE control: the admission unchanged, the shim's re-send after the lost answer gets the SAME decision (same
    id, same body), the decision log holds ONE settlement for the key, and the tool runs once."""
    w = Run(tmp_path, base_registry)
    wire = LostReplyWire(w.b2, w.bearer)
    shim, _ = _shim(w, wire, tmp_path / "ws")
    effects = []
    n0 = len(_decided(w.p.store, w.run))
    d = _execute(shim, ALLOWED, effects)
    assert d["decision"] == "ALLOW" and d == wire.replies[0][2], d  # AT-NFR-PR-06: POSITIVE shim-resend-admitted-same-decision
    assert effects == [d["decision_id"]]
    assert len(_decided(w.p.store, w.run)) == n0 + 1 and len(_decided(w.p.store, w.run, d["decision_id"])) == 1


# ===================================================================================== (3) after a restart
@pytest.mark.parametrize("case", ["profile-alternate-root", "owner-key-revoked", "admission-record-altered"])
@needs_timely_decisions
def test_r1_retry_after_restart_with_admission_invalidated_gets_no_decision(tmp_path, base_registry, monkeypatch,
                                                                            case):
    """The plane restarts (new engine, endpoints and register over the same SQLite store) after the admission was
    invalidated: the durable stored ALLOW is not answered for the same key; a fresh key is one logged DENY."""
    w = Run(tmp_path, base_registry)
    key = "k-" + new_id("evt")
    body = _body(w, key, ALLOWED)
    assert _send(w, w.b2, key, ALLOWED, body).body["decision"] == "ALLOW"
    kw = _invalidate(w, case, tmp_path, monkeypatch)
    q = _plane(tmp_path / "plane.db", w.clock, base_registry, prj=w.p.prj, **kw)
    _, b2 = _endpoints(q)
    n0 = len(_decided(q.store, w.run))
    r2 = _send(w, b2, key, ALLOWED, body)
    assert r2.status == 409 and "decision" not in r2.body, r2  # AT-NFR-PR-06: NEGATIVE restart-replayed-allow-after-invalidation-not-answered
    assert len(_decided(q.store, w.run)) == n0
    fresh = _send(w, b2, "k-" + new_id("evt"), ALLOWED)
    assert fresh.body["decision"] == "DENY" and "data_admission_refused" in fresh.body["reasons"], fresh.body


@needs_timely_decisions
def test_r1_positive_retry_after_restart_is_the_same_decision(tmp_path, base_registry):
    """POSITIVE control: after a restart with the admission unchanged, the same key is answered with the same decision
    (same id and body) and nothing new is settled. Checkpoint 29 cold review P1-1: a re-send is answered only inside
    the request's answer window (K1 s2), so the restarted plane is up before the request."""
    w = Run(tmp_path, base_registry)
    key = "k-" + new_id("evt")
    body = _body(w, key, ALLOWED)
    q = _plane(tmp_path / "plane.db", w.clock, base_registry, prj=w.p.prj)
    _, b2 = _endpoints(q)
    r1 = _send(w, w.b2, key, ALLOWED, body)
    n0 = len(_decided(q.store, w.run))
    r2 = _send(w, b2, key, ALLOWED, body)
    assert r2.status == 200 and r2.body == r1.body, r2  # AT-NFR-PR-06: POSITIVE restart-replay-admitted-same-decision
    assert len(_decided(q.store, w.run)) == n0


# ============================================================================ (4) the K4 API route (HTTP surface)
@pytest.mark.parametrize("case", ["profile-empty", "owner-key-revoked"])
@needs_timely_decisions
def test_r1_k4_route_replays_no_allow_after_admission_invalidated(tmp_path, base_registry, monkeypatch, case):
    """POST /v1/runs/{runId}/permission through the K4 API (ControlPlane.api over the composed endpoints): the K4
    layer's own reply cache answered the stored ALLOW before the B2 endpoint ran (pre-fix: 200 ALLOW). Now the B2
    endpoints own their idempotency: 409 REQUEST_REFUSED, no decision."""
    w = Run(tmp_path, base_registry)
    app = _api(w)
    key = "k-" + new_id("evt")
    body = _body(w, key, ALLOWED)
    r1 = _http(w, app, key, body)
    assert r1.status == 200 and r1.body["decision"] == "ALLOW", r1.body
    _invalidate(w, case, tmp_path, monkeypatch)
    r2 = _http(w, app, key, body)
    assert r2.status == 409 and "decision" not in (r2.body or {}), r2.body  # AT-NFR-PR-06: NEGATIVE k4-route-replayed-allow-after-invalidation-not-answered
    assert r2.body.get("reason") == REQUEST_REFUSED


@needs_timely_decisions
def test_r1_positive_k4_route_retry_is_the_same_decision(tmp_path, base_registry):
    """POSITIVE control: the K4 route's retry with the admission unchanged is the same decision, settled once; a body
    changed under the same key is still 409 (the B2 endpoint's own idempotency)."""
    w = Run(tmp_path, base_registry)
    app = _api(w)
    key = "k-" + new_id("evt")
    body = _body(w, key, ALLOWED)
    r1 = _http(w, app, key, body)
    r2 = _http(w, app, key, body)
    assert r2.status == 200 and r2.body == r1.body, r2.body  # AT-NFR-PR-06: POSITIVE k4-route-retry-admitted-same-decision
    assert len(_decided(w.p.store, w.run, r1.body["decision_id"])) == 1
    other = {**body, "params": {"path": "README9.md"}, "params_digest": record_digest({"path": "README9.md"})}
    assert _http(w, app, key, other).status == 409


# ===================================================== (5) trust anchor: the stored reply itself is not trusted
def _sqlite_rewrite_reply(path, scope, key, mutate=None, insert=None):
    """A store-level writer rewrites (delete + insert: the table refuses UPDATE) or inserts an idempotency row."""
    con = sqlite3.connect(str(path))
    try:
        if insert is not None:
            con.execute("INSERT INTO idempotency(scope, key, request_digest, response) VALUES (?,?,?,?)",
                        (scope, key, insert[0], json.dumps(insert[1])))
        else:
            digest, resp = con.execute("SELECT request_digest, response FROM idempotency WHERE scope=? AND key=?",
                                       (scope, key)).fetchone()
            resp = mutate(json.loads(resp))
            con.execute("DELETE FROM idempotency WHERE scope=? AND key=?", (scope, key))
            con.execute("INSERT INTO idempotency(scope, key, request_digest, response) VALUES (?,?,?,?)",
                        (scope, key, digest, json.dumps(resp)))
        con.commit()
    finally:
        con.close()


def test_r1_a_stored_deny_rewritten_as_allow_is_not_answered(tmp_path, base_registry):
    """ALTERED TOGETHER WITH ITS OWN METADATA: a store-level writer rewrites the stored DENY of a key as ALLOW (same
    decision id, same request digest). The decision log settled DENY for that key: no decision is answered (409).
    Pre-fix: 200 ALLOW from the forged row."""
    w = Run(tmp_path, base_registry)
    key = "k-" + new_id("evt")
    body = _body(w, key, DENIED)
    r1 = _send(w, w.b2, key, DENIED, body)
    assert r1.body["decision"] == "DENY"

    def forge(resp):
        resp["body"] = {k: v for k, v in resp["body"].items() if k != "reasons"} | {"decision": "ALLOW",
                                                                                     "reasons": ["tool_registered"]}
        return resp
    _sqlite_rewrite_reply(tmp_path / "plane.db", f"b2:{w.run}:permission", key, mutate=forge)
    r2 = _send(w, w.b2, key, DENIED, body)
    assert r2.status == 409 and "decision" not in r2.body, r2  # AT-NFR-PR-06: NEGATIVE forged-stored-allow-not-answered


def test_r1_a_stored_allow_for_a_key_nothing_settled_is_not_answered(tmp_path, base_registry):
    """ABSENT: a store-level writer inserts a stored ALLOW (well-formed, with the request's own digest) for a key the
    decision log never settled. No decision is answered and nothing is settled for it. Pre-fix: 200 ALLOW."""
    w = Run(tmp_path, base_registry)
    w.allow(1)                                                      # the run is live and decided before
    key = "k-" + new_id("evt")
    body = _body(w, key, ALLOWED)
    fake = {"decision_id": new_id("pol"), "decision": "ALLOW", "reasons": ["tool_registered"],
            "params_digest": body["params_digest"], "bundle": {"version": "x", "digest": "sha256:" + "1" * 64}}
    _sqlite_rewrite_reply(tmp_path / "plane.db", f"b2:{w.run}:permission", key,
                          insert=(record_digest(body), {"status": 200, "body": fake}))
    n0 = len(_decided(w.p.store, w.run))
    r = _send(w, w.b2, key, ALLOWED, body)
    assert r.status == 409 and "decision" not in r.body, r  # AT-NFR-PR-06: NEGATIVE stored-allow-without-settlement-not-answered
    assert len(_decided(w.p.store, w.run)) == n0


# ============================================== (6) the real write rule while the profile is unusable (D1 boundary)
def _direct_rewrite(st, prj, entity_id, data, version):
    """A writer of the state store itself (no engine): the record's next version."""
    from asmh.core.eventlog import EventDraft
    from asmh.core.transitions import CREATED_TYPE
    after = {"entity_type": "record:note", "entity_id": entity_id, "state": "RECORDED", "version": version,
             "data": data}
    with st.transaction() as u:
        u.events.append(EventDraft(prj, CREATED_TYPE, "record:note", entity_id, {"id": "asmh-cp", "kind": "service"},
                                   {"projection": after}, subject_version=version,
                                   idempotency_key=f"note:{entity_id}:{version}"))


@pytest.mark.parametrize("case", ["absent", "altered-with-metadata", "older-copy"])
def test_r1_write_rule_refuses_product_rewrites_and_keeps_stop_cleanup(tmp_path, base_registry, monkeypatch, case):
    """The engine's and the store's REAL write rule (asmh.core.data_admission.data_refusal, asmh.core.store
    _phase_class_gate) while the profile is unusable. Checkpoint 28 D1 let a stop rewrite existing records without
    adding a class; it let ANY such rewrite through, so an existing product record (SPEC) got new content from the
    service and from the run's own agent identity, through the engine and directly in the store. Now: a product record
    is rewritten only inside a stop transition; the K2 lifecycle records of a stop or cleanup (task, run, approval,
    project) and the run's stop itself (T07 at its limit, with its escalation audit record) still commit; a new product
    record and a class added are refused as before. Pre-fix: the product rewrites committed."""
    from asmh.core.api import PolicyDenied
    from asmh.core import data_admission as DA
    from tests.dev.test_cp26_pol08_suspension import settle
    w = Run(tmp_path, base_registry)
    eng, st = w.p.cp.engine, w.p.store
    svc, agent = {"id": "asmh-cp", "kind": "service"}, {"id": w.impl, "kind": "agent_role"}
    nid = new_id("art")
    eng.put_record("note", nid, {"data_class": "SPEC", "text": "v1"}, project_id=w.p.prj, actor=svc,
                   idempotency_key="n1")
    _use_profile(case, tmp_path, monkeypatch)
    for i, actor in enumerate((svc, agent)):
        with pytest.raises(PolicyDenied, match="phase profile"):  # AT-NFR-PR-06: NEGATIVE profile-problem-product-record-rewrite-refused
            eng.put_record("note", nid, {"data_class": "SPEC", "text": f"arbitrary new content {i}"},
                           project_id=w.p.prj, actor=actor, idempotency_key=f"n2-{i}", expected_version=1)
    with pytest.raises(PolicyDenied, match="phase profile"):  # AT-NFR-PR-06: NEGATIVE profile-problem-direct-store-product-rewrite-refused
        _direct_rewrite(st, w.p.prj, nid, {"data_class": "SPEC", "text": "direct", "project_id": w.p.prj}, 2)
    assert w.p.proj("record:note", nid).data["text"] == "v1" and w.p.proj("record:note", nid).version == 1
    with pytest.raises(PolicyDenied, match="phase profile"):
        eng.put_record("note", new_id("art"), {"data_class": "SPEC", "text": "new"}, project_id=w.p.prj, actor=svc,
                       idempotency_key="n3")
    with DA.stop_scope("T07"):                                 # a stop transition's own rewrite still commits
        assert DA.data_refusal("record:note", {"data_class": "SPEC"}, "RECORDED", 1,
                               previous={"data_class": "SPEC"}) is None
    assert DA.data_refusal("record:note", {"data_class": "SPEC"}, "RECORDED", 1, previous={"data_class": "SPEC"})
    t = w.p.proj("task", w.impl)
    # checkpoint 30 (CP26-02, re-review "K2 rewrite scope judgment"): only the stop / lifecycle bookkeeping FIELDS of a
    # task commit; an arbitrary same-class field (pre-fix: committed as "bookkeeping") is refused
    with pytest.raises(PolicyDenied, match="phase profile"):
        eng.record_data("task", w.impl, {"note_rewrite": True}, expected_version=t.version, project_id=w.p.prj,
                        actor=svc, note="not bookkeeping: an arbitrary field")
    eng.record_data("task", w.impl, {"last_failure": {"source": "bookkeeping", "run_id": w.run}},
                    expected_version=t.version, project_id=w.p.prj, actor=svc,
                    note="lifecycle bookkeeping without a new class")
    assert w.p.proj("task", w.impl).data["last_failure"]["run_id"] == w.run  # AT-NFR-PR-06: POSITIVE profile-problem-lifecycle-rewrite-commits
    w.deny(3)
    settle(w.p)
    assert w.p.state("task", w.impl) == "SUSPENDED"  # AT-NFR-PR-06: POSITIVE profile-problem-stop-still-commits
