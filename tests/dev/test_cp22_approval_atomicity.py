"""Checkpoint 22 CP21-01 (parents CP20-01 / CP19-05): an approval decision and its attribution are ONE durable write.

A01/A02 (and W01/W02) used to commit the transition and then, in a second transaction, the decision's attribution
(``approver``, ``decided_at``). A process lost between the two left a terminal GRANTED/DENIED approval without an
attributable reviewer; the qualification packet's replay of the ORIGINAL signed decision then refused it as a
contradiction ("already GRANTED") and reconciliation asked the test again instead of recovering it.

The crash here is injected at the persistent store's commit boundary of the decision transaction itself (the
transaction that appends the A01/A02 event), before and after its COMMIT, and at every durable write of a packet
batch; in a separate process it is a real ``os._exit`` at that point. Every restart reopens the SQLite file
(chain verified, projections rebuilt from the log) and replays the same signed decision.

Proven: exact attribution (approver, decided_at and the binding to the exact signed decision item, committed with the
transition), one terminal event per valid item, recoverability from every crash point, refusal of unauthorised
decisions and bindings, no lost or duplicated signed decision, partial batches never reported as complete, concurrent
deciders/recoverers (threads and processes) commit exactly once, and a composed qualification trial on a persistent
store finishes after a crash inside the decision commit."""
from __future__ import annotations

import json
import os
import subprocess
import sys
import threading
import time
from contextlib import contextmanager
from pathlib import Path
from unittest import mock

import pytest

import asmh.evals.test_review_packet as trp
from asmh.core.interfaces import Conflict, PolicyDenied, PreconditionFailed, ValidationError, record_digest
from asmh.core.store import SqliteStateStore
from asmh.core.transitions import Command, TransitionEngine, rebuild
from asmh.evals.reviewers import ReviewerRegister, ReviewerTrust
from asmh.evals.test_review_packet import (DECISION_FILE, GENERATION_RECORD, QUALIFICATION_SUBJECT,
                                           QualificationTestReview)
from asmh.policy.api import (ApprovalGuards, ApprovalService, binds_digest, canonical_binds, dispatch_by_machine,
                             make_effects)
from tests.dev.policy_fixtures import PRJ
from tests.dev.test_approvals import ALL_PREDICATES, DIRECTORY, IN_TXN, Clock, H
from tests.dev.test_cp19_qualification_test_review import owner  # noqa: F401 (fixture)
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401 (B's synthetic-key fixtures)
from tests.dev.test_integration_flow import evidence, store  # noqa: F401 (fixtures)
from tests.dev.test_verify_service import needs_grader

REPO = Path(__file__).resolve().parents[2]
DECISIONS = ("A01", "A02", "W01", "W02")
CONTROLLER = {"id": "asmh-verification-controller", "kind": "service"}
WHO = H("quinn")                                      # a human reviewer of the directory (TEST_REVIEW role)
KILLED = 87


class ProcessLost(BaseException):
    """The process died at this point (BaseException: nothing on the way catches it, as nothing catches a kill)."""


# ------------------------------------------------------------------------------------------------ composition

class QualWorld:
    """B's approval guards, effects and service on a real transition engine and a persistent store, with the binds
    provider of the qualification subject (what a protected store registers); it also stands in for the control plane
    QualificationTestReview reads (store, engine, approvals, approval guards)."""

    def __init__(self, store, binds=None):
        self.store, self.clock = store, Clock()
        self.binds = dict(binds or {})                  # handle -> current binds
        providers = {QUALIFICATION_SUBJECT: lambda view, h: self.binds.get(h)}
        self.approval_guards = ApprovalGuards(DIRECTORY, providers, clock=self.clock)
        guards = {p: (lambda ctx: True) for p in ALL_PREDICATES}
        guards.update(self.approval_guards.guards())
        for name, parts in self.approval_guards.machine_scoped().items():
            guards[name] = dispatch_by_machine(name, parts)
        effects = {e: (lambda ctx: None) for e in IN_TXN}
        effects.update(make_effects(providers, clock=self.clock))
        self.engine = TransitionEngine(store, guards=guards, effects=effects)
        self.approvals = ApprovalService(self.engine, clock=self.clock)
        self.protected_store_of = lambda pid: None
        self.evidence_store_of = None

    def ask(self, handle: str) -> str:
        return self.approvals.request(
            project_id=PRJ, kind="TEST_REVIEW",
            scope={"action": "approve.TEST_REVIEW", "target": f"{QUALIFICATION_SUBJECT}/{handle}"},
            binds=self.binds[handle], subject=(QUALIFICATION_SUBJECT, handle), requested_by=dict(CONTROLLER),
            required_role="reviewer", expires_in_s=30 * 86400)

    def get(self, rid: str):
        with self.store.read() as u:
            return u.projections.get("approval", rid)


def test_binds(handle: str, n: int = 1) -> dict:
    import hashlib
    ev = "evd_01J" + hashlib.sha256(f"{handle}:{n}".encode()).hexdigest()[:23].upper()
    return {"artifact_digests": [record_digest({"test": handle, "n": n})], "evidence_ids": [ev]}


test_binds.__test__ = False


def binding(rid_or_item: str, verdict: str, *, decision: str = "sha256:" + "d" * 64, signer: str = "quinn") -> dict:
    """The exact signed decision item a grant/deny answers (CP21-01)."""
    return {"decision": decision, "item": rid_or_item, "verdict": verdict, "signer": signer}


class CrashAt:
    """Injected at the persistent store's commit boundary. `when`:

    * ``before_decision_commit`` / ``after_decision_commit``: the transaction that appends an A01/A02/W01/W02 event,
      just before its COMMIT (the process dies with it open: SQLite discards it) or just after it;
    * ``before_commit`` / ``after_commit``: the `nth` durable write of any kind (every write of a packet batch).
    `die` raises ProcessLost in-process; a child process passes ``os._exit``."""

    def __init__(self, store, when: str, *, nth: int = 1, die=None):
        self.store, self.when, self.nth = store, when, nth
        self.real = store.transaction
        self.commits = self.decisions = 0
        self.die = die or self._raise
        self.armed = True
        store.transaction = self.transaction

    @staticmethod
    def _raise():
        raise ProcessLost("process lost at the commit boundary")

    def remove(self):
        self.armed = False
        try:
            del self.store.transaction
        except AttributeError:
            pass

    @contextmanager
    def transaction(self):
        with self.real() as u:
            before = u.events.last_seq()
            yield u
            decided = any(e.transition_id in DECISIONS for e in u.events.since(before))
            if self.armed and self.when == "before_commit" and self.commits + 1 == self.nth:
                self.die()
            if self.armed and decided and self.when == "before_decision_commit" and self.decisions + 1 == self.nth:
                self.die()
        self.commits += 1
        self.decisions += 1 if decided else 0
        if self.armed and self.when == "after_commit" and self.commits == self.nth:
            self.die()
        if self.armed and decided and self.when == "after_decision_commit" and self.decisions == self.nth:
            self.die()


def reopen(path) -> SqliteStateStore:
    """What a new process sees: the file reopened, the hash chain verified, projections equal to a rebuild."""
    s = SqliteStateStore(path)
    assert s.verify_chain().ok and not s.read_only
    with s.read() as u:
        live = u.projections.digest()
    assert rebuild(s) == live
    return s


def decision_events(store, rid: str) -> list:
    return [e for e in store.iter_events() if e.subject_id == rid and e.transition_id in DECISIONS]


def assert_attributed(p, state: str, approver: dict, bound: dict | None = None):
    d = p.data
    assert p.state == state, p.state
    assert dict(d.get("approver") or {}) == approver, f"{p.entity_id} is {p.state} without its attribution: {dict(d)}"
    assert d.get("decided_at"), dict(d)
    if bound is not None:
        assert dict(d.get("decision_binding") or {}) == bound, dict(d)


def _decide(qw, rid, op, bound):
    kw = {} if bound is None else {"decision": bound}
    if op == "grant":
        return qw.approvals.grant(rid, WHO, qw.get(rid).data["binds_digest"], **kw)
    return qw.approvals.deny(rid, WHO, **kw)


# ------------------------------------------------------------------- service level: the decision commit boundary

@pytest.mark.parametrize("bound", [False, True], ids=["unbound", "signed-item"])
@pytest.mark.parametrize("when", ["before_decision_commit", "after_decision_commit"])
@pytest.mark.parametrize("op", ["grant", "deny"])
def test_a_crash_at_the_decision_commit_never_leaves_an_unattributed_decision(tmp_path, op, when, bound):
    path = tmp_path / "s.db"
    qw = QualWorld(SqliteStateStore(path), {"t1": test_binds("t1")})
    rid = qw.ask("t1")
    item = binding("t1", "APPROVE" if op == "grant" else "DENY") if bound else None
    crash = CrashAt(qw.store, when)
    with pytest.raises(ProcessLost):
        _decide(qw, rid, op, item)
    qw.store.close()

    # the new process: the file as committed
    qw2 = QualWorld(reopen(path), {"t1": test_binds("t1")})
    p = qw2.get(rid)
    want = "GRANTED" if op == "grant" else "DENIED"
    if when == "before_decision_commit":
        assert p.state == "REQUESTED" and "approver" not in p.data and not decision_events(qw2.store, rid)
        _decide(qw2, rid, op, item)                       # the same decision, retried: applied once
    else:
        assert crash.decisions == 1
        assert_attributed(p, want, WHO, item)             # transition and attribution committed together
        with pytest.raises(Conflict):                     # a duplicate retry never decides twice
            _decide(qw2, rid, op, item)
    p = qw2.get(rid)
    assert_attributed(p, want, WHO, item)
    assert len(decision_events(qw2.store, rid)) == 1
    assert qw2.approvals.record(rid)["approver"] == WHO and "decision_binding" not in qw2.approvals.record(rid)
    from asmh.schemas import k5
    k5().validate("entities/approval.schema.json", qw2.approvals.record(rid))


def _child(argv: list[str]) -> None:
    """A separate process: decide one approval on the store file and die (os._exit) at the injected point."""
    path, op, when, rid, binds_json, bound_json, start = argv
    store = SqliteStateStore(path)
    qw = QualWorld(store, json.loads(binds_json))
    if when != "none":
        CrashAt(store, when, die=lambda: os._exit(KILLED))
    while start != "-" and not Path(start).exists():
        time.sleep(0.005)
    try:
        res = _decide(qw, rid, op, json.loads(bound_json))
    except Conflict:
        sys.stdout.write("conflict\n")
        sys.stdout.flush()
        os._exit(3)
    sys.stdout.write("replayed\n" if res.replayed else "decided\n")      # the same command: the stored response
    sys.stdout.flush()
    os._exit(4 if res.replayed else 0)


def _spawn(*args):
    env = {**os.environ, "PYTHONPATH": str(REPO)}
    return subprocess.Popen([sys.executable, "-m", "tests.dev.test_cp22_approval_atomicity", "child",
                             *[str(a) for a in args]], cwd=REPO, env=env, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, text=True)


@pytest.mark.parametrize("bound", [False, True], ids=["unbound", "signed-item"])
@pytest.mark.parametrize("when", ["before_decision_commit", "after_decision_commit"])
@pytest.mark.parametrize("op", ["grant", "deny"])
def test_a_process_killed_at_the_decision_commit_restarts_attributed(tmp_path, op, when, bound):
    path = tmp_path / "s.db"
    b = {"t1": test_binds("t1")}
    qw = QualWorld(SqliteStateStore(path), b)
    rid = qw.ask("t1")
    qw.store.close()
    item = binding("t1", "APPROVE" if op == "grant" else "DENY") if bound else None
    child = _spawn(path, op, when, rid, json.dumps(b), json.dumps(item), "-")
    out, err = child.communicate(timeout=120)
    assert child.returncode == KILLED, (child.returncode, out, err[-2000:])
    qw2 = QualWorld(reopen(path), b)
    p = qw2.get(rid)
    want = "GRANTED" if op == "grant" else "DENIED"
    if when == "before_decision_commit":
        assert p.state == "REQUESTED" and "approver" not in p.data
        _decide(qw2, rid, op, item)
    assert_attributed(qw2.get(rid), want, WHO, item)
    assert len(decision_events(qw2.store, rid)) == 1


@pytest.mark.parametrize("op", ["grant", "deny"])
def test_concurrent_processes_deciding_the_same_signed_item_commit_it_once(tmp_path, op):
    path = tmp_path / "s.db"
    b = {"t1": test_binds("t1")}
    qw = QualWorld(SqliteStateStore(path), b)
    rid = qw.ask("t1")
    qw.store.close()
    item = binding("t1", "APPROVE" if op == "grant" else "DENY")
    start = tmp_path / "go"
    kids = [_spawn(path, op, "none", rid, json.dumps(b), json.dumps(item), start) for _ in range(3)]
    time.sleep(1.0)
    start.write_text("go")
    outs = [k.communicate(timeout=120) for k in kids]
    codes = sorted(k.returncode for k in kids)
    # exactly one process commits the decision; the others are refused (decided already) or, with the identical
    # command, given the stored response of that one commit (FR-SM-09 idempotency): never a second decision
    assert codes.count(0) == 1 and set(codes) <= {0, 3, 4}, (codes, [o[1][-1500:] for o in outs])
    qw2 = QualWorld(reopen(path), b)
    assert_attributed(qw2.get(rid), "GRANTED" if op == "grant" else "DENIED", WHO, item)
    assert len(decision_events(qw2.store, rid)) == 1


def test_unauthorised_decisions_and_bindings_commit_nothing(tmp_path):
    qw = QualWorld(SqliteStateStore(tmp_path / "s.db"), {"t1": test_binds("t1")})
    rid = qw.ask("t1")
    digest = qw.get(rid).data["binds_digest"]
    before = qw.store.verify_chain()
    with pytest.raises((PreconditionFailed, PolicyDenied)):          # not a human reviewer
        qw.approvals.grant(rid, {"id": "builder-1", "kind": "agent_role"}, digest)
    with pytest.raises((PreconditionFailed, PolicyDenied)):          # a human without a TEST_REVIEW role
        qw.approvals.deny(rid, H("rita"))
    # a binding that names another signer, the other verdict, or no decision is refused before anything is written
    for bad in (binding("t1", "APPROVE", signer="olivia"), binding("t1", "DENY"), {"item": "t1", "verdict": "APPROVE",
                                                                                   "signer": "quinn"},
                {**binding("t1", "APPROVE"), "decision": ""}, "sha256:x"):
        with pytest.raises((ValidationError, PolicyDenied)):
            qw.approvals.grant(rid, WHO, digest, decision=bad)
    with pytest.raises((ValidationError, PolicyDenied)):
        qw.approvals.deny(rid, WHO, decision=binding("t1", "APPROVE"))
    p = qw.get(rid)
    assert p.state == "REQUESTED" and "approver" not in p.data and "decision_binding" not in p.data
    assert not decision_events(qw.store, rid) and qw.store.verify_chain().ok and before.ok
    # an attribution can never be written over: a transition's data patch only adds what is not there
    grant = qw.approvals.grant(rid, WHO, digest, decision=binding("t1", "APPROVE"))
    assert grant.state == "GRANTED"
    with pytest.raises(Conflict):
        qw.approvals.recover_attribution(rid, H("olivia"), binding("t1", "APPROVE", signer="olivia"))
    assert_attributed(qw.get(rid), "GRANTED", WHO, binding("t1", "APPROVE"))


def test_a_transition_data_patch_cannot_overwrite_what_the_record_holds(tmp_path):
    qw = QualWorld(SqliteStateStore(tmp_path / "s.db"), {"t1": test_binds("t1")})
    rid = qw.ask("t1")
    p = qw.get(rid)
    cmd = Command("approval", rid, "A02", p.version, WHO, f"A02:{p.version}", PRJ,
                  guard_inputs={"approver": "quinn", "session": True},
                  data_patch={"binds_digest": "sha256:" + "0" * 64, "approver": WHO})
    with pytest.raises(ValidationError):
        qw.engine.transition(cmd)
    assert qw.get(rid).state == "REQUESTED"


# --------------------------------------------------------- recovery of a decision committed by the pre-fix code

def _legacy_decision(qw, rid, tid="A01"):
    """What the pre-correction service left when its process died between its two commits: the K2 transition
    committed (event actor = the approver) and the attribution never written."""
    p = qw.get(rid)
    gi = {"approver": "quinn", "expected_binds_digest": p.data["binds_digest"]} if tid == "A01" else \
        {"approver": "quinn", "session": True}
    # that code also predates the FR-DT-01 K5 check on write (which refuses a decided approval with no approver):
    # the legacy store is written with the check absent, as it was
    with mock.patch("asmh.core.transitions.check_write", lambda *a, **k: None):
        qw.engine.transition(Command("approval", rid, tid, p.version, WHO, f"{tid}:{p.version}", PRJ,
                                     guard_inputs=gi,
                                     payload={"acknowledged_assumptions": []} if tid == "A01" else {}))
    assert "approver" not in qw.get(rid).data


@pytest.mark.parametrize("tid", ["A01", "A02"])
def test_recovery_attributes_only_the_committed_transitions_own_actor(tmp_path, tid):
    qw = QualWorld(SqliteStateStore(tmp_path / "s.db"), {"t1": test_binds("t1")})
    rid = qw.ask("t1")
    verdict = "APPROVE" if tid == "A01" else "DENY"
    with pytest.raises(Conflict):                                   # nothing decided: nothing to recover
        qw.approvals.recover_attribution(rid, WHO, binding("t1", verdict))
    _legacy_decision(qw, rid, tid)
    (ev,) = decision_events(qw.store, rid)
    # never another reviewer than the transition's, never the other verdict, never a binding naming someone else
    for who, b in ((H("olivia"), binding("t1", verdict, signer="olivia")),
                   (WHO, binding("t1", "DENY" if verdict == "APPROVE" else "APPROVE")),
                   (WHO, binding("t1", verdict, signer="olivia"))):
        with pytest.raises((PolicyDenied, ValidationError)):
            qw.approvals.recover_attribution(rid, who, b)
    assert "approver" not in qw.get(rid).data
    qw.approvals.recover_attribution(rid, WHO, binding("t1", verdict))
    p = qw.get(rid)
    assert_attributed(p, "GRANTED" if tid == "A01" else "DENIED", WHO, binding("t1", verdict))
    assert p.data["decided_at"] == ev.envelope["ts"]               # the transition's own time, not the recovery's
    assert len(decision_events(qw.store, rid)) == 1
    qw.approvals.recover_attribution(rid, WHO, binding("t1", verdict))        # idempotent: nothing written
    assert qw.get(rid).version == p.version


def test_concurrent_recoverers_write_the_attribution_once(tmp_path):
    path = tmp_path / "s.db"
    qw = QualWorld(SqliteStateStore(path), {"t1": test_binds("t1")})
    rid = qw.ask("t1")
    _legacy_decision(qw, rid)
    worlds = [QualWorld(SqliteStateStore(path), {"t1": test_binds("t1")}) for _ in range(4)]
    gate, errors = threading.Barrier(len(worlds)), []

    def go(w):
        gate.wait()
        try:
            w.approvals.recover_attribution(rid, WHO, binding("t1", "APPROVE"))
        except BaseException as e:   # noqa: BLE001
            errors.append(e)
    threads = [threading.Thread(target=go, args=(w,)) for w in worlds]
    [t.start() for t in threads]
    [t.join(60) for t in threads]
    assert not errors, errors
    assert_attributed(qw.get(rid), "GRANTED", WHO, binding("t1", "APPROVE"))
    recorded = [e for e in qw.store.iter_events() if e.subject_id == rid and e.transition_id is None
                and "approver" in ((e.payload.get("projection") or {}).get("data") or {})]
    assert len(recorded) == 1 and qw.get(rid).version == 3


# ---------------------------------------------------------------------------- the packet batch (QualificationTestReview)

HANDLES = ("t1", "t2", "t3")


def _packet_world(path, verdicts):
    """A generation of three tests with one open request each, recorded as QualificationTestReview records it."""
    qw = QualWorld(SqliteStateStore(path), {h: test_binds(h) for h in HANDLES})
    reqs = {h: qw.ask(h) for h in HANDLES}
    tests = {h: {"binds": canonical_binds(qw.binds[h]), "binds_digest": binds_digest(qw.binds[h])} for h in HANDLES}
    gen = {"generation": 1, "basis": "sha256:" + "b" * 64, "packet_digest": "sha256:" + "p" * 64,
           "packet_binding": {"number": 1, "basis": "sha256:" + "b" * 64, "nonce": "n"}, "spent_decisions": {},
           "tests": tests, "requests": reqs, "applied": [], "answered": []}
    qw.engine.put_record(GENERATION_RECORD, PRJ, gen, project_id=PRJ, actor=dict(CONTROLLER),
                         idempotency_key="gen-1")
    body = {"format": trp.DECISION_FORMAT, "project_id": PRJ, "items": dict(verdicts),
            "reviewer": {"identity": "quinn", "role": "owner", "key_id": "k1"}, "reviewed_at": "2026-12-12T09:00:00Z"}
    return qw, reqs, body, record_digest(body)


def _port(qw, tmp_path):
    return QualificationTestReview(qw, tmp_path / "reviews", ReviewerTrust(ReviewerRegister([])),
                                   criterion_of=lambda *a: None, log=lambda m: None)


def _check_batch(qw, reqs, verdicts, mine):
    for h, rid in reqs.items():
        verdict = verdicts[h]
        p = qw.get(rid)
        assert_attributed(p, "GRANTED" if verdict == "APPROVE" else "DENIED", WHO)
        b = dict(p.data["decision_binding"])
        assert (b["decision"], b["item"], b["verdict"], b["signer"]) == (mine, h, verdict, "quinn"), b
        assert len(decision_events(qw.store, rid)) == 1, h                      # one terminal effect per item
    gen = _port(qw, Path("/nonexistent")).generation(PRJ)
    answered = [(e["decision"], e["handle"], e["approval"]) for e in gen["answered"]]
    assert sorted(answered) == sorted((mine, h, rid) for h, rid in reqs.items())   # bound once per item
    with qw.store.read() as u:
        assert len([a for a in u.projections.list("approval")]) == len(reqs)      # nothing requested anew


VERDICTS = {"t1": "APPROVE", "t2": "DENY", "t3": "APPROVE"}


def _count_writes(tmp_path) -> int:
    qw, reqs, body, mine = _packet_world(tmp_path / "count.db", VERDICTS)
    c = CrashAt(qw.store, "after_commit", nth=10 ** 6)
    done, complete = _port(qw, tmp_path)._apply(PRJ, _port(qw, tmp_path).generation(PRJ), body, WHO, mine)
    assert complete and set(done) == set(HANDLES)
    c.remove()
    qw.store.close()
    return c.commits


@pytest.mark.parametrize("when", ["before_commit", "after_commit"])
def test_a_batch_lost_at_every_durable_write_finishes_exactly_once_on_restart(tmp_path, when):
    n = _count_writes(tmp_path)
    for k in range(1, n + 1):
        path = tmp_path / f"{when}-{k}.db"
        qw, reqs, body, mine = _packet_world(path, VERDICTS)
        port = _port(qw, tmp_path)
        crash = CrashAt(qw.store, when, nth=k)
        with pytest.raises(ProcessLost):
            port._apply(PRJ, port.generation(PRJ), body, WHO, mine)
        crash.remove()
        qw.store.close()
        # a new process: the file reopened, a port with no memory, the same signed decision
        qw2 = QualWorld(reopen(path), {h: test_binds(h) for h in HANDLES})
        for h, rid in reqs.items():                      # nothing terminal without its reviewer, at any point
            p = qw2.get(rid)
            assert p.state == "REQUESTED" or (p.data.get("approver") and p.data.get("decision_binding")), (k, h, p)
        new = _port(qw2, tmp_path)
        done, complete = new._apply(PRJ, new.generation(PRJ), body, WHO, mine)
        assert complete, (k, done)
        _check_batch(qw2, reqs, VERDICTS, mine)
        again, complete = _port(qw2, tmp_path)._apply(PRJ, new.generation(PRJ), body, WHO, mine)   # duplicate retry
        assert again == {} and complete
        _check_batch(qw2, reqs, VERDICTS, mine)
        qw2.store.close()
    assert n == 1 + len(HANDLES)          # the per-test answers, then ONE write per decision (attribution included)


def test_a_later_items_guard_failure_after_an_earlier_decision_is_a_partial_batch(tmp_path):
    qw, reqs, body, mine = _packet_world(tmp_path / "s.db", VERDICTS)
    port = _port(qw, tmp_path)
    good = dict(qw.binds)
    qw.binds["t2"] = test_binds("t2", 2)                 # t2 changed too: A02 has no binds guard, the deny holds
    qw.binds["t3"] = test_binds("t3", 2)                 # t3 changed: its A01 now fails binds_digest_current
    with pytest.raises(trp.PartialBatch) as e:
        port._apply(PRJ, port.generation(PRJ), body, WHO, mine)
    assert set(e.value.done) == {"t1", "t2"} and "t3" in e.value.reason, (e.value.done, e.value.reason)
    assert_attributed(qw.get(reqs["t1"]), "GRANTED", WHO)
    assert_attributed(qw.get(reqs["t2"]), "DENIED", WHO)
    assert qw.get(reqs["t3"]).state == "REQUESTED"
    # the same signed decision, once the guard holds again: only the rest is decided, nothing twice
    qw.binds.update(good)
    done, complete = _port(qw, tmp_path)._apply(PRJ, port.generation(PRJ), body, WHO, mine)
    assert done == {"t3": "GRANTED"} and complete
    _check_batch(qw, reqs, VERDICTS, mine)


def test_partial_batch_through_decide_is_never_reported_complete(tmp_path, monkeypatch):
    """decide(): a batch whose later item is refused after earlier items committed is recorded as PARTIAL, the
    signed decision file stays for the restart, nothing is refused or moved aside."""
    qw, reqs, body, mine = _packet_world(tmp_path / "s.db", VERDICTS)
    port = _port(qw, tmp_path)
    gen = port.generation(PRJ)
    d = port._gen_dir(PRJ, gen)
    d.mkdir(parents=True)
    (d / DECISION_FILE).write_text(json.dumps({"body": body}))
    monkeypatch.setattr(port, "_basis", lambda pid: ({}, gen["basis"]))
    monkeypatch.setattr(port, "packet", lambda pid, g: {})
    monkeypatch.setattr(trp, "verify_decision", lambda signed, packet, trust: dict(signed["body"]))
    monkeypatch.setattr(port, "roles", lambda identity: ("reviewer",))
    qw.binds["t3"] = test_binds("t3", 2)
    port.decide({"kind": "TEST_REVIEW", "subject": {"type": QUALIFICATION_SUBJECT}, "project_id": PRJ})
    assert not port.refused and (d / DECISION_FILE).is_file()
    assert port.decided and port.decided[-1]["complete"] is False and set(port.decided[-1]["applied"]) == {"t1", "t2"}
    assert mine not in (port.generation(PRJ).get("applied") or ())
    qw.binds["t3"] = test_binds("t3", 1)
    port.decide({"kind": "TEST_REVIEW", "subject": {"type": QUALIFICATION_SUBJECT}, "project_id": PRJ})
    assert port.decided[-1]["complete"] is True and port.decided[-1]["applied"] == {"t3": "GRANTED"}
    assert mine in port.generation(PRJ)["applied"] and not (d / DECISION_FILE).exists()
    _check_batch(qw, reqs, VERDICTS, mine)


def test_an_expired_later_item_refuses_the_rest_and_keeps_the_committed_decisions(tmp_path):
    qw, reqs, body, mine = _packet_world(tmp_path / "s.db", VERDICTS)
    port = _port(qw, tmp_path)
    crash = CrashAt(qw.store, "after_decision_commit", nth=1)
    with pytest.raises(ProcessLost):
        port._apply(PRJ, port.generation(PRJ), body, WHO, mine)
    crash.remove()
    qw.clock.advance(days=31)                            # t2's and t3's requests expired meanwhile
    with pytest.raises(PolicyDenied, match="answered"):
        _port(qw, tmp_path)._apply(PRJ, port.generation(PRJ), body, WHO, mine)
    assert_attributed(qw.get(reqs["t1"]), "GRANTED", WHO)        # never lost, never re-decided
    assert [qw.get(reqs[h]).state for h in ("t2", "t3")] == ["REQUESTED", "REQUESTED"]
    assert len(decision_events(qw.store, reqs["t1"])) == 1


def test_a_decision_spent_in_another_generation_is_never_applied_again(tmp_path):
    qw, reqs, body, mine = _packet_world(tmp_path / "s.db", VERDICTS)
    port = _port(qw, tmp_path)
    gen = port.generation(PRJ)
    port._put_generation(PRJ, gen, "spent", spent_decisions={mine: 0})
    with pytest.raises(PolicyDenied, match="generation 0"):
        port._apply(PRJ, port.generation(PRJ), body, WHO, mine)
    assert all(qw.get(r).state == "REQUESTED" for r in reqs.values())


def test_a_pre_fix_unattributed_decision_is_recovered_from_its_signed_binding_not_replaced(tmp_path):
    """A store written by the pre-correction code: the answers were bound, t1's A01 committed, its attribution lost.
    Replaying the same signed decision recovers t1 (the transition's own reviewer, the bound signed item) and decides
    the rest; reconciliation keeps t1 as answered (never asks it again)."""
    qw, reqs, body, mine = _packet_world(tmp_path / "s.db", VERDICTS)
    port = _port(qw, tmp_path)
    gen = port.generation(PRJ)
    answered = [{"decision": mine, "handle": h, "approval": reqs[h],
                 "verdict": "GRANTED" if VERDICTS[h] == "APPROVE" else "DENIED"} for h in HANDLES]
    assert port._put_generation(PRJ, gen, "answered", answered=answered, spent_decisions={mine: 1})
    _legacy_decision(qw, reqs["t1"])
    gen = port.generation(PRJ)
    # the person's signed decision is still in the generation's decision file (checkpoint 22 C1-11: recovery is
    # possible only while it is; tests/dev/test_cp22_cold_review_archive_approvals.py covers it gone)
    held = port._gen_dir(PRJ, gen) / DECISION_FILE
    held.parent.mkdir(parents=True, exist_ok=True)
    held.write_text(json.dumps({"body": body}))
    with qw.store.read() as u:
        from asmh.core.api import ReadView
        assert port._still_answers(ReadView(u), PRJ, "t1", gen["tests"]["t1"], qw.get(reqs["t1"]), gen)
    done, complete = port._apply(PRJ, gen, body, WHO, mine)
    assert complete and set(done) == {"t2", "t3"}
    _check_batch(qw, reqs, VERDICTS, mine)
    # another reviewer's decision never recovers it
    qw2, reqs2, body2, mine2 = _packet_world(tmp_path / "s2.db", VERDICTS)
    port2 = _port(qw2, tmp_path / "2")
    g2 = port2.generation(PRJ)
    port2._put_generation(PRJ, g2, "answered", answered=[{"decision": mine2, "handle": "t1", "approval": reqs2["t1"],
                                                          "verdict": "GRANTED"}], spent_decisions={mine2: 1})
    _legacy_decision(qw2, reqs2["t1"])
    with pytest.raises((PolicyDenied, ValidationError)):
        port2._apply(PRJ, port2.generation(PRJ), body2, H("olivia"), mine2)
    assert "approver" not in qw2.get(reqs2["t1"]).data


def test_concurrent_packet_batches_on_one_store_decide_each_item_once(tmp_path):
    path = tmp_path / "s.db"
    qw, reqs, body, mine = _packet_world(path, VERDICTS)
    qw.store.close()
    worlds = [QualWorld(SqliteStateStore(path), {h: test_binds(h) for h in HANDLES}) for _ in range(3)]
    gate, results, errors = threading.Barrier(len(worlds)), [], []

    def go(w):
        port = _port(w, tmp_path)
        gate.wait()
        try:
            results.append(port._apply(PRJ, port.generation(PRJ), body, WHO, mine))
        except trp.PartialBatch as e:                   # contended: the rest is the next ask's
            results.append((dict(e.done), False))
        except BaseException as e:   # noqa: BLE001
            errors.append(e)
    threads = [threading.Thread(target=go, args=(w,)) for w in worlds]
    [t.start() for t in threads]
    [t.join(120) for t in threads]
    assert not errors, errors
    port = _port(worlds[0], tmp_path)
    while True:                                          # whatever was contended finishes on the next ask
        done, complete = port._apply(PRJ, port.generation(PRJ), body, WHO, mine)
        if complete:
            break
    _check_batch(worlds[0], reqs, VERDICTS, mine)
    decided = [h for r in results for h in r[0]]
    assert len(decided) == len(set(decided)), results   # no item reported decided by two processes


# ------------------------------------------- equivalent defect: the person's source review (D's judged review)

def _source_world(tmp_path):
    from tests.dev.test_cp21_source_review_files import World as SourceWorld
    return SourceWorld(tmp_path)


def _source_lost_between(tmp_path, monkeypatch):
    """HumanJudgedReview commits the DECIDED verdict record, then B's decision: the process is lost between them."""
    from tests.dev.test_source_review import _signed
    w = _source_world(tmp_path)
    r1 = w.reviewer()
    r1.decide(w.ask)                                                  # writes the packet
    w.place(_signed(w.cred, packet=w.packet()))
    real = w.p.cp.approvals.grant

    def lost(*a, **kw):
        raise ProcessLost("process lost between the verdict record and B's decision")
    monkeypatch.setattr(w.p.cp.approvals, "grant", lost)
    with pytest.raises(ProcessLost):
        r1.decide(w.ask)
    monkeypatch.setattr(w.p.cp.approvals, "grant", real)
    assert w.record()["status"] == "DECIDED" and [a.state for a in w.approvals()] == ["REQUESTED"]
    return w


def test_a_source_review_lost_between_its_verdict_record_and_its_approval_decision_is_finished_once(tmp_path,
                                                                                                   monkeypatch):
    """Every later process used to say "decided once" and the person's signed decision was lost (the approval stayed
    REQUESTED). Now a new process re-verifies the same signed decision and finishes it on the recorded request, as
    that person, exactly once."""
    w = _source_lost_between(tmp_path, monkeypatch)
    r2 = w.reviewer()                                                 # the restarted process: the same signed file
    assert r2.decide(w.ask) is None and not r2.refused
    (a,) = w.approvals()
    assert_attributed(a, "GRANTED", {"kind": "human", "id": w.cred.identity})
    assert r2.decided and len(decision_events(w.p.store, a.entity_id)) == 1
    r3 = w.reviewer()
    assert r3.decide(w.ask) is None and not r3.decided and not r3.refused          # never twice
    assert len(decision_events(w.p.store, a.entity_id)) == 1


def test_a_half_decided_source_review_is_never_finished_by_another_person_or_verdict(tmp_path, monkeypatch):
    from asmh.verify.api import HumanJudgedReview
    w = _source_lost_between(tmp_path, monkeypatch)
    port = HumanJudgedReview(w.p.eng, w.p.cp.approvals, human_roles=lambda i: ("reviewer",))
    items = {i["item"]: "PASS" for i in w.packet()["checklist"]}
    with pytest.raises(PolicyDenied):        # the recorded person with other verdicts: never decided otherwise
        port.decide(w.p.prj, w.rid, {"kind": "human", "id": w.cred.identity}, {k: "FAIL" for k in items})
    with pytest.raises((PolicyDenied, PreconditionFailed)):           # another person
        port.decide(w.p.prj, w.rid, {"kind": "human", "id": "olivia"}, items)
    assert [a.state for a in w.approvals()] == ["REQUESTED"] and w.record()["items"] == items


def test_a_source_review_lost_inside_its_grant_commit_is_attributed(tmp_path):
    from tests.dev.test_source_review import _signed
    w = _source_world(tmp_path)
    r1 = w.reviewer()
    r1.decide(w.ask)
    w.place(_signed(w.cred, packet=w.packet()))
    crash = CrashAt(w.p.store, "after_decision_commit")
    with pytest.raises(ProcessLost):
        r1.decide(w.ask)
    crash.remove()
    (a,) = w.approvals()
    assert_attributed(a, "GRANTED", {"kind": "human", "id": w.cred.identity})   # committed with its reviewer
    r2 = w.reviewer()
    assert r2.decide(w.ask) is None and not r2.refused and not r2.decided        # nothing left to do, nothing twice
    assert len(decision_events(w.p.store, a.entity_id)) == 1


# --------------------------------------------------------------- composed: the production trial on a persistent store

def _composed(store, evidence, base_registry, tmp_path, owner):  # noqa: F811
    from tests.dev.test_cp19_qualification_test_review import _qualifying_trial
    cred, trust = owner
    p, rec, op, port = _qualifying_trial(store, evidence, base_registry, tmp_path, trust)
    assert rec.outcome == "AWAITING_HUMAN", (rec.outcome, rec.blockers)
    return p, port, cred, trust


def _fresh(p, tmp_path, trust, cls=QualificationTestReview):
    return cls(p.cp, tmp_path / "reviews", trust, criterion_of=p.cp._criterion,
               product_qualification=p.plane.product_qualification, log=lambda m: None)


def _qual(p, state=None):
    from tests.dev.test_cp19_qualification_test_review import _qualification_approvals
    return _qualification_approvals(p, state)


def _sign(cred, packet, items=None):
    from tests.dev.test_cp19_qualification_test_review import _sign as sign
    return sign(cred, packet, items)




def _store_path(p):
    return p.cp.store.path


@needs_grader
@pytest.mark.parametrize("store", ["sqlite"], indirect=True)
def test_composed_trial_lost_inside_the_first_grant_commit_finishes_attributed_on_restart(
        store, evidence, base_registry, tmp_path, owner):  # noqa: F811
    from tests.dev.test_cp19_qualification_test_review import _resume
    p, port, cred, trust = _composed(store, evidence, base_registry, tmp_path, owner)
    gen = port.generation(p.prj)
    packet = port.packet(p.prj, gen)
    handles = sorted(t["handle"] for t in packet["tests"])
    assert len(handles) >= 2
    signed = _sign(cred, packet)
    mine = record_digest(dict(signed["body"]))
    d = port._gen_dir(p.prj, gen)
    (d / DECISION_FILE).write_text(json.dumps(signed))
    crash = CrashAt(p.cp.store, "after_decision_commit", nth=1)
    with pytest.raises(ProcessLost):
        _resume(p)
    crash.remove()
    # what a new process finds in the file: the first decision committed WITH its reviewer and signed item
    seen = reopen(_store_path(p))
    with seen.read() as u:
        decided = [a for a in u.projections.list("approval") if a.state in ("GRANTED", "DENIED")
                   and (a.data.get("subject") or {}).get("type") == QUALIFICATION_SUBJECT]
    seen.close()
    assert len(decided) == 1
    assert_attributed(decided[0], "GRANTED", {"kind": "human", "id": cred.identity})
    first = decided[0]
    assert dict(first.data["decision_binding"])["decision"] == mine
    asked = len(_qual(p))
    new = _fresh(p, tmp_path, trust)
    new.decide(dict(first.data, id=first.entity_id))
    assert not new.refused, new.refused
    assert new.decided and new.decided[-1]["complete"] and set(new.decided[-1]["applied"]) == set(handles) - {
        first.data["subject"]["id"]}
    new.decide(dict(first.data, id=first.entity_id))                   # duplicate retry: nothing more
    assert len(new.decided) == 1 and not new.refused
    granted = _qual(p, "GRANTED")
    assert len(granted) == len(handles) == asked and not _qual(p, "REQUESTED")
    for a in granted:
        assert_attributed(a, "GRANTED", {"kind": "human", "id": cred.identity})
        b = dict(a.data["decision_binding"])
        assert (b["decision"], b["item"], b["verdict"]) == (mine, a.data["subject"]["id"], "APPROVE")
        assert len(decision_events(p.cp.store, a.entity_id)) == 1
    done = _resume(p)
    assert done.outcome == "DONE", (done.outcome, done.blockers)
    assert new.problems(p.prj) == [] and len(_qual(p)) == asked          # nothing replaced or asked again


@needs_grader
@pytest.mark.parametrize("store", ["sqlite"], indirect=True)
def test_composed_trial_lost_inside_a_deny_commit_and_restarted_on_a_stale_basis(
        store, evidence, base_registry, tmp_path, owner):  # noqa: F811
    from tests.dev.test_cp19_qualification_test_review import _resume
    from tests.dev.test_cp19_qualification_test_review import _sign as sign
    from asmh.evals.reviewers import INDEPENDENT_VERIFIER, _provision_ssh, load_credential
    p, port, cred, trust = _composed(store, evidence, base_registry, tmp_path, owner)
    gen = port.generation(p.prj)
    packet = port.packet(p.prj, gen)
    handles = sorted(t["handle"] for t in packet["tests"])
    d = port._gen_dir(p.prj, gen)
    # foreign: a well-formed decision signed by a key the owner never registered is refused, nothing decided
    fc = tmp_path / "keys2" / "stranger.json"
    fc.parent.mkdir(mode=0o700)
    _provision_ssh(fc, "stranger", INDEPENDENT_VERIFIER, now=None, passphrase="")
    (d / DECISION_FILE).write_text(json.dumps(sign(load_credential(fc), packet)))
    assert _resume(p).outcome == "AWAITING_HUMAN"
    assert port.refused and not _qual(p, "GRANTED") and not _qual(p, "DENIED")
    # the person's decision: DENY the first test, APPROVE the rest; the process is lost inside the deny's commit
    verdicts = {h: ("DENY" if h == handles[0] else "APPROVE") for h in handles}
    signed = sign(cred, packet, verdicts)
    mine = record_digest(dict(signed["body"]))
    (d / DECISION_FILE).write_text(json.dumps(signed))
    crash = CrashAt(p.cp.store, "after_decision_commit", nth=1)
    with pytest.raises(ProcessLost):
        _resume(p)
    crash.remove()
    (denied,) = _qual(p, "DENIED")
    assert_attributed(denied, "DENIED", {"kind": "human", "id": cred.identity})
    assert dict(denied.data["decision_binding"])["decision"] == mine and not _qual(p, "GRANTED")

    class Rebased(QualificationTestReview):
        """The basis moved on while the process was down (as tests/dev/test_cp20_qualification_recovery.py)."""
        def _basis(self, project_id):
            scope, basis = super()._basis(project_id)
            return scope, basis and basis + "+rebased"
    new = _fresh(p, tmp_path, trust, Rebased)
    new.decide(dict(denied.data, id=denied.entity_id))
    assert new.refused and "stale" in new.refused[-1]["reason"]           # stale basis: refused, nothing applied
    assert not _qual(p, "GRANTED") and len(_qual(p, "DENIED")) == 1
    assert_attributed(_qual(p, "DENIED")[0], "DENIED", {"kind": "human", "id": cred.identity})
    assert len(decision_events(p.cp.store, denied.entity_id)) == 1
    # the same (now stale) decision is never applied in the new generation either
    new.step(p.prj)
    gen2 = new.generation(p.prj)
    assert gen2["generation"] == 2 and mine in gen2["spent_decisions"]
    (new._gen_dir(p.prj, gen2) / DECISION_FILE).write_text(json.dumps(signed))
    new.decide(dict(denied.data, id=denied.entity_id))
    assert "another packet" in new.refused[-1]["reason"] or "generation" in new.refused[-1]["reason"]
    assert not _qual(p, "GRANTED") and len(_qual(p, "DENIED")) == 1


if __name__ == "__main__" and len(sys.argv) > 1 and sys.argv[1] == "child":
    _child(sys.argv[2:])
