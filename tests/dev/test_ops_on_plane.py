"""S6.1.5 (AT-FR-OP-05) and the end of S6.1.2 (AT-FR-OP-02) on the composed plane: a product that the scripted agents built and the real release path took
to production is ended by its owner. Real beside what tests/dev/path_world.py names: the plane's data protection (KMS, protected store, evidence and
artifact stores, the early end of content, the legal hold and its log), the owner's signed order, the approval, the job "retirement", the archive,
the containers and their removal, the signer's operator, P16 and P18.

STAND-INS, by name: those of path_world.py; the runs have no sandbox that could be destroyed; the lifecycle manager signs in this process with a test key (fixture lifecycle_signer); the encryption of the
volumes is a synthetic mount table (Deployment); the rules CR-0112 and CR-0134 are proposed and not approved."""
from __future__ import annotations

import json
import subprocess
import sys
from datetime import timedelta
from pathlib import Path
from types import SimpleNamespace

import pytest

from asmh.core.api import ReadView, SqliteStateStore, new_id, thaw
from asmh.ops.retirement import DELETED_CLASSES, RETIREMENT
from asmh.release.model import PRODUCTION
from asmh.sched.api import OwnerOperations
from asmh.sched.release_path import compose_retirement
from asmh.security.api import SignerKeyRegister, verify_envelope
from tests.dev import release_world as W
from tests.dev import test_at_production_root as APR
from tests.dev.owner_signing import owner_key, owner_register, signed_operation
from tests.dev.path_world import OWNER, PathWorld
from tests.dev.test_at_production_root import lifecycle_signer  # noqa: F401
from tests.dev.test_cp23_fix_data import _install_owner_authorizer, hold
from tests.dev.test_evidence import signer  # noqa: F401
from tests.dev import test_integration_flow as IF


class ProtectedPath(PathWorld):
    """The path's world on a plane with data protection."""

    def __init__(self, at, *, policy_registry, lifecycle):
        super().__init__(at, policy_registry=policy_registry, on_github=False)
        self.lifecycle, self.dep, self.dp = lifecycle, APR.Deployment(at / "protected"), None
        self.store = SqliteStateStore(self.dep.enc / "state" / "state.db")
        self.evidence = IF.ProjectEvidencePath(lambda pid: (self.producer, self.dp.evidence_store(pid, self.records)))

    def product(self, **more):
        return super().product(data_protection=self.protect, **more)

    def protect(self, p):
        said = APR.compose(p.cp, self.dep.config, signer=self.lifecycle, qualified=False, checkout=APR.ROOT, encryption_status=self.dep.status)
        assert said.composed, said.problems
        self.dp = p.cp.data_protection
        APR._project(p.cp, self.dep.ops)
        return said

    # ------------------------------------------------------------------------------------------------ the end
    def verify(self, envelope):
        keys = SignerKeyRegister.from_records(self.lifecycle.public_keys())
        got = verify_envelope(envelope, keys.keys())
        return got.payload if "asmh-lifecycle-manager" in {keys.identity(k) for k in got.keyids} else None

    def retirement(self):
        """What a deployment composes for the end of the project, and the owner's inbox."""
        self.round_ = compose_retirement(self.p.cp, self.pid, archives=self.at / "archive", state=self.at / "end", repository=self.p.product_repo, keys=self.keys,
                                         verify=self.verify)
        self.inbox = self.at / "inbox" / self.pid
        self.inbox.mkdir(parents=True)
        self.p.cp.owner_operations = OwnerOperations(self.p.cp, self.at / "inbox", trust_of=lambda: owner_register(owner_key("olivia")[0]))
        self.holder = _install_owner_authorizer(SimpleNamespace(p=self.p, dp=self.dp))

    def order_the_end(self, reason="nobody uses it any more", who="olivia"):
        """The owner's signed file, applied by the plane's own job."""
        at = self.clock.dt()
        (self.inbox / "end.json").write_text(json.dumps(signed_operation(
            {"capability": "PROJECT_END", "operation": "ask", "projects": [self.pid], "target": {"reason": reason}, "decision_ref": "the end", "nonce": new_id("evt"),
             "granted_at": at.isoformat(), "expires_at": (at + timedelta(hours=1)).isoformat()}, key=owner_key(who))))
        (line,) = self.p.cp.owner_operations.step(self.pid)
        return line

    def state(self):
        return self.p.proj("project", self.pid).state

    def containers(self):
        return subprocess.run(["docker", "ps", "-aq", "--filter", f"label=asmh.project={self.pid}"], capture_output=True, text=True, check=True).stdout.split()

    def looked(self, reached, *, turns=40):
        """Rounds of the plane, each a period of its jobs later than the one before, until `reached(the retirement's record)`."""
        for _ in range(turns):
            self.clock.advance(seconds=31)
            self.round()
            if reached(self.end()):
                return self.end()
        raise AssertionError((self.state(), self.end(), self.record.errors[-3:], self.p.cp.data_protection_problems()))

    def end(self):
        with self.p.store.read() as u:
            rec = ReadView(u).projection(f"record:{RETIREMENT}", self.p.cp.operations.retirement.record_id(self.pid))
        return {} if rec is None else thaw(rec.data)

    def questions(self):
        return [a for a in self.p.conductor.open_approvals() if f"end project {self.pid}" in str(a.get("scope"))]

    def close(self):
        if getattr(self, "target", None) is not None:
            self.target.remove()
        super().close()


@W.needs_build
def test_the_owner_ends_a_serving_product_and_the_project_is_retired(tmp_path, phase4_registry, phase6_data, lifecycle_signer):  # noqa: F811
    """AT-FR-OP-05, AT-FR-OP-02: from the owner's signed order to RETIRED, by the plane's own jobs."""
    w = ProtectedPath(tmp_path, policy_registry=phase4_registry, lifecycle=lifecycle_signer)
    try:
        w.product()
        assert (w.record.outcome, w.record.final_state) == ("DONE", "VERIFICATION"), (w.record.outcome, w.record.blockers)
        w.releases()
        w.declared()
        w.until(lambda: w.newest() is not None and w.newest().state in ("DEPLOYED", "FAILED", "REFUSED", "ROLLED_BACK") and w.state() == "OPERATIONS")
        release = w.newest()
        assert (release.state, w.state()) == ("DEPLOYED", "OPERATIONS")
        w.p.cp.run_sandbox = SimpleNamespace(destroy=lambda run_id, reason: None)
        w.retirement()

        # the order: only the owner's own key asks, twice is one question, and a question ends nothing
        assert "refused" in w.order_the_end(who="mallory") and w.questions() == []  # AT-FR-OP-05: NEGATIVE an-order-that-another-key-signed-asks-nothing
        hold(w.holder, "place", w.pid, "class:SOURCE_CODE")
        assert "applied" in w.order_the_end() and "applied" in w.order_the_end()
        (asked,) = w.questions()
        assert "SOURCE_CODE" in str(asked["scope"])
        for _ in range(3):
            w.clock.advance(seconds=31)
            w.round()
        assert w.state() == "OPERATIONS" and w.target.running(PRODUCTION)  # AT-FR-OP-05: NEGATIVE a-question-without-an-answer-ends-nothing

        # the yes: the archive is made, and a key that can still sign for the project stops the rest
        w.p.cp.approvals.grant(asked["id"], dict(OWNER), asked["binds_digest"])
        w.looked(lambda r: "retire-project" in str(r.get("waits")))
        assert w.state() == "RETIRING" and w.target.running(PRODUCTION)
        assert len(list((tmp_path / "archive").glob("*.tar"))) == 1
        subprocess.run([sys.executable, "-m", "asmh.security.signer_deploy", "retire-project", "--state", str(w.signer.state), "--project", w.pid],
                       check=True, capture_output=True)

        # what the owner put under a legal hold stays, and with it the project
        w.looked(lambda r: "SOURCE_CODE is under legal hold" in str(r.get("waits")))
        assert w.containers() == [] and w.dp.expiry.left(w.pid, "SOURCE_CODE")
        for _ in range(3):
            w.clock.advance(seconds=31)
            w.round()
        assert w.state() == "RETIRING" and w.dp.expiry.left(w.pid, "SOURCE_CODE")  # AT-FR-OP-05: NEGATIVE a-legal-hold-keeps-the-source-and-the-project-is-not-retired

        hold(w.holder, "release", w.pid, "class:SOURCE_CODE")
        rec = w.looked(lambda r: w.state() == "RETIRED")
        assert w.containers() == [] and {c: w.dp.expiry.left(w.pid, c) for c in DELETED_CLASSES} == {c: [] for c in DELETED_CLASSES}
        said = rec["data_deleted"]
        assert said["SOURCE_CODE"]["outcome"] == "DELETED" and all(d["proofs"] for d in said.values() if d["outcome"] == "DELETED"), said
        assert len(list((tmp_path / "archive").glob("*.tar"))) == 1  # AT-FR-OP-05: POSITIVE a-serving-product-ends-as-RETIRED-with-its-archive-and-its-proofs

        # it stays ended: nothing is opened or built for it any more, and the plane is sound
        before = len(w.p.listing("task"))
        for _ in range(3):
            w.clock.advance(seconds=31)
            w.round()
        assert w.state() == "RETIRED" and len(w.p.listing("task")) == before and w.newest().entity_id == release.entity_id
        assert w.dp.expiry.problems() == [] and w.p.store.verify_chain().ok
        assert [e for e in w.record.errors if e.get("unexpected")] == []
    finally:
        w.close()
