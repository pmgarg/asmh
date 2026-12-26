"""Found by the full E05 trial of 2026-12-26: a project whose owner asked for a change after the first delivery got two more protected
tests and a new runtime manifest for it, and then no build of the change could start. The start of an increment re-verifies the signed
evidence of the verified baseline, and every record of it read STALE ("test_suite"), because the suites in force now are not the ones the
baseline was verified with. A test added since says what the next increment must meet, and that increment can only start from the baseline.

So the baseline is judged by the suites it was verified with while the suite in force only grew, and by a manifest QA registered for the project
before the one in force. Tests that were changed or taken away, a manifest nobody registered, another environment and another
policy still refuse the start, and the increment itself is verified against everything in force (FR-CX-05, FR-SM-07, CR-0030)."""
from __future__ import annotations

import pytest

from asmh.context.api import VerifiedBaseline
from asmh.core.api import PreconditionFailed, new_id, thaw
from asmh.verify.api import persistent_protected_store
from asmh.verify.build_jobs import SUITE_ID, verification_versions
from asmh.verify.signed_evidence import PRODUCT_SUITE_ID
from tests.dev import test_integration_flow as F
from tests.dev import test_verify_protected_store as T
from tests.dev.test_integration_flow import evidence, producer, signer, store, verifier  # noqa: F401 (fixtures)

M1, M2, PV_ENV = "sha256:" + "a" * 64, "sha256:" + "b" * 64, "sha256:" + "c" * 64


def protected(root):
    s = persistent_protected_store(root, T.PROJECT, T.clock, human_roles=T.roles)
    T.admit(s)
    T.admit(s, T.ptest(criterion=T.CRIT_B, req=T.REQ2, body=b"b\n"), ob=T.obligation(criteria=(T.CRIT_B,)), body=b"b\n")
    return s


def add(s, body=b"later\n"):
    return T.admit(s, T.ptest(body=body), body=body)


class Delivered:
    """A delivered project: one build merged, its baseline verified with the two protected tests and the manifest M1 of that time."""

    def __init__(self, store, evidence, tmp_path):  # noqa: F811
        self.p = p = F.Platform(store, evidence=evidence)
        _, impl = F.to_implementation(p)
        self.rid = thaw(p.proj("task", impl).data["requirement_refs"])[0]["id"]
        self.commit, self.tmp = F._baseline_repo(tmp_path / "repo"), tmp_path
        self.tests, self.evidence = protected(tmp_path / "pts"), evidence
        self.manifests, self.active, self.env, self.pv_env = [M1], (M1, PV_ENV), F.ENV, PV_ENV
        versions = verification_versions(p.eng, lambda pid: self.tests, policy_digest_of=lambda pid: F.POL,
                                         environment_digest_of=lambda: self.env, product_suite_of=lambda pid: self.active,
                                         product_suite_was=lambda pid, d: (d, self.pv_env) if d in self.manifests else None)
        p.cp.register_currency(p.prj, versions, lambda view, pid: [])
        self.records = [self.record(SUITE_ID, self.tests.suite_digest(), F.ENV), self.record(PRODUCT_SUITE_ID, M1, PV_ENV)]
        self.n = 0

    def record(self, suite, digest, env):
        eid = new_id("evd")
        self.evidence.store(self.p.prj).append_evidence(self.evidence.producer.produce(
            {"id": eid, "version": 1, "project_id": self.p.prj, "data_class": "EVIDENCE_AUDIT", "created_at": "2026-12-12T09:00:00.000Z",
             "created_by": dict(F.VERIFIER), "scope": "CRITERION",
             "subject": {"requirement": {"id": self.rid, "version": 1, "criterion_id": f"{self.rid}.AC1"}, "source_commit": self.commit,
                         "artifact_digests": [F.ART]},
             "test_suite": {"tier": 2, "suite_id": suite, "digest": digest}, "environment_digest": env,
             "policy_bundle": {"version": "1.0.0-phase1.1", "digest": F.POL},
             "verifier": {"kind": "service", "identity": F.VERIFIER["id"], "version": "0.1.0"},
             "execution_profile": "candidate_blackbox", "level": 3,
             "result": {"outcome": "PASS", "details": "1/1", "logs_digest": "sha256:" + "6" * 64, "gaps": []},
             "observation": {"channel": F.CONTROLLER_OBSERVED, "integrity": "NONE"}}))
        return eid

    def start(self):
        self.n += 1
        base = VerifiedBaseline(project_id=self.p.prj, commit=self.commit, config_digest="sha256:" + "1" * 64,
                                build_artifacts={f"candidate:{self.commit}": F.ART}, evidence=tuple(self.records),
                                capability_register_digest="sha256:" + "4" * 64)
        return self.p.cp.start_increment(self.p.prj, base, repo=self.tmp / "repo", workspace=self.tmp / f"ws{self.n}")


@pytest.fixture
def w(store, evidence, tmp_path):  # noqa: F811
    return Delivered(store, evidence, tmp_path)


def test_the_next_increment_starts_after_new_tests_and_a_new_manifest(w):
    assert w.start().workspace_commit == w.commit                                      # nothing changed
    before = w.tests.suite_digest()
    add(w.tests)
    add(w.tests, b"and another\n")
    assert w.tests.suite_digest() != before
    assert w.start().workspace_commit == w.commit
    w.manifests, w.active = [M1, M2], (M2, PV_ENV)
    assert w.start().workspace_commit == w.commit
    w.active = None                                                                    # the new requirements have no manifest yet
    assert w.start().workspace_commit == w.commit


def test_a_new_candidate_is_judged_by_the_suites_in_force_only(w):
    """The rule is the baseline's alone: a build's own evidence is current for the suite and the manifest in force now."""
    add(w.tests)
    w.manifests, w.active = [M1, M2], (M2, PV_ENV)
    cur = w.p.cp._current_versions(w.p.prj, {"project_id": w.p.prj})
    assert dict(cur.suites) == {SUITE_ID: w.tests.suite_digest(), PRODUCT_SUITE_ID: M2}


@pytest.mark.parametrize("change, why", [("test changed", "test_suite"), ("test taken away", "test_suite"), ("unknown manifest", "test_suite"),
                                         ("environment", "environment"), ("product environment", "environment")])
def test_what_is_no_growth_still_refuses_the_start_and_says_why(w, change, why):
    if change == "test changed":
        next(iter(w.tests._tests.values())).body = b"another body\n"
    elif change == "test taken away":
        w.tests._tests.pop(next(iter(w.tests._tests)))
        add(w.tests)
    elif change == "unknown manifest":
        w.manifests, w.active = [M2], (M2, PV_ENV)
    elif change == "environment":
        add(w.tests)
        w.env = "sha256:" + "d" * 64
    else:
        w.manifests, w.active, w.pv_env = [M1, M2], (M2, "sha256:" + "d" * 64), "sha256:" + "d" * 64
    with pytest.raises(PreconditionFailed, match=rf"does not verify: .*STALE \({why}\)"):
        w.start()


def test_an_earlier_suite_is_known_after_a_restart_of_the_store(tmp_path):
    s = protected(tmp_path)
    first = s.suite_digest()
    add(s)
    second = s.suite_digest()
    for _ in range(3):
        s = persistent_protected_store(tmp_path, T.PROJECT, T.clock, human_roles=T.roles)
        add(s, f"after restart {_}\n".encode())
        assert s.suite_grew_from(first) and s.suite_grew_from(second) and s.suite_grew_from(s.suite_digest())
        assert not s.suite_grew_from("sha256:" + "0" * 64)
