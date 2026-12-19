"""Checkpoint 24 round 4 (S1.18.4, FR-VR-37 / K-04): on a ControlPlane TRIAL (the real ControlPlane on a durable
SQLite store, driven to DONE by the conductor; verification, system and integration workers of D's production plane
asmh.sched.integration.plane with ProductValidation running the real product in its sandbox), the MERGE binds the
CURRENT PASS MERGE_CANDIDATE product-validation session of exactly the merged tree, and the composed merge check
refuses a FAIL session, a missing session and a stale one.

Trust anchors: the session is read from D's product evidence store of the plane (written only by ProductValidation's
controller after a sandboxed run), selected by the exact merge tree and current only while the ACTIVE manifest, the
requirements digest and the live product-validation environment (image content ids) are the ones it ran under; the
binding lives in the integration controller's record:merge_request and in the MERGE intent it submitted (hash-chained
log). Probes: ABSENT (a tree never validated), ALTERED (a merge tree whose product cannot start: its own FAIL session),
OLDER COPY / stale (the PASS session after the product-validation image changed), ALTERNATE PATH (the controller's
merge decision and its I01 recheck read the same composed check object).
"""
from __future__ import annotations

import subprocess
import tempfile
from pathlib import Path

from asmh.core.api import SqliteStateStore, thaw
from tests.dev import test_integration_flow as IF
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401 (B's synthetic-key fixtures)
from tests.dev.test_verify_service import needs_grader


def _git(repo, *args):
    return subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True, text=True).stdout.strip()


def _broken_commit(host, base: str) -> str:
    """A commit on the product host whose server exits at start (APV-01 "cannot start")."""
    work = Path(tempfile.mkdtemp(prefix="asmh-broken-"))
    subprocess.run(["git", "clone", "-q", str(host.repo), str(work / "c")], check=True)
    c = work / "c"
    _git(c, "checkout", "-q", base)
    (c / "server.py").write_text("import sys\nsys.exit(3)\n")
    _git(c, "-c", "user.name=t", "-c", "user.email=t@x", "commit", "-qam", "break the server")
    sha = _git(c, "rev-parse", "HEAD")
    _git(c, "push", "-q", "origin", f"{sha}:refs/heads/broken")
    return sha


@needs_grader
def test_at_fr_vr_37_the_trials_merge_binds_its_pass_session_and_fail_missing_or_stale_refuse(
        tmp_path, producer, verifier, base_registry):  # noqa: F811
    """Proves AT-FR-VR-37 K-04 / APV-09n on a ControlPlane trial: the MERGE of every merged request binds the PASS
    MERGE_CANDIDATE product-validation session of exactly the merged tree (merge request binding == MERGE intent params
    == the composed merge check's session ref), and the same composed check refuses a FAIL session (APV-01: the merge
    tree cannot start; PV_SESSION_FAILED, a refusal inherent to the candidate), a missing session (PV_NO_SESSION) and a
    stale one (the product-validation environment changed since the session ran); the controller's merge decision
    (authorise and the I01 recheck) reads exactly this check."""
    from asmh.sched.integration.controller import PLAN, refusal_kind
    (tmp_path / "ev").mkdir()
    ev = IF.Evidence(producer, verifier, tmp_path / "ev")
    try:
        p, rec, _op, _agents = IF.trial(SqliteStateStore(tmp_path / "plane.db"), evidence=ev, rounds=60,
                                        work=tmp_path / "w", merges=True, policy_registry=base_registry)
        assert not rec.errors and rec.outcome == "DONE", (rec.errors, rec.outcome, rec.blockers)
        pv, ctl = p.plane.product, p.plane.integration
        check = p.plane.checks.product_validation
        assert ctl.checks.product_validation is check     # ALTERNATE PATH: the controller's merge decision and its I01
        #                                                   recheck (merge_decision) read exactly this composed check
        merged = [m for m in ctl.project_requests().values() if m.status == "MERGED"]
        assert merged
        with p.store.read() as u:
            intents = {x.entity_id: thaw(x.data) for x in u.projections.list("side_effect_intent")}
        for mr in merged:
            tree, ref = mr.binding["tree"], mr.binding["product_validation"]
            s = pv.current_merge_session(p.prj, tree)
            assert s is not None and s.verdict == "PASS" and s.record["stage"] == "MERGE_CANDIDATE"
            assert s.record["binding"]["artifact"] == tree
            assert ref == {"session": s.id, "evidence_digest": s.record["evidence_digest"]}
            assert intents[mr.intent]["kind"] == "MERGE"
            assert thaw(intents[mr.intent]["params"])["product_validation"] == ref       # the MERGE carries it
            assert check(mr.task, tree) == (True, "", ref)
        mr = merged[-1]
        tree = mr.binding["tree"]
        # ABSENT: a tree no session validated
        main = ctl.host.head("main")
        before = ctl.host.tree_of(ctl.host.parents_of(main)[0])       # the target before the merge: never validated
        assert before not in {m.binding["tree"] for m in merged}
        ok, why, ref = check(mr.task, before)
        assert not ok and ref is None and why.code in ("PV_NO_SESSION",), why
        # FAIL: the merge tree of a candidate whose product cannot start, validated by the composed plane
        bad = _broken_commit(ctl.host, main)
        bad_tree = ctl.host.tree_of(bad)
        s = pv.validate_merge_tree(p.prj, ctl.host, tree=bad_tree, target_revision=main, candidate=bad)
        assert s.verdict == "FAIL", s.record.get("verdict_reasons") or s.record
        ok, why, ref = check(mr.task, bad_tree)
        assert not ok and ref is None and why.code == "PV_SESSION_FAILED" and refusal_kind(why) == PLAN, why
        # stale: the product-validation environment changes (a rebuilt image under the same tag)
        pv._image_ids.clear()
        real = pv.image_id_of
        pv.image_id_of = lambda tag: "sha256:" + "f" * 64
        try:
            ok, why, ref = check(mr.task, tree)
            assert not ok and ref is None and why.code == "PV_NO_SESSION", why
        finally:
            pv.image_id_of = real
            pv._image_ids.clear()
        assert check(mr.task, tree) == (True, "", mr.binding["product_validation"])     # current again
    finally:
        ev.close()
