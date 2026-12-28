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

import pytest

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
            assert s is not None and s.verdict == "PASS" and s.record["stage"] == "MERGE_CANDIDATE"  # AT-FR-VR-37: POSITIVE merged-tree-has-a-pass-merge-candidate-session
            assert s.record["binding"]["artifact"] == tree
            assert ref == {"session": s.id, "evidence_digest": s.record["evidence_digest"]}
            assert intents[mr.intent]["kind"] == "MERGE"
            assert thaw(intents[mr.intent]["params"])["product_validation"] == ref       # the MERGE carries it
            assert check(mr.task, tree) == (True, "", ref)  # AT-FR-VR-37: POSITIVE merge-check-accepts-the-exact-validated-tree
        mr = merged[-1]
        tree = mr.binding["tree"]
        # ABSENT: a tree no session validated
        main = ctl.host.head("main")
        before = ctl.host.tree_of(ctl.host.parents_of(main)[0])       # the target before the merge: never validated
        assert before not in {m.binding["tree"] for m in merged}
        ok, why, ref = check(mr.task, before)
        assert not ok and ref is None and why.code in ("PV_NO_SESSION",), why  # AT-FR-VR-37: NEGATIVE apv09n-merge-tree-without-validation-refused
        # FAIL: the merge tree of a candidate whose product cannot start, validated by the composed plane
        bad = _broken_commit(ctl.host, main)
        bad_tree = ctl.host.tree_of(bad)
        s = pv.validate_merge_tree(p.prj, ctl.host, tree=bad_tree, target_revision=main, candidate=bad)
        assert s.verdict == "FAIL", s.record.get("verdict_reasons") or s.record
        ok, why, ref = check(mr.task, bad_tree)
        assert not ok and ref is None and why.code == "PV_SESSION_FAILED" and refusal_kind(why) == PLAN, why  # AT-FR-VR-37: NEGATIVE apv01-product-that-cannot-start-refuses-the-merge
        # stale: the product-validation environment changes (a rebuilt image under the same tag)
        pv._image_ids.clear()
        real = pv.image_id_of
        pv.image_id_of = lambda tag: "sha256:" + "f" * 64
        try:
            ok, why, ref = check(mr.task, tree)
            assert not ok and ref is None and why.code == "PV_NO_SESSION", why  # AT-FR-VR-37: NEGATIVE stale-validation-environment-refuses-the-merge
        finally:
            pv.image_id_of = real
            pv._image_ids.clear()
        assert check(mr.task, tree) == (True, "", mr.binding["product_validation"])     # current again
    finally:
        ev.close()


@needs_grader
def test_s1_17_5_every_reconciled_merge_baselines_the_whole_configuration_together(
        tmp_path, producer, verifier, base_registry):  # noqa: F811
    """S1.17.5 (FR-POL-13 "baseline code, requirements, dependencies, policies, environments and tools together") on a
    ControlPlane trial: the integration controller's verified baseline of every reconciled merge names B's
    ConfigurationBaselines record of that merge, written by the integration controller, holding all seven items
    (merge commit, APPROVED requirement versions, the current design compilation, the admitted dependency set, the
    policy bundle version the merge was authorised under, the pinned verification environment, the tool versions);
    any change records a new baseline superseding the previous one, and the superseded digest is no longer current.

    Failing before (32441b1): KeyError 'configuration_baseline' (ConfigurationBaselines was composed nowhere)."""
    from asmh.arch.api import current_design_record, design_record_digest
    from asmh.core.api import ReadView
    from asmh.policy.api import ConfigurationBaselines
    from asmh.policy.risk import BASELINE_ITEMS
    from asmh.sched.integration.controller import INTEGRATION_CONTROLLER, latest_verified_baseline
    from asmh.verify.api import pinned
    (tmp_path / "ev").mkdir()
    ev = IF.Evidence(producer, verifier, tmp_path / "ev")
    try:
        p, rec, _op, _agents = IF.trial(SqliteStateStore(tmp_path / "plane.db"), evidence=ev, rounds=60,
                                        work=tmp_path / "w", merges=True, policy_registry=base_registry)
        assert rec.outcome == "DONE", (rec.errors, rec.outcome, rec.blockers)
        vb = latest_verified_baseline(p.eng, p.prj)
        cbs = ConfigurationBaselines(p.eng, project_id=p.prj)
        cb = cbs.get(vb["configuration_baseline"])
        assert cbs.is_current(cb["digest"]) and set(cb["items"]) == set(BASELINE_ITEMS)
        items = cb["items"]
        with p.store.read() as u:
            approved = {r.entity_id: r.version for r in u.projections.list("requirement")
                        if r.data.get("project_id") == p.prj and r.state == "APPROVED"}
            design = design_record_digest(current_design_record(ReadView(u), p.prj).data)
            (ev0,) = u.events.since(u.projections.get("record:config_baseline", cbs._head_id()).last_seq - 1,
                                    limit=1)
        assert items["code_commit"] == vb["commit"] and items["requirement_versions"] == approved and approved
        assert items["compilation"] == design
        mr = next(m for m in p.plane.integration.project_requests().values() if m.intent == vb["intent"])
        assert items["policy_bundle_version"] == mr.binding["policy_version"]
        assert items["environment_definitions"] == {"verification": pinned(p.eng, p.prj)[0]["digest"]}
        assert items["tool_versions"]["agent_tools"] and items["tool_versions"]["verification_config"]
        assert items["dependency_lock"]["count"] == 0
        assert dict(ev0.envelope["actor"])["id"] == INTEGRATION_CONTROLLER["id"]      # written by the controller
        # a change of any item: a new baseline superseding the previous one; the old digest is no longer current
        nxt = p.cp.configuration_baseline(p.prj, "f" * 40, {**mr.binding, "policy_version": "1.0.0-phase1.2"})
        assert nxt["supersedes"] == cb["digest"] and nxt["sequence"] == cb["sequence"] + 1
        assert sorted(nxt["changed"]) == ["code_commit", "policy_bundle_version"]
        assert cbs.is_current(nxt["digest"]) and not cbs.is_current(cb["digest"])
        # fail closed: a configuration without its policy version is not baselined
        with pytest.raises(Exception, match="policy_bundle_version"):
            p.cp.configuration_baseline(p.prj, "e" * 40, {**mr.binding, "policy_version": None})
    finally:
        ev.close()


def test_a_trial_goes_on_when_one_decision_came_too_late(tmp_path, producer, verifier, base_registry, monkeypatch):  # noqa: F811
    """NFR-PF-01: a decision whose commit ends after its deadline is not answered. The scripted agent submits its design again, as a real one
    does (CI 52202785730: on a slow computer the design was refused so, nobody sent it again, and the trial waited for the owner)."""
    from asmh.core.api import Unavailable
    from asmh.policy.engine import PolicyEngine
    real, late = PolicyEngine._decide, []

    def decide(self, inp, *a, **k):
        out = real(self, inp, *a, **k)
        if not late and p_state() == "DESIGN":
            late.append(1)
            raise Unavailable("the decision's log commit finished after its deadline")
        return out
    store = SqliteStateStore(tmp_path / "plane.db")

    def p_state():
        with store.read() as u:
            return next((x.state for x in u.projections.list("project")), None)
    monkeypatch.setattr(PolicyEngine, "_decide", decide)
    (tmp_path / "ev").mkdir()
    ev = IF.Evidence(producer, verifier, tmp_path / "ev")
    try:
        p, _rec, _op, agents = IF.trial(store, evidence=ev, rounds=9, work=tmp_path / "w", merges=True, policy_registry=base_registry)
    finally:
        ev.close()
    assert late and {s for k, _, s, _ in agents.acks if k == "DESIGN"} == {"ACCEPTED"}
