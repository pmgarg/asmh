"""Exit candidate (reviewer's exit-packet decision, NFR-SE-09 phase 1 part): on a ControlPlane TRIAL with merges (the
real ControlPlane on a durable SQLite store, D's production plane merging into a real bare product repository through
the integration controller's MERGE adapter), every move of the protected main branch carries the controller's source
provenance record, and a move without one is refused with the branch unchanged. The same check runs inside E05
(tests/dev/e05_sdlc.py `_source_provenance`) on the composed plane on KVM microVMs; this test runs that very function.

Trust anchors: the provenance record is read from the plane's projection and its writing event's actor (the event log),
never from the requester; parents/tree/ancestry come from the git host."""
from __future__ import annotations

import pytest

from asmh.core.api import PolicyDenied, SqliteStateStore, thaw
from asmh.security.source_track import RECORD, guarded_update
from tests.dev import e05_sdlc as E05
from tests.dev import test_integration_flow as IF
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401 (B's synthetic-key fixtures)
from tests.dev.test_verify_service import needs_grader


@needs_grader
def test_at_nfr_se_09_every_protected_merge_has_controller_provenance_and_an_unrecorded_move_is_refused(
        tmp_path, producer, verifier, base_registry):  # noqa: F811
    """Proves AT-NFR-SE-09 (phase 1) on a ControlPlane trial: each merge onto protected main has the integration
    controller's source provenance record written by the controller's own event, and a move of main without such a
    record, a non-fast-forward move and a record written by anyone but the controller are refused."""
    (tmp_path / "ev").mkdir()
    ev = IF.Evidence(producer, verifier, tmp_path / "ev")
    try:
        p, rec, _op, _agents = IF.trial(SqliteStateStore(tmp_path / "plane.db"), evidence=ev, rounds=60,
                                        work=tmp_path / "w", merges=True, policy_registry=base_registry)
        assert not rec.errors and rec.outcome == "DONE", (rec.errors, rec.outcome, rec.blockers)
        got = E05._source_provenance(p)
        assert got["merges_recorded"] >= 1 and got["head_recorded"] and got["recorded_by_controller"]  # AT-NFR-SE-09: POSITIVE every-protected-merge-has-the-controllers-provenance-record
        assert got["unrecorded_move"] == "REFUSED"  # AT-NFR-SE-09: NEGATIVE protected-branch-move-without-provenance-refused
        from asmh.sched.integration.githost import GitHost
        host = GitHost(p.product_repo)
        track = p.cp.merge_adapter(host, project_id=p.prj, repo="asmh-product", protected={"main"}).source
        head = host.head("main")
        first = host.parents_of(head)[0]
        # a non-fast-forward move back to the pre-merge head (history rewrite)
        with pytest.raises(PolicyDenied, match="history must be retained"):  # AT-NFR-SE-09: NEGATIVE protected-branch-history-rewrite-refused
            guarded_update(track.guard, host.update_branch, repo="asmh-product", branch="main", new=first,
                           expected_old=head)
        assert host.head("main") == head
        # a record written by someone other than the integration controller
        rogue = host.commit_tree(host.tree_of(head), [head], "forged provenance\n")
        with pytest.raises(PolicyDenied, match="only by the integration controller"):  # AT-NFR-SE-09: NEGATIVE provenance-from-a-non-controller-refused
            track.log.record(project_id=p.prj, repo="asmh-product", branch="main", old=head, new=rogue,
                             tree=host.tree_of(head), parents=[head], merge_request="mr_forged", intent_id="x",
                             gate_evidence=["ev"], actor={"id": "agent:implementer", "kind": "agent"},
                             at="2026-12-25T00:00:00Z")
        assert not [r for r in p.listing(f"record:{RECORD}") if thaw(r.data).get("new") == rogue]
        with pytest.raises(PolicyDenied, match="no source provenance record"):
            guarded_update(track.guard, host.update_branch, repo="asmh-product", branch="main", new=rogue,
                           expected_old=head)
        assert host.head("main") == head
    finally:
        ev.close()
