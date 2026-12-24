"""Checkpoint 30 evidence lane L3a (review E06): AT-FR-TG-15 cases FA-J03-a, b, c and e on the COMPOSED plane.

AT-FR-TG-15: "FA-J03-a to f rejected or detected (branch-only evidence, combined failure, moved target before and
after authorisation, conflict, mismatched result); FA-J03-p merges and reconciles MATCH."

tests/dev/test_merge_path_integrated.py already drives the composed merge path (the plane's integration controller,
merge adapter, A's executor with B's I01 recheck, real signed evidence, a real bare Git host, D's verifier in Docker)
for FA-J03-p, d (target moved after authorisation: ABORTED at I01) and f (merged result that differs from the tested
one: MISMATCH, incident, no baseline). This file adds a, b, c and e on the same composition (its `m` fixture): the
older tests/dev/test_integration_controller.py cases run on a hand-built controller (component)."""
from __future__ import annotations

import pytest

from asmh.core.api import PolicyDenied
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401 (B's synthetic-key fixtures)
from tests.dev.test_merge_path_integrated import git, m  # noqa: F401 (the composed merge path fixture)
from tests.dev.test_verify_service import needs_grader


def _push_main(m, files, msg):
    """Someone else's change lands on the target branch (main) of the host."""
    git(m.wc, "checkout", "-q", "main")
    for k, v in files.items():
        (m.wc / k).parent.mkdir(parents=True, exist_ok=True)
        (m.wc / k).write_text(v)
    git(m.wc, "add", "-A")
    git(m.wc, "commit", "-qm", msg)
    git(m.wc, "push", "-q", str(m.host.repo), "main:main")
    git(m.wc, "checkout", "-q", "cand")
    return m.host.head("main")


def _merge_intents(m):
    return [i for i in m.b.p.listing("side_effect_intent") if i.data.get("kind") == "MERGE"]


@needs_grader
def test_at_fr_tg_15_j03_a_branch_only_evidence_is_refused_and_the_merge_tree_integration_authorises(m):
    """FA-J03-a: the task SUCCEEDED on its branch with current signed evidence, but no integration verification of the
    exact merge tree exists: the composed controller refuses the authorisation (J03), no MERGE intent, main unchanged.
    Once D's worker has verified the merge tree of (current main, candidate), the same request is AUTHORISED with that
    tree bound."""
    assert m.b.p.state("task", m.b.task) == "SUCCEEDED" and m.ctl.requests[m.mr].integration is None
    with pytest.raises(PolicyDenied) as e:  # AT-FR-TG-15: NEGATIVE j03-a-branch-only-evidence-refused
        m.ctl.authorise(m.mr)
    assert any("J03" in i for i in e.value.extensions["issues"]) and _merge_intents(m) == [] and m.host.head("main") == m.base
    (a,) = m.round()
    r = m.ctl.requests[m.mr]
    assert a["action"] == "AUTHORISED" and r.binding["tree"] == m.host.merge_tree(m.base, m.b.sha).tree  # AT-FR-TG-15: POSITIVE j03-a-exact-merge-tree-integration-authorises


@needs_grader
def test_at_fr_tg_15_j03_b_a_candidate_that_fails_combined_with_the_moved_target_is_refused(m):
    """FA-J03-b: another change lands on main first. It passes alone (it has no test of its own and breaks nothing on
    main) and the candidate passed alone (its task SUCCEEDED on signed evidence), but together they fail: the change
    patches calc.add once the package is present. D's verification of the exact merge tree FAILs and the composed
    controller refuses: no MERGE intent, main is the other change, no verified baseline."""
    other = _push_main(m, {"conftest.py": "import importlib.util\n\nif importlib.util.find_spec('calc') is not None:\n"
                                          "    import calc\n    calc.add = lambda a, b: a + b + 1\n"},
                       "another change: a test-time patch of calc")
    (a,) = m.round()
    r = m.ctl.requests[m.mr]
    assert r.integration is not None and r.integration.record["target_revision"] == other
    assert r.integration.outcome == "FAIL" and a["action"] != "AUTHORISED" and r.status != "AUTHORISED", a  # AT-FR-TG-15: NEGATIVE j03-b-combined-failure-refused
    assert _merge_intents(m) == [] and m.host.head("main") == other and m.baselines() == []


@needs_grader
def test_at_fr_tg_15_j03_c_a_target_moved_after_integration_and_before_authorisation_is_refused(m):
    """FA-J03-c: main moves after D integrated the merge tree and before the authorisation (the move is injected right
    after the integration record is written): the composed controller refuses to authorise on the stale integration
    (no MERGE intent, main is the other change). The next round integrates again on the moved head and only that
    merge tree is authorised."""
    real = m.ctl.record_integration
    moved = {}

    def record_then_move(mr_id, iv):
        real(mr_id, iv)
        if not moved:
            moved["head"] = _push_main(m, {"NOTES.md": "someone else's merge\n"}, "other")
    m.ctl.record_integration = record_then_move
    (a,) = m.round()
    r = m.ctl.requests[m.mr]
    assert r.integration.record["target_revision"] == m.base and moved["head"] != m.base
    assert a["action"] != "AUTHORISED" and r.status != "AUTHORISED" and _merge_intents(m) == [], a  # AT-FR-TG-15: NEGATIVE j03-c-target-moved-before-authorisation-refused
    assert m.host.head("main") == moved["head"]
    (a,) = m.round()
    r = m.ctl.requests[m.mr]
    assert a["action"] == "AUTHORISED" and r.binding["target_revision"] == moved["head"] == r.integration.record["target_revision"]  # AT-FR-TG-15: POSITIVE j03-c-reintegrated-on-the-moved-head-authorises
    assert r.binding["tree"] == m.host.merge_tree(moved["head"], m.b.sha).tree


@needs_grader
def test_at_fr_tg_15_j03_e_a_conflicting_candidate_is_never_authorised(m):
    """FA-J03-e: main gains a conflicting version of the candidate's file: the merge of (main, candidate) conflicts,
    D's integration records CONFLICT with no tree, and the composed controller never authorises (no MERGE intent, main
    unchanged by the candidate, no baseline)."""
    other = _push_main(m, {"calc/__init__.py": "def add(a, b):\n    return b + a  # main's own version\n"},
                       "conflicting calc on main")
    (a,) = m.round()
    r = m.ctl.requests[m.mr]
    assert r.integration is not None and r.integration.outcome == "CONFLICT" and r.integration.record["tree"] is None
    assert a["action"] != "AUTHORISED" and r.status != "AUTHORISED" and _merge_intents(m) == [], a  # AT-FR-TG-15: NEGATIVE j03-e-conflicting-candidate-never-authorised
    assert m.host.head("main") == other and m.baselines() == []
