"""RV30-REL-b and RV30-RB-a (R31): in what order releases reach production, and which one a rollback restores.

The decisions are the real ones of `asmh.sched.release_tree` and `release_machine`. The view and the operations component are small stand-ins
(records by hand), so this counts for no acceptance; the same rules on a real plane: test_ops_joined.py.
"""
from __future__ import annotations

from contextlib import nullcontext
from types import SimpleNamespace

import pytest

from asmh.release.api import MANIFEST, PRODUCTION
from asmh.sched import release_path
from asmh.sched.release_machine import ReleaseMachine
from asmh.core.api import GuardContext, PreconditionFailed
from asmh.sched.release_path import ReleasePath
from asmh.sched.release_tree import ReleaseTree, order_problem, serving_release

P = "PRJ-1"


class View:
    """Releases by name: state, composition number, and what L14 and L13 left on them."""

    def __init__(self, **releases):
        self.rows = {rid: dict(r) for rid, r in releases.items()}

    def projection(self, kind, rid):
        r = self.rows.get(rid)
        if r is None:
            return None
        if kind == f"record:{MANIFEST}":
            return SimpleNamespace(entity_id=rid, data={"project_id": P, "sequence": r.get("n"), "artifacts": [{"name": "x.tar", "digest": f"file of {rid}"}]})
        assert kind == "release"
        return SimpleNamespace(entity_id=rid, state=r["state"], data={"project_id": r.get("project", P), **r.get("data", {})})

    def projections(self, kind):
        assert kind == "release"
        return [self.projection("release", rid) for rid in self.rows]


def rel(state, n, project=P, **data):
    return {"state": state, "n": n, "project": project, "data": data}


def machine(failed=(), broken=()):
    """The release machine; `failed`: had an incident in production, open or resolved; `broken`: refused by the release decision today."""
    ops = SimpleNamespace(had_health_incident=lambda _v, rid: rid in failed, open_incidents=lambda _v, _p: [],
                          promotion_refusals=lambda *_a: [])
    m = ReleaseMachine(SimpleNamespace(operations=ops, clock=SimpleNamespace(dt=lambda: None)))
    m.tree.problems = lambda _v, rid, _s, tree_only=False: ["no longer admitted"] if rid in broken else []
    return m


@pytest.fixture
def tree(monkeypatch):
    t = ReleaseTree(SimpleNamespace(operations=machine().cp.operations, clock=SimpleNamespace(dt=lambda: None)))
    monkeypatch.setattr(t, "_composed_from", lambda *_a: [])         # what a release contains is not the question here
    return t


# ---- REL-b: the order is the composition number, never a clock
def test_the_newest_composition_becomes_a_candidate():
    """RV30-REL-b, the honest case; a draft that never became a candidate and a release of another project hold nobody up."""
    v = View(A=rel("DEPLOYED", 1, serves=1), B=rel("DRAFT", 2), C=rel("DRAFT", 3), X=rel("CANDIDATE", 9, project="PRJ-2"))
    assert order_problem(v, P, "B") is None


@pytest.mark.parametrize("other", [2, 3, None], ids=["same number", "newer", "number missing"])
def test_two_releases_composed_at_once_never_both_become_candidates(other):
    """RV30-REL-b: composed in the same tick they hold the same number; the second is composed again."""
    assert "compose it again" in order_problem(View(A=rel("CANDIDATE", other), B=rel("DRAFT", 2)), P, "B")


@pytest.mark.parametrize("raced, again", [(rel("DRAFT", 2, source_commit="new"), True), (rel("CANDIDATE", 3, source_commit="new"), False),
                                          (rel("DRAFT", 3, source_commit="new"), False)], ids=["lost its number", "a candidate", "about to become one"])
def test_a_change_whose_release_lost_its_number_is_composed_again(monkeypatch, raced, again):
    """RV30-REL-b: the release of an older tree took the number first, so the one of the newer tree stays a draft for good. Its change still ships."""
    v = View(A=rel("CANDIDATE", 2, source_commit="old"), B=raced)
    v.rows["PRJ"] = rel("RELEASE", None)
    look = v.projection
    monkeypatch.setattr(v, "projection", lambda kind, rid: look("release", "PRJ") if kind == "project" else look(kind, rid))
    monkeypatch.setattr(v, "projections", lambda _kind: [look("release", r) for r in ("A", "B")])
    monkeypatch.setattr(release_path, "ReadView", lambda _u: v)
    path, made = object.__new__(ReleasePath), []
    path.project_id, path.producer = P, object()
    path.cp = SimpleNamespace(store=SimpleNamespace(read=nullcontext),
                              release_machine=SimpleNamespace(tree=SimpleNamespace(compose=lambda _p: SimpleNamespace(source_commit="new", sequence=3))))
    path.pipeline = SimpleNamespace(create=lambda c, name: made.append(c.sequence) or "C")
    path.cp.waits = SimpleNamespace(settle=lambda *_a: None)
    assert path._compose([]) == ("C" if again else None) and made == ([3] if again else [])


def test_the_owner_is_told_once_why_what_is_merged_cannot_be_released(monkeypatch):
    """RV30-P13-c: a constraint that blocks every new release is no silent wait. The question holds nothing, and it ends when a release is composed."""
    monkeypatch.setattr(release_path, "ReadView", lambda _u: View(PRJ=rel("OPERATIONS", None)))
    said, why = [], ["CON-7 is violated"]
    path = object.__new__(ReleasePath)
    path.project_id, path.producer, path._refused, path.newest = P, object(), ("", 0), lambda _view: None

    def compose(_project):
        if why:
            raise PreconditionFailed(why[0])
        return SimpleNamespace(source_commit="new", sequence=3)
    monkeypatch.setattr(release_path, "releases", lambda *_a: [])
    monkeypatch.setattr(View, "projection", lambda *_a: SimpleNamespace(state="OPERATIONS"))
    path.cp = SimpleNamespace(store=SimpleNamespace(read=nullcontext), release_machine=SimpleNamespace(tree=SimpleNamespace(compose=compose)),
                              waits=SimpleNamespace(escalate=lambda *a, **k: said.append((*a, k)), settle=lambda *a: said.append(("settled", *a))))
    path.pipeline = SimpleNamespace(create=lambda c, name: "C")
    assert [path._compose([]) for _ in range(2)] == [None, None] and said == []          # it may pass by itself
    assert [path._compose([]) for _ in range(5)] == [None] * 5
    assert said == [(P, "release-composition", "what is merged cannot be released: CON-7 is violated", {"hold": False})]
    why.clear()
    assert path._compose([]) == "C" and said[1:] == [("settled", P, "release-composition")]


@pytest.mark.parametrize("mine", [None, 0, "2", True], ids=str)
def test_a_release_without_a_number_is_refused(mine):
    """RV30-REL-b: an absent or unusable number is no order."""
    assert order_problem(View(B=rel("DRAFT", mine)), P, "B")


@pytest.mark.parametrize("mine, refused", [(3, False), (1, True), (2, True), (None, True)], ids=["newer", "older", "same", "none"])
def test_no_release_reaches_production_over_a_newer_one(tree, mine, refused):
    """RV30-REL-b: the older release may not be deployed over the newer one that serves."""
    found = tree.problems(View(A=rel("DEPLOYED", 2, serves=1), B=rel("PRODUCTION_APPROVED", mine)), "B", PRODUCTION)
    assert bool(found) is refused and all("order of their composition" in p for p in found)


# ---- RB-a: a release that failed in production is never restored
THREE = {"A": rel("DEPLOYED", 1, serves=1), "B": rel("DEPLOYED", 2, serves=2), "C": rel("DEPLOYED", 3, serves=3)}


def test_a_rollback_restores_the_release_that_served_last():
    """RV30-RB-a, the honest case."""
    assert machine().rollback_target(View(**THREE), "C") == "B"


def test_a_release_whose_incident_a_later_repair_resolved_is_not_restored():
    """RV30-RB-a: B failed, C repaired it and the incident is closed; when C fails too, production goes back to A, not to B."""
    assert machine(failed={"B"}).rollback_target(View(**THREE), "C") == "A"


@pytest.mark.parametrize("failed, broken", [({"A", "B"}, ()), ({"B"}, {"A"}), ((), {"A", "B"})])
def test_without_a_sound_release_nothing_is_restored(failed, broken):
    """RV30-RB-a: a release that failed, or that the decision refuses today, is no way out; operations escalates."""
    assert machine(failed, broken).rollback_target(View(**THREE), "C") is None


def test_a_release_that_was_taken_back_is_not_restored():
    """RV30-RB-a: B was rolled back to A; C came after it and goes back to A."""
    v = View(**THREE)
    v.rows["B"] = rel("ROLLED_BACK", 2, serves=2, restored={"step": 3, "release_id": "A"})
    v.rows["C"] = rel("DEPLOYED", 3, serves=4)
    assert serving_release(v, P) == "C" and machine().rollback_target(v, "C") == "A"


def test_nobody_restores_without_operations():
    """RV30-RB-a: without a component that knows the incidents no release counts as sound."""
    m = machine()
    m.cp.operations = None
    assert m.rollback_target(View(**THREE), "C") is None


# ---- CR-0112 point 5: the target is judged again when the executor claims the rollback
def claimed(m, view, rid, restores, target="production/x", **params):
    intent = SimpleNamespace(data={"kind": "ROLLBACK", "origin": f"release:{rid}", "target": target, "params": {"restores": restores, **params}})
    ctx = GuardContext(**{**dict.fromkeys(GuardContext.__dataclass_fields__), "view": view, "entity": intent})
    assert m.claim(ctx) == m.covered(ctx)                        # the policy's question and the authorisation say the same
    return m.claim(ctx)


def test_a_rollback_goes_on_while_its_target_passes_the_release_decision():
    """AT-FR-RL-06, AT-FR-OP-01, the honest case: nobody is asked."""
    assert claimed(machine(), View(**THREE), "C", "B")[0] is True


@pytest.mark.parametrize("failed, broken, restores", [((), {"B"}, "B"), ({"B"}, (), "B"), ((), (), "A"), ((), (), None), ((), {"A", "B"}, None)],
                         ids=["refused since", "failed since", "not the last that served", "nothing named", "none is sound"])
def test_a_rollback_whose_target_does_not_pass_any_more_restores_nothing(failed, broken, restores):
    """AT-FR-OP-01: chosen when the rollback began, refused when it is carried out."""
    ok, why = claimed(machine(failed, broken), View(**THREE), "C", restores)
    assert ok is False and "escalated" in why


@pytest.mark.parametrize("target, restores, remains, ok", [
    ("production/x", "C", "file of C", True), ("production/x", "C", "file of B", False), ("production/x", "C", None, False), ("production/x", "B", "file of B", False),
    ("production/x", None, None, False), ("staging/x", None, None, True), ("staging/x", "C", "file of C", False)])
def test_a_release_that_never_served_everybody_is_only_taken_away(target, restores, remains, ok):
    """What serves goes on serving, whatever is found about it meanwhile: a bad canary never stays because of that. The intent names its exact file. On
    staging nothing is kept."""
    v = View(**THREE, D=rel("ROLLING_BACK", 4))
    assert claimed(machine(broken={"C"}), v, "D", restores, target, **({} if remains is None else {"remains": remains}))[0] is ok


def test_a_release_that_serves_is_not_taken_back_by_naming_one_that_should_be_running():
    assert claimed(machine(), View(**THREE), "C", "B", remains="file of B")[0] is False


@pytest.mark.parametrize("failed, broken, may", [((), (), True), ({"C"}, (), False), ((), {"C"}, False)], ids=["sound", "failed in production", "refused today"])
def test_only_a_release_that_passes_the_release_decision_may_be_started_again(failed, broken, may):
    """AT-FR-OP-01, CR-0112 point 5: "Any operation that starts, restarts or redeploys a rollback target must satisfy the current release decision"."""
    assert machine(failed, broken)._may_start(View(**THREE), {"restores": "C", "remains": "file of C"}) is may
    assert machine()._may_start(View(**THREE), {"restores": None}) is False
