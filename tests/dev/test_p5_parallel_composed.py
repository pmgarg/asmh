"""S5.1.1 and S5.1.4 on the composed plane (FR-TG-04, FR-TG-09; LLD C03.7, C03.13): the scripted planner orders one task for the whole
installable product (CR-0019) and two tasks beside each other after it; the plane's own scheduler, verifier (Docker), integration
controller and Git host do the rest. The two branches merge without a textual conflict.

What is not the product's own here: the scripted agents (the model), and that they work in a clone per task made by the script, not in a Pi
container; so `isolation` states what that clone is. The real checkouts of the runtime are proven by test_increment_workspace.py.

Trust: the merged tree Git computed on the host and the protected tests of the plane's store, never what a branch says of itself."""
from __future__ import annotations

import pytest

from asmh.core.api import thaw
from asmh.sched.parallel.api import ParallelWriters
from tests.dev import test_integration_flow as IF
from tests.dev import test_verify_service as TVS
from tests.dev.test_cp21_composed_multi_task_qualification import BuildsOnMergedWork, SIGNALS, WAIT, _baselines
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401
from tests.dev.test_integration_flow import evidence, store, trial  # noqa: F401 (fixtures)
from tests.dev.test_p5_parallel_builders import hook
from tests.dev.test_verify_service import needs_grader

PREFERRED = {"Port setting": "port", "Health": "health"}


def _elicitation(p, t):
    out = []
    for kind, target, body, *rest in IF.TRIAL_SCRIPT["ELICITATION"](p, t):
        if kind == "requirement.draft" and body.get("title") in PREFERRED:
            body = dict(body, priority="PREFERRED")
        out.append((kind, target, body, *rest))
    return out


def _parts(p):
    """{"first": the mandatory criteria, "port": ..., "health": ...}"""
    out = {"first": [], "port": [], "health": []}
    for r in p.listing("requirement"):
        if r.state == "APPROVED":
            out[PREFERRED.get(r.data["title"], "first")] += thaw(r.data)["criteria"]
    return {k: sorted(v) for k, v in out.items()}


def _planning(p, t):
    refs = thaw(p.task_of("DESIGN").data["requirement_refs"])
    if any(x.data.get("kind") == "IMPLEMENTATION" for x in p.tasks()):
        return []
    parts = _parts(p)
    items = [dict(IF.build_item(refs[0]["id"], IF.BUDGET), client_ref=k, objective="o1", requirement_refs=refs,
                  acceptance_criteria_refs=parts[k], completion_check=f"{k}: the protected tests of its obligations pass",
                  depends_on=[] if k == "first" else ["first"]) for k in ("first", "port", "health")]
    return [("task_graph.update", "task", {"objectives": ["o1"], "add_tasks": items, "remove_task_ids": [], "capabilities": [
        {"id": "CAP-1", "name": "add service", "requirement_refs": refs}], "planning_cycle": {"candidates": [
            {"objective": "o1", "class": "GROWTH", "capability": "CAP-1", "signals": SIGNALS}]}})]


# The first task's server asks settings.py for its port and health.py for its answer, so the two later tasks change different files.
SERVER = IF.TRIAL_SERVER.replace("from calc import add", "from calc import add\nimport health, settings").replace(
    'if u.path in ("/ready", "/health"):', 'if u.path == "/health":\n            return self._send(200, health.answer())\n        if u.path == "/ready":'
    ).replace('int(os.environ.get("PORT", "8080"))', "settings.port()").replace("import http.server", "# the port is the setting PORT (settings.py)\nimport http.server", 1)
FIRST = {"calc/__init__.py": TVS.GOOD, "tests/test_calc.py": TVS.VISIBLE, "server.py": SERVER,
         "settings.py": 'import os\n\n\ndef port():\n    return int(os.environ.get("PORT", "8080"))\n\n\ndef name():\n    return "UP"\n',
         "health.py": 'def answer():\n    return {"status": "UP"}\n',
         **{k: v.replace("server.py calc", "server.py settings.py health.py calc").replace(
             '"$1/server.py"', '"$1/server.py" "$1/settings.py" "$1/health.py"') for k, v in IF.TRIAL_FILES.items() if k != "server.py"}}
GOOD = {"port": {"settings.py": FIRST["settings.py"].replace("def port():", 'def port():\n    """The declared setting PORT."""')},
        "health": {"health.py": 'def answer():\n    return dict(status="UP")\n'}}
# each passes alone: the health task starts to use settings.name(), which the port task takes away
BAD = {"port": {"settings.py": FIRST["settings.py"].split("\n\n\ndef name")[0] + "\n"},
       "health": {"health.py": 'def answer():\n    import settings\n    return {"status": settings.name()}\n'}}


def _builder(changes, starts):
    def build(p, t):
        ws, branch = p.work / t.entity_id, f"task/{t.entity_id}"
        TVS.git(p.work, "clone", "-q", str(p.product_repo), str(ws))
        TVS.git(ws, "checkout", "-q", "-B", branch, "origin/main")
        part = next(k for k, v in _parts(p).items() if v == sorted(thaw(t.data["acceptance_criteria_refs"])))
        starts.append((part, t.entity_id, TVS.git(ws, "rev-parse", "HEAD"),
                       sorted(x.entity_id for x in p.tasks("IMPLEMENTATION") if x.state in ("LEASED", "RUNNING"))))
        for k, v in (FIRST if part == "first" else changes[part]).items():
            (ws / k).parent.mkdir(parents=True, exist_ok=True)
            (ws / k).write_text(v)
        TVS.git(ws, "add", "-A")
        TVS.git(ws, "-c", "user.name=b", "-c", "user.email=b@x", "commit", "-q", "-m", f"build {part}")
        TVS.git(ws, "push", "-q", "origin", branch)
        sha = TVS.git(ws, "rev-parse", "HEAD")
        p.repos[t.data["current_run_id"]] = ws
        return [("merge.request", "task", {"source_branch": branch, "target_branch": "main", "commit": sha}),
                ("result", None, {"commit": sha, "claims": [f"{c}: built" for c in thaw(t.data["acceptance_criteria_refs"])[:1]]})]
    return build


def answer_research(p):
    """STAND-IN: the persons whom phase 5's research asks about the example plan (its review, and the owner about what it left open)."""
    for a in p.listing("approval"):
        if a.state == "REQUESTED" and a.data["kind"] in ("RISK_ACCEPTANCE", "REVIEW") and a.data["scope"]["target"].startswith("artifact/"):
            p.grant(a.entity_id, IF.OWNER if a.data["kind"] == "RISK_ACCEPTANCE" else IF.REVIEWER)


def run(monkeypatch, store, evidence, base_registry, tmp_path, changes, rounds=60):  # noqa: F811
    starts = []

    class Agents(BuildsOnMergedWork):
        def __init__(self, p, *a, **kw):
            super().__init__(p, *a, **kw)
            hook(p, ParallelWriters(enabled_phase=5, isolation=lambda view, t: {
                "worktree": str(p.work / t.entity_id), "network": "none", "database": t.entity_id}))

        def launch_all(self, pid):
            answer_research(self.p)
            late = {t.entity_id for t in self.p.tasks("IMPLEMENTATION") if t.entity_id not in self.done
                    and sorted(thaw(t.data["acceptance_criteria_refs"])) == _parts(self.p)["port"]}
            self.done |= late                            # the health task asks for its merge first, in the same round
            try:
                super().launch_all(pid)
            finally:
                self.done -= late
            return super().launch_all(pid)
    monkeypatch.setattr(IF, "ScriptedAgents", Agents)
    script = {**IF.TRIAL_SCRIPT, "ELICITATION": _elicitation, "PLANNING": _planning, "IMPLEMENTATION": _builder(changes, starts)}
    p, rec, _op, agents = trial(store, script=script, evidence=evidence, rounds=rounds, work=tmp_path / "w", merges=True,
                                policy_registry=base_registry, conductor_opts=WAIT, plane_kw={"deployed_phase": 5})
    return p, rec, agents, starts


def _merges(p):
    parts = _parts(p)
    part = lambda t: next(k for k, v in parts.items() if v == sorted(thaw(t.data["acceptance_criteria_refs"])))       # noqa: E731
    return {part(p.proj("task", m.data["task"])): m.data["status"] for m in p.listing("record:merge_request")}


def _beside(p, starts):
    """Both later tasks were at work at the same time, and both began on the merged first task."""
    by = {part: (tid, head, live) for part, tid, head, live in starts}
    (h, head_h, live), (q, head_q, _) = by["health"], by["port"]
    assert live == sorted([h, q]) and head_h == head_q == _baselines(p)[0]["commit"]


def _owners(p, starts):
    """(part, obligation) of every obligation the tasks were verified against."""
    return {(part, e["id"]) for part, tid, *_ in starts for e in p.proj("task", tid).data["obligation_set"]["expected"]}


def _merge_tests(p, starts, part):
    """obligation -> outcome of the protected tests the last verification of this task's merge tree ran."""
    tid = next(t for k, t, *_ in starts if k == part)
    (m,) = [m for m in p.listing("record:merge_request") if m.data["task"] == tid]
    run = p.proj("record:verification_attempt", m.data["integration"]["attempt_id"])
    return {ob: "PASS" if {r["outcome"] for r in rows} == {"PASS"} else "FAIL" for ob, rows in thaw(run.data["tests"]).items()}


@needs_grader
@pytest.mark.parametrize("store", ["memory"], indirect=True)
def test_two_builders_beside_each_other_are_both_merged(store, evidence, base_registry, tmp_path, monkeypatch):  # noqa: F811
    """AT-FR-TG-04, AT-FR-TG-09 (honest case)."""
    p, rec, agents, starts = run(monkeypatch, store, evidence, base_registry, tmp_path, GOOD)
    assert _merges(p) == {"first": "MERGED", "health": "MERGED", "port": "MERGED"}, (rec.outcome, rec.errors[-3:])
    _beside(p, starts)
    # the merge that came second was verified on the merge commit of both, with the tests of both
    tests = _merge_tests(p, starts, "port")
    assert {"port", "health"} <= {part for part, ob in _owners(p, starts) if ob in tests} and set(tests.values()) == {"PASS"}
    assert rec.outcome in ("DONE", "AWAITING_HUMAN"), (rec.outcome, rec.blockers)


@needs_grader
@pytest.mark.parametrize("store", ["memory"], indirect=True)
def test_two_branches_that_pass_alone_and_fail_together_are_not_merged(store, evidence, base_registry, tmp_path, monkeypatch):  # noqa: F811
    """AT-FR-TG-09."""
    p, rec, agents, starts = run(monkeypatch, store, evidence, base_registry, tmp_path, BAD)
    _beside(p, starts)
    ids = {part: tid for part, tid, *_ in starts}
    own = p.proj("task", ids["port"]).data["obligation_set"]
    assert all(o["outcome"] == "PASS" for o in own["observed"]) and own["expected"]                   # alone it passed
    assert _merges(p) == {"first": "MERGED", "health": "MERGED", "port": "REFUSED"}
    # the tests of the other side stopped it, on the merged tree, and nothing of its own
    failed = {ob for ob, outcome in _merge_tests(p, starts, "port").items() if outcome != "PASS"}
    assert failed & {ob for part, ob in _owners(p, starts) if part == "health"} and not failed & {e["id"] for e in own["expected"]}, failed
    assert p.state("task", ids["port"]) == "INVALIDATED" and len(p.tasks("PLANNING")) == 2                # planned again (T20)
    assert "def name" in TVS.git(p.product_repo, "show", "main:settings.py")                              # main never held it
