"""S5.3.1 and S5.4.1 on the composed plane (FR-TG-11, FR-TG-13; LLD C03.8): the first build task is critical (risk class HIGH), so two
candidates build it; each is verified by the plane's own verifier (Docker), the smaller one is merged, and the task that waited for it starts
on the merged winner. The two run one after the other: beside each other needs a merged first task (CR-0019).

Not the product's own here: the scripted agents and their clones (as in test_p5_parallel_composed.py), and the yes of the project's policy to
the double cost; and the data profile of phase 5 (fixture phase6_data)."""
from __future__ import annotations

from datetime import timedelta

import pytest

from asmh.core.api import thaw
from tests.dev import test_integration_flow as IF
from tests.dev import test_p5_parallel_composed as PC
from tests.dev import test_verify_service as TVS
from tests.dev.path_world import discovery
from tests.dev.test_cp21_composed_multi_task_qualification import WAIT, BuildsOnMergedWork, _baselines
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401
from tests.dev.test_integration_flow import evidence, store, trial  # noqa: F401 (fixtures)
from tests.dev.test_verify_service import needs_grader

# A HIGH task is verified by mutation testing too (level 3, score at least 0.70), so the example product holds no code that no protected test
# reaches: no `mul`, no unused setting, and the two fixed answers in one table.
SMALL = {**PC.FIRST, "calc/__init__.py": "def add(a, b):\n    return a + b\n",
         "settings.py": PC.FIRST["settings.py"].split("\n\n\ndef name")[0] + "\n",
         "server.py": PC.SERVER.replace("sys.path.insert(0, ", "sys.path.append(").replace(
             """        if u.path == "/ready":
            return self._send(200, {"status": "UP"})
        if u.path == "/dependencies":
            return self._send(200, {"dependencies": {}})
""", """        if u.path in FIXED:
            return self._send(200, FIXED[u.path])
""").replace("class H(", 'FIXED = {"/ready": {"status": "UP"}, "/dependencies": {"dependencies": {}}}\nclass H(')}
LONG = SMALL["health.py"] + "\n\n# " + "the same answer, said at length " * 20 + "\n"


def _planning(p, t):
    done = PC._planning(p, t)
    for a in done[0][2]["add_tasks"] if done else ():
        if a["client_ref"] == "first":
            a["risk_class"] = "HIGH"
    if done:                                        # one later task is enough here: the port setting belongs to the first one
        done[0][2]["add_tasks"] = [a for a in done[0][2]["add_tasks"] if a["client_ref"] != "port"]
    return done


@needs_grader
@pytest.mark.parametrize("store", ["memory"], indirect=True)
def test_the_smaller_verified_candidate_is_merged_and_the_other_never(phase6_data, store, evidence, base_registry, tmp_path, monkeypatch):  # noqa: F811
    starts = []                                                                                          # AT-FR-TG-11, AT-FR-TG-13
    monkeypatch.setattr(PC, "FIRST", SMALL)
    monkeypatch.setattr(PC, "PREFERRED", {"Health": "health"})
    build = PC._builder(PC.GOOD, starts)

    def candidates(p, t):
        if (t.data.get("nversion_group") or {}).get("candidate_no") == 1:
            with monkeypatch.context() as m:
                m.setitem(PC.FIRST, "health.py", LONG)
                return build(p, t)
        return build(p, t)

    class Agents(BuildsOnMergedWork):
        def __init__(self, p, *a, **kw):
            super().__init__(p, *a, **kw)
            p.cp.nversion.approved = lambda pid: True                     # this project's policy pays for two candidates
            p.cp.worker_isolation = lambda view, t: {"worktree": str(p.work / t.entity_id), "network": "none", "database": t.entity_id}

        def launch_all(self, pid):
            PC.answer_research(self.p)
            self.p.clock.at += timedelta(seconds=1)                       # the trial's clock stands still; a real one does not
            return super().launch_all(pid)
    monkeypatch.setattr(IF, "ScriptedAgents", Agents)
    script = {**IF.TRIAL_SCRIPT, "DISCOVERY": discovery, "ELICITATION": PC._elicitation, "PLANNING": _planning, "IMPLEMENTATION": candidates}
    p, rec, _op, agents = trial(store, script=script, evidence=evidence, rounds=60, work=tmp_path / "w", merges=True,
                                policy_registry=base_registry, conductor_opts=WAIT, plane_kw={"deployed_phase": 5, "enabled_phase": 5})
    (sel,) = [thaw(r.data) for r in p.listing("record:nversion_selection")]
    one, two = (next(t for t in p.tasks("IMPLEMENTATION") if (t.data.get("nversion_group") or {}).get("candidate_no") == n) for n in (1, 2))
    began = {tid: head for _part, tid, head, _live in starts}
    assert began[one.entity_id] == began[two.entity_id]                                                  # neither saw the other's work
    cands = sel["selection"]["candidates"]
    assert all(c["mandatory_pass"] and c["evidence_ids"] for c in cands) and cands[0]["metrics"]["source size"] > cands[1]["metrics"]["source size"]
    assert (sel["winner"], sel["selection"]["outcome"]) == (two.entity_id, "SELECTED")
    status = {m.data["task"]: m.data["status"] for m in p.listing("record:merge_request")}
    later = [tid for part, tid, *_ in starts if part != "first"]
    assert status == {one.entity_id: "SUPERSEDED", two.entity_id: "MERGED", **dict.fromkeys(later, "MERGED")} and len(later) == 1, rec.errors[-3:]
    assert {began[t] for t in later} == {_baselines(p)[0]["commit"]}                                     # it began on the winner's merge
    assert "at length" not in TVS.git(p.product_repo, "log", "-p", "main")                               # the other never reached the product
    assert rec.outcome in ("DONE", "AWAITING_HUMAN"), (rec.outcome, rec.blockers)
