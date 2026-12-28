"""S5.1.1 and S5.1.4 on the real agent runtime (FR-TG-04, FR-TG-09; LLD C03.7, C03.13): as test_p5_parallel_composed.py, but every agent
task runs in its own Pi container, started by the plane, and the builders work in the checkouts the runtime makes of the verified
baseline. The isolation the scheduler relies on is the runtime's own answer (PiTrial.bind), not the test's.

What is not the product's own here: the model behind the gateway is scripted (nothing is spent); the two later
builders are started in one round and get their first answer when both have asked, so that they are at work at the same time whatever the
host's load; the persons who answer; the data profile of phase 5 (fixture phase6_data).

Trust: the containers Docker lists, the commits Git holds and the plane's records, never what a builder says."""
from __future__ import annotations

import subprocess
import threading

import pytest

from asmh.adapters.scripted_agent import TASK_RE, _system
from asmh.core.api import thaw
from tests.dev import test_integration_flow as IF
from tests.dev import test_p5_parallel_composed as PC
from tests.dev import test_verify_service as TVS
from tests.dev.path_world import discovery
from tests.dev.research_world import SCOPE
from tests.dev.test_cp21_composed_multi_task_qualification import WAIT, _baselines
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401
from tests.dev.test_integration_flow import evidence, store, trial  # noqa: F401 (fixtures)
from tests.dev.test_pi_composed import pi_image  # noqa: F401 (fixture)
from tests.dev.test_verify_service import needs_grader

LATER = ("health", "port")


def part_of(p, task_id):
    mine = sorted(thaw(p.proj("task", task_id).data)["acceptance_criteria_refs"])
    return next(k for k, v in PC._parts(p).items() if v == mine)


def planning(p, t):
    done = PC._planning(p, t)
    for item in done[0][2]["add_tasks"] if done else ():
        item["budget"] = dict(p.task_budget)                    # a real container's model calls are reserved against it
    return done


def research(p, t):
    """The trial's research plan with what phase 5 asks of one: a scope with a window, and four persistent rubric items."""
    ((kind, target, body),) = IF.TRIAL_SCRIPT["RESEARCH"](p, t)
    plan = body["plan"]
    rubric = plan["persistent_rubric"]
    plan |= {"scope": dict(SCOPE), "persistent_rubric": [*rubric, *(dict(rubric[0], id=f"R{n}") for n in range(len(rubric) + 1, 5))]}
    return [(kind, target, body)]


def build(p, t):
    part = part_of(p, t.entity_id)
    files = PC.FIRST if part == "first" else PC.GOOD[part]
    return [*(("write", k, v) for k, v in files.items()), ("commit", f"build {part}"),
            ("merge.request", None, {"source_branch": f"task/{t.entity_id}", "target_branch": "main", "commit": "{{commit}}"}),
            ("claim", thaw(t.data["acceptance_criteria_refs"])[0], "built"), ("text", f"Built {part}.")]


def look(p, trial, task_id):
    """What is at work now, by Docker, Git and the plane's records."""
    return {"task": task_id, "run": p.proj("task", task_id).data["current_run_id"],
            "at_work": sorted(x.entity_id for x in p.tasks("IMPLEMENTATION") if x.state == "RUNNING"),
            "containers": subprocess.run(["docker", "ps", "--format", "{{.Names}}"], capture_output=True, text=True).stdout.split(),
            "head": TVS.git(trial.task_workspace_path(task_id), "rev-parse", "HEAD"), "path": trial.task_workspace_path(task_id)}


@needs_grader
@pytest.mark.parametrize("store", ["memory"], indirect=True)
def test_two_builders_in_two_containers_beside_each_other_are_both_merged(phase6_data, store, evidence, base_registry, tmp_path, monkeypatch, pi_image):  # noqa: F811
    together, seen, asked = threading.Barrier(2), {}, set()                                                         # AT-FR-TG-04, AT-FR-TG-09

    class Runtime(IF.PiRuntime):
        def bind(self, p, *a, **kw):
            super().bind(p, *a, **kw)
            answer = self.agent.answer

            def when_both_ask(request):
                """Outside the scripted model's own lock: at the first request of each later builder both are looked at, at one moment."""
                m = TASK_RE.search(_system(request))
                part = part_of(p, m.group(2)) if m and m.group(1) == "IMPLEMENTATION" else None
                if part in LATER and part not in asked:
                    asked.add(part)
                    try:
                        together.wait(timeout=20)                 # the gateway gives a model 30 seconds
                        seen[part] = look(p, self.trial, m.group(2))
                        together.wait(timeout=6)                  # neither goes on before both were looked at
                    except threading.BrokenBarrierError:          # not beside each other: the run goes on, the test does not pass
                        seen.pop(part, None)
                return answer(request)
            self.agent.answer = when_both_ask

        def launch_all(self, pid):
            PC.answer_research(self.p)
            leased = [t for t in self.p.tasks("IMPLEMENTATION") if t.state == "LEASED" and part_of(self.p, t.entity_id) in LATER]
            if len(leased) == 1 and not asked:
                return []                                        # the scheduler leases the other one beside it, or this trial ends here
            return super().launch_all(pid)
    monkeypatch.setattr(IF, "PiRuntime", Runtime)
    monkeypatch.setattr(IF, "_pi_build", build)
    script = {**IF.TRIAL_SCRIPT, "DISCOVERY": discovery, "ELICITATION": PC._elicitation, "PLANNING": planning, "RESEARCH": research}
    p, rec, _op, rt = trial(store, script=script, evidence=evidence, rounds=600, work=tmp_path / "w", merges=True,
                            policy_registry=base_registry, conductor_opts=WAIT, pi=True, plane_kw={"deployed_phase": 5, "enabled_phase": 5})
    assert PC._merges(p) == dict.fromkeys(("first", *LATER), "MERGED"), (rec.outcome, rec.blockers, rec.errors[-3:], rt.acks[-5:], seen)
    one, two = (seen[k] for k in LATER)
    assert one["at_work"] == two["at_work"] == sorted([one["task"], two["task"]])
    names = {f"asmh-{x['run'].lower()}" for x in (one, two)}
    assert len(names) == 2 and names <= set(one["containers"]) and names <= set(two["containers"])
    (merged_first,) = [b["commit"] for b in _baselines(p) if b["sequence"] == 1]         # 0 is the product as it was taken in (CR-0010)
    assert one["path"] != two["path"] and (one["head"], two["head"]) == (merged_first, merged_first)      # own checkouts, both of the merged first task
    # the merge that came second was verified on the tree of both, with the tests of both
    starts = [(k, seen[k]["task"]) for k in LATER]
    last = max(LATER, key=lambda k: next(b["sequence"] for b in _baselines(p) if b["verified_commit"] == p.proj(
        "task", seen[k]["task"]).data["verification_job"]["candidate"]))
    tests = PC._merge_tests(p, starts, last)
    assert set(LATER) <= {part for part, ob in PC._owners(p, starts) if ob in tests} and set(tests.values()) == {"PASS"}
    assert TVS.git(p.product_repo, "show", "main:health.py").strip() == PC.GOOD["health"]["health.py"].strip()
    assert TVS.git(p.product_repo, "show", "main:settings.py").strip() == PC.GOOD["port"]["settings.py"].strip()
    assert rec.outcome in ("DONE", "AWAITING_HUMAN"), (rec.outcome, rec.blockers)
