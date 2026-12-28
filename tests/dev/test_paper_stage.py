"""The paper-to-code stage of a control plane (S5.2.3, S5.2.4, S5.3.4, S5.4.2 composed; S5.1.3's port `reproduction`). The agents, the approval
store, the research controller's `root` and `level`, and the executor (a child process, no isolation) are named stand-ins; contracts, builds,
replays, the git repository and the snapshots are the real ones."""
from __future__ import annotations

import copy
import json
import hashlib
import subprocess
import threading
from types import SimpleNamespace

import pytest

from asmh.core.api import PolicyDenied, ReadView, Unavailable, ValidationError, projection, record_digest, thaw
from asmh.research.api import PaperStage
from asmh.research.paper.contract import PaperContracts
from asmh.verify.api import ExecutorUnavailable, scientific
from asmh.verify.service import DockerExecutor, ExecResult
from tests.dev.paper_world import EXPERT, FILES, NOW, OWNER, ROLES, ChildProcess, World, changed
from tests.dev.test_scientific_replay import _image

OF = {"src/newton.py": ["unit_001", "unit_002"], "src/noise.py": ["unit_003"]}
NAMES = {**ROLES, "quinn": ("qa",)}
WRONG = {"src/newton.py": FILES["src/newton.py"].replace("(x + a / x) / 2", "(x + a / x) / 0")}       # stops in the runtime checks


class Plane:
    """What a control plane hands to the stage. `products`: what the builder agent commits, one after the other; `ready` False: no agent has come."""

    def __init__(self, tmp_path, products=({},), *, level=3, phase=5, **ports):
        self.w, self.repo = World(), tmp_path / "repo"
        self.repo.mkdir()
        self.git("init", "-q")
        self.task("RUNNING")
        self.products, self.made, self.ready, self.briefs, self.asked = list(products), [], True, [], []
        self.executor, self.route, self.datasets, self.runs = ChildProcess(), "JUDGE", [], 0
        self.verdict = {}
        self.stage = PaperStage(self.w.engine, **{**dict(
            approvals=self.w.approvals, clock=lambda: NOW, human_roles=lambda i: NAMES.get(i, ()), research=SimpleNamespace(root=lambda t: self.w.task, level=lambda p, t: level),
            executor=self.executor, repo_of=lambda p: self.repo, judges=lambda p: SimpleNamespace(route=lambda f, j: self.route),
            licence_of=lambda repo, commit: None, datasets_of=lambda p, c: self.datasets, generate=self.generate, review=self.review,
            ask=lambda p, q: self.asked.append(q), timeout_s=60, phase=phase), **ports})

    def task(self, state):
        with self.w.store.transaction() as u:
            u.projections.put(projection("task", self.w.task, state, 1, {"project_id": self.w.prj, "kind": "RESEARCH"}))

    def git(self, *a):
        return subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@t", "-C", str(self.repo), *a], check=True, capture_output=True, text=True).stdout.strip()

    def generate(self, project, task, brief):
        assert (project, task) == (self.w.prj, self.w.task)
        self.briefs.append(brief)
        if not self.ready:
            return None
        if self.products:
            files = {**FILES, **self.products.pop(0)}
            for p, t in files.items():
                (self.repo / p).parent.mkdir(parents=True, exist_ok=True)
                (self.repo / p).write_text(t)
            self.git("add", "-A"), self.git("commit", "-qm", "c", "--allow-empty")
            self.made.append((self.git("rev-parse", "HEAD"), f"run-gen-{len(self.made)}", [
                {"path": p, "lines": f"1-{len(files[p].splitlines())}", "realises": u, "evidence_ids": ["REF-1"] if "noise" in p else [], "inferred_choices": []}
                for p, u in OF.items()]))
        return self.made[-1]

    def review(self, project, task, brief):
        self.runs += 1
        return f"run-rev-{self.runs}", {"model": "stand-in"}, {u: {"verdict": self.verdict.get(u, "PASS"), "evidence": "read"} for u in brief["units"]}

    def turn(self):
        return self.stage.turn(self.w.prj)

    def one(self):
        row, = self.turn()
        return row

    def accept(self, decision="ACCEPT"):
        d, = self.stage.open_decisions(self.w.prj)
        return self.stage.replays(self.w.prj).review(project_id=self.w.prj, replay_id=d["replay_id"], expected_digest=d["digest"], principal=EXPERT,
                                                     decision=decision, tolerances_approved=True)

    def reproduction(self, task=None):
        with self.w.store.read() as u:
            return self.stage.reproduction(ReadView(u), self.w.prj, task or self.w.task)


def ready(tmp_path, *a, contract=None, **kw):
    p = Plane(tmp_path, *a, **kw)
    p.w.submit(contract and contract(p.w.contract()))
    return p


# ------------------------------------------------------------------ the honest way
def test_one_round_takes_an_honest_product_to_the_expert_and_the_decision_reads_the_result(tmp_path):
    """AT-FR-RS-07, AT-FR-VR-20, AT-FR-RS-03: contract, candidate, review, runtime checks and clean replay in one round; a result only after the expert."""
    p = ready(tmp_path)
    assert p.reproduction() == {"contract": p.w.cid, "frozen": False, "problems": []}
    row = p.one()
    assert (row["state"], row["commit"], row["verdict"]) == ("AWAITING_EXPERT", p.made[0][0], None), row
    assert p.reproduction() is None                              # the decision waits; nothing is wrong with it
    calls = len(p.executor.calls)
    assert p.one() == row and len(p.executor.calls) == calls     # another round runs nothing again
    p.accept()
    assert p.one()["verdict"] == "REPRODUCED" and p.stage.open_decisions(p.w.prj) == []
    assert p.reproduction() == p.stage.reproduction(None, p.w.prj, p.w.task) == {"contract": p.w.cid, "frozen": True, "problems": []}


def test_the_builder_is_told_how_a_product_hands_in_its_results(tmp_path):
    """AT-FR-RS-07: an agent gets the frozen contract, its files and the output rules; until its work is there the round waits and says for what."""
    p = ready(tmp_path)
    p.ready = False
    assert p.one()["state"] == "GENERATE"
    b, = p.briefs
    assert b["output_rules"] == scientific.OUTPUT_RULES and b["contract"]["frozen"] is True and b["file_contracts"] and b["ticket"] is None
    p.ready = True
    assert p.one()["state"] == "AWAITING_EXPERT"


def test_what_the_plane_forgot_is_not_composed():
    """AT-FR-RS-07: a missing port refuses the stage instead of leaving its check out (avoid-list kind 58)."""
    with pytest.raises(TypeError, match="datasets_of"):
        PaperStage(World().engine, approvals=None, clock=None, human_roles=None, research=None, executor=None, repo_of=None, judges=None, licence_of=None,
                   generate=None, review=None, ask=None)


@pytest.mark.skipif(not _image(), reason="the runner image is not in this machine's Docker")
def test_a_round_in_the_isolated_executor(tmp_path):
    """AT-FR-VR-20, AT-FR-RS-07: the same way with the real executor: no network, a container for each check and each seed."""
    p = ready(tmp_path, executor=DockerExecutor())
    row = p.one()
    assert row["state"] == "AWAITING_EXPERT", row
    d, = p.stage.open_decisions(p.w.prj)
    assert d["record"]["replay"]["exit_status"] == 0 and all(c["pass"] for c in d["record"]["numeric_comparisons"])


# ------------------------------------------------------------------ repair
def test_a_failed_check_is_diagnosed_and_then_repaired(tmp_path):
    """AT-FR-RS-12: the controller's diagnosis says REPAIR, the ticket names the file, a person allows the edit of what had passed, and the repaired
    candidate is replayed."""
    p = ready(tmp_path, [WRONG, {}])
    assert p.one()["state"] == "APPROVAL"                         # every unit had passed its review, so the edit needs a person
    q = p.asked[-1]
    p.w.approvals.grant("REVIEW", q["subject"][1], q["binds"]["artifact_digests"][0])
    assert p.one()["state"] == "AWAITING_EXPERT" and len(p.made) == 2
    assert p.briefs[-1]["asked"] == "REPAIR" and "src/newton.py" in p.briefs[-1]["ticket"]["target_files"]


def test_a_missing_dataset_is_waited_for_and_never_repaired(tmp_path):
    """AT-FR-RS-12: the program fails because the registry has no copy: no ticket, no attempt used, the checks run again when it has come."""
    p = ready(tmp_path, [{"reproduce.py": "open('_asmh_datasets/d.csv').close()\n" + FILES["reproduce.py"]}])
    data = tmp_path / "d.csv"
    data.write_text("1\n")
    digest = "sha256:" + hashlib.sha256(b"1\n").hexdigest()
    p.datasets = [scientific.Dataset("d.csv", digest, None)]
    row = p.one()
    assert row["state"] == "TICKET" and "waits for the dataset d.csv" in row["why"] and p.reproduction() is None
    n = len(p.executor.calls)
    assert p.one() == row and len(p.executor.calls) == n and p.stage.open_decisions(p.w.prj) == []
    p.datasets = [scientific.Dataset("d.csv", digest, data)]
    assert p.one()["state"] == "AWAITING_EXPERT" and len(p.made) == 1


def test_a_failure_outside_the_product_is_a_persons_after_its_reruns(tmp_path):
    """AT-FR-RS-12: every check takes too long: it runs again, bounded, and is then shown to a person; nobody repairs a product for it."""
    p, calls = ready(tmp_path), []
    p.executor.build = lambda *a, **k: calls.append(1) or ExecResult(None, True, None, "late")
    row = p.one()
    assert row["state"] == "TICKET" and "a person decides" in row["why"] and len(p.made) == 1
    n = len(calls)
    assert p.one() == row and len(calls) == n
    d, = p.stage.open_decisions(p.w.prj)
    assert d["what"] == "PAPER_FAILURE" and d["diagnosis"]["recovery_class"] == "ENVIRONMENT"


def test_a_dependency_the_image_lacks_is_no_repair(tmp_path):
    """AT-FR-RS-12: the frozen contract asks for it, so no edit of the product can cure it: RESEARCH, for a person."""
    p = ready(tmp_path, contract=lambda c: changed(changed(c, ["architecture", "dependencies"], ["surely-not-there==1.0"]), ["validation_plan", "runtime_checks"], ["INSTALL", "IMPORT", "ENTRY_POINTS", "SMOKE"]))
    row = p.one()
    assert row["state"] == "TICKET" and "INCOMPATIBLE_DEPENDENCY, recovery RESEARCH" in row["why"], row
    d, = p.stage.open_decisions(p.w.prj)
    assert d["what"] == "PAPER_FAILURE"


def test_an_old_candidate_handed_in_again_is_no_repair_and_no_endless_round(tmp_path):
    """AT-FR-RS-12: the plane still holds the refuted commit: the round ends and waits."""
    p = ready(tmp_path, [{}])
    p.verdict = {"unit_003": "INCONSISTENT_WITH_SOURCE"}
    row = p.one()
    assert row["state"] == "REPAIR" and "waits for other work" in row["why"]
    assert p.reproduction() is None


def test_a_used_up_repair_budget_is_a_result_the_decision_reads(tmp_path):
    """AT-FR-RS-12, AT-FR-RS-03: no more repairs: the research has no reproduction, and says why."""
    p = ready(tmp_path, [{}, {"src/noise.py": FILES["src/noise.py"] + "\n"}], contract=lambda c: {**c, "repair_budget": 1})
    p.verdict = {"unit_003": "MISSING"}
    assert p.one()["state"] == "STOPPED"
    got = p.reproduction()
    assert got["frozen"] is True and "repair budget is used up" in got["problems"][0]


# ------------------------------------------------------------------ people
def test_a_persons_questions_are_asked_and_a_yes_goes_on(tmp_path):
    """AT-FR-VR-27: what the paper does not state is asked for with its binds; the same binds stand in the plane's approval guard."""
    p = ready(tmp_path, contract=lambda c: changed(c, ["units", 1, "verification_targets", 0, "tolerance", "source"], "STATISTICAL"))
    assert p.one()["state"] == "AWAITING_APPROVAL" and p.made == []
    q, = p.asked
    assert [q] == p.stage.open_questions(p.w.prj)
    with p.w.store.read() as u:
        assert p.stage.subject_binds()[q["subject"][0]](ReadView(u), q["subject"][1]) == q["binds"]
    p.w.approvals.grant("REVIEW", q["subject"][1], q["binds"]["artifact_digests"][0])
    assert p.one()["state"] == "AWAITING_EXPERT"


def test_an_uncalibrated_judge_decides_nothing(tmp_path):
    """AT-FR-RS-07: its verdicts wait for a person of the role qa or expert, who sees them; the owner alone is refused."""
    p = ready(tmp_path)
    p.route = "HUMAN_REVIEW"
    assert p.one()["state"] == "PERSON"
    d, = p.stage.open_decisions(p.w.prj)
    assert d["what"] == "REQUIREMENT_REVIEW" and set(d["units"]) == {"unit_001", "unit_002", "unit_003"} and d["digest"] == record_digest(d["units"])
    yes = dict(project_id=p.w.prj, contract_id=p.w.cid, commit=d["commit"], verdicts={u: {"verdict": "PASS"} for u in d["units"]}, idempotency_key="d")
    with pytest.raises(PolicyDenied):
        p.stage.builds(p.w.prj).decide_review(principal=OWNER, **yes)
    p.stage.builds(p.w.prj).decide_review(principal={"id": "quinn", "kind": "human"}, **yes)
    assert p.one()["state"] == "AWAITING_EXPERT"


def test_an_experts_no_is_no_reproduction(tmp_path):
    """AT-FR-VR-20, AT-FR-RS-03."""
    p = ready(tmp_path)
    p.one()
    p.accept("REJECT")
    assert p.one()["state"] == "REPLAYED" and "NOT_REPRODUCED" in p.reproduction()["problems"][0]


# ------------------------------------------------------------------ what the reader of the result does not take
@pytest.mark.parametrize("change, says", [
    (lambda d: d.update(commit="f" * 40), "another contract or commit"), (lambda d: d["record"].update(verdict="PARTIALLY_REPRODUCED"), "PARTIALLY_REPRODUCED"),
    (lambda d: d["record"].update(verdict="UNVERIFIABLE"), "UNVERIFIABLE")])
def test_only_a_reproduced_replay_of_this_commit_counts(tmp_path, change, says):
    """AT-FR-RS-03."""
    p = ready(tmp_path)
    p.one()
    p.accept()
    _alter(p, change)
    assert says in p.reproduction()["problems"][0]


def _alter(p, change):
    with p.w.store.transaction() as u:
        row, = u.projections.list("record:scientific_replay")
        d = copy.deepcopy(thaw(row.data))
        change(d)
        u.projections.put(projection("record:scientific_replay", row.entity_id, row.state, row.version + 1, d), expected_version=row.version)


def test_a_replay_without_its_seal_is_no_result(tmp_path):
    """AT-FR-RS-03, AT-FR-VR-20: on a plane that seals, a record changed or written by another hand is refused."""
    seal = lambda rec, bindings: {"of": record_digest({"record": rec, "bindings": bindings})}
    p = ready(tmp_path, sign=seal, sealed=lambda env, rec, bindings: env == seal(rec, bindings))
    p.one()
    p.accept()
    assert p.reproduction()["problems"] == []
    _alter(p, lambda d: d["record"].update(total_score=0.99))
    assert "seal" in p.reproduction()["problems"][0]
    with pytest.raises(ValidationError, match="together"):
        Plane(_new(tmp_path), sign=seal)


def _new(tmp_path):
    (tmp_path / "other").mkdir()
    return tmp_path / "other"


def test_another_research_or_project_has_no_part_in_the_result(tmp_path):
    """AT-FR-RS-03 (avoid-list kind 62)."""
    p = ready(tmp_path)
    with p.w.store.read() as u:
        assert p.stage.reproduction(ReadView(u), "prj_01J00000000000000000000001", p.w.task) is None
    p.one()
    p.accept()
    assert p.reproduction("tsk_01J00000000000000000000001") is None
    with p.w.store.read() as u:
        assert p.stage.reproduction(ReadView(u), "prj_01J00000000000000000000001", p.w.task) is None
    assert p.stage.turn("prj_01J00000000000000000000001") == []


# ------------------------------------------------------------------ faults
def test_an_absent_executor_judges_nothing_and_the_next_round_goes_on(tmp_path):
    """AT-FR-RS-07."""
    p = ready(tmp_path)
    build, p.executor.build = p.executor.build, _gone
    row = p.one()
    assert row["state"] == "RUNTIME" and "nothing was judged" in row["why"]
    p.executor.build = build
    assert p.one()["state"] == "AWAITING_EXPERT" and len(p.made) == 1


def _gone(*_a, **_k):
    raise ExecutorUnavailable("no engine")


def test_a_replay_that_could_not_run_is_not_run_in_every_round(tmp_path):
    """AT-FR-VR-20: a dataset the registry has no copy of: one record says so; when the copy comes, the replay runs."""
    p = ready(tmp_path)
    data = tmp_path / "d.csv"
    data.write_text("1\n")
    digest = "sha256:" + hashlib.sha256(b"1\n").hexdigest()
    p.datasets = [scientific.Dataset("d.csv", digest, None)]
    row = p.one()
    assert (row["state"], row["verdict"]) == ("REPLAYED", "UNVERIFIABLE") and "missing from the registry" in row["why"]
    n = len(p.executor.calls)
    assert p.one() == row and len(p.executor.calls) == n
    p.datasets = [scientific.Dataset("d.csv", digest, data)]
    assert p.one()["state"] == "AWAITING_EXPERT"


def test_a_replay_that_failed_stands_until_somebody_asks_for_it_again(tmp_path):
    """AT-FR-VR-20: a run that ends badly is UNVERIFIABLE once, not once in every round; the plane can have it run again."""
    p = ready(tmp_path)
    build = p.executor.build
    p.executor.build = lambda *a, **k: ExecResult(1, False, None, "boom") if len(p.executor.calls) >= 3 else build(*a, **k)     # after the runtime checks
    row = p.one()
    assert row["verdict"] == "UNVERIFIABLE" and "boom" in row["why"] and "UNVERIFIABLE" in p.reproduction()["problems"][0]
    p.executor.build = build
    assert p.one() == row and len(p.executor.calls) == 3


def test_one_bad_contract_holds_up_no_other(tmp_path):
    """AT-FR-RS-07: the second contract of the project names a commit that is not there; the first goes on."""
    p = ready(tmp_path)
    other = "tsk_01J00000000000000000000002"
    with p.w.store.transaction() as u:
        u.projections.put(projection("task", other, "RUNNING", 1, {"project_id": p.w.prj, "kind": "RESEARCH"}))
    p.w.contracts.submit(project_id=p.w.prj, task_id=other, contract=p.w.contract(), actor={"id": "research:r2", "kind": "agent_role"}, idempotency_key="o")
    honest = p.generate
    p.stage.generate = lambda prj, task, brief: honest(prj, task, brief) if task == p.w.task else ("e" * 40, "run-x", [])
    rows = {r["task_id"]: r for r in p.turn()}
    assert rows[p.w.task]["state"] == "AWAITING_EXPERT" and rows[other]["state"] == "GENERATE" and rows[other]["why"]


def test_a_research_that_ended_is_worked_on_no_more(tmp_path):
    """AT-FR-RS-07: its task was withdrawn: no round, no question, no decision."""
    p = ready(tmp_path)
    p.task("CANCELLED")
    assert p.turn() == p.stage.open_questions(p.w.prj) == p.stage.open_decisions(p.w.prj) == [] and p.made == []


def test_two_rounds_never_work_at_once(tmp_path):
    p = ready(tmp_path)
    inside, go, rows = threading.Event(), threading.Event(), []
    honest = p.generate
    p.stage.generate = lambda *a: (inside.set(), go.wait(20), honest(*a))[-1]
    t = threading.Thread(target=lambda: rows.append(p.turn()))
    t.start()
    assert inside.wait(20) and p.turn() == []
    go.set()
    t.join(60)
    assert rows[0][0]["state"] == "AWAITING_EXPERT" and len(p.made) == 1


def test_nothing_runs_below_phase_5(tmp_path):
    p = ready(tmp_path, phase=4)
    with pytest.raises(Unavailable):
        p.turn()


def test_a_link_is_never_followed_and_an_unreadable_file_is_named(tmp_path, monkeypatch):
    """AT-FR-RS-12: what a repair changed is compared over every file of the commit."""
    from asmh.research.paper import stage as S
    (tmp_path / "secret").write_text("s")
    (tmp_path / "a").symlink_to(tmp_path / "secret")
    c = SimpleNamespace(root=tmp_path, commit="c", files={"a": "d"})
    assert S.texts(c) == {"a": f"link to {tmp_path / 'secret'}"}
    monkeypatch.setattr(S.bounded, "read_file", lambda p: None)
    with pytest.raises(ValidationError, match="secret of commit c"):
        S.texts(SimpleNamespace(root=tmp_path, commit="c", files={"secret": "d"}))


# ------------------------------------------------------------------ the committer
def _ctx(p, by="research:run-7", task=None, kind="RESEARCH"):
    c = p.w.contract()
    c["produced_by"] = {"principal": {"id": by, "kind": "agent_role"}}
    return SimpleNamespace(run=SimpleNamespace(run_id="run-7", task_id=p.w.task, project_id=p.w.prj), body={"contract": c}, idempotency_key="k",
                           task={"id": task or p.w.task, "kind": kind, "role": "research"})


def test_a_run_hands_in_the_contract_of_its_own_level_3_research(tmp_path):
    """AT-FR-RS-07: the committer of paper_contract.submit; the contract is kept, not frozen, and the round freezes it."""
    p = Plane(tmp_path)
    commit = p.stage.committers()["paper_contract.submit"]
    got = commit(_ctx(p))
    assert got["id"] == PaperContracts.id_of(p.w.task) and commit(_ctx(p)) == got
    assert p.stage.contracts.record(p.w.prj, got["id"])["status"] == "PROPOSED" and p.one()["state"] == "AWAITING_EXPERT"


@pytest.mark.parametrize("ctx, level, says", [
    ({"by": "research:run-8"}, 3, "proposing run"), ({"kind": "BUILD"}, 3, "proposing RESEARCH task"), ({"task": "tsk_01J00000000000000000000003"}, 3, "proposing RESEARCH task"),
    ({}, 2, "level 2"), ({}, None, "not known")])
def test_a_contract_of_another_run_task_or_level_is_refused(tmp_path, ctx, level, says):
    """AT-FR-RS-07 (avoid-list kind 57): the task and level come from the plane, not from what is handed in."""
    p = Plane(tmp_path, level=level)
    with pytest.raises(PolicyDenied, match=says):
        p.stage.committers()["paper_contract.submit"](_ctx(p, **ctx))
    assert p.turn() == []


def test_a_unit_that_breaks_the_invariant_is_a_failure_of_its_own():
    """AT-FR-VR-21: all verdicts PASS and every check ran well, but an empty predicate names a unit: it is diagnosed, and it is part of the failure's key."""
    from asmh.verify.scientific import failures
    d = "sha256:" + "a" * 64
    args = dict(project_id="prj_01ARZ3NDEKTSV4RRFFQ69G5FAV", task_id="tsk_01ARZ3NDEKTSV4RRFFQ69G5FAV", contract_digest=d, commit="c" * 40, attempt=1,
                created_at="2026-12-28T12:00:00.000Z", verdicts={"unit_001": {"verdict": "PASS"}},
                runtime=[{"check": "smoke", "outcome": "PASS", "observed": None, "log_digest": d}])
    with pytest.raises(PolicyDenied, match="has not failed"):
        failures.diagnose(**args, violations=[])
    one, other = (failures.diagnose(**args, violations=[{"unit_id": u, "predicate": "Resp"}]) for u in ("unit_001", "unit_002"))
    assert one["recovery_action"] == "REPAIR" and "unit_001: Resp" in json.dumps(one["record"]) and one["failure_key"] != other["failure_key"]
