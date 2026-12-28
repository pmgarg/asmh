"""The launcher of the path with a real model (tests/dev/kvm_real_path_trial.py), without a model and without money: what it refuses, each by its
name, and one drill of its first stage with people who sign and a stand-in of GitHub that lives outside the run. No acceptance rests on it."""
from __future__ import annotations

import contextlib
import functools
import json
import os
import subprocess
import sys
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from asmh.core.api import PolicyDenied
from asmh.evals import trial_resume as TR
from tests.dev import kvm_real_model_trial as K
from tests.dev import kvm_real_path_trial as L
from tests.dev import test_p2_real_trial_people as P
from tests.dev.path_host import BODY, TITLE
from tests.dev.test_p3_path_on_github import CHECK, Town
from tests.dev.test_pi_composed import pi_image  # noqa: F401 (fixture)
from tests.dev.test_verify_service import needs_grader
from tools import owner_round as OR

ROOT = Path(__file__).resolve().parents[2]
BASE = "p36-real-path-drill"


@pytest.fixture
def given(tmp_path, monkeypatch, phase6_data):
    """A sheet in which everything holds, for the model this process would call."""
    q, key = tmp_path / "runtime-qualification.json", tmp_path / "app.pem"
    q.write_text(json.dumps({"adapter_digest": L.adapter_digest(), "runtime": {}, "at": datetime.now(timezone.utc).isoformat(), "complete": True}))
    key.write_text("synthetic")
    key.chmod(0o600)
    n = L.needed()
    return {"stage": "merged", "phase": {"deployed": 5, "enabled": 5}, "phase_profile": n["phase_profile"], "models": [K.MODEL_ID], "alternatives": [],
            "profiles": L.profile_digests([K.MODEL_ID]), "prices": {K.MODEL_ID: list(K.PRICES[K.MODEL_ID])}, "qualification": str(q),
            "task_budget": {"usd": 3.0, "call_input_tokens": 160_000}, "persons": {"owner": "ann", "reviewer": "ann"}, "agents_told": n["agents_told"],
            "code_host": {"repository": L.ONLY_REPOSITORY, "app_id": "1", "key": str(key), "check": CHECK}}


def names(s, budget=5.0, owners=("ann",)):
    return [x.split(":")[0] for x in L.refused(s, budget=budget, owners=owners)]


def test_a_sheet_in_which_everything_holds_is_taken(given):
    assert L.refused(given, budget=5.0, owners=["ann"]) == []


@pytest.mark.parametrize("name", ["phase", "phase_profile", "models", "alternatives", "profiles", "prices", "qualification", "task_budget", "persons",
                                  "agents_told", "code_host"])
def test_each_argument_that_is_missing_is_refused_by_its_name(given, name):
    assert name in names({**given, name: None}) and name in names({k: v for k, v in given.items() if k != name})


@pytest.mark.parametrize("name,value,why", [
    ("stage", "released", "no paid path yet"), ("stage", "all", "no stage"), ("phase", {"deployed": 2, "enabled": 5}, "both the same"),
    ("phase", {"deployed": 2, "enabled": 2}, "5 or 6"), ("phase_profile", "sha256:" + "0" * 64, "this commit pins"),
    ("models", [K.MODEL_ID, "claude-opus-5-5"], "for every task"), ("alternatives", ["claude-opus-5-5"], "no other model"),
    ("profiles", {K.MODEL_ID: "sha256:" + "0" * 64}, "this commit has"), ("prices", {K.MODEL_ID: [0.0, 0.0]}, "the gateway charges"),
    ("qualification", "/nowhere/q.json", "cannot be read"), ("task_budget", {"usd": 0.01, "call_input_tokens": 160_000}, "two of the dearest calls"),
    ("task_budget", {"usd": 6.0, "call_input_tokens": 160_000}, "more than the whole run"), ("task_budget", {"usd": 3.0}, "call_input_tokens"),
    ("persons", {"owner": "ann", "reviewer": "bob"}, "bob: no active owner key"), ("persons", {"owner": "ann"}, "reviewer"),
    ("agents_told", "sha256:" + "0" * 64, "this commit tells them"), ("code_host", {"repository": "pmgarg/asmh"}, "names app_id"),
    ("more", 1, "no argument of this run")])
def test_each_wrong_argument_is_refused_by_its_name(given, name, value, why):
    got = L.refused({**given, name: value}, budget=5.0, owners=["ann"])
    assert any(x.startswith(f"{name}: ") and why in x for x in got), got


@pytest.mark.parametrize("change,why", [
    ({"complete": False}, "not complete"), ({"adapter_digest": "sha256:" + "0" * 64}, "is for the runtime"),
    ({"at": (datetime.now(timezone.utc) - timedelta(days=8)).isoformat()}, "7 days"), ({"at": (datetime.now(timezone.utc) + timedelta(days=1)).isoformat()}, "7 days")])
def test_a_qualification_that_does_not_cover_this_run_is_refused(given, change, why):
    q = Path(given["qualification"])
    q.write_text(json.dumps({**json.loads(q.read_text()), **change}))
    (got,) = L.refused(given, budget=5.0, owners=["ann"])
    assert got.startswith("qualification: ") and why in got


def test_the_qualification_program_leaves_a_file_that_only_its_owner_reads(given, tmp_path):
    from tests.dev.kvm_qualify_runtime import keep
    report, to = json.loads(Path(given["qualification"]).read_text()), tmp_path / "config" / "runtime-qualification.json"
    to.parent.mkdir()
    to.write_text("an older one that anybody reads")
    keep(report, to)
    assert json.loads(to.read_text()) == report and to.stat().st_mode & 0o777 == 0o600 and [f.name for f in to.parent.iterdir()] == [to.name]
    assert L._qualification({"qualification": str(to)}) == ""


def test_only_the_test_repository_and_a_private_key_are_taken(given):
    assert names({**given, "code_host": {**given["code_host"], "repository": "pmgarg/asmh"}}) == ["code_host"]
    Path(given["code_host"]["key"]).chmod(0o644)
    assert names(given) == ["code_host"]


def test_the_sheet_of_this_commit_is_refused_with_all_that_is_missing():
    """What waits for the owner's approvals and for the commit of the run is not in it: no run starts from this commit. What is decided is taken."""
    got = names(json.loads(L.SHEET.read_text()), budget=8.0, owners=("prateek-owner",))
    assert set(got) >= {"phase_profile", "profiles", "prices", "agents_told"} and not {"task_budget", "persons", "stage"} & set(got)


def test_the_program_refuses_before_the_trial_opens(given, monkeypatch, tmp_path):
    register = tmp_path / "register.json"
    register.write_text(json.dumps({"format": P.REGISTER_FORMAT, "entries": []}))
    for k, v in {"ASMH_LEDGER_RUN": "res-x", "ASMH_MODEL_BUDGET_USD": "5", TR.REVIEWER_REGISTER_ENV: str(register)}.items():
        monkeypatch.setenv(k, v)
    monkeypatch.setattr(L, "host_problems", lambda *_a, **_kw: pytest.fail("the code host was asked although an argument is wrong"))
    monkeypatch.setattr(K, "_drive", lambda *_a, **_kw: pytest.fail("the trial opened"))
    monkeypatch.setattr(L, "SHEET", tmp_path / "sheet.json")
    L.SHEET.write_text(json.dumps(given))
    with pytest.raises(PolicyDenied, match="persons: ann: no active owner key"):
        L.test_the_path_with_a_real_model(None, None, None, None, tmp_path, None, monkeypatch)


def test_rules_that_let_nobody_write_to_the_code_host_are_refused(given, signed_base, signed_phase4, monkeypatch, tmp_path):
    """Under the rules of today the pull request is never written, and the builders would have been paid before that shows."""
    assert "CR-0120" in L.policy_problem(signed_base) and L.policy_problem(signed_phase4) == ""
    register = tmp_path / "register.json"
    register.write_text(json.dumps({"format": P.REGISTER_FORMAT, "entries": []}))
    for k, v in {"ASMH_LEDGER_RUN": "res-x", "ASMH_MODEL_BUDGET_USD": "5", TR.REVIEWER_REGISTER_ENV: str(register)}.items():
        monkeypatch.setenv(k, v)
    monkeypatch.setattr(L, "refused", lambda *_a, **_kw: [])
    monkeypatch.setattr(L, "policy_problem", functools.partial(L.policy_problem, signed_base))
    with pytest.raises(PolicyDenied, match="let nobody write to the code host"):
        L.require_arguments(given, begins=True)


def test_the_repository_is_asked_before_a_run_begins(tmp_path):
    town = Town(tmp_path / "town")
    try:
        s = town.setup(tmp_path / "unused")
        assert "issues/2" in L.host_problems(s, begins=True)[0]                      # another marked issue is open
        town.gh.issues[2]["state"] = "closed"
        assert "issues/new?" in L.host_problems(s, begins=True)[0]                   # the link to write it
        town.gh.issue(9, TITLE + ".", BODY, label_by="olivia", author="olivia")
        assert L.host_problems(s, begins=True) == [] and not town.gh.pulls
        assert not (tmp_path / "unused").exists()
        town.gh.permissions.pop("contents")
        assert "permission contents" in L.host_problems(s, begins=True)[0]
    finally:
        town.gh.close()


def test_the_check_and_the_start_over_before_a_run(given, tmp_path, monkeypatch, capsys):
    from tests.dev import path_on_github as PG
    root, _cred, register = P.people(tmp_path)
    owner = L._identities(json.loads(register.read_text()))[0]
    sheet = root / "sheet.json"
    argv = ["check", "--sheet", str(sheet), "--budget", "8", "--register", str(register)]
    sheet.write_text(json.dumps(given))
    monkeypatch.setattr(L, "policy_problem", lambda: "policy: older rules")
    monkeypatch.setattr(L, "host_problems", lambda setup, begins: [] if begins else ["asked wrongly"])
    assert L.main(argv) == 1 and "policy: older rules" in capsys.readouterr().out
    monkeypatch.setattr(L, "policy_problem", lambda: "")
    sheet.write_text(json.dumps({**given, "persons": {"owner": owner, "reviewer": owner}}))
    assert L.main(argv) == 0 and "READY" in capsys.readouterr().out
    sheet.write_text(json.dumps({**given, "persons": {"owner": "nobody", "reviewer": owner}}))
    assert L.main(argv) == 1 and "persons: nobody" in capsys.readouterr().out
    asked = []
    monkeypatch.setattr(PG, "ready", lambda s, start_over, say, sleep: asked.append((s.repository, start_over, s.wait_s)) or True)
    assert L.main(["start-over", "--sheet", str(sheet)]) == 0 and asked == [(L.ONLY_REPOSITORY, True, 10800.0)]
    sheet.write_text(json.dumps({**given, "code_host": None}))
    assert L.main(["start-over", "--sheet", str(sheet)]) == 1 and len(asked) == 1


# ------------------------------------------------------------------------------------------------ the drill
def generation(state: Path, ledger_run: str, register: Path, sheet: Path) -> dict:
    env = {k: v for k, v in os.environ.items() if k not in ("ASMH_LEDGER_RUN", "ASMH_DEV_KEY_ROOT")}
    home = state.parent / "home"
    home.mkdir(mode=0o700, exist_ok=True)
    ledger = state.parent / "ledger.json"
    ledger.write_text(json.dumps(P.ledger_of(ledger_run)))
    env.update({"HOME": str(home), TR.KEY_ENV: str(home / ".config/asmh/trial-state-key"), "PYTHONPATH": str(ROOT), "ASMH_DRILL_STATE": str(state),
                "ASMH_DEV_KEY_ROOT": str(state / "keys"), "ASMH_DRILL_LEDGER_RUN": ledger_run, "ASMH_DRILL_BUDGET_USD": "5.0", "ASMH_DRILL_PI": "1",
                "ASMH_DRILL_REQUIREMENT_REVIEW": "1", "ASMH_DRILL_APPROVALS": "1", "ASMH_DRILL_ADVANCE_S": "31", "ASMH_DRILL_SHEET": str(sheet),
                TR.REVIEWER_REGISTER_ENV: str(register), "ASMH_MODEL_LEDGER": str(ledger), "ASMH_RUN_ARCHIVE": str(state.parent / "archive"),
                "GITHUB_RUN_ID": ledger_run})
    r = subprocess.run([sys.executable, "-m", "pytest", "-q", "-s", "-p", "no:cacheprovider", "tests/dev/real_path_drill.py::test_generation"], cwd=ROOT,
                       env=env, capture_output=True, text=True, timeout=1700)
    (state.parent / f"said-{ledger_run}.txt").write_text(r.stdout + r.stderr)
    assert r.returncode == 0, r.stdout[-6000:] + r.stderr[-2000:]
    return json.loads((state.parent / f"result-{ledger_run}.json").read_text())


def open_pulls(town: Town) -> list[tuple[int, str]]:
    return [(n, town.gh._pull(n)["head"]["sha"]) for n, pull in list(town.gh.pulls.items()) if pull["state"] == "open"]


@contextlib.contextmanager
def runner_on_github(town: Town):
    """GitHub's runner, beside the run as in the real one: each commit of an open pull request gets its check within a second."""
    ended, failed = threading.Event(), []

    def runs() -> None:
        try:
            while not ended.wait(1.0):
                for _n, sha in open_pulls(town):
                    if not any(r["head_sha"] == sha for r in list(town.gh.runs)):
                        town.gh.check(sha, name=CHECK)
        except Exception as e:  # noqa: BLE001 - said to the test, which fails with it
            failed.append(e)
    t = threading.Thread(target=runs, daemon=True)
    t.start()
    try:
        yield
    finally:
        ended.set()
        t.join(30)
    assert not failed, failed


def approve_on_github(town: Town) -> list[int]:
    """The code owner, between two processes: every open pull request that has no answer for its commit is approved."""
    done = [(n, sha) for n, sha in open_pulls(town) if not any(r["commit_id"] == sha for r in town.gh.reviews.get(n, []))]
    for n, sha in done:
        town.gh.says(n, "olivia", sha=sha)
    return [n for n, _sha in done]


@needs_grader
def test_the_first_stage_stops_for_its_people_and_goes_on_to_the_merged_product(given, tmp_path, pi_image):  # noqa: F811
    root, cred, register = P.people(tmp_path)
    town, asked, budget = Town(tmp_path / "town"), [], []
    try:
        town.gh.issues[2]["state"] = "closed"
        town.gh.issue(9, TITLE + ".", BODY, label_by="olivia", author="olivia")
        s = town.setup(tmp_path / "unused")
        sheet = root / "sheet.json"
        sheet.write_text(json.dumps({**given, "code_host": {"repository": s.repository, "app_id": s.app_id, "key": str(s.key), "check": CHECK,
                                                            "api": s.api, "git_url": s.git_url}}))
        for n in range(20):
            run = BASE if n == 0 else f"{BASE}-resume-{n}"
            with runner_on_github(town):
                g = generation(root / "s", run, register, sheet)
            print(run, g["report"]["outcome"], g["final_state"], asked, flush=True)
            budget.append(g["report"]["trial_budget_usd"])
            if g["report"]["outcome"] != "AWAITING_HUMAN":
                break
            waits = OR.pending(root / "s", Path(g["source_review"]["dir"]).expanduser()) if g.get("source_review") else {}
            did = P.answer(g, root, cred, register, tmp_path / "owner" / str(n), asked)
            assert did == len(waits), (sorted(waits), asked[-did:])          # the owner's signing round (tools/owner_round.py) offers each of them
            if (pulls := approve_on_github(town)):
                asked.append(f"pull requests {sorted(pulls)}")
            assert did or pulls, (asked, g)
        rows = json.loads((root / f"report-{run}.json").read_text())["path"]
        if at := os.environ.get("ASMH_PATH_COUNT"):
            Path(at).write_text(json.dumps({"asked": asked, "processes": n + 1, "steps": rows, "result": g}, indent=1, default=str))
        assert g["report"]["outcome"] == "DONE" and all(r["works"] for r in rows), (asked, rows, g)
        assert set(budget) == {5.0}                                                   # one budget over all processes
        merged = [n for n, p in town.gh.pulls.items() if p["merged"]]
        assert len(merged) == 3 and asked.count("stakeholder-map") == asked.count("requirement-review") == 1 and any("pull requests" in a for a in asked)
    finally:
        town.gh.close()
