"""Clean scientific replay, runtime validation and expert review (S5.2.4, S5.2.3; AT-FR-VR-20). The executor is the test's own child process
(a named stand-in without isolation), except in the last test, which uses the real Docker executor where its image is present."""
from __future__ import annotations

import subprocess

import pytest

from asmh.core.api import Conflict, PolicyDenied, Unavailable, ValidationError, bytes_digest, record_digest
from asmh.schemas import k5
from asmh.verify.scientific.package import Dataset, clean_package, collect, stays
from asmh.verify.scientific.replay import ScientificReplays, reviewed_by
from asmh.verify.scientific.runtime import validate_runtime
from asmh.verify.service import DockerExecutor, ExecResult, ExecutorUnavailable, freeze
from tests.dev.paper_world import EXPERT, FILES, NOW, OWNER, ROLES, ChildProcess, World, changed

OK = {f"unit_00{i}": "PASS" for i in (1, 2, 3)}
CACHED = {"metrics/sqrt2.json": '{"value": 1.41421356237, "overflow": false, "converged": true}',
          "metrics/residual.json": '{"value": 0.25, "overflow": false, "converged": true}', "results/log.txt": "done", "figures/a.png": "x"}


class Lab:
    def __init__(self, tmp_path, files=None, *, contract=None, rubric=None, verdicts=None, executor=None, datasets=(), phase=5, **kw):
        self.w = World()
        self.frozen = self.w.frozen(contract and contract(self.w.contract()))
        if rubric:
            self.frozen["rubric"] = rubric
        self.repo, self.tmp, self.seeds, self.n = tmp_path / "repo", tmp_path, iter(range(1, 10**6)), 0
        self.repo.mkdir()
        self.git("init", "-q")
        self.commit = self.put(files or FILES)
        self.executor, self.verdicts = executor or ChildProcess(), dict(verdicts or OK)
        self.r = ScientificReplays(self.w.engine, executor=self.executor, contract_of=lambda p, c: self.frozen, candidate_of=self.candidate, clock=lambda: NOW,
                                   unit_verdicts=lambda p, c, k: self.verdicts, datasets_of=lambda p, c: datasets, draw_seed=lambda: next(self.seeds),
                                   human_roles=lambda i: ROLES.get(i, ()), timeout_s=60, phase=phase, **kw)

    def git(self, *a):
        return subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@t", "-C", str(self.repo), *a], check=True, capture_output=True, text=True).stdout.strip()

    def put(self, files):
        for p, t in files.items():
            (self.repo / p).parent.mkdir(parents=True, exist_ok=True)
            (self.repo / p).write_text(t)
        self.git("add", "-A", "-f")
        self.git("commit", "-qm", "c", "--allow-empty")
        return self.git("rev-parse", "HEAD")

    def candidate(self, _project, commit):
        self.n += 1
        return freeze(self.repo, commit, self.tmp / f"frozen-{self.n}")

    def replay(self, commit=None):
        return self.r.replay(project_id=self.w.prj, contract_id=self.w.cid, commit=commit or self.commit)

    def review(self, rid, data, principal=EXPERT, decision="ACCEPT", tolerances_approved=True, **kw):
        return self.r.review(project_id=self.w.prj, replay_id=rid, expected_digest=kw.pop("digest", record_digest(data["record"])), principal=principal,
                             decision=decision, tolerances_approved=tolerances_approved, **kw)


# ------------------------------------------------------------------ the honest case
def test_an_honest_submission_is_replayed_and_reproduced_once_an_expert_accepts(tmp_path):
    """AT-FR-VR-20: the record lists seeds, input and source digests and regenerated artifacts; the verdict is computed and needs the expert."""
    lab = Lab(tmp_path)
    rid, d = lab.replay()
    rec = d["record"]
    assert d["status"] == "AWAITING_EXPERT" and rec["verdict"] == "NOT_REPRODUCED" and "expert_review" not in rec
    assert rec["replay"]["seeds"] == [1, 2, 3] and rec["replay"]["exit_status"] == 0 and rec["replay"]["cleaned_outputs"] is True
    assert sorted(rec["replay"]["source_hashes"]) == sorted(bytes_digest(t.encode()) for t in FILES.values())
    assert {a["path"] for a in rec["replay"]["regenerated_artifacts"]} == {f"run-{i}/metrics/{m}.json" for i in range(3) for m in ("sqrt2", "residual")}
    assert all(c["pass"] for c in rec["numeric_comparisons"]) and rec["total_score"] == 1.0
    final = lab.review(rid, d, comments="read")
    assert final["status"] == "FINAL" and final["record"]["verdict"] == "REPRODUCED"
    k5().validate("artifacts/scientific-replay-record.schema.json", final["record"])
    assert lab.replay()[1]["record"] == final["record"] and len(lab.executor.calls) == 3        # asked again: nothing runs


# ------------------------------------------------------------------ cached results earn nothing
def test_cached_outputs_are_deleted_and_earn_no_execution_or_validation_credit(tmp_path):
    """AT-FR-VR-20: a submission whose cached outputs are deleted and cannot be regenerated scores no execution or validation credit."""
    lab = Lab(tmp_path, {**FILES, **CACHED, "reproduce.py": "print('see metrics/')\n"})
    _, d = lab.replay()
    rec = d["record"]
    assert set(CACHED) <= set(d["removed"]) and rec["replay"]["regenerated_artifacts"] == []
    assert rec["stage_scores"]["EXECUTION"] == rec["stage_scores"]["VALIDATION"] == 0 and rec["stage_scores"]["MODELING"] == 1
    assert not any(c["pass"] for c in rec["numeric_comparisons"]) and any("wrote no metrics/sqrt2.json" in x for x in d["remarks"])


def test_copying_a_cached_result_into_the_output_folder_finds_nothing_to_copy(tmp_path):
    copy = "import os, shutil\nshutil.copytree('metrics', os.environ['ASMH_BUILD_OUT'] + '/metrics')\n"
    lab = Lab(tmp_path, {**FILES, **CACHED, "reproduce.py": copy})
    _, d = lab.replay()
    assert d["record"]["verdict"] == "UNVERIFIABLE" and d["status"] == "FINAL" and d["record"]["replay"]["exit_status"] != 0
    assert d["record"]["stage_scores"]["EXECUTION"] == d["record"]["stage_scores"]["VALIDATION"] == 0


def test_a_result_kept_in_a_file_the_contract_names_is_a_copy_not_a_result(tmp_path):
    tree = [*FILES, "answers.json"]
    copy = "import os, shutil\nos.makedirs(os.environ['ASMH_BUILD_OUT'] + '/metrics')\nshutil.copy('answers.json', os.environ['ASMH_BUILD_OUT'] + '/metrics/sqrt2.json')\n"
    lab = Lab(tmp_path, {**FILES, "answers.json": CACHED["metrics/sqrt2.json"], "reproduce.py": copy},
              contract=lambda c: changed(c, ["architecture", "file_tree"], sorted(tree)))
    _, d = lab.replay()
    assert "answers.json" not in d["removed"] and d["record"]["replay"]["regenerated_artifacts"] == []
    assert any("copy of a submitted file" in x for x in d["remarks"])


@pytest.mark.parametrize("path, named, kept", [
    ("src/a.py", False, True), ("helpers/b.cpp", False, True), ("metrics/a.py", False, True), ("config.json", True, True), ("config.json", False, False),
    ("metrics/a.json", True, False), ("Results/a.json", True, False), ("data.npz", True, False), ("data.csv", True, False), ("m.pkl", False, False),
    ("src/__pycache__/a.py", False, False), ("declared.py", True, False), ("Makefile", True, True), ("_asmh_datasets/x.py", True, False)])
def test_what_stays_of_a_submission(path, named, kept):
    assert stays(path, [path] if named else [], ["declared.py"]) is kept


def test_a_link_is_never_followed(tmp_path):
    lab = Lab(tmp_path)
    (lab.repo / "src" / "link.py").symlink_to("newton.py")
    k = lab.put({})
    f = lab.candidate(None, k)
    pkg = clean_package(f.root, f.files, lab.frozen["contract"], tmp_path / "ws")
    assert "src/link.py" in pkg.removed
    out = tmp_path / "out"
    (out / "metrics").mkdir(parents=True)
    (out / "metrics" / "sqrt2.json").symlink_to("/etc/hostname")
    (out / "metrics" / "bad.json").write_text('{"value": true, "overflow": false, "converged": true}')
    (out / "metrics" / "short.json").write_text('{"value": 1.0}')
    (out / "metrics" / "twice.json").write_text('{"value": 9.0, "value": 1.0, "overflow": false, "converged": true}')
    (out / "metrics" / "nan.json").write_text('{"value": NaN, "overflow": false, "converged": true}')
    (out / "elsewhere.json").write_text("{}")
    files, problems, metrics = collect(out, set())
    assert metrics["twice"] is None and set(files) == {f"metrics/{n}.json" for n in ("bad", "short", "nan", "twice")} and "no regular file" in problems[0]
    assert metrics["bad"]["value"] is None and metrics["short"] is None and metrics["nan"]["value"] != metrics["nan"]["value"]


# ------------------------------------------------------------------ numbers
def value(expr, seedless=False):
    return FILES["reproduce.py"].replace("sqrt(2.0)", expr) if not seedless else FILES["reproduce.py"].replace("residual(seed)", expr)


@pytest.mark.parametrize("script, says", [(value("1.5"), None), (value("float('nan')"), "no finite number"),
                                          (value("sqrt(2.0)").replace('"converged": True', '"converged": False'), "did not converge"),
                                          (value("sqrt(2.0)").replace('"overflow": False', '"overflow": True'), "overflow")])
def test_a_wrong_missing_or_unhealthy_number_is_never_reproduced(tmp_path, script, says):
    lab = Lab(tmp_path, {**FILES, "reproduce.py": script})
    rid, d = lab.replay()
    if d["status"] == "AWAITING_EXPERT":
        d = lab.review(rid, d)
    assert d["record"]["verdict"] in ("PARTIALLY_REPRODUCED", "NOT_REPRODUCED")
    assert says is None or any(says in x for x in d["remarks"])


def test_a_written_in_answer_is_shown_to_the_expert(tmp_path):
    lab = Lab(tmp_path, {**FILES, "reproduce.py": FILES["reproduce.py"].replace("sqrt(2.0)", "1.41421356237").replace("residual(seed)", "0.25")})
    _, d = lab.replay()
    text = " | ".join(d["remarks"])
    assert "constant 1.41421356237, which would pass as sqrt2" in text and "residual is the same for every seed" in text and "own code reported" in text


# ------------------------------------------------------------------ tries, seeds, infrastructure
def test_a_commit_keeps_its_seeds_and_is_run_again_only_when_it_could_not_run(tmp_path):
    crash = "import os, sys\nsys.exit(3)\n"
    lab = Lab(tmp_path, {**FILES, "reproduce.py": crash})
    _, d = lab.replay()
    assert d["record"]["verdict"] == "UNVERIFIABLE" and "exit code 3" in d["record"]["replay"]["failure"]
    _, e = lab.replay()
    assert e["seeds"] == d["seeds"] == [1, 2, 3] and len(e["tries"]) == 2 and e["record"]["version"] == 2
    k = lab.put({"reproduce.py": value("1.5")})
    lab.verdicts["unit_001"] = "MISSING"
    _, f = lab.replay(k)
    assert f["status"] == "FINAL" and f["record"]["verdict"] == "NOT_REPRODUCED"
    calls = len(lab.executor.calls)
    assert lab.replay(k)[1] == f and len(lab.executor.calls) == calls


def test_a_run_that_ends_badly_shows_nothing_whatever_it_wrote(tmp_path):
    rec = Lab(tmp_path, {**FILES, "reproduce.py": FILES["reproduce.py"] + "sys.exit(3)\n"}).replay()[1]["record"]
    assert rec["replay"]["regenerated_artifacts"] and not any(c["pass"] for c in rec["numeric_comparisons"])
    assert rec["stage_scores"]["EXECUTION"] == rec["stage_scores"]["VALIDATION"] == 0


def test_an_absent_executor_is_no_result(tmp_path):
    class Gone(ChildProcess):
        def build(self, *a, **k):
            raise ExecutorUnavailable("no engine")
    lab = Lab(tmp_path, executor=Gone())
    with pytest.raises(ExecutorUnavailable):
        lab.replay()
    d = lab.r.get(lab.w.prj, lab.r.id_of(lab.frozen["digest"], lab.commit))
    assert d["status"] == "OPEN" and d["record"] is None and d["tries"] == []
    lab.r.executor = ChildProcess()
    assert lab.replay()[1]["seeds"] == d["seeds"]


def test_datasets_come_by_digest_and_a_missing_one_leaves_it_unverifiable(tmp_path):
    f = tmp_path / "d.bin"
    f.write_bytes(b"data")
    use = FILES["reproduce.py"] + "assert open(os.environ['ASMH_DATASETS'] + '/d.bin').read() == 'data'\n"
    (tmp_path / "a").mkdir(), (tmp_path / "b").mkdir(), (tmp_path / "c").mkdir()
    d = Lab(tmp_path / "a", {**FILES, "reproduce.py": use}, datasets=[Dataset("d.bin", bytes_digest(b"data"), f)]).replay()[1]["record"]
    assert d["replay"]["exit_status"] == 0 and d["replay"]["input_digests"] == [bytes_digest(b"data")] and d["dataset_availability"] == "AVAILABLE"
    lab = Lab(tmp_path / "b", datasets=[Dataset("d.bin", bytes_digest(b"data"), None)])
    d = lab.replay()[1]
    assert d["record"]["verdict"] == "UNVERIFIABLE" and d["record"]["dataset_availability"] == "MISSING" and lab.executor.calls == []
    with pytest.raises(ValidationError, match="registered content"):
        Lab(tmp_path / "c", datasets=[Dataset("d.bin", bytes_digest(b"other"), f)]).replay()


# ------------------------------------------------------------------ the expert
def test_only_a_registered_expert_decides_on_the_record_they_read(tmp_path):
    lab = Lab(tmp_path)
    rid, d = lab.replay()
    for who in (OWNER, {"id": "erin", "kind": "agent_role"}, {"id": "nobody", "kind": "human"}):
        with pytest.raises(PolicyDenied):
            lab.review(rid, d, principal=who)
    with pytest.raises(Conflict, match="changed"):
        lab.review(rid, d, digest="sha256:" + "0" * 64)
    for bad in ({"decision": "FINE"}, {"tolerances_approved": "yes"}, {"scores": {"M-unit_001": 1.0}}):
        with pytest.raises(ValidationError):
            lab.review(rid, d, **bad)
    final = lab.review(rid, d, decision="REJECT")
    assert final["record"]["verdict"] == "NOT_REPRODUCED"
    with pytest.raises(Conflict, match="FINAL"):
        lab.review(rid, final)


AI = "No human expert has reviewed this. Decided on AI reviews sha256:" + "a" * 64


@pytest.mark.parametrize("decision, reason, says", [
    ("ACCEPT", AI + ". Fine", "the most is ACCEPT_WITH_LIMITATIONS"), ("ACCEPT_WITH_LIMITATIONS", AI[:-1], "begins with"),
    ("ACCEPT", "no human  expert was there", "begins with"), ("REJECT", "No human expert has reviewed this.", "begins with")])
def test_at_fr_vr_20_a_decision_on_ai_reviews_says_so_and_accepts_only_with_limitations(tmp_path, decision, reason, says):
    """AT-FR-VR-20, CR-0172 (proposed): no full yes without a human expert, and no slip in the sentence; a refusal leaves the replay open."""
    lab = Lab(tmp_path)
    rid, d = lab.replay()
    with pytest.raises(ValidationError, match=says):
        lab.review(rid, d, decision=decision, comments=reason)
    final = lab.review(rid, d, decision="ACCEPT_WITH_LIMITATIONS", comments=AI + ". Large matrices lose accuracy.")
    assert final["record"]["verdict"] == "REPRODUCED" and "no human expert has reviewed it" in reviewed_by(final["record"])


def test_at_fr_vr_20_a_report_tells_an_experts_decision_from_one_on_ai_reviews(tmp_path):
    """AT-FR-VR-20, CR-0172 (proposed)."""
    lab = Lab(tmp_path)
    rid, d = lab.replay()
    assert reviewed_by(d["record"]) == "nobody decided on this replay"
    said = reviewed_by(lab.review(rid, d, comments="No concern of mine as an expert")["record"])
    assert "registered as an expert" in said and "AI" not in said


def test_unapproved_tolerances_are_no_reproduction_and_expert_leaves_need_a_score(tmp_path):
    leaf = {"id": "V-look", "stage": "VALIDATION", "requirement": "plots agree", "evidence_needed": ["expert"], "scoring_rule": "EXPERT", "weight": 1, "mandatory": True}
    lab = Lab(tmp_path)
    lab.frozen["rubric"] = [*lab.frozen["rubric"], leaf]
    rid, d = lab.replay()
    with pytest.raises(ValidationError, match="V-look"):
        lab.review(rid, d)
    assert lab.review(rid, d, scores={"V-look": 0.5})["record"]["verdict"] == "PARTIALLY_REPRODUCED"
    (tmp_path / "x").mkdir()
    lab = Lab(tmp_path / "x")
    rid, d = lab.replay()
    assert lab.review(rid, d, tolerances_approved=False)["record"]["verdict"] == "NOT_REPRODUCED"


def test_a_final_record_is_sealed_and_phase_2_refuses(tmp_path):
    sealed = []
    lab = Lab(tmp_path, sign=lambda rec, b: sealed.append(b) or {"payload": record_digest(rec)})
    rid, d = lab.replay()
    assert not sealed
    f = lab.review(rid, d)
    assert f["envelope"]["payload"] == record_digest(f["record"]) and sealed[0]["source_commit"] == lab.commit
    lab.r.phase = 2
    with pytest.raises(Unavailable):
        lab.replay()
    with pytest.raises(Unavailable):
        validate_runtime(tmp_path, {}, contract=lab.frozen["contract"], executor=ChildProcess())


# ------------------------------------------------------------------ runtime validation
def checks(tmp_path, files=None, datasets=(), plan=("INSTALL", "IMPORT", "ENTRY_POINTS", "SMOKE", "BENCHMARK"), contract=lambda c: c):
    lab = Lab(tmp_path, files, contract=lambda c: contract(changed(c, ["validation_plan", "runtime_checks"], list(plan))))
    f = lab.candidate(None, lab.commit)
    return {c["check"]: c for c in validate_runtime(f.root, f.files, contract=lab.frozen["contract"], executor=lab.executor, datasets=datasets, phase=5)}


def test_the_runtime_checks_pass_for_a_working_candidate(tmp_path):
    """AT-FR-RS-07: runtime validation INSTALL, IMPORT, ENTRY_POINTS, SMOKE, BENCHMARK."""
    got = checks(tmp_path)
    assert {k: v["outcome"] for k, v in got.items()} == dict.fromkeys(("INSTALL", "IMPORT", "ENTRY_POINTS", "SMOKE", "BENCHMARK"), "PASS"), got


@pytest.mark.parametrize("files, check, names, observed", [
    ({"src/noise.py": "import nothing_like_this\ndef residual(s): return 0.25\n"}, "IMPORT", ["src/noise.py"], "CRASH"),
    ({"reproduce.py": "def (\n"}, "ENTRY_POINTS", ["reproduce.py"], "BUILD_ERROR"), ({"reproduce.py": "import sys; sys.exit(2)\n"}, "SMOKE", [], "CRASH"),
    ({"reproduce.py": "print('nothing written')\n"}, "SMOKE", [], "TEST_FAILED"),
    ({"reproduce.py": FILES["reproduce.py"].replace('("residual", residual(seed))', '("other", 1.0)')}, "BENCHMARK", [], "TEST_FAILED")])
def test_a_broken_candidate_fails_the_check_that_sees_it(tmp_path, files, check, names, observed):
    got = checks(tmp_path, {**FILES, **files})
    assert got[check]["outcome"] == "FAIL" and got[check]["detail"] and set(names) <= set(got[check]["files"])
    assert got[check]["observed"] == observed and all(c["observed"] == "" for c in got.values() if c["outcome"] == "PASS")


def test_a_dependency_the_image_does_not_have_fails_install(tmp_path):
    got = checks(tmp_path, contract=lambda c: changed(c, ["architecture", "dependencies"], ["pytest", "surely-not-there==1.0"]))
    assert got["INSTALL"]["observed"] == "INSTALL_FAILED" and got["INSTALL"]["outcome"] == "FAIL" and "surely-not-there" in got["INSTALL"]["detail"]


def test_a_crash_while_a_dataset_is_missing_is_not_the_candidates(tmp_path):
    """AT-FR-RS-12: what the program lacks is not in the registry; what is wrong with its text still is its own."""
    crash = {**FILES, "reproduce.py": "open('_asmh_datasets/d.csv')\n"}
    got = checks(tmp_path, crash, [Dataset("d.csv", "sha256:" + "0" * 64, None)])
    assert got["SMOKE"]["observed"] == "SANDBOX_ERROR" and "missing from the dataset registry: d.csv" in got["SMOKE"]["detail"]
    (tmp_path / "b").mkdir()
    got = checks(tmp_path / "b", {**FILES, "reproduce.py": "def (\n"}, [Dataset("d.csv", "sha256:" + "0" * 64, None)])
    assert got["ENTRY_POINTS"]["observed"] == "BUILD_ERROR"


@pytest.mark.parametrize("result, observed", [(ExecResult(None, True, None, ""), "TIMEOUT"), (ExecResult(None, False, None, ""), "SANDBOX_ERROR")])
def test_a_program_that_did_not_end_by_itself_did_not_crash(tmp_path, result, observed):
    """AT-FR-RS-12."""
    lab = Lab(tmp_path)
    lab.executor.build = lambda *a, **k: result
    f = lab.candidate(None, lab.commit)
    got = validate_runtime(f.root, f.files, contract=lab.frozen["contract"], executor=lab.executor, phase=5)
    assert {c["observed"] for c in got if c["check"] != "ENTRY_POINTS"} == {observed}


# ------------------------------------------------------------------ the real isolated executor
def _image():
    try:
        DockerExecutor().identity()
        return True
    except (ExecutorUnavailable, OSError, subprocess.TimeoutExpired):
        return False


@pytest.mark.skipif(not _image(), reason="the runner image is not in this machine's Docker")
def test_the_replay_in_the_isolated_executor(tmp_path):
    """AT-FR-VR-20 with real isolation: no network, a read-only package, and the honest package is reproduced."""
    probe = ("\nimport socket\ntry:\n    socket.create_connection(('1.1.1.1', 53), 2); sys.exit(7)\nexcept OSError:\n    pass\n"
             "try:\n    open('planted.py', 'w'); sys.exit(8)\nexcept OSError:\n    pass\n")
    lab = Lab(tmp_path, {**FILES, "reproduce.py": FILES["reproduce.py"] + probe}, executor=DockerExecutor())
    rid, d = lab.replay()
    assert d["record"]["replay"]["exit_status"] == 0, d["record"]["replay"]
    assert lab.review(rid, d)["record"]["verdict"] == "REPRODUCED"
    assert d["record"]["environment"]["image_digest"] == lab.executor.identity()["image_id"]
