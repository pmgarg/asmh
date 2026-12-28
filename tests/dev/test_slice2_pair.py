"""S2.7.4: the paired development run of SLICE-2 (tests/dev/slice2_pair.py) at $0 on the real simdjson commit, scripted model.

Needs the pinned commit in ASMH_SIMDJSON_GIT (no test downloads it) and the C++ verifier image; the text checks need neither. The
paid run is tests/dev/kvm_rm_slice2_t2.py."""
from __future__ import annotations

import json
import os
import subprocess

import pytest

from asmh.core.api import thaw
from asmh.verify.api import TESTHOST_LANGUAGE
from tests.dev import phase2_trial as P2T
from tests.dev import slice2_dry_run as DRY
from tests.dev import slice2_pair as P
from tests.dev import test_integration_flow as IF
from tests.dev import test_p2_native_trial as NT
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401
from tests.dev.test_integration_flow import evidence, store  # noqa: F401 (fixtures)
from tests.dev.test_verify_protected_store import ptest

needs_simdjson = pytest.mark.skipif(not os.environ.get("ASMH_SIMDJSON_GIT"), reason="set ASMH_SIMDJSON_GIT to a git dir with the commit")


def test_only_the_draft_task_that_can_be_judged_is_run():
    assert "simdjson::is_ascii" in P.request("S2-T2-compatible-api-extension")
    for t, why in (("S2-T1-bug-fix", "test host"), ("S2-T3-performance-improvement", "uncalibrated")):
        with pytest.raises(RuntimeError, match=why):
            P.request(t)


def test_a_document_that_is_not_the_draft_is_refused(tmp_path, monkeypatch):
    f = tmp_path / "x.yaml"
    f.write_text(P.DRAFT.read_text().replace("DRAFT_AWAITING_OWNER", "FROZEN"))
    monkeypatch.setattr(P, "DRAFT", f)
    with pytest.raises(RuntimeError, match="only the development draft"):
        P.request("S2-T2-compatible-api-extension")


def commit_of(repo, edits) -> str:
    git = lambda *a: subprocess.run(["git", "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@t.invalid", *a],  # noqa: E731
                                    check=True, capture_output=True, text=True).stdout.strip()
    DRY.apply(repo, edits)
    git("add", "-A", "-f")
    git("commit", "-q", "--allow-empty", "-m", "x")
    return git("rev-parse", "HEAD")


@needs_simdjson
def test_the_development_grader_tells_a_solution_from_the_start_tree_and_from_a_broken_library(tmp_path):
    repo = tmp_path / "r"
    repo.mkdir()
    subprocess.run(["git", "init", "-q", str(repo)], check=True)
    P.start_tree(repo)
    start = P.grade(repo / ".git", commit_of(repo, []))["criteria"]
    assert start == {"plain": "FAIL", "non-ascii": "FAIL", "empty": "FAIL", "existing-calls": "PASS"}
    solved = P.grade(repo / ".git", commit_of(repo, DRY.S2_T2))["criteria"]
    assert set(solved.values()) == {"PASS"}, solved
    # its own tests say no, although the library answers every question right: that counts against it, their yes alone for nothing
    mine = repo / "tests" / f"{P.OWN_TESTS[0]}.cpp"
    before = mine.read_text()
    mine.write_text("#error no\n")
    assert P.grade(repo / ".git", commit_of(repo, []))["criteria"] == {**solved, "existing-calls": "FAIL"}
    mine.write_text(before)
    assert "existing-calls" in P.CRITERIA and "own-tests" not in P.CRITERIA and P.case("S2-T2-compatible-api-extension").own_report == ()
    (repo / "src" / "simdjson.cpp").write_text("this does not compile\n")
    broken = P.grade(repo / ".git", commit_of(repo, []))["criteria"]
    assert set(broken.values()) == set(P.grade(repo / ".git", None)["criteria"].values()) == {"FAIL"}


# --------------------------------------------------------------------------------- arm F on the running plane, scripted
SPEC = [  # title, request parts, given, when, then, (argument, expected), prohibitions
    ("ASCII text", ("S1.a", "S2.a", "S3.a", "S4.a"), "the installed library simdjson", 'simdjson::is_ascii is called with "plain", where every byte is below 128',
     "it returns true",
     ("plain", True), ()),
    ("Text with another byte", ("S3.a",), "the installed library simdjson",
     'simdjson::is_ascii is called with "caf\u00e9" in UTF-8, where not every byte is below 128', "it returns false", ("caf\u00e9", False), ()),
    ("Empty text", ("S3.a", "S5.a"), "the installed library simdjson", "simdjson::is_ascii is called with an empty string",
     "it returns true", ("", True), ("Existing source and binaries that use the library must not need a change",))]


def _elicitation(p, t):
    out = NT._elicitation(p, t, [x[:6] for x in SPEC])
    for (_, _, draft), spec in zip(out, SPEC):
        draft["prohibitions"] = list(spec[6])
    return out


def _design(p, t):
    i = P2T.iface("IF-ISASCII", "LIBRARY_API", {"symbol": "simdjson::is_ascii", "parameters": [{"name": "s", "type": "string"}],
                                                "returns": "bool"}, sorted(NT._criteria(p)), pure=True, breaking_change_policy="NEW_VERSION")
    return [("design_compilation.submit", "artifact", {"compilation": P2T.submission(
        p, [dict(i, binding={"language": "CPP", "encoding": "BINARY"})], domain="CLI_OR_LIBRARY")})]


def _author(p, t):
    d = thaw(t.data)
    o = p.cp._obligation(p.prj, d["test_order"]["obligation_id"])
    c = o["criteria"][0]
    arg, want = next(x[5] for x in SPEC if x[3] == NT._criteria(p)[c]["when"])
    body = json.dumps({"format": "asmh-testhost-checks/1", "library": {
        "headers": ["simdjson.h"], "link": ["simdjson"], "std": "c++17",
        "functions": [{"name": "is_ascii", "symbol": "simdjson::is_ascii", "params": ["string"]}]}, "checks": [
        {"id": n, "actions": [{"op": "call", "fn": "is_ascii", "args": [a]}],
         "oracle": {"type": "EXPECTED_OUTPUT", "field": "result", "expected": e}}
        # a control with the other answer: against a library that always answers one value the test must fail
        for n, a, e in (("criterion", arg, want), ("control", *(("caf\u00e9", False) if want else ("plain", True))))]}).encode()
    req = next(r for r in d["requirement_refs"] if r["id"] == c.split(".")[0])
    test = ptest(criterion=c, req=req["id"], oid=o["id"], interface=o["interfaces"][0], project_id=p.prj, mode="BLACK_BOX", body=body)
    test["body"]["language"] = TESTHOST_LANGUAGE
    test["requirement"]["version"] = req["version"]
    test["authoring"]["job_task_id"] = t.entity_id
    test["contract"] = dict(test["contract"], polarity=(o.get("contract") or {}).get("polarity", "POSITIVE"))
    return [("protected_test.submit", "artifact", {"test": test}, [body])]


def _solution(p, t):
    ws = p.work / f"edit-{t.data['current_run_id'][-6:]}"
    ws.mkdir()
    P.start_tree(ws)
    DRY.apply(ws, DRY.S2_T2)
    return {f: (ws / f).read_text() for f in (DRY.HEADER, DRY.SRC)}


@needs_simdjson
@pytest.mark.parametrize("store", ["memory"], indirect=True)
def test_the_full_arm_takes_the_draft_task_from_the_request_to_a_merged_increment_of_the_real_library(store, evidence, base_registry,  # noqa: F811
                                                                                                    tmp_path, monkeypatch):
    """The whole composed loop on the pinned simdjson tree, driven by the conductor only: the run the paid script starts, with the
    model scripted and the DEVELOPMENT stand-ins deciding for the person (test_p2_real_trial_people.py proves the person's side)."""
    P.compose(monkeypatch, "S2-T2-compatible-api-extension")
    asked, decide = [], IF._Phase2Reviewer.decide

    def architect(self, a):                                # the first API baseline of a library is a person's (real run: signed file)
        if (a.get("subject") or {}).get("type") != "library_compat":
            return decide(self, a)
        from asmh.evals.conductor import HumanDecision
        asked.append(a["id"])
        return HumanDecision(grant=True, principal=dict(IF.REVIEWER))
    monkeypatch.setattr(IF._Phase2Reviewer, "decide", architect)
    script = {**IF.TRIAL_SCRIPT, "DISCOVERY": IF.existing_repository_discovery, "ELICITATION": _elicitation, "DESIGN": _design, "PLANNING": NT._planning,
              "VERIFICATION_JOB": _author, "IMPLEMENTATION": NT._builder(_solution)}
    p, rec, op, agents = IF.trial(store, evidence=evidence, rounds=60, work=tmp_path / "w", merges=True, policy_registry=base_registry,
                                  script=script)
    assert rec.outcome == "DONE", (rec.outcome, rec.errors, rec.blockers, [a for a in agents.acks if a[2] != "ACCEPTED"], rec.actions[-15:])
    assert len(asked) == 1
    # the project started on the existing repository: its index came first, and what the owner accepted is baseline 0
    from asmh.sched.phase2_repo import accepted_repository
    at = p.cp.baseline_index(p.prj)
    assert accepted_repository(p.eng, p.prj) == at["repo_commit"]
    from asmh.sched.integration.githost import GitHost
    assert set(P.grade(p.product_repo, GitHost(p.product_repo).head("main"))["criteria"].values()) == {"PASS"}


# --------------------------------------------------------------------------------- arm A, scripted, its session in a container
@needs_simdjson
def test_the_baseline_arm_builds_and_solves_the_same_task_in_its_own_sandbox(tmp_path, policy_trust, signed_base):
    """The same sandbox limits as the full arm's builders (1 GiB, 64 MiB of /tmp, no network) and the same agent image."""
    from asmh.adapters.container import compat
    from asmh.evals.arm_isolation import MicrovmSessionIsolation
    from tests.dev import research_slice as S
    from tests.dev import test_research_slice as TS
    if subprocess.run(["docker", "image", "inspect", P.AGENT_IMAGE], capture_output=True).returncode:
        subprocess.run(["bash", "tools/build_pi_cxx_image.sh"], check=True, timeout=900)
    ws = tmp_path / "solved"
    ws.mkdir()
    P.start_tree(ws)
    DRY.apply(ws, DRY.S2_T2)
    steps = [TS.write(f, (ws / f).read_text()) for f in (DRY.HEADER, DRY.SRC)] + [TS.tool("run_tests"), {"text": "done"}]

    def controls(root, _plane, _budget):
        return {**TS.baseline_agent(root, steps=steps), "isolation": MicrovmSessionIsolation(compat, P.AGENT_IMAGE, root / "iso")}
    base = S.Baseline(tmp_path / "b", (policy_trust, signed_base), controls, "python3", P.case("S2-T2-compatible-api-extension"), budget=5.0)
    try:
        assert base.problems(5.0) == []                    # scripted: nothing to spend
        base.admit()
        arm = base.run(5.0)
        (s,) = arm["sessions"]
        with base.store.read() as u:
            history = thaw(u.projections.get("record:arm_session_history", s["run_id"]).data)
    finally:
        base.close()
    assert arm["status"] == "FINISHED" and set(arm["grading"]["criteria"].values()) == {"PASS"}, arm
    assert [(c["tool"], c.get("exit_code")) for c in history["tool_calls"]][-1] == ("run_tests", 0), history["tool_calls"]


def test_the_paid_pair_builds_its_images_and_names_them_by_content(monkeypatch):
    """DEC28-16: an image that lies there under the tag is not taken over; both arms get the agent image by its content id; a tag that
    another job moves meanwhile is named."""
    import inspect

    from tests.dev import kvm_rm_slice2_t2 as T2
    held, ran = dict.fromkeys(T2.IMAGES, "sha256:old"), []

    def run(argv, **_kw):
        if argv[0] == "bash":
            tag = next(t for t, s in T2.IMAGES.items() if argv[1].endswith(s))
            ran.append(tag)
            held[tag] = f"sha256:new-{len(ran)}"
            return subprocess.CompletedProcess(argv, 0)
        return subprocess.CompletedProcess(argv, 0, held[argv[-1]] + "\n", "")
    monkeypatch.setattr(T2.subprocess, "run", run)
    ids = T2.build_images()
    assert ran == list(T2.IMAGES) and ids == held and "sha256:old" not in ids.values()
    assert T2.moved(ids) == []
    held[P.NATIVE_IMAGE] = "sha256:other"
    assert [m.split(":")[0] for m in T2.moved(ids)] == [P.NATIVE_IMAGE.split(":")[0]]
    text = inspect.getsource(T2.test_the_paired_simdjson_extension_task)
    assert text.count("P.AGENT_IMAGE") == 1 and "agent = images[P.AGENT_IMAGE]" in text
    assert text.index("build_images()") < text.index("P.drive(") < text.index('out["images_moved"] == []')


@pytest.mark.parametrize("status,evidence,why", [
    ("VALIDATED", {"isolation": "MICROVM"}, None), ("FAILED", {"isolation": "MICROVM", "exit_code": 1}, None),
    ("REFUSED", {"reason": "toolchain unavailable: no cxx discovery rootfs"}, "no cxx discovery rootfs"),
    ("DISCOVERED", {}, "DISCOVERED"), ("VALIDATED", {"isolation": "CONTAINER"}, "VALIDATED")])
def test_the_paid_pair_says_whether_the_repositorys_commands_were_tried(status, evidence, why):
    """FR-17-8 (S2.1.1), on the record the index job writes."""
    from asmh.repo.discovery import Command, Discovery
    from tests.dev import kvm_rm_slice2_t2 as T2
    d = Discovery(commit="c" * 40, commands=[Command("BUILD", ["cmake", "--build", "."], "CMakeLists.txt", status, evidence),
                                             Command("RUN", ["./x"], "README.md")], problems=[])
    rec = {"data": {"baseline": "intake", "discovery": json.loads(json.dumps(d.to_record()))}}
    rows, bad = T2.tried_commands({"record:repository_index": [rec, {"data": {"baseline": "b0", "discovery": {}}}]})
    assert [r["status"] for r in rows] == [status]
    assert bad == [] if why is None else len(bad) == 1 and why in bad[0], bad
    assert T2.tried_commands({})[1] and T2.tried_commands({"record:repository_index": [{"data": {"baseline": "intake"}}]})[1]


def test_the_paid_pair_builds_both_discovery_rootfs_before_anything_is_spent(tmp_path, monkeypatch):
    import inspect

    from tests.dev import kvm_rm_slice2_t2 as T2
    made = []

    def run(argv, **_kw):
        made.append(argv[1])
        (tmp_path / ("repo-cxx-rootfs.ext4" if "cxx" in argv[1] else "repo-rootfs.ext4")).write_bytes(b"x")
    monkeypatch.setattr(T2.subprocess, "run", run)
    for env, _ in T2.ROOTFS_ENV.values():
        monkeypatch.delenv(env, raising=False)
    T2.discovery_rootfs(tmp_path, monkeypatch)
    assert [m.split("/images/")[1] for m in made] == ["repo-python/rootfs.sh", "cxx-verifier/rootfs.sh"]
    assert all(os.path.isfile(os.environ[env]) for env, _ in T2.ROOTFS_ENV.values())
    text = inspect.getsource(T2.test_the_paired_simdjson_extension_task)
    assert text.index("build_images()") < text.index("discovery_rootfs(") < text.index("P.drive(")
    for script in ("repo-python/rootfs.sh", "cxx-verifier/rootfs.sh"):                   # the names the scripts really give their file
        name = "repo-cxx-rootfs.ext4" if "cxx" in script else "repo-rootfs.ext4"
        assert f'"$out/{name}"' in (T2.K.ROOT / "asmh/verify/images" / script).read_text()
