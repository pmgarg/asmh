"""CR-0031 (APPROVED 2026-12-21 11:07 UTC, "Exclude listed setup failures"): a KVM job execution that failed in an
allow-listed pre-test step of its protected workflow, with no test step run, stays listed (attempt inventory, checklist,
verdict request: stage, failed step, CR-0031) but is not a failed outcome of the workflow's cells. Every other failure
(an unlisted step, any test step started, step data missing / renamed / inconsistent) still taints the SHA.

Before (f011efc, tools/requirement_execution.py of 4cd0a6d): KVM_PRECONDITION_POLICY "B": the canary failure of run
50708344201 (8eb0576, kvm-eval-trial) counted against every cell, so the green same-SHA run 50741762574 could never
make the history clean. Setting the constant to "A" (the only switch) excused ANY PRECONDITION_FAILED execution, with no
step allow-list (a failure in `uv sync` or in the "present on this commit" step was excused too) and nothing tying the
switch to an approved record. A failure in Host prerequisites / Firecracker / rootfs / provenance was classified
TEST_FAILED, because the workflow's `if: always()` report steps run after it (seen in every real failed KVM run).

Now: KVM_PRECONDITION_POLICY "A" guarded by the CR-0031 allow-list (kvm_precondition_exclusion).
Trust anchor: governance/change-requests/CR-0031.kvm-precondition-steps.json (normative overlay, protected path: owner
/ governance PR), pinned by sha256 in tools/requirement_execution.py (KVM_PRECONDITION_OVERLAY_SHA256; builder-writable
until the tooling-protection CR lands, bound into every verdict request's evidence_recorder digests) and named with
that digest in governance/change-requests/CR-0031.md (status APPROVED, every step name). The loader reads only the
tool's own checkout (never the verified root, never asmh/), refuses a symlink, and checks the lists against
KVM_WORKFLOWS and the protected workflow files (a listed pre-test step precedes the first test step). Missing or
altered: nothing is excused (fail closed) and verify() states why. Probes: ABSENT, EMPTY, OLDER COPY (draft record /
policy-B overlay), ALTERED TOGETHER WITH ITS METADATA (overlay widened; + record digest rewritten; + tool pin; a test
step or an unnamed step listed, or the order changed, with all three rewritten),
ALTERNATE PATH/ROOT (widened copies in the verified repo and asmh/core/overlays, a symlink, another workflow's step).
"""
from __future__ import annotations

import copy
import hashlib
import json
import re
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import requirement_checklist as RC  # noqa: E402
import requirement_execution as RE  # noqa: E402
from tests.dev.cp26_kvm_fake import FakeKVMGitHub, eval_trial_report, junit, provenance  # noqa: E402
from tests.dev.test_cp24_requirement_map import Repo, good_map  # noqa: E402
from tests.dev.test_cp26_kvm_ingest import (CELL, EXEC, KVM_FUNCS, KVM_TEST, ingest_kvm, role_map,  # noqa: E402
                                            role_members, tree)

CR = "CR-0031"
OVERLAY = ROOT / "governance/change-requests/CR-0031.kvm-precondition-steps.json"
RECORD = ROOT / "governance/change-requests/CR-0031.md"
DRAFT = "/mnt/project-files/sdlc-harness/impl/phase1-ws-a/cp27/CR-DRAFT-kvm-precondition-failures.md"
EVAL_WF = ".github/workflows/kvm-eval-trial.yml"
ROLE_WF = ".github/workflows/kvm-role-sandbox.yml"
GOOD, BAD = 50741762574, 50708344201                 # the review's runs of 8eb0576 (kvm-eval-trial)
POS, NEG = (f"tests/dev/kvm_x.py::{f}" for f in KVM_FUNCS)
CANARY = "Free runner cannot reach the paid runner's state (separation canary; no content read)"
CHECKOUT = "Run actions/checkout@11d5960a326750d5838078e36cf38b85af677262"
UV = "Run astral-sh/setup-uv@d0cc045d04ccac9d8b7881df0226f9e82c39688e"
TEST_STEP = "Composed trial, agent runs and verification in microVMs (no model spend)"
# The real step list of run 50708344201 job eval-trial (GitHub API, fetched 2026-12-21): canary failure, the rest
# skipped (the canary failing leaves the "present" output unset, so the always() report steps are skipped too).
EVAL_NAMES = [(1, "Set up job"), (2, CHECKOUT), (3, CANARY), (4, "KVM trial present on this commit"), (5, UV),
              (6, "Run uv sync --frozen"),
              (7, "KVM evidence provenance (CP25-06; the checkout's commit, tree and run, taken before any test runs)"),
              (8, "Host prerequisites"), (9, "Pinned Firecracker and guest kernel (SHA-256 checked)"),
              (10, "Trial rootfs (D's verification executor)"), (11, "Runner and Pi images"), (12, TEST_STEP),
              (13, "Trial report"), (14, "KVM evidence artifact")]
REPORTS = ("Trial report", "KVM evidence artifact")


def _s(n, name, c):
    return {"name": name, "status": "completed", "conclusion": c, "number": n, "started_at": "2026-12-21T03:03:39Z",
            "completed_at": "2026-12-21T03:03:39Z"}


def eval_steps(fail_at: str | None, *, reports_ran: bool = False, test_started: bool = False) -> list[dict]:
    """kvm-eval-trial's step list as GitHub returns it. fail_at None: the green run (as 50741762574). reports_ran: the
    always() report steps ran after the failure (any failure after the "present" step, as in every real failed run)."""
    out, failed = [], False
    for n, name in EVAL_NAMES:
        if failed:
            c = "success" if (reports_ran and name in REPORTS) or (test_started and name == TEST_STEP) else "skipped"
        elif name == fail_at:
            c, failed = "failure", True
        else:
            c = "success"
        out.append(_s(n, name, c))
    if fail_at is None:
        out.append(_s(27, "Post " + UV, "success"))
    elif fail_at not in ("Set up job", CHECKOUT, CANARY, "KVM trial present on this commit", UV) and reports_ran:
        out.append(_s(27, "Post " + UV, "success"))
    out += [_s(28, "Post " + CHECKOUT, "success"), _s(29, "Complete job", "success")]
    return out


REAL_BAD_STEPS = eval_steps(CANARY)


@pytest.fixture
def repo(tmp_path, monkeypatch):
    return Repo(tmp_path / "r", monkeypatch)


def eval_history(repo, bad_steps, *, bad_conclusion: str = "failure") -> FakeKVMGitHub:
    """FR-XX-01 at REAL through kvm-eval-trial's JUnit nodes; the green run GOOD of the head; the failed run BAD of the
    same head with `bad_steps` (None: GitHub lists no steps)."""
    (repo.root / "tests/dev/kvm_x.py").write_text(KVM_TEST, encoding="utf-8")
    m = good_map()
    at = m["rows"][0]["acceptance_tests"][0]
    at.update(required_level="REAL", provided_level="REAL",
              nodes=[{"id": POS, "basis": "REFERENCES_AT", "level": "REAL"},
                     {"id": NEG, "basis": "REFERENCES_AT", "level": "REAL"}],
              positive=[{"node": POS, "scenario": "microvm-valid-proposal-committed", "case": None}],
              negative=[{"node": NEG, "scenario": "microvm-direct-write-denied", "case": None}])
    repo.write_map(m)
    c = repo.commit("kvm test")
    gh = FakeKVMGitHub()
    gh.add_kvm_run(GOOD, c, workflow="kvm-eval-trial", event="workflow_dispatch")
    gh.jobs[(GOOD, 1)][0]["steps"] = eval_steps(None)
    gh.add_kvm_artifact(GOOD, {
        "provenance.json": provenance(c, tree(repo, c), GOOD, workflow="kvm-eval-trial"),
        "kvm-eval-trial.xml": junit("tests.dev.kvm_x", KVM_FUNCS,
                                    {f: repo.hit_record(f, "tests/dev/kvm_x.py") for f in KVM_FUNCS}),
        "kvm-eval-trial.json": eval_trial_report(c)})
    gh.add_kvm_run(BAD, c, workflow="kvm-eval-trial", event="workflow_dispatch", conclusion=bad_conclusion)
    if bad_steps is not None:
        gh.jobs[(BAD, 1)][0]["steps"] = bad_steps
    assert ingest_kvm(repo, gh, GOOD) is None
    return gh


def inv(repo, wf=EVAL_WF) -> dict:
    d = json.loads((repo.root / EXEC).read_text())
    return next(i for i in d.get("kvm_inventories") or [] if i["workflow"] == wf)


def bad_job(repo, wf=EVAL_WF) -> dict:
    return {r["run_id"]: r for r in inv(repo, wf)["runs"]}[BAD]["attempts"][0]["jobs"][0]


def row(repo) -> dict:
    return repo.rows()["FR-XX-01"]


def tainted(r: dict, node: str = POS) -> bool:
    """The node did not count as executed and a reason names the failed run BAD (FLAKY / failed beside the pass)."""
    return node not in r["acceptance_tests"][0]["executed_nodes"] and any(
        node in x and str(BAD) in x for x in r["reasons"])


def clean(r: dict) -> bool:
    return r["reached"] == "BUILDER_VALIDATED" and POS in r["acceptance_tests"][0]["executed_nodes"] \
        and not any(str(BAD) in x for x in r["reasons"])


def render(repo) -> str:
    return RC.render(list(repo.rows().values()), "1", RC.execution_summary())


def policy_a(monkeypatch):
    """The policy under test is A (CR-0031). Set explicitly so that on the unchanged source (policy B default, A with no
    allow-list) each negative test runs under the same switch and fails for the behavioural reason."""
    monkeypatch.setattr(RE, "KVM_PRECONDITION_POLICY", "A", raising=False)


# ------------------------------------------------------------------------------------- the review's real history
def test_real_8eb0576_canary_failure_then_green_run_is_clean_and_stays_listed(repo):
    """Run 50708344201 (real GitHub step list: canary failure, every later step skipped) then 50741762574 green on the
    same SHA. Under CR-0031 the SHA's cells are clean; the failure stays in the inventory, the checklist and the
    verdict request with its stage, failed step and CR-0031. Before: FLAKY (policy B), never clean."""
    gh = eval_history(repo, REAL_BAD_STEPS)
    j = bad_job(repo)
    assert (j["stage"], j["failed_step"]) == ("PRECONDITION_FAILED", CANARY), j
    r = row(repo)
    assert clean(r), (r["reached"], r["reasons"])                       # before: FLAKY, reached EXECUTED
    assert RE.KVM_PRECONDITION_POLICY == "A"
    assert RC.execution_summary()["flaky"] == {}
    text = render(repo)
    assert f"run {BAD} attempt 1: failure" in text, text                # still listed
    assert "PRECONDITION_FAILED" in text and "separation canary" in text and CR in text, text
    assert "listed, not counted against the cells" in text, text
    vr = r["acceptance_tests"][0]["verdict_request"]
    ex = vr["kvm_precondition_exclusions"]
    assert [(x["run_id"], x["stage"], x["failed_step"], x["cr"]) for x in ex] == \
        [(BAD, "PRECONDITION_FAILED", CANARY, CR)], ex
    assert ex[0]["allow_list_sha256"] == "sha256:" + hashlib.sha256(OVERLAY.read_bytes()).hexdigest()
    assert [p for p in RE.verify_ci(repo.root, repo.root / EXEC, fetch=gh)["problems"] if "KVM attempt" in p] == []


@pytest.mark.parametrize("step", ["Host prerequisites", "Pinned Firecracker and guest kernel (SHA-256 checked)",
                                  "Trial rootfs (D's verification executor)", "Runner and Pi images",
                                  "KVM evidence provenance (CP25-06; the checkout's commit, tree and run, taken "
                                  "before any test runs)"])
def test_a_listed_setup_failure_with_the_always_run_report_steps_is_excluded(repo, step):
    """Host checks / Firecracker / rootfs / images / provenance: after such a failure the protected workflow's
    `if: always()` report steps run (every real failed KVM run shows it). They run no test: still pre-test. Before:
    TEST_FAILED (a later step ran), so the owner's decision could only ever cover the canary."""
    eval_history(repo, eval_steps(step, reports_ran=True))
    j = bad_job(repo)
    assert (j["stage"], j["failed_step"]) == ("PRECONDITION_FAILED", step), j
    assert clean(row(repo)), row(repo)["reasons"]


# ------------------------------------------------------------------------------------- still taints
@pytest.mark.parametrize("step", ["Set up job", CHECKOUT, "KVM trial present on this commit", UV,
                                  "Run uv sync --frozen"])
def test_an_unlisted_pre_test_step_failure_still_taints(repo, monkeypatch, step):
    """Pre-test, no test step ran, but the step is not one CR-0031 lists: counts against the cells (FLAKY beside the
    pass). Before (policy A): excused (no allow-list existed)."""
    policy_a(monkeypatch)
    eval_history(repo, eval_steps(step, reports_ran=step in ("Run uv sync --frozen",)))
    assert bad_job(repo)["stage"] == "PRECONDITION_FAILED"
    r = row(repo)
    assert tainted(r), r["reasons"]
    text = render(repo)
    assert f"run {BAD} attempt 1: failure" in text and "counts against the workflow's cells" in text, text
    assert r["acceptance_tests"][0]["verdict_request"]["kvm_precondition_exclusions"] == []


def test_a_test_step_that_started_then_failed_taints_flaky_beside_the_pass(repo, monkeypatch):
    policy_a(monkeypatch)
    eval_history(repo, eval_steps(TEST_STEP, reports_ran=True))
    assert bad_job(repo)["stage"] == "TEST_FAILED"
    r = row(repo)
    assert tainted(r), r["reasons"]
    assert POS in RC.execution_summary()["flaky"], RC.execution_summary()["flaky"]


def test_a_listed_step_failure_after_which_a_test_step_started_taints(repo, monkeypatch):
    policy_a(monkeypatch)
    eval_history(repo, eval_steps("Host prerequisites", reports_ran=True, test_started=True))
    assert tainted(row(repo)), row(repo)["reasons"]


def _rename(steps, old, new):
    return [dict(s, name=new) if s["name"] == old else s for s in steps]


INCONSISTENT = {
    "steps_absent": None,
    "steps_empty": [],
    "canary_renamed": _rename(REAL_BAD_STEPS, CANARY, "Free runner cannot reach the paid runner's state"),
    "test_step_renamed": _rename(REAL_BAD_STEPS, TEST_STEP, "Composed trial"),
    "listed_step_missing": [s for s in REAL_BAD_STEPS if s["name"] != "Host prerequisites"],
    "report_step_missing": [s for s in REAL_BAD_STEPS if s["name"] != "Trial report"],
    "listed_step_twice": REAL_BAD_STEPS + [_s(26, "Host prerequisites", "skipped")],
    "listed_steps_out_of_order": [dict(s, number={8: 9, 9: 8}.get(s["number"], s["number"])) for s in REAL_BAD_STEPS],
    "duplicate_step_numbers": [dict(s, number=4) if s["number"] == 5 else s for s in REAL_BAD_STEPS],
    "second_failure_in_a_report_step": [dict(s, conclusion="failure") if s["name"] == "Trial report" else s
                                        for s in REAL_BAD_STEPS],
    "an_earlier_step_skipped": [dict(s, conclusion="skipped") if s["number"] == 2 else s for s in REAL_BAD_STEPS],
    "a_step_not_completed": [dict(s, status="in_progress") if s["number"] == 13 else s for s in REAL_BAD_STEPS],
    "a_step_cancelled": [dict(s, conclusion="cancelled") if s["number"] == 13 else s for s in REAL_BAD_STEPS],
    "unlisted_step_ran_after_failure": REAL_BAD_STEPS[:-2] + [_s(20, "Debug shell", "success")] + REAL_BAD_STEPS[-2:],
    "name_not_a_string": [dict(s, name=None) if s["number"] == 13 else s for s in REAL_BAD_STEPS],
}


@pytest.mark.parametrize("case", sorted(INCONSISTENT))
def test_missing_renamed_or_inconsistent_step_data_taints(repo, monkeypatch, case):
    """Fail closed: under CR-0031 only a step list that shows, consistently, one failure in a listed pre-test step,
    every test step skipped and nothing unlisted run after it is excused. Before (policy A): several of these were
    excused (any PRECONDITION_FAILED)."""
    policy_a(monkeypatch)
    eval_history(repo, copy.deepcopy(INCONSISTENT[case]))
    assert tainted(row(repo)), (case, bad_job(repo), row(repo)["reasons"])


def test_a_timed_out_job_at_the_canary_taints(repo, monkeypatch):
    policy_a(monkeypatch)
    eval_history(repo, copy.deepcopy(REAL_BAD_STEPS), bad_conclusion="timed_out")
    assert tainted(row(repo))


def test_policy_b_still_counts_every_precondition_failure(repo, monkeypatch):
    eval_history(repo, copy.deepcopy(REAL_BAD_STEPS))
    monkeypatch.setattr(RE, "KVM_PRECONDITION_POLICY", "B")
    assert tainted(row(repo))
    assert "policy B" in render(repo)


# ------------------------------------------------------------------------------------- trust-anchor probes
def _canary_tainted_under(repo, monkeypatch) -> tuple[bool, list[str]]:
    """The real canary history under policy A with the (patched) anchor: (tainted, verify problems)."""
    policy_a(monkeypatch)
    eval_history(repo, copy.deepcopy(REAL_BAD_STEPS))
    problems = RE.verify(repo.root, repo.root / EXEC)[1]
    return tainted(row(repo)), problems


def _widened(extra: list[str]) -> bytes:
    d = json.loads(OVERLAY.read_text(encoding="utf-8"))
    d["workflows"]["kvm-eval-trial"]["precondition_steps"] += extra
    return (json.dumps(d, indent=1, ensure_ascii=False) + "\n").encode()


def test_probe_absent_overlay_or_record_excuses_nothing(repo, monkeypatch, tmp_path):
    """ABSENT: no overlay (or no CR record) at the anchor path: nothing is excused and verify says why."""
    monkeypatch.setattr(RE, "KVM_PRECONDITION_OVERLAY", tmp_path / "missing.json", raising=False)
    t, probs = _canary_tainted_under(repo, monkeypatch)
    assert t
    assert any(CR in p and "allow-list" in p for p in probs), probs
    monkeypatch.setattr(RE, "KVM_PRECONDITION_OVERLAY", OVERLAY, raising=False)
    monkeypatch.setattr(RE, "KVM_PRECONDITION_RECORD", tmp_path / "missing.md", raising=False)
    assert tainted(row(repo))


@pytest.mark.parametrize("content", [b"", b"{}", "empty_list"])
def test_probe_empty_overlay_excuses_nothing_even_if_re_pinned(repo, monkeypatch, tmp_path, content):
    """EMPTY: an empty file, an empty object, or the workflow's list emptied (also with the pin and the record's digest
    rewritten to match): refused, nothing excused."""
    if content == "empty_list":
        d = json.loads(OVERLAY.read_text(encoding="utf-8"))
        d["workflows"]["kvm-eval-trial"]["precondition_steps"] = []
        content = (json.dumps(d, indent=1) + "\n").encode()
    p, rec = tmp_path / "o.json", tmp_path / "r.md"
    p.write_bytes(content)
    h = hashlib.sha256(content).hexdigest()
    rec.write_text(RECORD.read_text(encoding="utf-8").replace(RE.KVM_PRECONDITION_OVERLAY_SHA256, h)
                   if hasattr(RE, "KVM_PRECONDITION_OVERLAY_SHA256") else "", encoding="utf-8")
    monkeypatch.setattr(RE, "KVM_PRECONDITION_OVERLAY", p, raising=False)
    monkeypatch.setattr(RE, "KVM_PRECONDITION_RECORD", rec, raising=False)
    monkeypatch.setattr(RE, "KVM_PRECONDITION_OVERLAY_SHA256", h, raising=False)
    t, probs = _canary_tainted_under(repo, monkeypatch)
    assert t and any(CR in p for p in probs), probs


def test_probe_older_copy_draft_record_or_policy_b_overlay_excuses_nothing(repo, monkeypatch, tmp_path):
    """OLDER COPY (rollback): the CR record replaced by the unapproved draft text; or the overlay of an older/other
    version (policy B) in place of the approved one."""
    rec = tmp_path / "draft.md"
    draft = Path(DRAFT)
    rec.write_text(draft.read_text(encoding="utf-8") if draft.is_file()
                   else "# CR DRAFT (not effective)\n", encoding="utf-8")
    monkeypatch.setattr(RE, "KVM_PRECONDITION_RECORD", rec, raising=False)
    t, probs = _canary_tainted_under(repo, monkeypatch)
    assert t and any(CR in p for p in probs), probs
    d = json.loads(OVERLAY.read_text(encoding="utf-8"))
    d["policy"] = "B"
    p = tmp_path / "older.json"
    p.write_text(json.dumps(d, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    monkeypatch.setattr(RE, "KVM_PRECONDITION_RECORD", RECORD, raising=False)
    monkeypatch.setattr(RE, "KVM_PRECONDITION_OVERLAY", p, raising=False)
    assert tainted(row(repo))


def test_probe_widened_overlay_altered_together_with_its_metadata_is_refused(repo, monkeypatch, tmp_path):
    """ALTERED TOGETHER WITH ITS METADATA: the builder adds `Run uv sync --frozen` to the list and rewrites the CR
    record's digest line to the new overlay: the tool's pin refuses it. Re-pinning the tool too, but not the record:
    refused. Listing a TEST step as pre-test with overlay, record and pin all rewritten: refused (the protected
    workflow file shows it is not before the first test step)."""
    policy_a(monkeypatch)
    eval_history(repo, eval_steps("Run uv sync --frozen", reports_ran=True))
    assert tainted(row(repo))                                              # baseline: unlisted step taints
    wide = _widened(["Run uv sync --frozen"])
    h = hashlib.sha256(wide).hexdigest()
    p, rec = tmp_path / "o.json", tmp_path / "r.md"
    p.write_bytes(wide)
    monkeypatch.setattr(RE, "KVM_PRECONDITION_OVERLAY", p, raising=False)
    assert tainted(row(repo))                                              # the overlay alone widened
    assert "pinned" in (RE.kvm_precondition_allow_list()[1] or ""), RE.kvm_precondition_allow_list()
    old_pin = getattr(RE, "KVM_PRECONDITION_OVERLAY_SHA256", "0" * 64)
    rec.write_text(RECORD.read_text(encoding="utf-8").replace(old_pin, h), encoding="utf-8")
    monkeypatch.setattr(RE, "KVM_PRECONDITION_OVERLAY", p, raising=False)
    monkeypatch.setattr(RE, "KVM_PRECONDITION_RECORD", rec, raising=False)
    assert tainted(row(repo))                                              # tool pin differs
    monkeypatch.setattr(RE, "KVM_PRECONDITION_RECORD", RECORD, raising=False)
    monkeypatch.setattr(RE, "KVM_PRECONDITION_OVERLAY_SHA256", h, raising=False)
    assert tainted(row(repo))                                              # record names another digest
    why = RE.kvm_precondition_allow_list()[1]
    assert why and "CR-0031.md" in why, why


def test_probe_a_test_step_listed_as_pre_test_is_refused_even_fully_re_pinned(repo, monkeypatch, tmp_path):
    policy_a(monkeypatch)
    eval_history(repo, eval_steps(TEST_STEP, reports_ran=True))
    wide = _widened([TEST_STEP])
    h = hashlib.sha256(wide).hexdigest()
    p, rec = tmp_path / "o.json", tmp_path / "r.md"
    p.write_bytes(wide)
    rec.write_text(RECORD.read_text(encoding="utf-8").replace(RE.KVM_PRECONDITION_OVERLAY_SHA256, h)
                   + f"\n`{TEST_STEP}`\n", encoding="utf-8")
    monkeypatch.setattr(RE, "KVM_PRECONDITION_OVERLAY", p)
    monkeypatch.setattr(RE, "KVM_PRECONDITION_RECORD", rec)
    monkeypatch.setattr(RE, "KVM_PRECONDITION_OVERLAY_SHA256", h)
    assert RE.kvm_precondition_allow_list()[0] is None
    assert tainted(row(repo))


@pytest.mark.parametrize("case", ["a_github_step_name_not_named_in_the_workflow_file", "pre_test_steps_reordered"])
def test_probe_fully_re_pinned_overlay_must_still_match_the_protected_workflow_file(repo, monkeypatch, tmp_path, case):
    """ALTERED TOGETHER WITH ITS METADATA, all three rewritten (overlay, record digest and step names, tool pin): the
    lists must still be named steps of the protected workflow file, in its order, before the first test step."""
    policy_a(monkeypatch)
    eval_history(repo, eval_steps("Run uv sync --frozen", reports_ran=True))
    d = json.loads(OVERLAY.read_text(encoding="utf-8"))
    pre = d["workflows"]["kvm-eval-trial"]["precondition_steps"]
    if case == "pre_test_steps_reordered":
        pre[2], pre[3] = pre[3], pre[2]
    else:
        pre.append("Run uv sync --frozen")                     # GitHub's name of the unnamed `- run: uv sync` step
    data = (json.dumps(d, indent=1, ensure_ascii=False) + "\n").encode()
    h = hashlib.sha256(data).hexdigest()
    p, rec = tmp_path / "o.json", tmp_path / "r.md"
    p.write_bytes(data)
    rec.write_text(RECORD.read_text(encoding="utf-8").replace(RE.KVM_PRECONDITION_OVERLAY_SHA256, h)
                   + "\n`Run uv sync --frozen`\n", encoding="utf-8")
    monkeypatch.setattr(RE, "KVM_PRECONDITION_OVERLAY", p)
    monkeypatch.setattr(RE, "KVM_PRECONDITION_RECORD", rec)
    monkeypatch.setattr(RE, "KVM_PRECONDITION_OVERLAY_SHA256", h)
    allow, why = RE.kvm_precondition_allow_list()
    assert allow is None and (".github/workflows/kvm-eval-trial.yml" in why or "order" in why), why
    assert tainted(row(repo))


def test_probe_alternate_root_paths_and_symlink_are_not_the_anchor(repo, monkeypatch, tmp_path):
    """ALTERNATE PATH/ROOT: a widened overlay and record in the VERIFIED repository's governance/ and a widened runtime
    copy under its asmh/core/overlays/ change nothing (the loader reads only the tool's own checkout); a symlink at the
    anchor path is refused; another workflow's listed step does not excuse a role-sandbox job."""
    policy_a(monkeypatch)
    wide = _widened(["Run uv sync --frozen"])
    for rel in ("governance/change-requests/CR-0031.kvm-precondition-steps.json",
                "asmh/core/overlays/CR-0031.kvm-precondition-steps.json"):
        (repo.root / rel).parent.mkdir(parents=True, exist_ok=True)
        (repo.root / rel).write_bytes(wide)
    (repo.root / "governance/change-requests/CR-0031.md").write_text(
        RECORD.read_text(encoding="utf-8").replace(RE.KVM_PRECONDITION_OVERLAY_SHA256, hashlib.sha256(wide).hexdigest())
        if hasattr(RE, "KVM_PRECONDITION_OVERLAY_SHA256") else "", encoding="utf-8")
    eval_history(repo, eval_steps("Run uv sync --frozen", reports_ran=True))   # the copies are in the candidate
    assert (repo.root / "asmh/core/overlays/CR-0031.kvm-precondition-steps.json").read_bytes() == wide
    assert tainted(row(repo))
    link = tmp_path / "link.json"
    link.symlink_to(OVERLAY)
    monkeypatch.setattr(RE, "KVM_PRECONDITION_OVERLAY", link, raising=False)
    assert RE.kvm_precondition_allow_list()[0] is None
    monkeypatch.setattr(RE, "KVM_PRECONDITION_OVERLAY", OVERLAY, raising=False)
    # another workflow's step: "Runner and Pi images" is listed for kvm-eval-trial only
    role_steps = [_s(n, name, c) for n, name, c in (
        (1, "Set up job", "success"), (2, CHECKOUT, "success"), (3, CANARY, "success"),
        (4, "Role sandbox tool present on this commit", "success"), (5, UV, "success"),
        (6, "Run uv sync --frozen", "success"),
        (7, "KVM evidence provenance (CP25-06; the checkout's commit, tree and run, taken before any test runs)",
         "success"), (8, "Host prerequisites", "success"),
        (9, "Pinned Firecracker and guest kernel (SHA-256 checked)", "success"),
        (10, "Runner and Pi images", "failure"),
        (11, "Trial rootfs", "skipped"), (12, "One microVM per Z4 role, role probe inside each (no model spend)",
                                         "skipped"),
        (13, "Role sandbox report", "success"), (14, "KVM evidence artifact", "success"),
        (28, "Post " + CHECKOUT, "success"), (29, "Complete job", "success"))]
    assert RE.kvm_precondition_exclusion("kvm-role-sandbox", {"conclusion": "failure"},
                                         {"conclusion": "failure", "steps": role_steps}) is None
    assert RE.kvm_precondition_exclusion("kvm-eval-trial", {"conclusion": "failure"},
                                         {"conclusion": "failure", "steps": REAL_BAD_STEPS})["cr"] == CR


def test_role_sandbox_canary_failure_is_excluded_and_the_existing_cell_shape_is_clean(repo):
    """The stage test's role-sandbox shape (tests/dev/test_cp27_kvm_attempt_stages.py) under CR-0031: excluded."""
    c = role_map(repo)
    gh = FakeKVMGitHub()
    gh.add_kvm_run(GOOD, c)
    gh.add_kvm_artifact(GOOD, role_members(repo, GOOD, c))
    gh.add_kvm_run(BAD, c, conclusion="failure")
    gh.jobs[(BAD, 1)][0]["steps"] = [_s(n, name, c_) for n, name, c_ in (
        (1, "Set up job", "success"), (2, CHECKOUT, "success"), (3, CANARY, "failure"),
        (4, "Role sandbox tool present on this commit", "skipped"), (5, UV, "skipped"),
        (6, "Run uv sync --frozen", "skipped"),
        (7, "KVM evidence provenance (CP25-06; the checkout's commit, tree and run, taken before any test runs)",
         "skipped"), (8, "Host prerequisites", "skipped"),
        (9, "Pinned Firecracker and guest kernel (SHA-256 checked)", "skipped"), (10, "Trial rootfs", "skipped"),
        (11, "One microVM per Z4 role, role probe inside each (no model spend)", "skipped"),
        (12, "Role sandbox report", "skipped"), (13, "KVM evidence artifact", "skipped"),
        (28, "Post " + CHECKOUT, "success"), (29, "Complete job", "success"))]
    assert ingest_kvm(repo, gh, GOOD) is None
    r = row(repo)
    assert r["reached"] == "EXECUTED" and CELL in r["acceptance_tests"][0]["executed_nodes"], r["reasons"]


# ------------------------------------------------------------------------------------- the anchor itself
def test_the_approved_record_pins_the_overlay_and_names_every_step():
    text = RECORD.read_text(encoding="utf-8")
    first = text.splitlines()[0]
    assert first.startswith("# CR-0031 ") and "(APPROVED)" in first
    h = hashlib.sha256(OVERLAY.read_bytes()).hexdigest()
    assert RE.KVM_PRECONDITION_OVERLAY_SHA256 == h and h in text
    assert "Exclude listed setup failures" in text and "2026-12-21 11:07:47 UTC" in text
    d = json.loads(OVERLAY.read_text(encoding="utf-8"))
    for wf, spec in d["workflows"].items():
        for name in spec["precondition_steps"] + spec["test_steps"] + spec["after_failure_steps"]:
            assert f"`{name}`" in text, (wf, name)
    allow, why = RE.kvm_precondition_allow_list()
    # CR-0034 added kvm-pf01-reference to KVM_WORKFLOWS: CR-0031's allow-list is exactly the three workflows its record
    # names, never the new one (a failed kvm-pf01-reference execution is never excluded)
    assert why is None and set(allow["workflows"]) == set(RE.KVM_PRECONDITION_WORKFLOWS) \
        == set(RE.KVM_WORKFLOWS) - {"kvm-pf01-reference"} == {"kvm-eval-trial", "kvm-verify-executor", "kvm-role-sandbox"}
    assert RE.KVM_PRECONDITION_POLICY == "A"


def _named_steps(wf: str) -> list[tuple[str, str]]:
    """(name, body) of each named step of the protected workflow file, in order."""
    text = (ROOT / RE.kvm_workflow_path(wf)).read_text(encoding="utf-8")
    parts = re.split(r"(?m)^      - ", text.split("    steps:\n", 1)[1])
    out = []
    for p in parts:
        m = re.match(r"name: (.*)", p)
        if m:
            out.append((m.group(1).strip(), p))
    return out


def test_the_listed_steps_are_the_protected_workflows_pre_test_steps():
    """Each listed pre-test step is a named step of the workflow file BEFORE its first test step and runs no pytest; the
    test steps are the ones that run the tests; the after-failure steps are `if: always()` steps after the tests."""
    d = json.loads(OVERLAY.read_text(encoding="utf-8"))
    for wf, spec in d["workflows"].items():
        steps = _named_steps(wf)
        names = [n for n, _ in steps]
        first = names.index(spec["test_steps"][0])
        assert spec["test_steps"][0] == RE.KVM_WORKFLOWS[wf]["first_test_step"]
        for n in spec["precondition_steps"]:
            i = names.index(n)
            assert i < first, (wf, n)
            assert "pytest" not in dict(steps)[n], (wf, n)
        for n in spec["test_steps"]:
            assert names.index(n) >= first, (wf, n)
        for n in spec["after_failure_steps"]:
            assert names.index(n) > first and "if: always()" in dict(steps)[n], (wf, n)
        assert spec["after_failure_steps"] == list(RE.KVM_WORKFLOWS[wf]["report_steps"])
