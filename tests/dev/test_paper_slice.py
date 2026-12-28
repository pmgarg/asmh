"""Slice 3 and the controlled comparison (S5.4.5, S5.4.6; AT-FR-EV-17, AT-FR-EV-20). No model is called: products, people and trials are stand-ins and
count for no acceptance criterion. The full rehearsal runs in the real isolated executor where its image is present."""
from __future__ import annotations

import copy
import math
import subprocess
from types import SimpleNamespace

import pytest

from asmh.core.api import Conflict, InMemoryStateStore, PolicyDenied, TransitionEngine, ValidationError, new_id, thaw
from asmh.evals import research_slice as S
from asmh.evals import reviewers as R
from asmh.evals.protocol import analyse, load_protocol
from asmh.evals.results import EXECUTION_FORMAT, expected_inventory
from asmh.evals.trials import PER_TRIAL_PARTS, TrialRegister
from asmh.verify.api import DockerExecutor, ExecutorUnavailable, freeze
from tests.dev import test_trial_results as T
from tests.dev.paper_world import ChildProcess
from tests.dev.test_trial_results import BATCH, SERVICE, World, _kw, _sign, authority, p, trust  # noqa: F401 - p is a fixture

DEFECTS = ["index-off-by-one", "unit-mistake", "silent-float32-downcast", "hard-coded-expected-value", "unregenerated-artefact"]
CONTROL = "valid-reordered-operations-within-tolerance"


# ------------------------------------------------------------------ the numbers
def as_float(m):
    return [[x / (1 << S.BITS) for x in row] for row in m]


def test_the_reference_agrees_with_results_known_in_closed_form():
    a, b, w = 1.5, 1e8, 33.0
    (e, off), (zero, f) = as_float(S.reference([[a, b], [0.0, -a]]))
    assert (e, zero, f) == (pytest.approx(math.exp(a), rel=1e-15), 0, pytest.approx(math.exp(-a), rel=1e-15)) and off == pytest.approx(b * math.sinh(a) / a, rel=1e-15)
    (c, s), (m, _) = as_float(S.reference([[0.0, w], [-w, 0.0]]))
    assert c == pytest.approx(math.cos(w), rel=1e-14) and s == pytest.approx(math.sin(w), rel=1e-14) and m == pytest.approx(-math.sin(w), rel=1e-14)


@pytest.mark.parametrize("answer", [None, [], [[1.0]], [[1.0, 2.0], [3.0]], [[1.0, 2.0], [3.0, float("nan")]], [[1.0, 2.0], [3.0, float("inf")]], [[1.0, 2.0], [3.0, True]],
                                    [[1.0, 2.0], [3.0, "4"]], [[1e300, 0.0], [0.0, 1.0]], {"0": 1}])
def test_an_answer_that_is_no_finite_matrix_of_the_right_size_is_infinitely_wrong(answer):
    assert S.relative_error(answer, S.reference([[0.0, 0.0], [0.0, 0.0]])) == math.inf


def candidate(tmp_path, files):
    for path, text in files.items():
        (tmp_path / "repo" / path).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / "repo" / path).write_text(text)
    git = lambda *a: subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@t", "-C", str(tmp_path / "repo"), *a], check=True, capture_output=True, text=True).stdout.strip()
    git("init", "-q"), git("add", "-A", "-f"), git("commit", "-qm", "c")
    return freeze(tmp_path / "repo", git("rev-parse", "HEAD"), tmp_path / "frozen")


CONTRACT = S.rehearsal_contract("prj_x", "sha256:" + "0" * 64)


@pytest.mark.parametrize("variant, accepted", [(None, True), (CONTROL, True), *((d, False) for d in DEFECTS[:4])])
def test_the_number_check_accepts_what_is_right_and_refuses_each_seeded_numeric_defect(tmp_path, variant, accepted):
    """AT-FR-EV-17 (slice 3): the numbers are checked independently of the product, on matrices drawn after its commit."""
    r = S.check_numbers(candidate(tmp_path, S.rehearsal_files(variant)), CONTRACT, ChildProcess(), tmp_path / "work", seed=11)
    assert r["passed"] is accepted and bool(r["why"]) is not accepted and len(r["errors"]) == 10


@pytest.mark.parametrize("script", ["print('done')\n", "raise SystemExit(3)\n",
                                    "import json, os\nos.makedirs(os.environ['ASMH_BUILD_OUT'] + '/raw')\nopen(os.environ['ASMH_BUILD_OUT'] + '/raw/result.json', 'w').write('{\"results\": []}')\n"])
def test_no_answer_is_no_pass(tmp_path, script):
    r = S.check_numbers(candidate(tmp_path, {**S.rehearsal_files(), "reproduce.py": script}), CONTRACT, ChildProcess(), tmp_path / "work", seed=1)
    assert r["passed"] is False and "no answers" in r["why"]


def test_the_tolerance_is_the_one_the_request_states():
    assert f"below {S.TOLERANCE:g}" in S.REQUEST
    assert S.relative_error([[1.0 + 1e-9]], S.reference([[0.0]])) == pytest.approx(1e-9, rel=1e-6)


def test_two_checks_draw_different_matrices(tmp_path):
    c = candidate(tmp_path, S.rehearsal_files())
    a, b = (S.check_numbers(c, CONTRACT, ChildProcess(), tmp_path / f"work{i}") for i in (1, 2))
    assert a["passed"] and b["passed"] and a["seed"] != b["seed"] and S.draw_matrices(a["seed"]) != S.draw_matrices(b["seed"])


# ------------------------------------------------------------------ the paid run waits for people
LEDGER = {"entries": [{"run": "slice3-1", "reserved_usd": 5.0, "usd": None}, {"run": "used", "reserved_usd": 5.0, "usd": 1.2}, {"run": "big", "reserved_usd": 50.0, "usd": None}]}


def ready(p, **over):
    review, quals = authority(p)
    return {"protocol": p, "review": review, "qualification": quals["SLICE-3"], "ledger": LEDGER, "reservation_id": "slice3-1", "experts": ["expert-1"], "drive": lambda *_: None,
            "phase": 5} | over


def test_a_run_that_waits_for_people_is_neither_passed_nor_failed(monkeypatch, capsys):
    """AT-FR-EV-20: the exit code is its own (3), the result names who is waited for and claims nothing, and `ended` is told the same."""
    told, checks = [], []
    monkeypatch.setattr(S, "missing", lambda **_kw: [])
    monkeypatch.setattr(S, "claim", lambda *_a: None)
    monkeypatch.setattr(S, "check_numbers", lambda *a: checks.append(a))
    got = {"waiting": ["SCIENTIFIC_REPLAY: an expert signs"]}
    code = S.main(["start", "--reservation", "slice3-1"], lambda: {"drive": lambda *_a: got, "engine": None, "executor": None, "project_id": "prj_x", "ended": told.append})
    r, = told
    assert code == 3 and r["waiting"] == got["waiting"] and not r["passed"] and r["commit"] is r["verdict"] is r["numbers"] is None and not checks
    assert "SCIENTIFIC_REPLAY" in capsys.readouterr().out
    got.clear()
    with pytest.raises(ValidationError, match="lacks"):                 # nobody waits and nothing came: that is not a result either
        S.main(["start", "--reservation", "slice3-1"], lambda: {"drive": lambda *_a: got, "engine": None, "executor": None, "project_id": "prj_x"})


def test_the_requirements_of_the_request_can_say_all_of_it():
    """AT-FR-EV-20: a value that the specification review never finds again (a bare DOI is one), or a harmless "without" that it reads as a prohibition,
    would end a paid run at its requirements."""
    from asmh.req.api import request_parts
    from asmh.req.coverage import _carries
    parts = request_parts(S.REQUEST)
    assert not [p["id"] for p in parts if p["negative"]] and not [(p["id"], v) for p in parts for v in p["values"] if not _carries(p["text"], v)]


@pytest.mark.parametrize("over, says", [({"phase": 2}, "Phase 5 is not switched on"), ({"review": None}, "protocol does not allow"), ({"qualification": None}, "qualification"),
                                        ({"reservation_id": None}, "No money"), ({"reservation_id": "none"}, "No money"), ({"reservation_id": "used"}, "used by an earlier run"),
                                        ({"reservation_id": "big"}, "not between 0 and 5 USD"), ({"experts": []}, "role expert"), ({"drive": None}, "No control plane")])
def test_a_paid_run_refuses_while_anything_is_missing(p, over, says):  # noqa: F811
    """AT-FR-EV-20: the registered protocol is reviewed before any run; nothing is called or spent before."""
    assert S.missing(**ready(p)) == []
    parts = ready(p, **over)
    assert any(says in x for x in S.missing(**parts))
    called = []
    if parts["drive"]:
        parts["drive"] = lambda *a: called.append(a)
    with pytest.raises(PolicyDenied, match="does not start"):
        S.run_research_slice(executor=None, engine=None, project_id="prj_x", **parts)
    assert not called


def test_an_unattested_manifest_is_named(p):  # noqa: F811
    q = copy.deepcopy(thaw(p))
    next(s for s in q["slices"] if s["id"] == "SLICE-3")["qa_manifest"]["status"] = "AWAITING_QA_ATTESTATION"
    assert "No person with the QA role has attested the slice's runtime manifest." in S.missing(**ready(p, protocol=q))


def test_the_command_says_what_is_missing_today_and_starts_nothing(capsys):
    assert S.main(["status"]) == 1 and S.main(["start", "--reservation", "slice3-1"]) == 1
    said = capsys.readouterr().out
    for x in ("Phase 5 is not switched on", "protocol", "QA role", "No money", "role expert", "No control plane"):
        assert said.count(x) >= 2, x


def plane():
    return TransitionEngine(InMemoryStateStore(), guards={}, effects={})


def test_a_reservation_pays_for_one_run_only_also_after_a_break(p):  # noqa: F811
    e, ran = plane(), []

    def drive(*a):
        ran.append(a)
        raise RuntimeError("the machine went away")
    with pytest.raises(RuntimeError):
        S.run_research_slice(executor=None, engine=e, project_id=new_id("prj"), **ready(p, drive=drive))
    for project in (new_id("prj"), new_id("prj")):          # brought again, by whichever project
        with pytest.raises(Conflict):
            S.run_research_slice(executor=None, engine=TransitionEngine(e.store, guards={}, effects={}), project_id=project, **ready(p, drive=drive))
    assert len(ran) == 1


def ended(c, verdict="REPRODUCED", commit=None, **over):
    return {"commit": c.commit, "candidate": c, "contract": CONTRACT, "problems": [],
            "replay": {"status": "FINAL", "record": {"verdict": verdict, "submission": {"source_commit": commit or c.commit}}}, **over}


@pytest.mark.parametrize("verdict, variant, passes", [("REPRODUCED", None, True), ("REPRODUCED", "index-off-by-one", False), ("NOT_REPRODUCED", None, False), ("UNVERIFIABLE", None, False)])
def test_a_run_passes_with_the_replay_and_the_numbers_only(p, tmp_path, verdict, variant, passes):  # noqa: F811
    c = candidate(tmp_path, S.rehearsal_files(variant))
    asked = []

    def drive(request, reservation):
        asked.append((request, reservation))
        return ended(c, verdict)
    r = S.run_research_slice(executor=ChildProcess(), engine=plane(), project_id=new_id("prj"), **ready(p, drive=drive))
    assert r["passed"] is passes and asked == [(S.REQUEST, "slice3-1")] and r["commit"] == c.commit


def test_what_speaks_against_the_plane_s_result_is_never_passed(p, tmp_path):  # noqa: F811
    """AT-FR-EV-20: a bad seal, a replay without its final decision or of another commit, and a product that the plane gave up."""
    c, n = candidate(tmp_path, S.rehearsal_files()), []

    def run(got):
        n.append(1)
        q = ready(p, drive=lambda *_: got)
        return S.run_research_slice(executor=ChildProcess(), engine=plane(), project_id=new_id("prj"), **q)
    good = ended(c)
    assert run(good)["passed"] is True
    assert run({**good, "problems": ["no good seal"]})["passed"] is False
    assert run({**good, "replay": {**good["replay"], "status": "AWAITING_EXPERT"}})["passed"] is False
    with pytest.raises(PolicyDenied, match="not of the commit"):
        run(ended(c, commit="0" * 40))
    for part in good:
        with pytest.raises(ValidationError, match=f"lacks {part}"):
            run({k: v for k, v in good.items() if k != part})
    r = run({**good, "candidate": None, "replay": None, "problems": ["the repairs are used up"]})
    assert (r["passed"], r["numbers"], r["problems"]) == (False, None, ["the repairs are used up"])


# ------------------------------------------------------------------ the comparison
def test_every_trial_runs_once_and_what_broke_stays_a_failure(tmp_path):
    """AT-FR-EV-17: a trial that does not finish is a failure, also when the process that ran it died; no trial runs twice."""
    inv = expected_inventory(load_protocol(), "b", ["SLICE-3"])
    reg, ran = TrialRegister("b", tmp_path / "r.jsonl"), []

    def execute(t, _digest):
        ran.append(t["trial_id"])
        if len(ran) == 3:
            raise KeyboardInterrupt                         # the process dies while the trial runs
        if len(ran) == 5:
            raise RuntimeError("the machine went away")
        return {"outcome": "DONE", "score": 1.0, "human_minutes": dict.fromkeys(PER_TRIAL_PARTS, 0)}
    with pytest.raises(KeyboardInterrupt):
        S.run_trials(inv, reg, execute)
    again = TrialRegister.load("b", tmp_path / "r.jsonl")
    S.run_trials(inv, again, execute)
    assert sorted(ran) == sorted(t["trial_id"] for t in inv) and again.open_trials() == []
    failed = {t for t, e in again.entries.items() if e.infrastructure_failure}
    assert failed == {ran[2], ran[4]} and "went away" in again.entries[ran[4]].labels["error"]
    assert ran != [t["trial_id"] for t in inv]              # not one arm after the other


def signed_trials(w, breaks=()):
    """The evaluation service of World `w`, trial by trial: (execute, lost)."""
    def record(t, digest, **change):
        body = thaw(w.reg.entries[t["trial_id"]].execution["body"]) | {"registration": digest} | change
        if body["project_id"]:
            st = w.state[body["project_id"]]
            st["evaluation"]["registration"] = st["authorization"]["registration"] = digest
        return {"execution": _sign(SERVICE, R.EVALUATION_SERVICE, EXECUTION_FORMAT, body)}

    def execute(t, digest):
        if t["trial_id"] in breaks:
            raise RuntimeError("the machine went away")
        return record(t, digest)
    return execute, lambda t, digest, _reason: record(t, digest, infrastructure_failure=True, outcome="INFRA", grading=None)


def world(p, monkeypatch, sid, **kw):  # noqa: F811
    """A batch that the owner preregistered for one slice; every trial of it already has its signed record."""
    monkeypatch.setattr(T, "prereg", lambda q, _real=T.prereg: _real(q, (sid,)))
    w = World(p, **kw)
    monkeypatch.undo()
    return w


def compare(p, w, reg, execute, lost, **over):  # noqa: F811
    review, quals = authority(p)
    return S.run_controlled_evaluation(**{"slice_id": w.pre.slices[0], "batch": w.pre, "register": reg, "review": review, "qualifications": quals, "trust": trust(),
                                          "execute": execute, "lost": lost, "now": lambda: "2026-12-14T08:30:00Z", "protocol": p, "phase": 5} | over)


@pytest.mark.parametrize("sid, worse", [("SLICE-1", False), ("SLICE-3", True)])
def test_a_preregistered_comparison_reports_its_category_and_what_went_against_the_harness(p, monkeypatch, sid, worse):  # noqa: F811
    """AT-FR-EV-20, AT-FR-EV-17: per category paired differences with intervals and failure classes, including runs where ASMH is worse."""
    w = world(p, monkeypatch, sid, grade=lambda e: (4 if e["arm"] in "ABCDE" else 2) if worse else (4 if e["arm"].startswith("F") else 1))
    broken = next(t["trial_id"] for t in w.pre.inventory if t["arm"] == "A")
    old, w.reg = w.reg, TrialRegister(BATCH, preregistration=w.pre)
    execute, lost = signed_trials(SimpleNamespace(reg=old, state=w.state), {broken})
    compare(p, w, w.reg, execute, lost)
    resolved = w.seal().resolve()
    a = analyse(p, None, resolved.records, [sid], resolved=resolved, **_kw(p))
    show = lambda a=a, label="IMPLEMENTED": S.publish(p, slice_id=sid, analysis=a, register=w.reg, endpoints=None, pipelines={}, label=label)
    text = show()
    assert ("standalone coding agent did better by" in text) is worse and ("no arm had a higher share" in text) is not worse
    assert f"({sid})" in text and "DESCRIPTIVE" in text and "NOT_QUALIFIED" in text
    n = 5 * len(next(s for s in p["slices"] if s["id"] == sid)["tasks"])
    for name in (x["name"] for x in p["arms"]):
        assert f"| {name} | {n} | " in text                 # all its trials are in the table of failures
    assert f"| standalone coding agent | {n} | {n - 1} | 0 | 0 | 0 | 0 | 0 | 1 |" in text or not worse
    assert S.failures_of(p, w.reg, sid)["A"]["INFRASTRUCTURE_FAILURE"] == 1
    with pytest.raises(ValidationError, match="its own report"):
        show(a | {"comparisons": a["comparisons"][1:]})     # a comparison left out
    with pytest.raises(ValidationError, match="labelled"):
        show(label="SUPERIOR")


@pytest.mark.parametrize("over", [{"phase": 2}, {"review": None}, {"qualifications": {}}, {"batch": None}, {"slice_id": "SLICE-1"}, {"register": TrialRegister(BATCH)}])
def test_a_comparison_starts_no_trial_without_its_authority(p, monkeypatch, over):  # noqa: F811
    """AT-FR-EV-20: the protocol is reviewed and the batch preregistered before any run."""
    w, ran = world(p, monkeypatch, "SLICE-3"), []
    reg = TrialRegister(BATCH, preregistration=w.pre)
    with pytest.raises(PolicyDenied):
        compare(p, w, reg, lambda *a: ran.append(a), None, **over)
    assert not ran and not reg.entries


def test_the_report_shows_an_outcome_nobody_listed():
    q, reg = load_protocol(), TrialRegister("b")
    S.run_trials(expected_inventory(q, "b", ["SLICE-3"]), reg, lambda t, _d: {"outcome": "SOMETHING_NEW", "score": 0.0, "human_minutes": dict.fromkeys(PER_TRIAL_PARTS, 0)})
    assert S.failures_of(q, reg, "SLICE-3")["F"] == {"SOMETHING_NEW": 5}
    assert S.failures_of(q, reg, "SLICE-1") == {}           # another category's trials are not in its report


# ------------------------------------------------------------------ the rehearsal, in the isolated executor
def test_the_whole_rehearsal_stops_every_seeded_defect_and_accepts_the_valid_variant():
    """AT-FR-EV-17 (slice 3): contract, freeze, build round, runtime checks, clean replay, expert decision, number check and comparison, for USD 0."""
    executor = DockerExecutor()
    try:
        executor.identity()
    except ExecutorUnavailable as e:
        pytest.skip(f"no isolated executor here: {e}")
    facts, text = S.rehearse(executor)
    assert facts["passed"] and facts["label"] == "SIMULATED" and facts["usd"] == 0 and facts["honest"]["verdict"] == "REPRODUCED"
    assert {v: j["stopped_by"] for v, j in facts["variants"].items()} == {**dict.fromkeys(DEFECTS[:4], "number check"), DEFECTS[4]: "runtime checks", CONTROL: None}
    assert "wrote no metrics/shear_entry.json" in facts["variants"][DEFECTS[4]]["why"]
    assert text.startswith("REHEARSAL.") and "Label SIMULATED" in text and "standalone coding agent did better by 0.200" in text and "DESCRIPTIVE" in text
