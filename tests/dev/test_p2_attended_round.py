"""A trial that waits, alive, for its owner (tests/dev/kvm_real_attended_trial.py) and the owner's three commands
(tools/owner_round.py): one process and one generation from the request to DONE, every answer signed on the person's side and
verified by the plane, at $0."""
from __future__ import annotations

import json
import os
import re
import shutil
import sys
import tempfile
import threading
import time
from pathlib import Path

import pytest

from asmh.core.api import PolicyDenied
from asmh.evals import deployment as D
from asmh.evals import trial_resume as TR
from asmh.evals.approval_review import methods_of
from asmh.repo import langs
from asmh.verify.api import observation as OB
from tests.dev import test_p2_real_trial_people as P
from tests.dev.owner_protocol import PaidRun
from tests.dev.test_p2_protected_resume import _data_protection
from tests.dev.test_pi_composed import pi_image  # noqa: F401 (fixture)

sys.path.insert(0, str(P.ROOT / "tools"))
import owner_round as O  # noqa: E402

RUNNER = "paid-runner"


FAILED = "FAIL it does not say which port the service listens on"


FAILS = 3                                  # how many requirements fail in the first review: several, as in paid run 51895543022
ANSWERED = ["All of them pass?"] * FAILS   # `seen` from the start: the owner fails nothing


def _person(code: str, seen: list):
    """The owner's answers over all rounds: one check of each of the first FAILS requirements asked about fails,
    everything else passes."""
    def ask(text: str) -> str:
        asked = sum("All of them pass?" in t for t in seen)
        fresh = bool(seen) and "All of them pass?" in seen[-1]
        seen.append(text)
        if "check code" in text:
            return code
        if "All of them pass?" in text:
            return "EACH" if asked < FAILS else "PASS read it against the request"
        if "UNVERIFIABLE" in text:
            return FAILED if fresh else "PASS read it against the request"
        if "security-relevant?" in text:             # a no counts only when the person gives it (DEC28)
            still = re.findall(r"^  (\d+)\. OPEN ", text, re.M)
            return f"{' '.join(still)} NO it only adds numbers and says that it runs" if still else "OK"
        if "Type NONE" in text:                      # where production is: a product that is only built and tested has none
            return "NONE"
        if "press Enter" in text:
            return ""
        assert "Type PASS or FAIL" in text, f"the run asked something this owner does not answer: {text}"
        return "PASS the page says it"

    def confirm(summary: str) -> str:
        return re.search(r"Type exactly: (.+)\n", summary).group(1).strip()
    return ask, confirm


def _no_parser(lang):
    raise ModuleNotFoundError(f"no parser for {lang} on the person's computer")


def _round(state: Path, reviews: Path, cred: Path, register: Path, machine: Path, monkeypatch, seen: list) -> list[str]:
    """collect on the runner, sign on the person's machine from the bundle alone, deliver on the runner."""
    machine.mkdir(parents=True)
    got = O.collect(state, reviews, RUNNER, machine / "bundle.json", settle_s=1.0, sleep=time.sleep)
    ask, confirm = _person(got["code"], seen)
    real, methods = O.CLI.main, O.CLI._ask_methods

    def all_of(table):                           # how each criterion is checked: the owner types the full yes, which names their number
        n = len(OB.shown(table))
        return methods(table, ask=lambda text: seen.append(f"Type ALL {n}") or f"ALL {n}")
    monkeypatch.setattr(O.CLI, "_ask_methods", all_of)

    def cli(argv, confirm=confirm):              # the one answer the CLI itself asks on the terminal, per kind
        if argv[0] == "approval-review" and "--verdict" not in argv and methods_of(
                json.loads(Path(argv[argv.index("--packet") + 1]).read_text())) is None:
            argv = [*argv, "--verdict", "APPROVE"]
        if argv[0] == "source-review":
            items = json.loads(Path(argv[argv.index("--packet") + 1]).read_text())["checklist"]
            argv = [*argv, *[a for i in items for a in ("--verdict", f"{i['item']}=PASS")]]
        return real(argv, confirm=confirm)
    monkeypatch.setattr(O.CLI, "main", cli)
    with monkeypatch.context() as mac:           # the person's computer has no source parsers (test_owner_tools_on_the_mac.py)
        for m in [m for n, m in sys.modules.items() if n.startswith("asmh.") and getattr(m, "parser", None) is langs.parser]:
            mac.setattr(m, "parser", _no_parser)
        signed = O.sign(machine / "bundle.json", str(cred), machine / "answers.json", ask=ask, confirm=confirm)
    monkeypatch.setattr(O.CLI, "main", real)
    monkeypatch.setattr(O.CLI, "_ask_methods", methods)
    assert not signed["left_open"], signed
    out = O.deliver(machine / "bundle.json", machine / "answers.json", state, reviews, RUNNER, register)
    assert not out["not_delivered"], out
    return out["delivered"]


def _why(report: dict) -> str:
    """What stopped a generation, short enough for a test log that cuts the whole report."""
    d = report.get("diagnostics") or {}
    refused = [a for a in d.get("proposal_acks") or [] if a.get("status") not in ("ACCEPTED", None)]
    out = {**{k: report.get(k) for k in ("outcome", "final_state", "exception", "errors", "plane_report_error", "research_waiting")},
           "tasks": [{k: t.get(k) for k in ("kind", "state", "reason", "blocker") if t.get(k)} for t in report.get("tasks") or []],
           "approvals": d.get("approvals"), "runs_with_errors": [r for r in d.get("runs") or [] if r.get("errors")][-5:], "refused": refused[-5:]}
    return json.dumps(out, indent=1, default=str)


DRILL = "tests/dev/cp21_trial_drive_drill.py"


def _attended(tmp_path, monkeypatch, seen: list, **drill) -> tuple[dict, list, Path, Path]:
    """One generation that waits for its owner, who answers every round the moment it is asked."""
    root, cred, register = P.people(tmp_path)
    if out := os.environ.get("ASMH_DRILL_PROTOCOL_REVIEW"):      # signed before the run, as the owner does for a paid one
        assert O.CLI.main(["protocol-review", "--credential-file", str(cred), "--decision", "APPROVED", "--decision-ref", "test", *(x for r in (P.BASE, f"{P.BASE}-baseline") for x in ("--scope", str(PaidRun(r, 5, DRILL, settings={"request": "full"})))), "--out", out], confirm=_person("", [])[1]) == 0
    state, reviews, rounds, err = root / "s", root / "reviews" / "run-1", [], []
    monkeypatch.setenv("ASMH_DRILL_HUMAN_WAIT_S", "900")
    over = threading.Event()

    def person():
        n = 0
        while not over.is_set():
            if O.pending(state, reviews):
                n += 1
                try:
                    rounds.append(_round(state, reviews, cred, register, tmp_path / "owner" / str(n), monkeypatch, seen))
                except BaseException as exc:  # noqa: BLE001 (shown by the test below)
                    err.append(repr(exc))
                    return
            over.wait(1.0)
    t = threading.Thread(target=person, daemon=True)
    t.start()
    try:
        g = P.drill(state, P.BASE, register, stop=lambda: bool(err), **drill)      # nobody answers any more: say why, do not wait
    finally:
        over.set()
        t.join(60)
        assert not err, err
    assert g["report"]["outcome"] == "DONE", f"{_why(g['report'])}\nrounds: {rounds}"
    assert not TR.resumable(g["record"]) and g["report"]["generation"] == 0, g["record"]      # no continuation was needed
    assert not O.pending(state, reviews)
    return g, rounds, root, register


def _as_paid(tmp_path, monkeypatch, request) -> None:
    """The paid runner's data protection, runtime image and owner-signed admission and protocol."""
    request.getfixturevalue("pi_image")
    short = Path(tempfile.mkdtemp(prefix="ar", dir="/tmp"))            # the agents' sockets below it must fit an AF_UNIX path
    request.addfinalizer(lambda: shutil.rmtree(short, ignore_errors=True))
    monkeypatch.setenv(D.DATA_PROTECTION_ENV, str(_data_protection(short)))
    monkeypatch.setenv("TMPDIR", str(short / "enc" / "tmp"))            # the driver sweeps it: never this machine's /tmp
    monkeypatch.setenv("ASMH_DATA_ADMISSION", "owner")         # a paid run takes no other (owner decision 21)
    monkeypatch.setenv("ASMH_DRILL_PROTOCOL_REVIEW", str(tmp_path / "protocol-review.json"))


@pytest.mark.parametrize("as_paid", [False, True], ids=["scripted", "pi-encrypted"])
def test_one_generation_waits_for_every_signature_and_ends_done(tmp_path, monkeypatch, as_paid, request):
    """The owner fails three requirements. The agents, which had improved every draft after their report, rewrite two; the third
    comes in a further rework (paid run 51895543022 stalled on both), and the run goes on in one generation. `as_paid`: as on the
    paid runner, the plane's stores under per-project encryption and the agents in the real runtime behind the gateway, whose
    threads use the key service beside the conductor (paid run 51797998111 ended there)."""
    monkeypatch.setenv("ASMH_DRILL_REVISES", "2")
    monkeypatch.setenv("ASMH_DRILL_NO_PERSISTENCE", "1")          # tests that observe the disk are reviewed and pass on the way
    if as_paid:
        _as_paid(tmp_path, monkeypatch, request)
    # real containers take real seconds: the plane's clock moves with the 2 s poll, or every lease would lapse
    seen: list = []
    g, rounds, *_ = _attended(tmp_path, monkeypatch, seen, pi=as_paid, advance_s=2 if as_paid else 31)
    kinds = [x.split("/")[0] for r in rounds for x in r]
    keys = [g["report"][k]["key"].split()[0] for k in ("data_admission", "protocol_review")]
    if as_paid:                                       # the owner's own signatures: the first round is the data admission
        assert kinds.pop(0) == O.ADMISSION and keys == ["GOVERNANCE"] * 2, (rounds, keys)
    else:                                             # a labelled free development run
        assert O.ADMISSION not in kinds and keys == ["SYNTHETIC"] * 2, (rounds, keys)
    # the first review failed three requirements: the agents rewrote them and the new set was asked about once more
    assert kinds.count("stakeholder-map") == 1 and kinds.count("requirement-review") == 2, rounds
    # how each criterion is checked, two tier 1 tests and the design mapping; the source of the task's candidate and of the whole product's. With the owner's own data
    # admission nobody has stated yet where production is (the test signatures' fixture does): the owner is asked that too
    assert sum(t.startswith("Type ALL ") for t in seen) == 1, seen
    assert sum("Where does this project run in production?" in t for t in seen) == int(as_paid)
    assert kinds.count("approval") == 4 + as_paid and kinds.count("source") == 2, rounds
    assert g["report"].get("data_protection", {}).get("composed", False) is as_paid, g["report"].get("data_protection")


@pytest.mark.parametrize("as_paid", [False, True], ids=["scripted", "pi-encrypted"])
def test_a_research_slice_takes_its_sources_and_claim_check_in_the_same_rounds(tmp_path, monkeypatch, as_paid, request):
    """`as_paid`: both arms' data are admitted by the owner's signature before the first model call, and the slice is archived opened from
    stores that data protection keeps sealed (review finding V-TB-02)."""
    if as_paid:
        _as_paid(tmp_path, monkeypatch, request)
    seen = list(ANSWERED)                                                     # nothing fails this time
    g, rounds, root, _ = _attended(tmp_path, monkeypatch, seen, research=True, pi=as_paid, advance_s=2 if as_paid else 31)
    kinds = [x.split("/")[0] for r in rounds for x in r]
    assert kinds.count(O.ADMISSION) == (2 if as_paid else 0) and (not as_paid or kinds[:2] == [O.ADMISSION] * 2), rounds
    archive = Path(g["slice_archive"])
    for arm in ("full", "baseline"):
        records = json.loads((archive / arm / "records.json").read_text())
        (signed,) = [r["data"]["statement"]["body"]["attested_by"] for r in records["record:data_admission"]]
        assert (signed["identity"] == P.RR.OWNER_ID) is as_paid, (arm, signed)
        events = [json.loads(x) for x in (archive / arm / "events.jsonl").read_text().splitlines()]
        assert events and not [e["id"] for e in events if "sealed" in e["payload"]], arm
    assert kinds.count("research-catalog") == 1 and kinds.count("claim-check") == 1, rounds
    assert kinds.index("research-catalog") < kinds.index("claim-check") and kinds.count("requirement-review") == 1, rounds
    (shown,) = [t for t in seen if "Do the quoted passages say" in t]
    assert "supporting, from http" in shown and g["slice_archive"] and g["baseline"]["status"] == "FINISHED", shown


@pytest.fixture
def bundle(tmp_path):
    d = tmp_path / "reviews" / "approvals" / "apr_1"
    d.mkdir(parents=True)
    (d / "packet.json").write_text(json.dumps({"format": "asmh-approval-review-packet/1", "approval_id": "apr_1",
                                               "approval": {"kind": "ESCALATION", "required_role": "owner"}}))
    got = O.collect(tmp_path / "s", tmp_path / "reviews", RUNNER, tmp_path / "b.json", settle_s=0.0)
    assert got["items"] == ["approval/apr_1"]
    return d, tmp_path / "b.json", got["code"]


def test_a_changed_bundle_or_foreign_answers_are_refused(bundle, tmp_path):
    d, b, code = bundle
    changed = tmp_path / "changed.json"
    changed.write_bytes(b.read_bytes().replace(b"apr_1", b"apr_2"))
    with pytest.raises(PolicyDenied, match="check code"):
        O.sign(changed, "/no/key", tmp_path / "a.json", ask=lambda t: code, confirm=lambda s: "")
    assert not (tmp_path / "a.json").exists()
    answers = tmp_path / "answers.json"
    answers.write_text(json.dumps({"format": O.ANSWERS, "code": O.code_of(changed.read_bytes()), "answers": {"approval/apr_1": {}}}))
    with pytest.raises(PolicyDenied, match="another bundle"):
        O.deliver(b, answers, tmp_path / "s", tmp_path / "reviews", RUNNER, tmp_path / "register.json")
    assert os.listdir(d) == ["packet.json"]


def test_an_answered_item_is_not_asked_again_and_an_answer_nobody_asked_for_is_not_delivered(bundle, tmp_path):
    d, b, code = bundle
    answers = tmp_path / "answers.json"
    answers.write_text(json.dumps({"format": O.ANSWERS, "code": code, "answers": {"approval/apr_1": {"x": 1}, "approval/apr_9": {}}}))
    got = O.deliver(b, answers, tmp_path / "s", tmp_path / "reviews", RUNNER, tmp_path / "register.json")
    assert got == {"delivered": ["approval/apr_1"], "not_delivered": {"approval/apr_9": "no longer asked"}}
    assert not O.pending(tmp_path / "s", tmp_path / "reviews")
    (d / "decision.json").rename(d / "decision.json.refused-1")          # the trial refused it: open again, with the reason
    (d / "refused.txt").write_text("the signer is not registered")
    assert "approval/apr_1" in O.pending(tmp_path / "s", tmp_path / "reviews")
    O.collect(tmp_path / "s", tmp_path / "reviews", RUNNER, tmp_path / "b2.json", settle_s=0.0)
    assert json.loads((tmp_path / "b2.json").read_text())["items"][0]["refused_before"].startswith("the signer")


def test_only_plain_files_inside_the_folder_are_unpacked(tmp_path):
    import io
    import tarfile
    with tarfile.open(tmp_path / "s.tar", "w") as t:
        for name, kind in (("a/ok.py", tarfile.REGTYPE), ("../out.py", tarfile.REGTYPE), ("link", tarfile.SYMTYPE)):
            m = tarfile.TarInfo(name)
            m.type, m.size, m.linkname = kind, 2 if kind == tarfile.REGTYPE else 0, "/etc/passwd" if kind == tarfile.SYMTYPE else ""
            t.addfile(m, io.BytesIO(b"x\n") if m.size else None)
    O._unpack(tmp_path / "s.tar", tmp_path / "to")
    assert [str(p.relative_to(tmp_path)) for p in sorted(tmp_path.rglob("*")) if p.is_file()] == ["s.tar", "to/a/ok.py"]


def test_the_questions_show_everything_the_signature_covers():
    req = {"id": "req_1", "title": "No persistence", "statement": "s", "acceptance_criteria": [], "target": "p95 <= 5 ms",
           "prohibitions": [{"id": "req_1.PR1", "rule": "no write outside its folder"}], "quality_characteristic": "speed"}
    asked = []
    O._requirement_verdicts({"requirements": [req], "items": ["req_1:complete"]}, lambda t: (asked.append(t), "PASS read it")[1])
    assert "Must not: no write outside its folder" in asked[0] and "Quality: speed, target p95 <= 5 ms" in asked[0]
    assert "you check what it must not do in the source review" in asked[0]


def test_the_requirement_questions_cover_every_item():
    packet = {"requirements": [{"id": "req_1", "title": "t", "statement": "s", "acceptance_criteria": []}],
              "items": ["req_1:unambiguous", "req_1:verifiable", "SET:complete"]}
    said, asked = iter(["PASS", "EACH", "FAIL two readings", "maybe", "PASS measured", "PASS a=b", "PASS all parts present"]), []
    assert O._requirement_verdicts(packet, lambda t: (asked.append(t), next(said))[1]) == [
        "req_1:unambiguous=FAIL:two readings", "req_1:verifiable=PASS:measured", "SET:complete=PASS:all parts present"]
    # an answer that is not taken says why, instead of the same question again (the owner met that on 2026-12-25)
    assert asked[0].startswith("\n") and "Not taken: add what you checked" in asked[1]
    assert "Not taken: start with PASS, FAIL or UNVERIFIABLE" in asked[4] and "Not taken: leave out the = sign" in asked[6]


def test_the_owner_sees_and_corrects_whether_a_requirement_is_security_relevant():
    """CR-0084 and DEC28: the signature covers these answers. A no that only the rule proposes is shown as open and never as a no; one line
    answers several; what is certain stays; what is left open is signed as yes."""
    packet = {"requirements": [{"id": "req_1", "title": "Own lists"}, {"id": "req_2", "title": "Sign in"}],
              "security": [{"requirement": "req_1", "relevant": False, "why": "no sign of it", "fixed": False},
                           {"requirement": "req_2", "relevant": True, "why": "HTTP 401", "fixed": True},
                           {"requirement": "req_3", "relevant": False, "why": "no sign of it", "fixed": False},
                           {"requirement": "req_4", "relevant": False, "why": "no sign of it", "fixed": False}]}
    said, asked = iter(["", "1 maybe", "2 NO it is not", "9 YES x", "1 NO", "req_1 YES each person sees one list: theirs", "ok"]), []
    assert O._security_answers(packet, lambda t: (asked.append(t), next(said))[1]) == [
        "req_1=yes:each person sees one list: theirs", *(f"req_{n}=yes:left open in the signing window, which answers yes" for n in (3, 4))]
    assert "1. OPEN req_1 Own lists: no answer yet, which counts as YES" in asked[0] and "2. YES  req_2 Sign in: HTTP 401" in asked[0]
    assert " NO  req_" not in asked[0] and "every OPEN one is then signed as YES" in asked[0]
    assert all("Not taken" in t for t in asked[1:6]) and "1. YES  req_1 Own lists: each person sees one list: theirs (your answer)" in asked[6]
    said, asked = iter(["1, 3 4 no they only show the time", "OK"]), []
    assert O._security_answers(packet, lambda t: (asked.append(t), next(said))[1]) == [f"req_{n}=no:they only show the time" for n in (1, 3, 4)]
    assert "4. NO   req_4" in asked[1] and "OPEN" not in asked[1]
    assert O._security_answers({"requirements": []}, None) == []


def test_every_attended_paid_run_waits_and_changes_nothing_else(monkeypatch):
    """The research slice and the simdjson pair: the same tests of the same files, under the attended limits, within the job's."""
    import importlib
    from tests.dev import kvm_real_model_trial as K
    before = K.CONDUCTOR_OPTS
    for name, of in (("kvm_rm_attended_research_slice", "test_the_research_to_code_slice"),
                     ("kvm_rm_attended_slice2_t2", "test_the_paired_simdjson_extension_task")):
        m, used = importlib.import_module(f"tests.dev.{name}"), []
        assert K.CONDUCTOR_OPTS is before                              # importing it changes no other run
        monkeypatch.setattr(m.RUN, of, lambda *a: used.append((a, K.CONDUCTOR_OPTS)))
        (test,) = [v for k, v in vars(m).items() if k.startswith("test_")]
        with monkeypatch.context() as one:
            test("producer", "verifier", one, "image")
        ((args, opts),) = used
        assert args == ("producer", "verifier", one, "image")
        assert {k: v for k, v in opts.items() if k in before} == before and opts["human_wait_s"] == 3600.0
        assert _the_job_ends_first(opts)
        assert K.CONDUCTOR_OPTS is before


def _the_job_ends_first(opts: dict) -> bool:
    """Waiting alone never uses the trial's rounds up, and the workflow's own end, an orderly stop that a resume continues, comes before the final
    wall limit: a slow run with its people present is never lost."""
    import yaml
    from tests.dev import kvm_real_model_trial as K
    jobs = yaml.safe_load((K.ROOT / ".github/workflows/real-model-trial.yml").read_text())["jobs"]
    longest = max(float(j["timeout-minutes"]) for j in jobs.values()) * 60
    return K.limits_problem(opts) is None and opts["human_wait_s"] < longest < opts["wall_limit_s"]


def test_the_attended_trial_changes_only_how_long_it_waits():
    from tests.dev import kvm_real_attended_trial as A
    from tests.dev import kvm_real_model_trial as K
    assert {k: v for k, v in A.CONDUCTOR_OPTS.items() if k in K.CONDUCTOR_OPTS} == K.CONDUCTOR_OPTS
    assert set(A.CONDUCTOR_OPTS) - set(K.CONDUCTOR_OPTS) == {"human_wait_s", "wall_limit_s", "poll_s"}
    assert _the_job_ends_first(A.CONDUCTOR_OPTS)
