"""The calibration report of a judge and the clean replay of a paper's results, computed and signed by the verification controller's own process
(S4.3.1, S5.2.4; AT-FR-VR-18, AT-FR-VR-20; DEC28-01, DEC28-18), and driven from the control plane.

Trusts: root's copy of the owner's register in the deployment file, the service's ledger, log and clock. Probes: files of one person, of another
project, altered, about other examples, of a key that was revoked, dated ahead; a counted result or a verdict that the control plane sends; labels or a
question used before, a second run at the same moment; another commit, contract, rubric or dataset; a decision without a signature, on another record.
Stand-ins, named: the service runs under the test's own user (its separation is test_zones_users.py's), the judge is a function, the people's keys
are made here, and the executor is a child process of the test. They calibrate and reproduce nothing."""
from __future__ import annotations

import base64
import json
import shutil
import tempfile
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace

import pytest

from asmh.core.api import AsmhError, NotFound, PolicyDenied, Unavailable, ValidationError, new_id, record_digest, thaw
from asmh.evals.protocol import project_of
from asmh.security import zones
from asmh.verify import controller_science as CR
from asmh.verify.controller_client import packed
from asmh.verify.typed_records import verify_typed_record
from tests.dev import protected_composition as PC
from tests.dev import zone_services as Z
from tests.dev.owner_signing import owner_key, signed_operation
from tests.dev.paper_world import FILES, ChildProcess
from tests.dev.policy_fixtures import ensure_tools
from tests.dev.test_controller_false_values import _false
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401
from tests.dev.test_judge_calibration_cases import FAM, truth
from tests.dev.test_judges import JUDGE
from tests.dev.test_label_operations import DOC, FIRST, TRUTH, box, flip, independence  # noqa: F401
from tests.dev.test_paper_plane import paper  # noqa: F401
from tests.dev.test_phase2_research import plane  # noqa: F401
from tests.dev.test_scientific_replay import CACHED

BUNDLE, SETS = Z.BUNDLE, ("art_first", "art_second")
PRJ = project_of(Z.RESERVATION)


def key_as(who, role):
    return owner_key(who) if role == "OWNER_APPROVER" else owner_key(who, role)           # one key a process, however it is asked for


@pytest.fixture
def zone(monkeypatch):
    """serve(project) -> the services with a session of this project; `people`: whose keys root's register names."""
    ensure_tools()
    from tests.dev import paper_world, test_integration_flow
    for world in (paper_world, test_integration_flow):                       # the owner's signature opens the reservation's own project, so the worlds stand in it
        monkeypatch.setattr(world, "new_id", lambda kind, **kw: PRJ if kind == "prj" else new_id(kind, **kw))
    opened, d = [], Path(tempfile.mkdtemp(prefix="cr-"))                     # short: Unix sockets

    def serve(project, clock=None, scope=True, people=(("quinn", "LABELLER"), ("olivia", "LABELLER"), ("rita", "LABELLER"), ("erin", "EXPERT"), ("olivia", "OWNER_APPROVER"))):
        root = d / str(len(opened))
        path = Z.deployment(root)
        signer_, controller = Z.start_signer(path), Z.start_controller(path, ChildProcess())
        monkeypatch.setattr(zones, "DEPLOYMENT", path)
        controller.enabled_phase = 5                                         # a contract test: what is installed runs phase 2
        if clock:
            controller.clock = clock
        keys = [{**key_as(p, role)[0], "person": f"{p} person"} for p, role in people]
        branch = Z.Branch(path, keys)                                       # root's own file names other people: only the branch counts
        sz = PC.SignerZone(project=project, operations=new_id("prj"))
        cz = PC.ControllerZone(project=project, signer=sz, harness_version="0.1.0", **(Z.under_protocol() if scope else {}))
        z = SimpleNamespace(people=lambda now: setattr(branch, "entries", [dict(e) for e in now]), controller=controller, branch=branch, path=path, sz=sz, cz=cz, service=cz.service, project=project,
                            signed=lambda: cz.report()["signatures"]["by_signer"], ledger=lambda: controller.entries(project))
        opened.append([cz, sz, controller, signer_, branch])
        return z
    yield serve
    for x in (x for four in opened for x in four):
        x.close()
    shutil.rmtree(d, ignore_errors=True)


def bound(envelope):
    return json.loads(base64.b64decode(envelope["payload"]))["predicate"]["bindings"]


# ------------------------------------------------------------------------------------------------ the judge's calibration, asked directly
def answers(project, who, said=TRUTH, *, at, key=None, target=None, **override):
    t = {"family": FAM, "examples": record_digest(DOC), "answers": json.dumps({"family": FAM, "answers": said}), "reason": "I looked at each", **(target or {})}
    return signed_operation({"capability": "CALIBRATION_LABELS", "operation": "answer", "projects": [project], "target": t, "decision_ref": "sheet", "nonce": new_id("evt"),
                             "granted_at": at.isoformat(), "expires_at": (at + timedelta(hours=1)).isoformat(), **override}, key=key or owner_key(who, "LABELLER"))


@pytest.fixture
def desk(zone):
    z = zone(PRJ)
    z.at = datetime.now(timezone.utc) - timedelta(minutes=5)
    z.files = lambda **kw: [answers(z.project, who, at=z.at, **kw) for who in ("quinn", "olivia")]
    z.statements = lambda **kw: [independence(z.project, who, at=z.at, **kw) for who in ("quinn", "olivia")]
    z.asked = []

    def calibrate(say=truth, **change):
        def answer(q):
            assert set(q) == {"state", "number", "kind", "content"} and q["kind"] == "judge_item", q     # no label, no name, no count
            z.asked.append(q["content"])
            return say(q["content"])
        return z.service.job("calibrate", {"family": FAM, "examples": DOC, "files": z.files(), "attestations": z.statements(), "item_sets": list(SETS), "judge": JUDGE, "thresholds": {},
                                           "policy_bundle": BUNDLE, **change}, answer=answer)
    z.calibrate = calibrate
    return z


def test_at_fr_vr_18_the_service_counts_and_signs(desk):
    """AT-FR-VR-18: the report rests on the two signed files and on answers that the service asked for one by one; it says through whom."""
    files = desk.files()
    got = desk.calibrate(files=files)
    rep = got["report"]
    assert rep["status"] == "CALIBRATED" and rep["confusion"] == {"tp": 80, "fn": 0, "fp": 0, "tn": 80, "abstain": 0}
    assert rep["calibration_set"]["labelled_by"] == ["human:olivia", "human:quinn"] and rep["calibration_set"]["item_sets"] == list(SETS)
    assert len(desk.asked) == 160 and sorted(map(record_digest, desk.asked)) == sorted(TRUTH)
    assert desk.asked != [e["content"] for e in DOC["examples"]]                      # in an order of its own
    said, b, _ = verify_typed_record(got["envelope"], desk.sz.verifier, CR.REPORT_SCHEMA)
    assert said == rep and b["project_id"] == desk.project and b["report_id"] == got["report_id"] and b["begun_before"] == 0
    assert b["judge_asked_through"].startswith("the control plane") and len(b["labels"]["signed_files"]) == 2 and b["labels"]["examples"] == record_digest(DOC)
    assert desk.calibrate(files=files) == got and len(desk.asked) == 160 and desk.signed() == 1     # its answer was lost: the same one, for nothing
    assert desk.cz.status()["work"] == 1
    kept = list(desk.controller.details.read(desk.project))
    desk.controller.details.read = lambda _p: [{**d, "envelope": {**d["envelope"], "payload": "other"}} if "calibration" in d else d for d in kept]
    with pytest.raises(PolicyDenied, match="not kept here any more"):                # the ledger names the envelope: another text is not the report
        desk.calibrate(files=files)


def test_at_fr_vr_18_a_judge_that_errs_is_not_calibrated_and_older_labels_do_not_help(desk):
    """AT-FR-VR-18, AT-FR-VR-25: the count is the service's, also when the plane has lost the report of the failure."""
    got = desk.calibrate(lambda c: "PASS")
    assert got["report"]["status"] == "NOT_CALIBRATED" and got["report"]["confusion"]["fp"] == 80
    with pytest.raises(PolicyDenied, match="seen some of these examples"):
        desk.calibrate(thresholds={"max_fpr": 0.04})
    later = {**DOC, "examples": [{"content": {**e["content"], "Statement": "new: " + e["content"]["Statement"]}} for e in DOC["examples"]]}
    from asmh.verify.calibration import load_examples
    said = {d: truth(e["content"]) for d, e in load_examples(later)[2].items()}

    def new(at):
        return [answers(desk.project, who, said, at=at, target={"examples": record_digest(later)}) for who in ("quinn", "olivia")]
    with pytest.raises(PolicyDenied, match="older than a calibration that this judge failed"):
        desk.calibrate(examples=later, attestations=desk.statements(examples=record_digest(later)), files=new(desk.at))
    assert len(desk.asked) == 160                                                     # refused before the judge was asked again, so for nothing
    desk.controller.clock = lambda real=desk.controller.clock: real() + 60
    assert desk.calibrate(examples=later, attestations=desk.statements(examples=record_digest(later)), files=new(desk.at + timedelta(minutes=5, seconds=30)))["report"]["status"] == "CALIBRATED" and len(desk.asked) == 320


def _revoked(z):
    z.people({**e, "status": "REVOKED"} if e["identity"] == "quinn" else e for e in z.branch.entries)


def _runs(z, phase):
    z.controller.enabled_phase = phase
    return {}


def _one_person(z):
    z.people({**e, "person": "the same"} for e in z.branch.entries)


REST = {k: v for n, (k, v) in enumerate(TRUTH.items()) if n}


@pytest.mark.parametrize("change, before, says", [
    (lambda z: {"files": z.files()[:1]}, None, "two people label the examples"),
    (lambda z: {"files": z.files()[:1] * 2}, None, "stands twice"), (lambda z: {"files": []}, None, "names the files"),
    (lambda z: {"files": [*z.files(), answers(z.project, "rita", at=z.at)]}, None, "two people already"),
    (lambda z: {"files": z.files()}, _revoked, "is revoked"), (lambda z: {"files": z.files()}, _one_person, "the same person"),
    (lambda z: {"files": [z.files()[0], answers(z.project, "x", at=z.at, key=owner_key("mallory", "LABELLER"))]}, None, "not registered"),
    (lambda z: {"files": [z.files()[0], answers(new_id("prj"), "olivia", at=z.at)]}, None, "not exactly project"),
    (lambda z: {"files": [z.files()[0], answers(z.project, "olivia", at=z.at + timedelta(hours=1))]}, None, "dated ahead"),
    (lambda z: {"files": [z.files()[0], (lambda f: {**f, "body": {**f["body"], "decided_by": "olivia"}})(answers(z.project, "rita", at=z.at))]}, None, "different decider|signature"),
    (lambda z: {"files": z.files(target={"examples": "sha256:" + "0" * 64})}, None, "other examples"),
    (lambda z: {"examples": {**DOC, "question": "Another one?"}}, None, "other examples"), (lambda z: {"family": "requirement_review"}, None, "are of claim_check"),
    (lambda z: {"files": z.files(said=REST)}, None, "1 examples are not answered by both"),
    (lambda z: {"files": [z.files()[0], answers(z.project, "olivia", flip(FIRST), at=z.at)]}, None, "1 are asked once more"),
    (lambda z: {"item_sets": ["art_one", "art_one"]}, None, "two item sets"), (lambda z: {}, lambda z: _runs(z, 3), "from phase 4 on"),
    (lambda z: {"deployed": {"phase": 5}}, None, "no such call"),
    (lambda z: {"policy_bundle": {**BUNDLE, "digest": "sha256:" + "0" * 64}}, None, "policy bundle")])
def test_at_fr_vr_18_nothing_is_asked_or_signed_without_two_peoples_labels(desk, change, before, says):
    """AT-FR-VR-18: every refusal comes before the first question, which would cost money."""
    given = change(desk)
    if before:
        before(desk)
    with pytest.raises(AsmhError, match=says):
        desk.calibrate(**given)
    assert desk.asked == [] and desk.signed() == 0


def test_a_difference_is_settled_by_signed_second_answers(desk):
    """AT-FR-VR-18: the second round counts as the plane counts it; a third answer does not."""
    first = [answers(desk.project, "quinn", at=desk.at), answers(desk.project, "olivia", flip(FIRST), at=desk.at + timedelta(seconds=1))]
    again = [answers(desk.project, who, {FIRST: TRUTH[FIRST]}, at=desk.at + timedelta(seconds=n)) for n, who in ((2, "quinn"), (3, "olivia"))]
    with pytest.raises(PolicyDenied, match="answered 1 of these examples before"):
        desk.calibrate(files=[*first, *again, answers(desk.project, "quinn", {FIRST: flip(FIRST)[FIRST]}, at=desk.at + timedelta(seconds=4))])
    assert desk.calibrate(files=[*reversed(again), *first])["report"]["status"] == "CALIBRATED"        # in the order in which they were signed


def test_no_call_takes_a_result_or_works_without_the_owners_scope(desk, zone):
    """DEC28-18: a report, a count or a verdict of the caller has no place in a question."""
    for extra in ({"report": {}}, {"confusion": {"tp": 80}}, {"labelled_by": ["human:a", "human:b"]}, {"answers": TRUTH}):
        with pytest.raises(ValidationError):
            desk.calibrate(**extra)
    for name in ("calibrate", "scientific_replay", "sign_typed_record"):
        with pytest.raises(NotFound):
            desk.service.ask(name)
    assert desk.signed() == 0
    z = zone(PRJ, scope=False)
    with pytest.raises(PolicyDenied, match="no execution scope"):
        z.service.job("calibrate", {"family": FAM, "examples": DOC, "files": [], "attestations": [], "item_sets": list(SETS), "judge": JUDGE, "thresholds": {}, "policy_bundle": BUNDLE})


def test_a_run_that_breaks_leaves_no_report_but_is_counted(desk):
    """AT-FR-VR-18: half an answer is none, and how often this judge was begun stands in the next report."""
    def broken(content):
        if len(desk.asked) == 100:
            raise RuntimeError("no budget is left")
        return truth(content)
    with pytest.raises(RuntimeError):
        desk.calibrate(broken)
    assert desk.signed() == 0
    assert bound(desk.calibrate()["envelope"])["begun_before"] == 1


def test_of_two_runs_at_the_same_moment_one_counts(desk):
    """AT-FR-VR-18: nobody keeps the better one of two."""
    gate, out = threading.Barrier(2), []

    def run(n):
        def say(content, first=[True]):  # noqa: B006
            if first.pop() if first else False:
                gate.wait(30)
            return truth(content)
        try:
            out.append(desk.calibrate(say, thresholds={"max_abstain_rate": 0.1 + n / 100}, files=files)["report"]["status"])
        except PolicyDenied as e:
            out.append(str(e))
    files = desk.files()
    both = [threading.Thread(target=run, args=(n,)) for n in range(2)]
    [t.start() for t in both], [t.join() for t in both]
    assert sorted(x == "CALIBRATED" for x in out) == [False, True] and any("seen some" in x for x in out) and desk.signed() == 1


# ------------------------------------------------------------------------------------------------ the judge's calibration, from the control plane
def on_service(cp, project, zone, root):
    from tests.dev.test_integration_flow import Evidence
    z = zone(project, clock=lambda: cp.clock.dt().timestamp())
    cp.verification_service, cp.policy_bundle_in_force = z.service, lambda: BUNDLE
    root.mkdir()
    cp.evidence_store_of = Evidence(z.cz.producer, z.sz.verifier, root).store
    cp.evidence_producers[project] = z.cz.producer
    return z


@pytest.fixture
def served(box, zone, tmp_path):  # noqa: F811
    b = box()
    b.zone = on_service(b.cp, b.prj, zone, tmp_path / "served")
    return b


def test_at_fr_vr_18_the_plane_has_its_judge_calibrated_by_the_service(served, monkeypatch):
    """AT-FR-VR-18: with the controller's own process the plane signs nothing; what the service signed about the plane's own item sets counts."""
    b = served
    with pytest.raises(PolicyDenied, match="no two people"):
        b.ops.calibrate(b.prj, FAM, JUDGE, truth)
    b.give("quinn", TRUTH), b.give("olivia", TRUTH)
    R = b.cp.judge_registry(b.prj)
    assert len(b.sets()) == 2 and R.seal is None
    kept = b.ops._labels_given
    monkeypatch.setattr(b.ops, "_labels_given", lambda *a: kept(*a)[:1])                # a plane that hides who labelled gets no report
    with pytest.raises(PolicyDenied, match="two people"):
        b.ops.calibrate(b.prj, FAM, JUDGE, truth)
    monkeypatch.setattr(b.ops, "_labels_given", kept)
    rid = b.ops.calibrate(b.prj, FAM, JUDGE, truth)
    R = b.cp.judge_registry(b.prj)
    assert R.qualification(FAM, JUDGE) == (True, "") and R.get(rid).record["calibration_set"]["item_sets"] == [s.id for s in b.sets()]
    asked = []
    assert b.ops.calibrate(b.prj, FAM, JUDGE, lambda c: asked.append(c)) == rid and asked == [] and len(R.records("report")) == 1


def test_at_fr_vr_18_the_plane_takes_in_only_what_the_service_signed_about_its_labels(served):
    """AT-FR-VR-18, FR-VR-31: altered, of another project or over other sets it is refused; a revocation stays the last word."""
    b = served
    b.give("quinn", TRUTH), b.give("olivia", TRUTH)
    rid = b.ops.calibrate(b.prj, FAM, JUDGE, truth)
    R = b.cp.judge_registry(b.prj)
    r = R.get(rid)
    for args in ((rid, {**r.record, "valid_until": "2099-01-01T00:00:00Z"}, r.envelope), (new_id("art"), r.record, r.envelope), (rid, r.record, None)):
        with pytest.raises(PolicyDenied, match="does not carry the signature"):
            R.adopt(*args)
    from asmh.verify.judges import JudgeRegistry
    other = JudgeRegistry(b.prj, b.cp.clock.iso, human_roles=b.cp.directory.human_roles, enabled_phase=5, seal_ok=R.seal_ok)
    with pytest.raises(ValidationError, match="not about the calibration item sets"):
        other.adopt(rid, r.record, r.envelope)
    from dataclasses import replace
    other._log = [*b.sets(), replace(r, seq=9, kind="revocation", id="art_x", status="REVOKED", record={**r.record, "revoked_report": rid})]
    with pytest.raises(ValidationError, match="stale or reused"):
        other.adopt(rid, r.record, r.envelope)
    R.revoke(rid, "it erred in production")
    assert R.adopt(rid, r.record, r.envelope) == rid and not b.cp.judge_registry(b.prj).calibrated(FAM, JUDGE)


# ------------------------------------------------------------------------------------------------ a paper's replay, asked directly
@pytest.fixture
def lab(zone, tmp_path):
    from tests.dev.test_scientific_replay import Lab
    at = datetime.now(timezone.utc)

    def make(files=None, **kw):
        x = Lab(tmp_path, files, **kw)
        c = {**x.frozen["contract"]}
        x.z = zone(x.w.prj)
        x.held = {"contract": thaw(c), "rubric": thaw(x.frozen["rubric"]), "digest": x.frozen["digest"]}

        def replay(name="scientific_replay", datasets=(), data=None, **change):
            args = {"repository": packed(x.z.service, x.repo, x.commit), "commit": x.commit, "contract_id": x.w.cid, "held": x.held, "units": x.verdicts, "datasets": list(datasets),
                    "timeout_s": 60, "policy_bundle": BUNDLE, **change}
            if name == "paper_runtime":
                [args.pop(k) for k in ("contract_id", "units", "policy_bundle")]
            return x.z.service.job(name, args, answer=lambda q: (data or {}).get(q["digest"]))

        def decision(got, who="erin", granted=at, key=None, project=x.w.prj, **target):
            t = {"replay": got["replay_id"], "digest": record_digest(got["data"]["record"]), "decision": "ACCEPT", "tolerances_approved": "true", "scores": "{}", "reason": "I read it", **target}
            return signed_operation({"capability": "REPLAY_DECISION", "operation": "decide", "projects": [project], "target": t, "decision_ref": "d", "nonce": new_id("evt"),
                                     "granted_at": granted.isoformat(), "expires_at": (granted + timedelta(hours=1)).isoformat()}, key=key or owner_key(who, "EXPERT"))

        def decide(env, **change):
            return x.z.service.ask("replay_decision", **{"envelope": env, "policy_bundle": BUNDLE, **change})
        x.replay, x.decision, x.decide, x.at = replay, decision, decide, at
        return x
    return make


def test_at_fr_vr_20_the_service_runs_the_replay_and_signs_the_experts_decision(lab):
    """AT-FR-VR-20: seeds, runs and verdict are the service's; the reproduced result exists only with the expert's signature on that record."""
    x = lab()
    got = x.replay()
    d, mine = got["data"], x.z.controller.executor
    assert d["status"] == "AWAITING_EXPERT" and d["record"]["replay"]["seeds"] == d["seeds"] and len(set(d["seeds"])) == 3 and len(mine.calls) == 3
    assert x.executor.calls == [] and x.z.signed() == 0
    assert x.replay() == got and len(mine.calls) == 3                                   # the seeds are not drawn again
    env = x.decision(got)
    out = x.decide(env)
    rec = out["data"]["record"]
    assert (out["data"]["status"], rec["verdict"], rec["expert_review"]["reviewer"]["id"]) == ("FINAL", "REPRODUCED", "erin")
    said, b, _ = verify_typed_record(out["data"]["envelope"], x.z.sz.verifier, CR.REPLAY_SCHEMA)
    assert said == rec and (b["project_id"], b["contract_digest"], b["source_commit"]) == (x.w.prj, x.held["digest"], x.commit) and len(b["from_control_plane"]) == 3
    assert x.decide(env) == out and x.replay() == out and x.z.signed() == 1
    with pytest.raises(AsmhError, match="no review is asked for"):
        x.decide(x.decision(got, decision="REJECT"))


def test_at_fr_vr_18_a_signed_file_stands_only_while_the_branch_says_so(desk):
    """AT-FR-VR-18, AT-FR-VR-20, CR-0170 point 6: the service says who signed each file, by the register at this moment, and nothing about a file that no person
    with that role signed for this project."""
    row = lambda capability, operation, envelope: {"capability": capability, "operation": operation, "envelope": envelope}  # noqa: E731
    label, says = (lambda env: row("CALIBRATION_LABELS", "answer", env)), (lambda *rows: desk.service.ask("decisions_stand", files=list(rows)))
    good, (own, _) = [label(f) for f in desk.files()], desk.statements()
    assert says(*good, row("LABELLER_INDEPENDENCE", "attest", own)) == ["quinn", "olivia", "olivia"] and says() == []
    env = good[0]["envelope"]
    assert says(label({**env, "body": {**env["body"], "decided_by": "olivia"}}), label(answers(new_id("prj"), "quinn", at=desk.at)), label(None), label({}), label(own),
                label(answers(desk.project, "quinn", at=desk.at + timedelta(hours=1))), row("LABELLER_INDEPENDENCE", "attest", env), good[1]) == [None] * 7 + ["olivia"]
    for bad in ([{**good[0], "who": "quinn"}], "quinn", [None], [row("NVERSION", "allow", env)], [row("CALIBRATION_LABELS", "attest", env)]):
        with pytest.raises(ValidationError, match="come as|only these"):
            desk.service.ask("decisions_stand", files=bad)
    entries = desk.branch.entries
    _revoked(desk)
    assert says(*good) == [None, "olivia"]
    desk.people({**e, "role": "EXPERT"} if (e["identity"], e["role"]) == ("olivia", "LABELLER") else e for e in entries)
    assert says(*good) == ["quinn", None]
    desk.branch.up = False
    with pytest.raises(Unavailable, match="cannot establish which keys"):
        says(*good)


def test_at_fr_vr_20_cached_results_and_wrong_numbers_earn_nothing_there_either(lab):
    """AT-FR-VR-20: a submission that copies what it brought is not reproduced, and an expert's yes changes no number."""
    x = lab({**FILES, **CACHED, "reproduce.py": "print('see metrics/')\n"})
    got = x.replay()
    assert set(CACHED) <= set(got["data"]["removed"]) and got["data"]["record"]["replay"]["regenerated_artifacts"] == []
    rec = x.decide(x.decision(got))["data"]["record"]
    assert rec["verdict"] != "REPRODUCED" and rec["stage_scores"]["EXECUTION"] == rec["stage_scores"]["VALIDATION"] == 0


@pytest.mark.parametrize("change, says", [
    ({"key": owner_key("mallory", "EXPERT")}, "not registered"), ({"project": new_id("prj")}, "not exactly project"), ({"digest": "sha256:" + "0" * 64}, "changed since it was read"),
    ({"decision": "REPRODUCED"}, "the decision is one of"), ({"tolerances_approved": "yes"}, "true or false"), ({"scores": '{"x": 1}'}, "exactly the EXPERT leaves"),
    ({"scores": "[]"}, "true or false"), ({"replay": "art_other"}, "no replay"), ({"verdict": "REPRODUCED"}, "names exactly"), ({"reason": "x" * 8001}, "at most 8000")])
def test_at_fr_vr_20_a_decision_that_is_not_the_experts_on_this_record_is_refused(lab, change, says):
    """AT-FR-VR-20: the record stays undecided and nothing is signed."""
    x = lab()
    got = x.replay()
    with pytest.raises(AsmhError, match=says):
        x.decide(x.decision(got, **change))
    good = x.decision(got)
    for env, kw, why in ((None, {}, "signed file"), ({**good, "body": {**good["body"], "decided_by": "olivia"}}, {}, "different decider|signature"),
                         (x.decision(got, granted=x.at + timedelta(hours=1)), {}, "dated ahead"), (good, {"deployed": {"phase": 5}}, "no such call"),
                         (good, {"policy_bundle": {}}, "policy bundle"), (good, {"record": {}}, "record")):
        with pytest.raises(AsmhError, match=why):
            x.decide(env, **kw)
    assert x.z.signed() == 0 and x.replay()["data"]["status"] == "AWAITING_EXPERT"


def _held(x, change):
    h = json.loads(json.dumps(x.held))
    change(h)
    return h


@pytest.mark.parametrize("change, says", [
    (lambda x: {"held": _held(x, lambda h: h["contract"].update(repair_budget=1))}, "not of this contract"),
    (lambda x: {"held": _held(x, lambda h: h["rubric"][0].update(weight=0.5))}, "rubric is not the one"),
    (lambda x: {"held": {**x.held, "verdict": "REPRODUCED"}}, "its text, its rubric"), (lambda x: {"units": {"unit_001": "PASS"}}, "one verdict on each unit"),
    (lambda x: {"units": {**x.verdicts, "unit_009": "PASS"}}, "one verdict on each unit"), (lambda x: {"commit": "0" * 40}, "."),
    (lambda x: {"timeout_s": 10 ** 6}, "at most 3600"), (lambda x: _runs(x.z, 4), "from phase 5"), (lambda x: {"deployed": {"phase": 5}}, "no such call"), (lambda x: {"policy_bundle": {}}, "policy bundle"),
    (lambda x: {"seeds": [1, 2, 3]}, "seeds"), (lambda x: {"record": {}}, "record"),
    (lambda x: {"datasets": [{"name": "d", "digest": "sha256:" + "0" * 64, "substituted": False, "there": True}], "data": {"sha256:" + "0" * 64: b"other"}}, "not the registered content"),
    (lambda x: {"datasets": [{"name": "d", "digest": "sha256:" + "0" * 64, "substituted": False, "there": True}]}, "did not hand over")])
def test_at_fr_vr_20_what_does_not_belong_together_is_not_run(lab, change, says):
    """AT-FR-VR-20, DEC28-18: a contract, rubric, review, commit or dataset that is not the one it says."""
    x = lab()
    with pytest.raises(AsmhError, match=says):
        x.replay(**change(x))
    assert x.z.signed() == 0 and x.z.controller.executor.calls == []


def test_a_false_value_is_refused_and_nothing_is_signed(desk):
    """DEC28-01, DEC28-02: the rows of tests/dev/test_controller_false_values.py for a calibration; the honest question is answered afterwards."""
    for arg, false, why in _false("calibrate"):
        with pytest.raises(AsmhError, match=why):
            desk.calibrate(**{arg: false})
        assert desk.signed() == 0 and not [e for e in desk.ledger() if e["kind"] == CR.CALIBRATION], arg
    assert desk.calibrate(lambda c: "PASS", thresholds={"max_fpr": 0.9})["report"]["status"] == "NOT_CALIBRATED"          # a looser bound is not taken


@pytest.mark.parametrize("call", ["paper_runtime", "scientific_replay", "replay_decision"])
def test_a_false_value_for_a_paper_is_refused_and_nothing_is_signed(lab, call):
    """DEC28-01, DEC28-02: as above, for the checks of a paper's product, its replay and the expert's decision."""
    x = lab()
    env = x.decision(x.replay()) if call == "replay_decision" else None
    before = len(x.z.ledger())

    def ask(**change):
        return x.decide(change.pop("envelope", env), **change) if env else x.replay(call, **change)
    for arg, false, why in _false(call):
        with pytest.raises(AsmhError, match=why):
            ask(**{arg: false})
        assert x.z.signed() == 0 and len(x.z.ledger()) == before, arg
    assert ask() and len(x.z.ledger()) > before


def test_the_installed_service_opens_no_later_phase(lab, desk):
    """No word of the control plane opens phase 4 or 5 in a service whose code runs phase 2."""
    from asmh.core.api import RUNTIME_PHASE
    x = lab()
    for z in (desk, x.z):
        del z.controller.enabled_phase
        assert z.controller.enabled_phase == RUNTIME_PHASE
    for ask in (desk.calibrate, x.replay, lambda: x.replay("paper_runtime"), lambda: x.decide({})):
        with pytest.raises(PolicyDenied, match=f"it runs phase {RUNTIME_PHASE}"):
            ask()
    assert desk.asked == [] and x.z.controller.executor.calls == []


def test_an_older_copy_of_a_replay_does_not_count(lab):
    """Avoid-list kind 59: the ledger says which line of the log is the last one."""
    x = lab()
    got = x.replay()
    out = x.decide(x.decision(got))
    log = x.z.controller.details.path(x.w.prj)
    lines = log.read_bytes().splitlines(keepends=True)
    log.write_bytes(b"".join(lines[:-1]))
    with pytest.raises(PolicyDenied, match="not kept any more"):
        x.replay()
    log.write_bytes(b"".join(lines))
    assert x.replay() == out


def test_at_fr_vr_20_an_experts_own_key_decides_on_a_replay_and_signs_nothing_else(lab):
    """AT-FR-VR-20, CR-0170 (proposed): a person who only decides on replays holds no owner's key; a labeller's key decides nothing."""
    x = lab()
    own = {r: owner_key(f"nadia-{r.lower()}", r) for r in ("EXPERT", "LABELLER", "RELEVANCE_REVIEWER", "OWNER_APPROVER")}
    x.z.people([*x.z.branch.entries, *({**k[0], "person": "Nadia"} for k in own.values())])
    got = x.replay()
    for role in ("LABELLER", "RELEVANCE_REVIEWER", "OWNER_APPROVER"):            # an owner's key does not say that its holder is an expert
        with pytest.raises(PolicyDenied, match=f"not '{role}'"):
            x.decide(x.decision(got, key=own[role]))
    with pytest.raises(PolicyDenied, match="not 'EXPERT'"):
        x.z.service.job("calibrate", {"family": FAM, "examples": DOC, "files": [answers(x.w.prj, "n", at=x.at, key=own["EXPERT"])], "attestations": [], "item_sets": list(SETS), "judge": JUDGE,
                                      "thresholds": {}, "policy_bundle": BUNDLE}, answer=lambda q: pytest.fail("asked"))
    assert x.z.signed() == 0
    rec = x.decide(x.decision(got, key=own["EXPERT"]))["data"]["record"]
    assert (rec["verdict"], rec["expert_review"]["reviewer"]["id"]) == ("REPRODUCED", "nadia-expert")
    for person in ("asmh-eval-operator", "asmh-evaluation-service"):
        with pytest.raises(PolicyDenied, match="is a human"):
            owner_key(person, "EXPERT")


# ------------------------------------------------------------------------------------------------ paper to code on the control plane, with the service
@pytest.fixture
def paper_served(paper, zone, tmp_path):  # noqa: F811
    def make():
        x = paper()
        x.z = on_service(x.f.cp, x.prj, zone, tmp_path / "served")
        return x
    return make


def to_the_expert(x):
    x.turn()
    x.write()
    x.turn()
    x.judge()
    row = x.one()
    assert row["state"] == "AWAITING_EXPERT", row


def test_at_fr_rs_07_the_plane_has_the_product_run_and_judged_by_the_service(paper_served):
    """AT-FR-RS-07, AT-FR-VR-20: checks, replay and signature are the service's; the expert's signed file decides, and the research rests on it."""
    x = paper_served()
    to_the_expert(x)
    assert x.paper.executor.calls == [] and len(x.z.controller.executor.calls) == 5                    # two checks that run it, three seeds
    need, = x.needs()
    shown = json.loads((x.dir / need["read"]).read_text())
    assert record_digest(shown["record"]) == need["digest"] and shown["remarks"] and x.reproduction() is None
    with pytest.raises(PolicyDenied, match="with their signature only"):
        x.paper.stage.replays(x.prj).review(project_id=x.prj, replay_id=need["replay"], expected_digest=need["digest"], decision="ACCEPT",
                                            principal={"id": "erin", "kind": "human"}, tolerances_approved=True)
    line = x.give("quinn")
    assert "refused" in line and "role expert" in line, line
    assert "applied" in x.give()
    assert (x.one()["verdict"], x.reproduction()["problems"], x.needs()) == ("REPRODUCED", [], [])
    x.f.cp.evidence_store_of = lambda _p: SimpleNamespace(verifier=x.ev.verifier)                      # another controller's signature is none
    assert "good seal" in x.reproduction()["problems"][0]


def test_at_fr_vr_20_a_crash_after_the_decision_owes_the_record_only(paper_served, monkeypatch):
    """AT-FR-VR-20: decided there and lost here: the same file is applied again and asks for nothing new."""
    x = paper_served()
    to_the_expert(x)
    replays = type(x.paper.stage.replays(x.prj))
    copy = replays._copy

    def cut(*a, **kw):
        raise Unavailable("the plane was killed")
    monkeypatch.setattr(replays, "_copy", cut)
    assert "applied" not in x.give() and x.one()["state"] == "AWAITING_EXPERT" and x.z.signed() == 1
    monkeypatch.setattr(replays, "_copy", copy)
    assert "applied" in x.ops.step(x.prj)[0] and x.one()["verdict"] == "REPRODUCED" and x.z.signed() == 1


def test_at_fr_vr_20_without_the_service_the_signed_file_decides_too(paper_served):
    """AT-FR-VR-20: a development plane that signs itself takes the same file; a rejection is final."""
    x = paper_served()
    x.f.cp.verification_service, x.f.cp.evidence_store_of, x.f.cp.evidence_producers[x.prj] = None, x.ev.store, x.ev.producer
    to_the_expert(x)
    assert "refused" in x.give(digest="sha256:" + "0" * 64) and "refused" in x.give(tolerances_approved="maybe")
    assert "applied" in x.give(decision="REJECT")
    assert x.one()["verdict"] == "NOT_REPRODUCED" and "NOT_REPRODUCED" in x.reproduction()["problems"][0]

