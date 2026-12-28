"""The start of slice 3's paid run (tests/dev/kvm_real_paper_slice_trial.py; S5.4.5, S5.4.6; AT-FR-EV-17, AT-FR-EV-20) without a model and without
money: what it refuses before anything opens, is claimed or spent.

STAND-INS, each counted for nothing: the protected governance ref (files of the test), the keys and what they signed, the labels (made by the test, so they
are no labels), the evaluation service's records, the candidate, phase 5 as installed, phase 2's data profile for phase 5's (fixture phase6_data)."""
from __future__ import annotations

import json
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace

import pytest

from asmh.api import deployment as A
from asmh.core import enablement
from asmh.core.api import PolicyDenied, new_id, record_digest
from asmh.evals import research_slice as S
from asmh.evals import reviewers as R
from asmh.evals import trial_resume as TR
from tests.dev import acceptance_run as AR
from tests.dev import kvm_real_model_trial as K
from tests.dev import owner_protocol as OP
from tests.dev import paper_slice_launch as SL
from tests.dev import protected_composition as PC
from tests.dev import test_owner_protocol as TOP
from tests.dev import test_vertical_slice_protocol as V
from tests.dev.owner_signing import owner_key, signed_operation
from tests.dev.test_api_deployment import AUD, ISS, Idp
from tests.dev.test_judge_calibration_cases import example, truth
from tests.dev.test_label_operations import independence
from tests.dev.test_owner_protocol import candidate  # noqa: F401 (autouse: the checkout is a made-up candidate)
from tests.dev.test_trial_results import p  # noqa: F401 (fixture: a protocol whose slices are attested)
from tools.role_sandbox import _throwaway_tls

RUN = "slice3-1"
EXAMPLES = {"family": SL.FAMILY, "question": "Does the code do what the paper says?", "examples": [example(i) for i in range(160)]}
SIGNERS = {"olivia-owner": "Olivia One", "erin": "Erin Two", "quinn": "Quinn Three", "rita": "Rita Four", "rita-again": "Quinn Three", "rhea": "Rhea Five"}


def key_of(who):
    return owner_key() if who == "olivia-owner" else owner_key(who, "EXPERT" if who == "erin" else "LABELLER")


def labels(folder, who, project, change=None, **over):
    """The file of one person's signed answers. `change`: digest -> answer, in place of the truth."""
    from asmh.verify.api import load_examples
    _, _, found = load_examples(EXAMPLES)
    said = {d: truth(e["content"]) for d, e in found.items()}
    now = datetime.now(timezone.utc)
    body = {"capability": "CALIBRATION_LABELS", "operation": "answer", "projects": [project], "decision_ref": "sheet 1", "nonce": new_id("evt"),
            "target": {"family": SL.FAMILY, "examples": record_digest(EXAMPLES), "reason": "I looked at each",
                       "answers": json.dumps({"family": SL.FAMILY, "answers": (change or (lambda a: a))(said)})},
            "granted_at": now.isoformat(), "expires_at": (now + timedelta(hours=8)).isoformat(), **over}
    f = folder / f"{new_id('evt')}.json"
    f.write_text(json.dumps(signed_operation(body, key=key_of(who))))
    return str(f)


def attests(folder, who, project, key=None, **target):
    """The owner's signed statement on one labeller."""
    f = folder / f"{new_id('evt')}.json"
    f.write_text(json.dumps(independence(project, who, at=datetime.now(timezone.utc), key=key or owner_key(), **{"family": SL.FAMILY, "examples": record_digest(EXAMPLES), **target},
                                         hours=8)))
    return str(f)


@pytest.fixture
def world(tmp_path, monkeypatch, phase6_data, p):  # noqa: F811
    """A run for which everything holds: the sheet `w.sheet` and what lies outside the checkout."""
    from asmh.evals.protocol import protocol_digest
    w = SimpleNamespace(root=tmp_path, project=K.trial_project(RUN, None), p=p, register=tmp_path / "register.json", governance={})
    monkeypatch.setattr(TOP, "COMMIT", V.HARNESS["commit"])
    monkeypatch.setattr(TOP, "TREE", V.HARNESS["tree"])
    monkeypatch.setattr(enablement, "RUNTIME_PHASE", 5)
    monkeypatch.setitem(V._CREDS, ("asmh-evaluation-runner", R.EVALUATION_SERVICE), owner_key("asmh-evaluation-runner", R.EVALUATION_SERVICE)[:2])

    def registered(*leave_out, **over):
        entries = [{**key_of(who)[0], "person": person, **over.get(who.replace("-", "_"), {})} for who, person in SIGNERS.items() if who not in leave_out]
        w.register.write_text(json.dumps({"format": R.REGISTER_FORMAT, "entries": [*entries, V._CREDS["asmh-evaluation-runner", R.EVALUATION_SERVICE][0]]}))
        w.governance[OP.REGISTER_PATH] = w.register.read_bytes()
    w.registered = registered
    registered()

    def signed(**over):
        run = OP.PaidRun(RUN, 5.0, SL.PROGRAM, K.MODEL_ID, {"request": "full"})
        w.governance[OP.review_path(protocol_digest(p), RUN)] = json.dumps(TOP.protocol_record(scope=(TOP.scope_of(run, **over),), protocol=p)).encode()
    w.signed = signed
    signed()

    def governance(_root, path):
        if path not in w.governance:
            raise OP.OwnerPolicyRefused(f"the protected ref has no {path}")
        return w.governance[path]
    monkeypatch.setattr(OP, "protected_register", governance)
    monkeypatch.setattr("asmh.evals.api.load_protocol", lambda: p)

    evidence, kept = tmp_path / "evidence", V.verify_slice_qualification
    evidence.mkdir()
    monkeypatch.setattr(V, "verify_slice_qualification", lambda rec, *a, **kw: w.__setattr__("record", rec) or kept(rec, *a, **kw))
    V.qualified(p, "SLICE-3")
    for ref, body in V.EVIDENCE.items():
        (evidence / f"{ref.removeprefix('sha256:')}.json").write_text(json.dumps(body))
    (tmp_path / "qualified.json").write_text(json.dumps(w.record))
    (tmp_path / "examples.json").write_text(json.dumps(EXAMPLES))

    (w.ca, tls, _), w.idp = _throwaway_tls(["127.0.0.1"]), Idp()
    files = {"principals.json": {"rhea": {"subject": "idp|rhea", "project_roles": {w.project: ["reviewer"]}}, "aud": {"subject": "idp|aud", "org_roles": ["auditor"]}},
             "keys.json": w.idp.jwks}
    for name, body in files.items():
        (tmp_path / name).write_text(json.dumps(body))
        (tmp_path / name).chmod(0o600)
    api = tmp_path / "api.json"
    api.write_text(json.dumps({"format": A.FORMAT, "host": "127.0.0.1", "port": 0, "issuer": ISS, "audience": AUD,
                               "tls_cert_file": f"{tls}/c.pem", "tls_key_file": f"{tls}/k.pem",
                               "jwks_file": str(tmp_path / "keys.json"), "principals_file": str(tmp_path / "principals.json")}))
    api.chmod(0o600)
    qualified = tmp_path / "runtime-qualification.json"
    n = SL.needed()
    qualified.write_text(json.dumps({"adapter_digest": SL.L.adapter_digest(), "runtime": {}, "at": datetime.now(timezone.utc).isoformat(), "complete": True}))
    w.ledger = tmp_path / "ledger.json"
    w.ledger.write_text(json.dumps({"entries": [{"run": RUN, "reserved_usd": 5.0, "usd": None, "actions_run": None}]}))
    for k, v in {"ASMH_LEDGER_RUN": RUN, "ASMH_MODEL_BUDGET_USD": "5", TR.REVIEWER_REGISTER_ENV: str(w.register), A.API_CONFIG_ENV: str(api),
                 "ASMH_RUN_STATE_ROOT": str(tmp_path / "runs"), "ASMH_BENCH_ARTEFACTS": str(tmp_path), "ASMH_TRIAL_ROOTFS": str(tmp_path / "rootfs")}.items():
        monkeypatch.setenv(k, v)
    monkeypatch.delenv("ASMH_KVM_REPORT", raising=False)
    monkeypatch.setattr(S, "load_ledger", lambda _path: json.loads(w.ledger.read_text()))
    monkeypatch.setattr(AR, "acceptance_for", lambda reservation: {"name": reservation, "loaded": {"task": w.task}})
    w.task, w.services = S.REQUEST, SL.services
    monkeypatch.setattr(SL, "services", lambda g: None)
    w.sheet = {"_doc": "a test", "phase": {"deployed": 5, "enabled": 5}, "phase_profile": n["phase_profile"], "models": [K.MODEL_ID],
               "profiles": SL.L.profile_digests([K.MODEL_ID]), "prices": {K.MODEL_ID: list(K.PRICES[K.MODEL_ID])}, "qualification": str(qualified),
               "slice_qualification": {"record": str(tmp_path / "qualified.json"), "evidence": str(evidence)},
               "task_budget": {"usd": 3.0, "call_input_tokens": 160_000}, "experiment_budget": {"tokens": 200_000, "cost_usd": 1.0, "wall_seconds": 900},
               "agents_told": n["agents_told"], "sources": {"Journal": {"quality": "PRIMARY_PEER_REVIEWED", "domains": ["epubs.siam.org"]}},
               "persons": {"owner": "olivia-owner", "expert": "erin", "reviewer": "rhea", "labellers": ["quinn", "rita"]},
               "labels": {"family": SL.FAMILY, "examples": str(tmp_path / "examples.json"),
                          "answers": [labels(tmp_path, "quinn", w.project), labels(tmp_path, "rita", w.project)],
                          "independence": [attests(tmp_path, x, w.project) for x in ("quinn", "rita")]}}
    return w


def why(w, **over):
    with pytest.raises(PolicyDenied, match="nothing was opened, claimed or spent") as e:
        SL.require_arguments({**w.sheet, **over})
    return e.value.extensions["issues"]


def test_at_fr_ev_20_a_run_for_which_everything_holds_is_taken(world):
    """AT-FR-EV-20: with the owner's protocol for this reservation, commit, budget and program, and the slice qualified on this commit."""
    g = SL.require_arguments(world.sheet)
    assert (g.project, g.whole, g.experts, g.begins) == (world.project, 5.0, ("erin",), True) and g.protocol.run.program == SL.PROGRAM
    assert g.slice_qualification.verified and S.missing(reservation_id=RUN, **SL._registered(g), phase=5, drive=True) == []


NAMES = ["phase", "phase_profile", "models", "profiles", "prices", "qualification", "slice_qualification", "task_budget", "experiment_budget", "agents_told", "sources",
         "persons", "labels"]


@pytest.mark.parametrize("name", NAMES)
def test_each_argument_that_is_missing_is_refused_by_its_name(world, name):
    assert f"{name}: is not given" in why(world, **{name: None})


def test_the_sheet_of_this_commit_is_refused_with_all_that_is_missing(world):
    """Nobody has filled it: no run starts from this commit."""
    s = json.loads(SL.SHEET.read_text())
    assert set(s) == {"_doc", *NAMES}
    world.sheet = s
    assert {x.split(":")[0] for x in why(world)} >= set(NAMES) - {"phase", "models"}


@pytest.mark.parametrize("name, value, says", [
    ("phase", {"deployed": 5, "enabled": 2}, "phase: "), ("models", ["claude-opus-5-5"], "models: "), ("task_budget", {"usd": 6.0, "call_input_tokens": 160_000}, "task_budget: "),
    ("experiment_budget", {"tokens": 1, "cost_usd": 5.5, "wall_seconds": 9}, "more than the whole run has"), ("experiment_budget", {"tokens": 1}, "each more than 0"),
    ("sources", {}, "names no source"), ("sources", {"J": {"quality": "BLOG", "domains": ["x.org"]}}, "needs a quality"),
    ("persons", {"owner": "olivia-owner"}, "two `labellers`"), ("extra", 1, "extra: is no argument of this run"),
    ("slice_qualification", {"record": "/nowhere", "evidence": "/nowhere"}, "no path outside this checkout"),
    ("slice_qualification", {"record": str(SL.SHEET), "evidence": str(SL.SHEET.parent)}, "no path outside this checkout")])
def test_each_wrong_argument_is_refused_by_its_name(world, name, value, says):
    got = why(world, **{name: value})
    assert any(says in x and x.startswith(name) for x in got), got


@pytest.mark.parametrize("change, says", [
    ({"owner": "ghost"}, "ghost, the owner, has no active key"), ({"expert": "ghost"}, "ghost, the expert, has no active key"),
    ({"labellers": ["quinn", "ghost"]}, "ghost, the labeller, has no active key"), ({"labellers": ["quinn", "quinn"]}, "two different people"),
    ({"labellers": ["quinn", "rita-again"]}, "same person"), ({"reviewer": "erin"}, "neither the role reviewer nor owner"), ({"reviewer": "aud"}, "neither the role reviewer nor owner")])
def test_a_person_who_could_not_do_their_part_is_refused(world, change, says):
    got = why(world, persons={**world.sheet["persons"], **change})
    assert any(x.startswith("persons: ") and says in x for x in got), got


def test_a_reviewer_without_the_planes_api_is_refused(world, monkeypatch):
    monkeypatch.delenv(A.API_CONFIG_ENV)
    assert any("rhea, the reviewer" in x and "not deployed" in x for x in why(world))


def test_at_fr_vr_20_a_reviewer_who_is_not_shown_to_be_another_person_than_the_expert_is_refused(world):
    """AT-FR-VR-20: the plane would refuse the expert's decision, and by then the money is spent."""
    world.registered(rhea={"person": "Erin Two"})
    assert any("persons: whoever reviews the code" in x and "same person" in x for x in why(world))
    world.registered("rhea")
    assert any("which person holds the key of rhea" in x for x in why(world))


def _unsure(said):
    return {**said, next(iter(said)): "UNSURE"}


@pytest.mark.parametrize("make, says", [
    (lambda w: [labels(w.root, "quinn", w.project)], "signed answers of two people"),
    (lambda w: [labels(w.root, "quinn", w.project), labels(w.root, "rita-again", w.project)], "not by the two labellers"),
    (lambda w: [labels(w.root, "quinn", w.project), labels(w.root, "rita", new_id("prj"))], "project"),
    (lambda w: [labels(w.root, "quinn", w.project), labels(w.root, "rita", w.project, decided_by="olivia-owner")], ""),
    (lambda w: [labels(w.root, "quinn", w.project), labels(w.root, "rita", w.project, expires_at=(datetime.now(timezone.utc) + timedelta(minutes=30)).isoformat())], "not in force"),
    (lambda w: [labels(w.root, "quinn", w.project), labels(w.root, "rita", w.project, lambda a: dict(list(a.items())[:9]))], "not answered by both"),
    (lambda w: [labels(w.root, "quinn", w.project), labels(w.root, "rita", w.project, _unsure)], "asked once more"),
    (lambda w: [labels(w.root, "quinn", w.project, lambda a: dict.fromkeys(a, "PASS")), labels(w.root, "rita", w.project, lambda a: dict.fromkeys(a, "PASS"))],
     "too few agreed examples")])
def test_labels_that_are_not_complete_signed_and_of_two_people_are_refused(world, make, says):
    got = why(world, labels={**world.sheet["labels"], "answers": make(world)})
    assert len(got) == 1 and got[0].startswith("labels: ") and says in got[0], got


@pytest.mark.parametrize("make, says", [
    (lambda w: [attests(w.root, "quinn", w.project)], "not attested that rita neither wrote"), (lambda w: [], "not attested that quinn and rita"),
    (lambda w: [attests(w.root, "quinn", w.project), attests(w.root, "rita", w.project, chosen_by="Rita Four")], "rita chose examples of this file"),
    (lambda w: [attests(w.root, "quinn", w.project), attests(w.root, "rita", w.project, key=key_of("quinn"))], "OWNER_APPROVER key only"),
    (lambda w: [attests(w.root, "quinn", w.project), attests(w.root, "rita", w.project, examples="sha256:" + "0" * 64)], "independence from other examples")])
def test_at_fr_vr_18_labellers_whose_independence_the_owner_has_not_attested_are_refused(world, make, says):
    """AT-FR-VR-18, CR-0170: before any money is spent."""
    got = why(world, labels={**world.sheet["labels"], "independence": make(world)})
    assert len(got) == 1 and got[0].startswith("labels: ") and says in got[0], got


def test_labels_about_other_examples_or_of_a_revoked_key_are_refused(world):
    other = world.root / "other.json"
    other.write_text(json.dumps({**EXAMPLES, "examples": EXAMPLES["examples"][1:]}))
    assert "other examples" in why(world, labels={**world.sheet["labels"], "examples": str(other)})[0]
    world.registered(rita={"status": "REVOKED"})
    assert any(x.startswith("labels: ") for x in why(world))


def test_labels_that_a_resumed_trial_has_already_need_not_be_in_force_any_more(world, monkeypatch):
    now = datetime.now(timezone.utc)
    old = {"granted_at": (now - timedelta(days=3)).isoformat(), "expires_at": (now - timedelta(days=2, hours=1)).isoformat()}
    s = {**world.sheet, "labels": {**world.sheet["labels"], "answers": [labels(world.root, x, world.project, **old) for x in ("quinn", "rita")]}}
    trust = R.ReviewerTrust(R.ReviewerRegister.load(world.register))
    def said(begins):
        return SL._why(lambda: SL._labels(s, trust, world.project, begins=begins))
    assert "not in force" in said(True) and said(False) == ""


@pytest.mark.parametrize("over, says", [({"candidate": {"commit": "f" * 40, "tree": "e" * 40}}, ""), ({"program": "tests/dev/kvm_real_e07_trial.py"}, ""), ({"budget_usd": 4.0}, "")])
def test_at_fr_ev_20_a_protocol_signed_for_another_run_opens_nothing(world, over, says):
    """AT-FR-EV-20."""
    world.signed(**over)
    got = why(world)
    assert any(x.startswith("signature: ") for x in got) and any(x.startswith("services: not asked") for x in got), got


def test_at_fr_ev_20_without_the_owners_signature_nothing_opens(world):
    """AT-FR-EV-20."""
    world.governance = {k: v for k, v in world.governance.items() if k == OP.REGISTER_PATH}
    world_without = why(world)
    assert any("has no owner-signed review for slice3-1" in x for x in world_without), world_without


def test_a_slice_qualified_on_another_commit_or_without_its_evidence_is_refused(world, monkeypatch):
    record = Path(world.sheet["slice_qualification"]["record"])
    for f in Path(world.sheet["slice_qualification"]["evidence"]).iterdir():
        f.rename(world.root / f.name)
    got = why(world)
    assert any("runtime qualification incomplete" in x for x in got), got
    world.sheet["slice_qualification"] = {"record": str(record), "evidence": str(world.root)}
    SL.require_arguments(world.sheet)
    monkeypatch.setattr(TOP, "COMMIT", "f" * 40)
    world.signed()
    got = why(world)
    assert any(x.startswith("slice_qualification:") and "was made for the candidate" in x for x in got), got


def test_the_suite_the_request_the_money_and_the_phase_are_held_to_the_slice(world, monkeypatch):
    world.task = "Make a small service that adds two whole numbers."
    monkeypatch.setattr(K, "request_variant", lambda: "service-only")
    world.ledger.write_text(json.dumps({"entries": [{"run": RUN, "reserved_usd": 5.0, "usd": 1.0, "actions_run": "1"}]}))
    monkeypatch.setattr(enablement, "RUNTIME_PHASE", 2)
    got = " | ".join(why(world))
    for x in ("suite: the recorded suite is for another task", "request: ", "used by an earlier run", "Phase 5 is not switched on"):
        assert x in got, got


def test_a_missing_service_is_refused(world, monkeypatch):
    """No deployment of signer, verification controller and broker on this computer."""
    from asmh.security import zones
    monkeypatch.setattr(SL, "services", world.services)
    monkeypatch.setattr(zones, "DEPLOYMENT", world.root / "none.json")
    got = why(world)
    assert len(got) == 1 and got[0].startswith("services: ") and "OWNER: no deployment" in got[0], got


def test_the_services_are_asked_for_the_whole_trial_and_for_this_generation(world, monkeypatch):
    asked = {}
    monkeypatch.setattr(PC, "require_qualified_verifier", lambda executor: asked.update(verifier=executor))
    monkeypatch.setattr(PC, "ServiceExecutor", lambda: "the service")
    monkeypatch.setattr(PC, "require_zones", lambda **kw: asked.update(kw))
    g = SL.require_arguments(world.sheet)
    g.allowance = 1.5
    world.services(g)
    assert asked["verifier"] == "the service" and (asked["reservation"], asked["budget_usd"], asked["allowance_usd"]) == (RUN, 5.0, 1.5)
    assert asked["protocol_review"] == g.protocol.record


def test_at_fr_ev_17_the_paid_start_refuses_before_the_trial_opens_or_the_reservation_is_claimed(world, monkeypatch):
    """AT-FR-EV-17: the program that a dispatch starts, with one label file missing."""
    monkeypatch.setattr(AR, "require_private", lambda: None)
    from tests.dev import kvm_real_paper_slice_body as body
    sheet = world.root / "sheet.json"
    monkeypatch.setattr(SL, "SHEET", sheet)
    monkeypatch.setattr(K, "_drive", lambda *_a, **_kw: pytest.fail("the trial opened"))
    sheet.write_text(json.dumps({**world.sheet, "labels": None}))
    with pytest.raises(PolicyDenied, match="labels: is not given"):
        body.test_the_paper_slice_with_a_real_model(None, None, None, None, world.root, None, monkeypatch)
    assert not list(world.root.rglob("slice3-claims.db")) and not list((world.root / "runs").rglob("*.json"))
    assert os.environ["ASMH_LEDGER_RUN"] == RUN
