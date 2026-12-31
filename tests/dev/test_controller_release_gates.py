"""AT-FR-RL-03, AT-FR-RL-04, AT-FR-AD-05 in the verification controller's service (asmh/verify/controller_release_gates.py): SUP-1, SUP-2, SEC-1 and QLT-2 of
a release are computed and signed there, and the control plane can neither state a result nor hand over another release than the build service signed.

Real: the build service and its signer, the scanners, the sandbox, the owner's signature, the service's own code. The zones run under this test's own user.
Trusts: the signer's published keys, the owners of the deployment, both approved policies in the service's own code, the service's clock and ledger.
Probed: another file, commit, tree and project; altered and exchanged statements; a trust record that is absent, altered, of another owner or older than one shown
before; an old report; nothing admitted; every argument of a row with a false value."""
from __future__ import annotations

import copy
import json
import shutil
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace

import pytest

from asmh.core.api import PolicyDenied, ValidationError, new_id, record_digest
from asmh.evals.reviewers import ssh_sign
from asmh.release.api import LATER, ReleaseJudge, ServiceJudge, security_inputs, signed_body
from asmh.release.code_scan import Scan
from asmh.release.deploy_permit import STANDING
from asmh.security import zones
from asmh.verify import controller_reviews as reviews
from asmh.verify.api import RemotePublisher
from asmh.verify.controller_gates import GATES
from asmh.verify.controller_orders import REVOCATION
from asmh.verify.controller_phase2 import recorders
from asmh.verify.env_currency import DEFAULT_LOCKFILE, environment_identity, verification_config
from tests.dev import protected_composition as PC
from tests.dev import release_world as W
from tests.dev import signed_approvals as SA
from tests.dev import sign_in_words as SW
from tests.dev import zone_services as Z
from tests.dev.owner_signing import owner_key
from tests.dev.later_phase_data import use_phase1_data_profile_for_later_phases
from tests.dev.release_run import Run
from tests.dev.test_controller_service import PRJ, project_of

REQ = "req_01J00000000000000000000001"


@pytest.fixture(scope="module")
def built(tmp_path_factory):
    """A real release, and what the control plane has in hand for its judge."""
    at, patch = tmp_path_factory.mktemp("rg"), pytest.MonkeyPatch()
    use_phase1_data_profile_for_later_phases(patch)
    patch.setattr(W, "PROJECT", PRJ)                                           # the project that the zone's owner signed the trial for
    world = W.Zones(at, W.Product(at))
    (at / "run").mkdir()
    run, seen = Run(at / "run", world), {}
    judge = run.pipeline.gate_evidence.judge
    real = judge.supply_chain
    patch.setattr(judge, "supply_chain", lambda **handed: seen.setdefault("handed", handed) and real(**handed))
    rid = run.merged("1")
    while "handed" not in seen:
        run.pipeline.step(rid)
    yield SimpleNamespace(world=world, run=run, rid=rid, handed=seen["handed"])
    patch.undo()
    run.target.remove()
    world.close()


@pytest.fixture
def zone(built, monkeypatch):
    root = Path(tempfile.mkdtemp(prefix="rg-"))                               # short: Unix sockets
    path = Z.deployment(root)
    doc = json.loads(path.read_text())
    owner = built.run.owner_entry
    for who in ("owners", "reviewers"):
        doc["controller"][who].append(owner)
    path.write_text(json.dumps(doc))
    monkeypatch.setattr(zones, "DEPLOYMENT", path)
    signer, controller = Z.start_signer(path), Z.start_controller(path)
    controller.key_register = built.world.register
    sz = PC.SignerZone(project=PRJ, operations=new_id("prj"))
    cz = PC.ControllerZone(project=PRJ, signer=sz, harness_version="0.1.0", **Z.under_protocol())
    from asmh.thread.api import EvidenceStore
    SA.keep_shown(cz.service, SA.requirement(REQ), obligations={"TO-ADD": [f"{REQ}.AC1"], "TO-MUL": [f"{REQ}.AC2"]})
    pinned = record_digest(environment_identity(cz.service.executor, DEFAULT_LOCKFILE, lambda: {**verification_config("0.1.0"), **recorders(2)}))
    kept, bundle = EvidenceStore(root / "evidence.sqlite", sz.verifier, project_id=PRJ), dict(Z.BUNDLE)
    publisher = RemotePublisher(cz.service, kept, PRJ, lambda: "2026-12-28T00:00:00.000Z", lambda: dict(bundle), "0.1.0", phase=2)

    def publish(**what):
        return publisher.publish_gate(**{"repo": built.world.product.host, "environment_digest": pinned, "native": None, **what})
    it = SimpleNamespace(bundle=bundle, controller=controller, service=cz.service, kept=kept, publish=publish, judge=ServiceJudge(publish, profile="COMMERCIAL_SAAS", clock=lambda: datetime.now(timezone.utc)))

    def items(handed, what="supply_chain"):
        before = {r["id"] for r in kept.all_evidence()}
        assert getattr(it.judge, what)(**handed) == []                         # nothing for the plane to sign or to keep: it is stored already
        return {r["subject"]["gate_item"]["item"]: r for r in kept.all_evidence() if r["id"] not in before}
    it.items = items

    def whole(outcome="PASS", **levels):
        """STAND-IN, named because it counts for no acceptance: what a run of the whole product leaves with the service (the real one: test_controller_release_product.py)."""
        m, run = built.handed["manifest"], f"vrun_{len(controller.entries(PRJ))}"
        controller.details.append(PRJ, {"run": run, "whole": True, "candidate": m["source_commit"], "tree": m["source_tree"],
                                        "levels": {"levels": [1, 2], "security_relevant": False, "reason": "none", **levels}})
        controller.ledger(PRJ, {"kind": "RUN", "run": run, "session": "s", "candidate": m["source_commit"], "outcome": outcome, "omitted": [], "suite": record_digest([])})
    it.whole = whole
    monkeypatch.setattr("asmh.verify.protected_persist.PersistentProtectedTestStore.suite_grew_from", lambda _s, digest: digest == record_digest([]))
    yield it
    for x in (cz, sz, controller, signer):
        x.close()
    shutil.rmtree(root, ignore_errors=True)


def outcomes(got):
    return {i: r["result"]["outcome"] for i, r in got.items()}


def change(built, how=lambda h: None):
    handed = copy.deepcopy(built.handed)
    how(handed)
    return handed


@W.needs_build
def test_the_service_computes_and_signs_the_items_of_an_honest_release(built, zone):
    """The records are about this commit, its tree and the file; the control plane finds them again as its answer; the ledger holds each one."""
    zone.whole()
    got = {**zone.items(built.handed), **zone.items(security(built), "security")}
    assert outcomes(got) == {"SUP-1": "PASS", "SUP-2": "PASS", "SEC-1": "PASS", "QLT-2": "PASS"}, {i: r["result"]["details"] for i, r in got.items()}
    m = built.handed["manifest"]
    assert {tuple(r["subject"]["artifact_digests"]) for r in got.values()} == {tuple(sorted([m["artifacts"][0]["digest"], record_digest({"git_tree": m["source_tree"]})]))}
    assert all(got[i]["result"]["details"].startswith(built.handed["inputs"]) for i in ("SUP-1", "SUP-2"))      # ReleaseGateEvidence._held reads it so
    assert "by the control plane: 1 packages admitted now" in got["SUP-2"]["result"]["details"]
    found = security(built)["adversarial"]
    assert all(got[i]["result"]["details"].startswith(security_inputs(m, [], record_digest({"outcome": found["outcome"], "of": found["of"]}))) for i in ("SEC-1", "QLT-2"))
    assert "mutation threshold: SEC-2 is PASS: level 3 mutation testing is NOT applicable" in got["QLT-2"]["result"]["details"]
    signed = [e for e in zone.controller.entries(PRJ) if e["kind"] == "EVIDENCE"]
    assert {e["evidence"] for e in signed} == {r["id"] for r in got.values()}


@W.needs_build
def test_the_service_says_which_of_its_records_stand_for_one_question_of_the_deployer(built, zone):
    """CR-0137 (PROPOSED). A true older record in the place of a newer one, or a revocation that the control plane left out, is seen in this answer; what other commits,
    trees or files got is not in it, and an answer is given once. It names every check, also one that nobody asked about, and every person whose signed review is here.
    What the deployer does with it: test_deploy_service.py."""
    m, unknown = built.handed["manifest"], "evd_01J00000000000000000000077"
    about = {"environment": "STAGING", "commit": m["source_commit"], "tree": m["source_tree"], "file": m["artifacts"][0]["digest"], "evidence": [unknown], "policy_bundle": Z.BUNDLE}
    numbers = (f"dpl_{n:032x}" for n in range(100))

    def whole(**over):
        what = {**about, "operation": next(numbers), **over}
        r = zone.kept.verifier.verify_evidence(zone.service.release_standing(**what)).record
        said = json.loads(r["result"]["details"])
        assert {k: said[k] for k in ("operation", "environment", "file")} == {k: what[k] for k in ("operation", "environment", "file")}
        assert r["test_suite"]["suite_id"] == STANDING and r["subject"]["source_commit"] == what["commit"] and r["verifier"]["identity"] == "asmh-verification-controller"
        return said

    def ask(**over):
        return {n: v["id"] for n, v in whole(**over)["newest"].items()}
    assert ask() == {}                                           # nothing was signed about it yet
    first = zone.items(built.handed)
    assert ask() == {i: r["id"] for i, r in first.items()} and set(first) == {"SUP-1", "SUP-2"}
    ids = {i: r["id"] for i, r in first.items()}
    said = whole(evidence=[unknown, *ids.values()])
    assert said["evidence"] == {unknown: "UNKNOWN", **dict.fromkeys(ids.values(), "STANDS")} and said["reviewers"] == []
    assert said["newest"]["SUP-1"] == {"id": ids["SUP-1"], "outcome": "PASS", "at": first["SUP-1"]["created_at"], "policy": Z.BUNDLE["digest"]}
    assert set(whole(evidence=[*ids.values()], commit="9" * 40)["evidence"].values()) == {"UNKNOWN"}                       # signed, but about another commit
    assert ask(commit="9" * 40) == ask(tree="9" * 40) == ask(file="sha256:" + "0" * 64) == {}
    again = zone.items(change(built, lambda h: h.update(reports={})))                 # the same release is looked at again
    assert again["SUP-2"]["result"]["outcome"] == "FAIL" and ask() == {**{i: r["id"] for i, r in first.items()}, **{i: r["id"] for i, r in again.items()}}
    newest = ask()
    assert whole()["newest"]["SUP-2"]["outcome"] == "FAIL"
    assert whole(evidence=[ids["SUP-2"], newest["SUP-2"]])["evidence"] == {ids["SUP-2"]: "REPLACED", newest["SUP-2"]: "STANDS"}
    zone.controller.ledger(PRJ, {"kind": REVOCATION, "evidence": newest["SUP-2"]})
    assert ask()["SUP-2"] != newest["SUP-2"] and whole(evidence=[newest["SUP-2"]])["evidence"] == {newest["SUP-2"]: "REVOKED"}
    for kind, person in (("PERSON", "Olivia "), ("REVIEWED", "quinn"), ("PERSON", "quinn"), ("APPROVED", "vera")):          # who approved a requirement reviewed no change
        zone.controller.ledger(PRJ, {"kind": kind, "person": person, "candidate": "8" * 40})
    for commit, person in ((m["source_commit"], "sam"), ("8" * 40, "rita")):      # the security review of this very release (CR-0132), and of another one
        zone.controller.ledger(PRJ, {"kind": "SIGN_IN_REVIEW", "person": person, "candidate": commit, "question": "sha256:" + "0" * 64, "verdict": "APPROVE"})
    assert whole()["reviewers"] == ["olivia", "quinn", "sam"]
    many = [f"evd_01J{n:023d}" for n in range(300)]              # a real approval of production binds about 70
    assert whole(evidence=many)["evidence"] == dict.fromkeys(many, "UNKNOWN")
    used = "dpl_" + "f" * 32
    ask(operation=used)
    with pytest.raises(PolicyDenied, match="answered already"):
        ask(operation=used)
    for wrong in ({"operation": "dpl_1"}, {"operation": "bld_" + "0" * 32}, {"environment": "TEST"}, {"evidence": []}, {"evidence": "evd_1"}, {"evidence": ["evd_1\n"]}, {"evidence": [unknown] * 2001}, {"commit": "HEAD"}, {"file": None}):
        with pytest.raises(ValidationError):
            ask(**wrong)
    with pytest.raises(PolicyDenied, match="nothing is said"):
        ask(policy_bundle={**Z.BUNDLE, "digest": "sha256:" + "0" * 64})


@W.needs_build
def test_a_new_answer_makes_no_record_of_an_older_policy_current(built, zone, monkeypatch):
    """CR-0137, the reviewer's P1 of the fifth package: "A newly signed standing answer shall not make evidence issued under a superseded policy bundle current." The owner
    approves another bundle: each record of the old one is named with its own bundle and does not stand, also beside newer records of the new one, and also when it was replaced."""
    m, numbers, new = built.handed["manifest"], (f"dpl_{n:032x}" for n in range(100)), {"version": "2.0.0", "digest": "sha256:" + "d" * 64}
    zone.whole()
    old = {**zone.items(built.handed), **zone.items(security(built), "security")}
    ids = {i: r["id"] for i, r in old.items()}

    def ask(bundle, *evidence):
        r = zone.kept.verifier.verify_evidence(zone.service.release_standing(
            operation=next(numbers), environment="PRODUCTION", commit=m["source_commit"], tree=m["source_tree"], file=m["artifacts"][0]["digest"], evidence=evidence, policy_bundle=bundle)).record
        assert r["policy_bundle"] == bundle and r["result"]["outcome"] == "PASS"
        said = json.loads(r["result"]["details"])
        return said["evidence"], {i: n["policy"] for i, n in said["newest"].items()}
    assert ask(Z.BUNDLE, *ids.values()) == (dict.fromkeys(ids.values(), "STANDS"), dict.fromkeys(ids, Z.BUNDLE["digest"])) and "SEC-1" in ids
    real = reviews.scope_now
    monkeypatch.setattr(reviews, "scope_now", lambda session: {**real(session), "policy_digest": new["digest"]})        # what the owner's signature of the next protocol brings
    assert ask(new, *ids.values()) == (dict.fromkeys(ids.values(), "OTHER_POLICY"), dict.fromkeys(ids, Z.BUNDLE["digest"]))
    zone.bundle.update(new)
    again = {i: r["id"] for i, r in zone.items(built.handed).items()}
    said, policies = ask(new, *ids.values(), *again.values())
    assert set(again) == {"SUP-1", "SUP-2"} and said == {**dict.fromkeys(ids.values(), "OTHER_POLICY"), **dict.fromkeys(again.values(), "STANDS")}
    assert policies == {**dict.fromkeys(ids, Z.BUNDLE["digest"]), **dict.fromkeys(again, new["digest"])}
    # nor is what an old record rests on signed again as if it were new: QLT-2 refers to SEC-2 of the run of the whole product
    (run,) = [e["run"] for e in zone.controller.entries(PRJ) if e["kind"] == "RUN"]
    zone.controller.ledger(PRJ, {"kind": "EVIDENCE", "session": "s", "run": run, "attempt": "a", "key": "CRITERION#1", "candidate": m["source_commit"], "bundle": dict(Z.BUNDLE), "created_at": "2026-12-28T00:00:00.000Z",
                                 "evidence": "evd_01J00000000000000000000088", "envelope": "sha256:" + "8" * 64, "says": {"outcome": "PASS", "bundle": Z.BUNDLE["digest"], "about": []}})
    qlt = zone.items(security(built), "security")["QLT-2"]["result"]
    assert qlt["outcome"] == "UNVERIFIABLE" and "the product is verified again" in qlt["details"], qlt


NO_MODEL = {"models": [], "missing": ""}


def security(built, **adversarial):
    """What the control plane hands over for SEC-1 and QLT-2, with its own answer for SEC-2."""
    return {**{k: built.handed[k] for k in ("manifest", "file", "inputs")}, "adversarial": {"outcome": "PASS", "said": "of the control plane", "risky": [], "of": {}, "signed_in": [], "threat": NO_MODEL, "review": SW.signed_review(PRJ, sources(built)), **adversarial}}


OBLIGATIONS = {"TO-ADD": [f"{REQ}.AC1"], "TO-MUL": [f"{REQ}.AC2"]}


def sources(built, *, commit=None, models=(), version=1, kw=(), **over):
    """What a person is asked to read of this release, made here from the same requirement and design that the service was shown."""
    m = built.handed["manifest"]
    return SW.question(commit or m["source_commit"], m["source_tree"], {REQ: SA.requirement(REQ, version=version, **over)},
                       SA.design(PRJ, OBLIGATIONS, {REQ: version}, **dict(kw)), models)


COUNTS = {"check": "mutation", "outcome": "PASS", "threshold": 0.7, "killed": 9, "survived": 1, "unverifiable": 0, "mutants": 10}


@W.needs_build
def test_qlt_2_refers_to_the_services_own_answer_for_sec_2(built, zone, monkeypatch):
    """CR-0132 point 4: whatever the control plane found, QLT-2 is no better than what this service finds in its own ledger for SEC-2."""
    monkeypatch.setattr(ReleaseJudge.__init__, "__kwdefaults__", {**ReleaseJudge.__init__.__kwdefaults__, "attack": lambda *a, **k: Scan(tools={"zap": "stand-in"})})

    def qlt(**adversarial):
        r = zone.items(security(built, **adversarial), "security")["QLT-2"]["result"]
        return r["outcome"], r["details"]
    outcome, why = qlt()
    assert outcome == "UNVERIFIABLE" and LATER in why and "no run of the whole product" in why
    zone.whole(levels=[1, 2, 3], level3=[COUNTS])
    outcome, why = qlt(risky=["tsk_1"], outcome="FAIL")
    assert outcome == "PASS", why
    assert "SEC-2 is PASS" in why and "mutation score 0.9 reaches the threshold 0.7" in why and "1 merged tasks of high risk" in why
    zone.whole(levels=[1, 2, 3], level3=[{**COUNTS, "killed": 5, "survived": 5}])
    assert qlt()[0] == "FAIL"
    zone.whole()
    assert qlt()[0] == "PASS" and qlt(risky=["tsk_1"])[0] == "UNVERIFIABLE"
    zone.whole("FAIL")
    assert qlt()[0] == "FAIL"


WITH_USERS = {"statement": "A manager signs in and sees the sums."}


def _people(kind):
    from tests.dev.test_threat_model import model
    return {"models": [model(identities=[{"id": i, "kind": kind} for i in ("employee", "manager")], abuse_cases=[
        {**a, "mitigation": "the input is checked"} for a in model()["abuse_cases"]])], "missing": ""}


@W.needs_build
@pytest.mark.parametrize("over, kw, about, says", [
    ({}, {}, {}, None), ({}, {}, {"threat": _people("ANONYMOUS")}, None),
    (WITH_USERS, {}, {}, 'requirement {REQ} ("signs in")'),
    ({}, {"operation": "login"}, {}, 'interface IF-CALC of the design ("login")'),
    ({}, {}, {"threat": _people("END_USER")}, "employee (END_USER) at api of the threat model"),
    ({}, {}, {"threat": {"models": [], "missing": "no threat model"}}, "no threat model says who uses the product")])
def test_sec_1_takes_the_authenticated_interfaces_from_what_was_approved(built, zone, monkeypatch, over, kw, about, says):
    """AT-FR-RL-03, CR-0132 point 3: the attack on the running product is over and saw no sign-in, which shows nothing: the signed requirements, the design or the
    threat model name one, or cannot say. Whatever the control plane found itself is not asked. Without any the honest release passes."""
    monkeypatch.setattr(ReleaseJudge.__init__, "__kwdefaults__", {**ReleaseJudge.__init__.__kwdefaults__, "attack": lambda *a, **k: Scan(tools={"zap": "stand-in"})})
    zone.whole()
    SA.show(zone.service, SA.requirement(REQ, version=2, **over), day=1, obligations={"TO-ADD": [f"{REQ}.AC1"], "TO-MUL": [f"{REQ}.AC2"]}, **kw)
    review = SW.signed_review(PRJ, sources(built, version=2, models=about.get("threat", NO_MODEL)["models"], kw=kw, **over))     # a yes lifts nothing that a source names
    r = zone.items(security(built, **about, review=review), "security")["SEC-1"]["result"]
    assert r["outcome"] == ("PASS" if says is None else "UNVERIFIABLE"), r["details"]
    assert says is None or says.format(REQ=REQ) in r["details"] and "NOT attacked" in r["details"]
    assert "that no threat model exists" in r["details"] or about


@W.needs_build
def test_sec_1_passes_only_on_a_persons_signed_security_review_of_exactly_this_release(built, zone, monkeypatch):
    """AT-FR-RL-03, CR-0132 point 3. The reviewer's own probe: "Employees must prove their identity before accessing records" holds no word of the list, the attack saw no
    sign-in, and SEC-1 is open until an independent person signed for this commit and these sources. A "no" stays, whoever says yes later."""
    monkeypatch.setattr(ReleaseJudge.__init__, "__kwdefaults__", {**ReleaseJudge.__init__.__kwdefaults__, "attack": lambda *a, **k: Scan(tools={"zap": "stand-in"})})
    zone.whole()
    says = {"statement": "Employees must prove their identity before accessing records."}
    SA.show(zone.service, SA.requirement(REQ, version=2, **says), day=1, obligations=OBLIGATIONS)
    asked = sources(built, version=2, **says)

    def sec(review):
        r = zone.items(security(built, review=review), "security")["SEC-1"]["result"]
        return r["outcome"], r["details"]
    stranger, writer = owner_key("somebody"), {"authors": ("run_1", "human:olivia-owner")}
    good = SW.signed_review(PRJ, asked)
    edited = copy.deepcopy(good)
    next(iter(edited["packet"]["content"].values()))["commit"] = "9" * 40
    unsigned = {**good, "signed": {**good["signed"], "signature": ""}}
    denied = SW.signed_review(PRJ, asked, verdict="DENY")
    made = SW.signed_review
    for name, review, why in (
            ("no review", {}, "no person has said yet"), ("another commit", made(PRJ, sources(built, commit="9" * 40, version=2, **says)), "about another commit"),
            ("the older requirement", made(PRJ, sources(built)), "not those in force"), ("another threat model", made(PRJ, sources(built, version=2, models=_people("ANONYMOUS")["models"], **says)), "not those in force"),
            ("another tree", made(PRJ, {**asked, "tree": "9" * 40}), "about another commit"), ("words that ask something else", made(PRJ, {**asked, "statement": "Is it blue?"}), "about another commit"),
            ("another project", made("prj_01J00000000000000000000099", asked), "another approval"), ("another question", made(PRJ, asked, subject="constraint_check"), "another approval"),
            ("another role", made(PRJ, asked, role="owner"), "another approval"), ("other binds", made(PRJ, asked, binds={"artifact_digests": ["sha256:" + "0" * 64]}), "binds another content"),
            ("no signature", unsigned, "does not count"), ("altered after it was signed", edited, "does not count"), ("a stranger's key", made(PRJ, asked, key=stranger), "does not count"),
            ("the author", made(PRJ, asked, **writer), "not an independent one"), ("eight days old", made(PRJ, asked, at=SW.stamp(days=8)), "older than 7 days"),
            ("a request that ended", made(PRJ, asked, until=SW.stamp(minutes=1)), "request ended"), ("half of it", {"packet": good["packet"]}, "does not count")):
        outcome, said = sec(review)
        assert outcome == "UNVERIFIABLE" and "no person has said yet" in said and why in said, (name, outcome, said)
    outcome, said = sec(good)
    assert outcome == "PASS" and "no sign-in is needed by the signed security review of olivia-owner" in said, said
    assert sec(denied)[0] == "UNVERIFIABLE" and "did not find" in sec(denied)[1]
    assert sec(made(PRJ, asked))[0] == "UNVERIFIABLE" and "did not find" in sec({})[1]
    (yes, no) = [e for e in zone.controller.entries(PRJ) if e["kind"] == "SIGN_IN_REVIEW"]
    assert (yes["verdict"], no["verdict"]) == ("APPROVE", "DENY") and yes["person"] == "olivia-owner" and yes["question"] == no["question"] == record_digest(asked)


@W.needs_build
def test_who_wrote_the_requirements_does_not_answer_for_the_sign_in(built, zone, monkeypatch):
    """AT-FR-POL-06: known to the service from the signed requirement review, whatever the packet of the control plane names."""
    monkeypatch.setattr(ReleaseJudge.__init__, "__kwdefaults__", {**ReleaseJudge.__init__.__kwdefaults__, "attack": lambda *a, **k: Scan(tools={"zap": "stand-in"})})
    zone.whole()
    zone.service.ask("approved_now")
    session = next(s for s in zone.controller.sessions(PRJ) if s.approved is not None)
    assert session.approved.authors == ("tsk_writer",)
    session.approved.authors = ("human:Olivia-Owner",)
    r = zone.items(security(built), "security")["SEC-1"]["result"]
    assert r["outcome"] == "UNVERIFIABLE" and "not an independent one" in r["details"]


@W.needs_build
def test_sec_1_is_open_for_a_requirement_that_no_person_answered(built, zone, monkeypatch):
    """CR-0132 point 3, CR-0084: silence in the signed review does not say that there is no sign-in; nor does a threat model that cannot be read."""
    monkeypatch.setattr(ReleaseJudge.__init__, "__kwdefaults__", {**ReleaseJudge.__init__.__kwdefaults__, "attack": lambda *a, **k: Scan(tools={"zap": "stand-in"})})
    monkeypatch.setattr(SA, "security_no", lambda _shown: {})
    zone.whole()
    SA.show(zone.service, SA.requirement(REQ, version=2), day=1, obligations={"TO-ADD": [f"{REQ}.AC1"], "TO-MUL": [f"{REQ}.AC2"]})
    r = zone.items(security(built), "security")["SEC-1"]["result"]
    assert r["outcome"] == "UNVERIFIABLE" and f"nobody answered in the signed review whether requirement {REQ}" in r["details"]
    for bad in ({"models": []}, {"models": [{"identities": []}], "missing": ""}):
        with pytest.raises(ValidationError, match="threat model"):
            zone.items(security(built, threat=bad), "security")


def tampered(h):
    ref = h["manifest"]["artifacts"][0]["provenance_ref"]
    h["envelopes"] = {**h["envelopes"], ref: {**h["envelopes"][ref], "payload": h["envelopes"][ref]["payload"][:-8] + "AAAA" + h["envelopes"][ref]["payload"][-4:]}}


def exchanged(h):
    x = h["manifest"]["artifacts"][0]
    h["envelopes"] = {**h["envelopes"], x["provenance_ref"]: h["envelopes"][x["sbom_ref"]]}


@W.needs_build
@pytest.mark.parametrize("how, first, second", [
    (tampered, "UNVERIFIABLE", "UNVERIFIABLE"), (exchanged, "FAIL", "UNVERIFIABLE"), (lambda h: h.update(envelopes={}), "FAIL", "UNVERIFIABLE"),
    (lambda h: h.update(trust_record={}), "FAIL", "UNVERIFIABLE"), (lambda h: h["trust_record"]["record"].update(release_branch="other"), "FAIL", "UNVERIFIABLE"),
    (lambda h: h.update(reports={}), "PASS", "FAIL"), (lambda h: h.update(admitted=[]), "PASS", "UNVERIFIABLE")],
    ids=["altered provenance", "another statement", "no statements", "no trust record", "altered trust record", "no report", "nothing admitted"])
def test_what_does_not_hold_is_signed_as_it_is(built, zone, how, first, second):
    got = outcomes(zone.items(change(built, how)))
    assert (got["SUP-1"], got["SUP-2"]) == (first, second)
    kept = [e["record"] for e in zone.controller.entries(PRJ) if e["kind"] == "RELEASE_TRUST"]
    assert kept in ([], [record_digest(built.handed["trust_record"]["record"])])  # never one that its owner did not sign


@W.needs_build
@pytest.mark.parametrize("how, why", [
    (lambda h: h.update(file=h["file"] + b"x"), "another project, commit, tree or file"), (lambda h: h["manifest"].update(project_id="prj_01J00000000000000000000099"), "another project"),
    (lambda h: h["manifest"]["artifacts"][0].update(digest="sha256:" + "0" * 64), "or file"), (lambda h: h["manifest"].update(source_tree="0" * 40), "tree"),
    (lambda h: h["manifest"].update(artifacts=[]), "its one file")], ids=["another file", "another project", "another digest", "another tree", "no file"])
def test_another_release_than_the_one_handed_over_is_judged_by_nobody(built, zone, how, why):
    with pytest.raises((PolicyDenied, ValidationError), match=why):
        zone.items(change(built, how))
    assert not zone.kept.all_evidence()


def resigned(built, **over):
    data = copy.deepcopy(built.handed["trust_record"])
    data["record"].update(over)
    return {**data, "signature": ssh_sign(built.run.owner_key, signed_body(data["record"]))}


@W.needs_build
def test_an_older_trust_record_does_not_come_back(built, zone):
    """The control plane says which trust record is in force. One that this service saw replaced is refused, although its signature is right."""
    assert outcomes(zone.items({**built.handed, "trust_record": resigned(built, version=2)}))["SUP-1"] == "PASS"
    with pytest.raises(PolicyDenied, match="version 2 was shown before; this one is version 1"):
        zone.items(built.handed)
    with pytest.raises(PolicyDenied, match="does not replace it"):             # the same number, other words
        zone.items({**built.handed, "trust_record": resigned(built, version=2, release_branch="other")})
    assert outcomes(zone.items({**built.handed, "trust_record": resigned(built, version=2)}))["SUP-1"] == "PASS"


@W.needs_build
def test_the_age_of_a_report_is_measured_by_the_services_own_clock(built, zone):
    zone.controller.clock = lambda: time.time() + 30 * 86400
    assert outcomes(zone.items(built.handed))["SUP-2"] == "UNVERIFIABLE"


@W.needs_build
def test_a_row_is_asked_with_what_it_names_and_nothing_else(built, zone):
    """Every argument of the two rows with a false value, a result that the caller sends along, and a build task where there is none."""
    h = built.handed
    m = h["manifest"]
    good = {"manifest": m, "file": h["file"], "trust": h["trust_record"], "envelopes": h["envelopes"], "reports": h["reports"], "admitted": [list(x) for x in h["admitted"]],
            "copied": h["copied"], "profile": "COMMERCIAL_SAAS"}
    look = {"manifest": m, "file": h["file"], "risky": [], "threat": NO_MODEL, "review": {}, "asked": record_digest([])}
    assert (set(good), set(look)) == (set(GATES["RELEASE_SUPPLY"].about), set(GATES["RELEASE_SECURITY"].about))

    def ask(gate="RELEASE_SUPPLY", about=good, **over):
        return zone.publish(**{"gate": gate, "commit": m["source_commit"], "other": m["source_commit"], "tree": m["source_tree"], "task": "", "about": about, **over})
    for name in good:
        with pytest.raises(ValidationError, match="asked about with exactly"):
            ask(about={**good, name: 7})
    for about in ({**good, "outcome": "PASS"}, {}, None):
        with pytest.raises(ValidationError, match="asked about with exactly"):
            ask(about=about)
    with pytest.raises(ValidationError, match="named by its name"):
        ask(about={**good, "admitted": [7]})
    for name in look:
        with pytest.raises(ValidationError, match="asked about with exactly"):
            ask("RELEASE_SECURITY", {**look, name: 7})
    for asked in ("", "PASS", "sha256:1"):
        with pytest.raises(ValidationError, match="by the digest of what the control plane found"):
            ask("RELEASE_SECURITY", {**look, "asked": asked})
    for gate, about in (("RELEASE_SUPPLY", good), ("RELEASE_SECURITY", look)):
        with pytest.raises(ValidationError, match="about no build task"):
            ask(gate, about, task="tsk_1")
    assert ask(about={**good, "profile": "NOBODY"})["outcomes"]["SUP-2"] != "PASS"
    kept = zone.kept.all_evidence()
    assert zone.judge.staging(manifest=m, envelopes=[], inputs="") == [] and zone.kept.all_evidence() == kept      # signed with the checks they rest on
