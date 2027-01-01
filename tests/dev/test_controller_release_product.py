"""AT-FR-VR-07, AT-FR-VR-37, AT-FR-RL-01 in the verification controller's service (asmh/verify/controller_release_gates.py `product`): the items of a release
about its requirements, tests, review and product validation are read from the service's own ledger and signed there.

Real: the zones' code, the sandbox, the runs, the gate evaluations and their signatures, the owner's signed review. STAND-IN, named because it counts for no
acceptance: the line that a session of the release file leaves in the ledger (`session`); how it gets there is test_controller_release.py.
Trusts: this service's ledger and sealed log, the approved requirements and design it was shown, the reviewers of the deployment.
Probed: each fact absent, not passed, of another commit, replaced or revoked since; a result, a review or a defect list of the caller's; every argument false."""
from __future__ import annotations

from types import SimpleNamespace

import pytest

from asmh.core.api import PolicyDenied, ValidationError, record_digest
from asmh.sched.release_gates import SERVICE_ITEMS
from asmh.verify.controller_gates import GATES
from asmh.verify.controller_orders import REVOCATION
from asmh.verify.controller_release_gates import ITEMS
from asmh.verify.judged_review import checklist_digest
from asmh.verify.service import freeze, release_check
from tests.dev import signed_approvals as SA
from tests.dev import test_verify_service as TVS
from tests.dev.owner_signing import signed_source_review
from tests.dev.test_controller_constraints import lines
from tests.dev.test_controller_gates import N1, SIZE, WANT, WEB, compilation, decision, gate, small  # noqa: F401 (fixture)
from tests.dev.test_controller_service import PRJ, zone  # noqa: F401 (fixture)

FILE = "sha256:" + "a" * 64
ASKED = {i: record_digest({"item": i}) for i in ITEMS}
BEFORE_STAGING = {i: d for i, d in ASKED.items() if i not in ("APV-3", "OPS-3")}
CRITERIA = sorted((TVS.C1, TVS.C2, N1))


def whole_run(zone):
    """The newest run of the whole product; since phase 2's join the look at a candidate runs other trees too."""
    return next(e for e in reversed(list(zone.controller.details.read(PRJ))) if e.get("whole") is True)


def line_of(zone, run):
    return [e for e in lines(zone, "RUN") if e["run"] == run["run"]]


@pytest.fixture
def release(zone, gate, tmp_path):  # noqa: F811
    """The merged commit, verified as a whole, its gates evaluated, a session of its file, and the review a person signed."""
    web = WEB.replace("    def get(self, path):\n        return lambda handler: handler", "    get = staticmethod(lambda path: lambda handler: handler)")
    assert web != WEB                                          # no code that the sample's tests cannot reach, or its level 3 run stays under the threshold
    c = gate.candidate(**{"calc/web.py": web})
    of_task = gate.verify(c)
    gate.architecture(c, decision()), gate.quality(c), gate.trace(c, of_task)
    whole = SimpleNamespace(commit=c.integrated, tree=c.tree)
    r = SimpleNamespace(c=c, commit=c.integrated, tree=c.tree, gate=gate, evidence=gate.verify(whole, whole=True, task_kind="SYSTEM", security_relevant=False, security_reason="none"))

    def session(verdict="PASS", journeys=None, **over):
        zone.controller.ledger(PRJ, {"kind": "PRODUCT", "session": "s", "run": f"product-{len(lines(zone, 'PRODUCT'))}", "candidate": r.commit, "tree": r.tree, "manifest": "m",
                                     "qa": "QUALIFIED", "environment": "e", "verdict": verdict, "counts": False, "names": None, "journeys": journeys or {"J1": verdict},
                                     "result": "r", "release": FILE, **over})

    def review(items=None, commit=None):
        of = freeze(gate.repo, commit or r.commit, tmp_path / f"seen-{len(list(tmp_path.iterdir()))}")
        check = release_check(commit or r.commit, CRITERIA)
        said = {i["item"]: "PASS" for i in check["oracle"]["checklist"]} | (items or {})
        record = {"check": check["id"], "family": check["oracle"]["family"], "commit": of.commit, "tree": of.tree, "snapshot_digest": of.digest,
                  "checklist": check["oracle"]["checklist"], "checklist_digest": checklist_digest(check["oracle"]), "criteria": CRITERIA}
        return {"qualified": True, "items": said, "signed": signed_source_review(PRJ, "rec_1", record, "apr_1", said)}

    def ask(asked=BEFORE_STAGING, manifest=None, commit=None, **about):
        m = {"project_id": PRJ, "source_commit": r.commit, "source_tree": r.tree, "artifacts": [{"digest": FILE}],
             "requirement_versions": [{"id": TVS.REQ, "version": 1}, {"id": SIZE, "version": 1}], **(manifest or {})}
        got = gate.ask("RELEASE_PRODUCT", SimpleNamespace(commit=commit or r.commit, tree=r.tree), {
            "manifest": m, "asked": asked, "evidence": r.evidence, "review": r.review, "defects": [], "risky": [], "operations": {}, **about}, other=commit or r.commit, task="")
        r.records = {x["subject"]["gate_item"]["item"]: x for x in map(gate.kept.get, got["evidence"])}
        return got["outcomes"]
    r.session, r.ask, r.make_review, r.review = session, ask, review, review()
    session()
    return r


def said(release):
    return {i: r["result"]["details"] for i, r in release.records.items()}


def test_the_service_signs_the_items_of_an_honest_release(release):
    """Each record is about the commit, its tree and the file, and carries the digest by which the control plane finds its answer again."""
    assert SERVICE_ITEMS == set(ITEMS)
    got = release.ask({**BEFORE_STAGING, "APV-3": ASKED["APV-3"]})
    assert got == {**dict.fromkeys(BEFORE_STAGING, "PASS"), "APV-3": "UNVERIFIABLE"}, said(release)          # this service has no way to staging: test_controller_release_staging.py
    for item, r in release.records.items():
        assert r["subject"] == {"source_commit": release.commit, "artifact_digests": sorted([FILE, record_digest({"git_tree": release.tree})]),
                                "gate_item": {"gate": ITEMS[item], "item": item}}
        assert r["test_suite"] == {"tier": 2, "suite_id": "release-gate:" + item, "digest": ASKED[item]}
        assert "by the control plane: 0 open defects, 0 merged tasks of high risk" in r["result"]["details"]


WHOLE = {"FUN-1", "RGR-1", "SEC-2", "REQ-3", "FUN-3"}


def later_run(release, zone):
    zone.controller.ledger(PRJ, {**{k: v for k, v in line_of(zone, whole_run(zone))[0].items() if k not in ("seq", "at", "prev", "digest")}, "outcome": "FAIL"})


@pytest.mark.parametrize("change, about, items, outcome", [
    (lambda r, z: None, {"manifest": {"requirement_versions": [{"id": TVS.REQ, "version": 1}]}}, {"REQ-1"}, "FAIL"),
    (lambda r, z: None, {"manifest": {"requirement_versions": [{"id": TVS.REQ, "version": 2}, {"id": SIZE, "version": 1}]}}, {"REQ-1"}, "FAIL"),
    (lambda r, z: setattr(r, "evidence", r.evidence[1:]), {}, {"FUN-1"}, "UNVERIFIABLE"),
    (later_run, {}, WHOLE, "FAIL"),
    (lambda r, z: z.controller.ledger(PRJ, {"kind": "PROFILE", "session": "s", "candidate": r.commit, "outcomes": {"lint": "FAIL"}}), {}, WHOLE, "FAIL"),
    (lambda r, z: None, {"risky": ["tsk_1"]}, {"SEC-2"}, "UNVERIFIABLE"),
    (lambda r, z: None, {"defects": ["DEF-1"]}, {"APV-2"}, "FAIL"),
    (lambda r, z: r.session("FAIL"), {}, {"APV-1", "APV-2"}, "FAIL"),
    (lambda r, z: r.session(qa=None), {}, {"APV-1", "APV-2"}, "UNVERIFIABLE"),
    (lambda r, z: z.controller.ledger(PRJ, {"kind": "MANIFEST", "session": "s", "signed": "x", "attested_at": "2026-12-28T00:00:00Z"}), {}, {"APV-1", "APV-2"}, "UNVERIFIABLE"),
    (lambda r, z: None, {"review": {}}, {"FUN-2"}, "UNVERIFIABLE"),
    (lambda r, z: r.review.pop("signed"), {}, {"FUN-2"}, "UNVERIFIABLE"),
    (lambda r, z: r.review["items"].update({N1: "FAIL"}), {}, {"FUN-2"}, "FAIL"),
    (lambda r, z: setattr(r, "review", r.make_review(commit=r.c.commit)), {}, {"FUN-2"}, "UNVERIFIABLE"),
    (lambda r, z: r.gate.quality(r.gate.candidate(TVS.GOOD + "\n\nX = 1\n")), {}, set(), "PASS"),
], ids=["a requirement is not named", "another version", "a criterion without evidence", "a later run failed", "a check of the profile failed", "high risk without level 3",
        "a known defect", "a later session failed", "no QA signature", "QA signed another manifest since", "no review", "a review nobody signed", "the reviewer said no",
        "a review of another commit", "another tree was measured"])
def test_what_does_not_hold_takes_exactly_its_items_away(zone, release, change, about, items, outcome):  # noqa: F811
    change(release, zone)
    got = release.ask(**about)
    assert {i: o for i, o in got.items() if o != "PASS"} == dict.fromkeys(items, outcome), said(release)


def test_sec_2_is_the_mutation_threshold_computed_again_from_the_services_own_run(zone, release):  # noqa: F811
    """AT-FR-GT-01, CR-0132 point 4: a real run of the whole product with level 3; then the same run with other counts, or none, under the word PASS."""
    whole = SimpleNamespace(commit=release.commit, tree=release.tree)
    assert release.ask()["SEC-2"] == "PASS" and "level 3 mutation testing is NOT applicable" in said(release)["SEC-2"]
    release.evidence = release.gate.verify(whole, whole=True, task_kind="SYSTEM", security_relevant=True, security_reason="a password")
    assert release.ask(risky=["tsk_1"])["SEC-2"] == "PASS" and "reaches the threshold 0.7" in said(release)["SEC-2"], said(release)
    kept = whole_run(zone)
    (counts,) = kept["levels"]["level3"]
    for n, (level3, outcome) in enumerate((([{**counts, "killed": 1, "survived": counts["mutants"] - 1}], "FAIL"), ([], "UNVERIFIABLE"), (None, "UNVERIFIABLE"))):
        zone.controller.details.append(PRJ, {**{k: v for k, v in kept.items() if k not in ("seq", "at", "prev", "digest")}, "run": f"vrun_{n}", "levels": {**kept["levels"], "level3": level3}})
        zone.controller.ledger(PRJ, {**{k: v for k, v in line_of(zone, kept)[0].items() if k not in ("seq", "at", "prev", "digest")}, "run": f"vrun_{n}"})
        assert release.ask()["SEC-2"] == outcome, said(release)["SEC-2"]


def test_a_changed_requirement_takes_what_was_found_before_away(zone, release):  # noqa: F811
    """The gates were evaluated under the older text: nothing carries over, and the older evidence is refused."""
    SA.show(zone.service, release.gate.requirements[0], small(19, version=2), day=1, obligations=WANT, interfaces=compilation()["interfaces"])
    with pytest.raises(PolicyDenied, match="not approved at that version"):
        release.ask()
    got = release.ask(evidence=[])
    assert {got[i] for i in ("REQ-2", "ARC-1", "ARC-2", "ARC-3", "QLT-1", "FUN-1")} == {"UNVERIFIABLE"} and got["REQ-1"] == "FAIL", said(release)


def test_revoked_evidence_carries_nothing(zone, release):  # noqa: F811
    (gone,) = [e for e in lines(zone, "EVIDENCE") if e["key"].startswith("QLT-1")]
    zone.controller.ledger(PRJ, {"kind": REVOCATION, "evidence": gone["evidence"], "authorization": "a", "nonce": "n"})
    got = release.ask()
    assert {i for i, o in got.items() if o != "PASS"} == {"QLT-1"}, said(release)


def test_a_release_that_was_never_run_here_gets_no_answer(release):
    with pytest.raises(PolicyDenied, match="has not run the release file"):
        release.ask(manifest={"artifacts": [{"digest": "sha256:" + "b" * 64}]})
    with pytest.raises(PolicyDenied, match="another project, commit, tree or file"):
        release.ask(manifest={"source_commit": release.c.commit})
    assert not hasattr(release, "records")


def test_evidence_of_a_commit_before_the_release_is_refused(release):
    release.evidence = release.gate.verify(release.c)
    with pytest.raises(PolicyDenied, match="exactly its own commit"):
        release.ask()


def test_every_argument_with_a_false_value(release):
    good = dict.fromkeys(GATES["RELEASE_PRODUCT"].about)
    for name in good:
        with pytest.raises(ValidationError, match="asked about with exactly"):
            release.ask(**{name: 7}) if name != "manifest" else release.gate.ask("RELEASE_PRODUCT", release, {**good, name: 7}, other=release.commit, task="")
    for asked in ({}, {"OPS-1": ASKED["REQ-1"]}, {"REQ-1": "PASS"}, {"REQ-1": 1}):
        with pytest.raises(ValidationError, match="asked about by items among"):
            release.ask(asked=asked)
    with pytest.raises(ValidationError, match="asked about with exactly"):
        release.ask(outcome="PASS")
    with pytest.raises(ValidationError, match="operations of a release are named"):
        release.ask(asked={"OPS-3": ASKED["OPS-3"]})
    with pytest.raises(ValidationError, match="with their versions"):
        release.ask(manifest={"requirement_versions": [7]})
