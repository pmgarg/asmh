"""S4.1.2, S4.2.2, S4.5.4: the signed evidence of the gate items that a release itself decides (SUP-1, SUP-2, DAT-1, OPS-1, OPS-2), on one real
build. AT-FR-RL-03, AT-FR-RL-04, AT-FR-AD-05, AT-FR-RL-07. Whole release runs on this evidence are in test_release_pipeline.py."""
from __future__ import annotations

import base64
import copy
import json
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest

from asmh.core.api import AsmhError, ReadView, Unavailable, new_id
from asmh.evals.reviewers import ssh_sign
from asmh.release import gate_evidence as G
from asmh.release.code_scan import Scan
from asmh.release.deploy_verifier import DATA_CHECKS, LEVEL5_CHECKS, LEVEL5_SUITE
from asmh.release.trust import signed_body
from tests.dev import release_world as W
from tests.dev.later_phase_data import use_phase1_data_profile_for_later_phases
from tests.dev.release_run import BUNDLE, DEPENDENCIES, Run, stamp

OTHER = "prj_01J00000000000000000000099"


@pytest.fixture(scope="module")
def built(tmp_path_factory):
    """A release behind its build and its scan, and what the judge was handed for it."""
    at = tmp_path_factory.mktemp("gates")
    patch = pytest.MonkeyPatch()
    use_phase1_data_profile_for_later_phases(patch)
    zones = W.Zones(at, W.Product(at))
    run = Run(at / "run", zones) if (at / "run").mkdir() is None else None
    judge = run.pipeline.gate_evidence.judge
    seen = {}
    real = judge.supply_chain
    patch.setattr(judge, "supply_chain", lambda **handed: seen.setdefault("handed", handed) and real(**handed))
    rid = run.merged("1")
    while "handed" not in seen:
        run.pipeline.step(rid)
    patch.undo()
    use_phase1_data_profile_for_later_phases(patch)
    yield SimpleNamespace(run=run, rid=rid, judge=judge, handed=seen["handed"], service=run.pipeline.gate_evidence)
    patch.undo()
    run.target.remove()
    zones.close()


def results(envelopes):
    out = {}
    for e in envelopes:
        r = json.loads(base64.b64decode(e["payload"]))
        r = r.get("predicate", r)
        out[r["subject"]["gate_item"]["item"]] = (r["result"]["outcome"], r["result"]["details"])
    return out


def judged(built, change=lambda h: None, judge=None):
    handed = copy.deepcopy({k: v for k, v in built.handed.items()})
    change(handed)
    return results((judge or built.judge).supply_chain(**handed))


def another_judge(built, **how):
    j = built.judge
    return G.ReleaseJudge(**{"producer": j.producer, "owner": j.owner, "records": j.records, "policy": j.policy, "dependency_policy": DEPENDENCIES,
                             "profile": j.profile, "environment": j.environment, "policy_bundle": BUNDLE, "clock": j.clock, **how})


@W.needs_build
def test_the_honest_release_passes_both_supply_chain_items(built):
    """AT-FR-RL-03, AT-FR-RL-04, AT-FR-AD-05. The items are signed for this commit, its tree and the file."""
    got = judged(built)
    assert {i: o for i, (o, _) in got.items()} == {"SUP-1": "PASS", "SUP-2": "PASS"}
    assert set(G.gate_suites()) == {G.SUITE + i for i in G.GATE}


def tampered(h):
    ref = h["manifest"]["artifacts"][0]["provenance_ref"]
    payload = bytearray(base64.b64decode(h["envelopes"][ref]["payload"]))
    payload[-3] ^= 1
    h["envelopes"][ref] = {**h["envelopes"][ref], "payload": base64.b64encode(bytes(payload)).decode()}


def swap(a, b):
    def change(h):
        x = h["manifest"]["artifacts"][0]
        h["envelopes"][x[a]] = h["envelopes"][x[b]]
    return change


def of_other_project(h):
    h["trust_record"]["record"]["project_id"] = OTHER


@W.needs_build
@pytest.mark.parametrize("change, first, second", [
    (tampered, "UNVERIFIABLE", "UNVERIFIABLE"), (swap("provenance_ref", "sbom_ref"), "FAIL", "UNVERIFIABLE"),
    (lambda h: h.update(trust_record={}), "FAIL", "UNVERIFIABLE"), (of_other_project, "FAIL", "UNVERIFIABLE"),
    (lambda h: h["trust_record"]["record"].update(release_branch="other"), "FAIL", "UNVERIFIABLE"),
    (lambda h: h["envelopes"].clear(), "FAIL", "UNVERIFIABLE"),
    (lambda h: h["manifest"].update(source_commit="9" * 40), "FAIL", "UNVERIFIABLE"),
    (swap("sbom_ref", "provenance_ref"), "PASS", "FAIL"), (lambda h: h["reports"].clear(), "PASS", "FAIL"),
    (lambda h: h.update(file=h["file"] + b"x"), "PASS", "FAIL"), (lambda h: h.update(file=b""), "PASS", "FAIL"),
    (lambda h: h.update(admitted=[]), "PASS", "UNVERIFIABLE"), (lambda h: h.update(admitted=[["greeting", "1.0.0", "sha256:" + "0" * 64]]), "PASS", "UNVERIFIABLE"),
    (lambda h: h.update(copied={"open": "the content of a page is gone"}), "PASS", "UNVERIFIABLE"), (lambda h: h["copied"].update(compared=0), "PASS", "UNVERIFIABLE"),
    (lambda h: h.update(copied={}), "PASS", "FAIL"), (lambda h: h["copied"].update(found=[{"work": "x", "licence": "MIT", "texts": [], "files": []}]), "PASS", "FAIL")],
    ids=["altered provenance", "another statement", "no trust record", "trust record of another project", "altered trust record", "no statements",
         "another commit", "SBOM replaced", "no report", "another file", "empty file", "nothing admitted", "another build admitted", "the comparison cannot be made", "compared with nothing", "no comparison", "a copy in no file"])
def test_what_does_not_hold_passes_no_item(built, change, first, second):
    """AT-FR-RL-03, AT-FR-RL-04: a statement absent, altered, of another project or about something else. AT-FR-AD-05: a source that was compared with nothing."""
    got = judged(built, change)
    assert (got["SUP-1"][0], got["SUP-2"][0]) == (first, second), got


@W.needs_build
def test_an_old_report_an_older_trust_record_and_a_refused_licence_pass_no_item(built):
    """AT-FR-AD-05, AT-FR-RL-04: an old report is open until there is a new one; an older trust record with its own valid signature is refused."""
    later = another_judge(built, clock=lambda: built.judge.clock() + timedelta(days=30))
    assert judged(built, judge=later)["SUP-2"][0] == "UNVERIFIABLE"
    strict = copy.deepcopy(DEPENDENCIES)
    strict["licences"]["profiles"]["COMMERCIAL_SAAS"]["prohibited"].append("MIT")
    assert judged(built, judge=another_judge(built, dependency_policy=strict))["SUP-2"][0] == "FAIL"
    assert judged(built, lambda h: h.update(trust_version=2))["SUP-1"][0] == "FAIL"

    def resigned(h):
        r = {**h["trust_record"]["record"], "project_id": OTHER}
        h["trust_record"] = {**h["trust_record"], "record": r, "signature": ssh_sign(built.run.owner_key, signed_body(r))}
    assert judged(built, resigned)["SUP-1"][0] == "FAIL"


@W.needs_build
def test_the_plane_asks_once_for_one_state_and_again_when_something_changed(built):
    """AT-FR-RL-04: what was judged stands; a package whose admission ended is judged again, and the open answer gives way to the next one."""
    s, run = built.service, built.run
    mine = lambda: [r for r in run.evidence.all_evidence() if r["test_suite"]["suite_id"].startswith(G.SUITE + "SUP")]  # noqa: E731
    s.supply_chain(built.rid)
    n = len(mine())
    s.supply_chain(built.rid)
    assert len(mine()) == n and run.gates.evaluate(built.rid, "SUPPLY_CHAIN").state == "PASS"
    real, s.admitted = s.admitted, lambda m: []
    try:
        s.supply_chain(built.rid)
        assert run.gates.evaluate(built.rid, "SUPPLY_CHAIN").state != "PASS"
    finally:
        s.admitted = real
    s.supply_chain(built.rid)
    assert run.gates.evaluate(built.rid, "SUPPLY_CHAIN").state == "PASS"

    def gone(_tree):
        raise Unavailable("a page that research read is gone")
    real, s.copied = s.copied, gone
    try:
        s.supply_chain(built.rid)
        assert run.gates.evaluate(built.rid, "SUPPLY_CHAIN").state != "PASS"
    finally:
        s.copied = real
    s.supply_chain(built.rid)
    assert run.gates.evaluate(built.rid, "SUPPLY_CHAIN").state == "PASS"


@W.needs_build
def test_another_licence_profile_or_an_approved_policy_is_another_question(built, monkeypatch, tmp_path):
    """AT-FR-RL-04: what was judged by the rules of before does not stand for the rules of now."""
    asked, s = [], built.service
    monkeypatch.setattr(s, "judge", SimpleNamespace(profile=built.judge.profile, supply_chain=lambda **handed: asked.append(handed["inputs"]) or []))
    s.supply_chain(built.rid)
    assert asked == []                                                                             # judged already
    s.judge.profile = "INTERNAL_USE"
    s.supply_chain(built.rid)
    assert len(asked) == 1 and asked[0] != built.handed["inputs"]
    before = G.gate_suites()
    (tmp_path / "contracts").mkdir()
    (tmp_path / "contracts/approved-policies.json").write_text("{}")
    monkeypatch.setattr(G.resources, "files", lambda _package: tmp_path)
    assert all(before[i] != d for i, d in G.gate_suites().items())


def looked(built, *, file=None, adversarial={"outcome": "PASS", "said": "mutation score 0.9 reaches the threshold 0.7"}, attack=lambda *a, **k: Scan(tools={"zap": "none"}), **manifest):
    judge = another_judge(built, attack=attack)
    return results(judge.security(manifest={**built.handed["manifest"], **manifest}, file=built.handed["file"] if file is None else file, adversarial={"signed_in": [], **adversarial}, inputs="x"))


@W.needs_build
def test_the_security_and_quality_items_say_what_the_scans_found(built):
    """AT-FR-RL-03: the honest release with the real attack; a finding, no answer, a scanner that is away, another file or commit."""
    got = looked(built, attack=G.attack.attack)
    assert {i: o for i, (o, _) in got.items()} == {"SEC-1": "PASS", "QLT-2": "PASS"} and "zap" in got["SEC-1"][1] and "ruff" in got["QLT-2"][1]
    assert "mutation threshold: SEC-2 is PASS: mutation score 0.9 reaches the threshold 0.7; static analysis: PASS" in got["QLT-2"][1]
    for outcome, qlt in (("FAIL", "FAIL"), ("UNVERIFIABLE", "UNVERIFIABLE"), (None, "UNVERIFIABLE")):          # CR-0132 point 4: QLT-2 refers to SEC-2 and never improves it
        got = looked(built, adversarial={"outcome": outcome, "said": "why"})
        assert (got["SEC-1"][0], got["QLT-2"][0]) == ("PASS", qlt) and f"SEC-2 is {outcome or qlt}: why" in got["QLT-2"][1]
    assert looked(built, attack=lambda *a, **k: Scan(findings=["attack: XSS at /"], open=["x"]))["SEC-1"][0] == "FAIL"
    got = looked(built, attack=lambda *a, **k: Scan(open=["nobody answered GET /"]))
    assert (got["SEC-1"][0], got["QLT-2"][0]) == ("UNVERIFIABLE", "PASS") and "nobody answered" in got["SEC-1"][1]

    got = looked(built, adversarial={"outcome": "PASS", "said": "", "signed_in": ["interface IF-LOGIN of the design (\"login\")"]})             # CR-0132 point 3
    assert (got["SEC-1"][0], got["QLT-2"][0]) == ("UNVERIFIABLE", "PASS") and "NOT attacked, for it needs a sign-in" in got["SEC-1"][1] and "IF-LOGIN" in got["SEC-1"][1]

    def away(*a, **k):
        raise Unavailable("the container engine is away")
    assert looked(built, attack=away)["SEC-1"][0] == "UNVERIFIABLE" and G.LATER in looked(built, attack=away)["SEC-1"][1]
    for wrong in ({"file": built.handed["file"] + b"x"}, {"source_commit": "9" * 40}, {"project_id": W.PROJECT, "source_commit": "8" * 40}):
        assert {o for o, _ in looked(built, **wrong).values()} == {"FAIL"}


@W.needs_build
def test_an_open_scan_stands_and_one_that_did_not_run_is_asked_for_again(built, monkeypatch):
    """The scans take minutes: the same look at the same file is not taken twice, unless a tool was away."""
    asked = []

    def judge(says):
        def security(**handed):
            asked.append(1)
            return [built.judge._signed(handed["manifest"], i, "UNVERIFIABLE", says, handed["inputs"]) for i in ("SEC-1", "QLT-2")]
        return SimpleNamespace(security=security)
    had = [r["id"] for r in built.run.evidence.all_evidence() if r["test_suite"]["suite_id"] in (G.SUITE + "SEC-1", G.SUITE + "QLT-2")]
    monkeypatch.setattr(built.run.evidence, "revoked_ids", lambda real=built.run.evidence.revoked_ids: {*real(), *had})
    monkeypatch.setattr(built.service, "judge", judge(G.LATER + "away"))
    for after, times in ((0, 1), (30, 1), (65, 2), (100, 2), (200, 3), (-600, 4)):       # a pause that doubles; a clock set back is none
        monkeypatch.setattr(built.service, "clock", lambda after=after: datetime.now(timezone.utc) + timedelta(seconds=after))
        built.service.security(built.rid)
        assert len(asked) == times, after
    assert [G.pause_s(n) for n in (1, 2, 6, 7, 1000)] == [60, 120, 1920, 3600, 3600]
    monkeypatch.setattr(built.service, "clock", lambda: datetime.now(timezone.utc) + timedelta(hours=2))
    monkeypatch.setattr(built.service, "judge", judge("no answer for: x.go"))
    built.service.security(built.rid)
    built.service.security(built.rid)
    assert len(asked) == 5
    with monkeypatch.context() as anew:
        anew.setattr(built.service, "_held", lambda *_a, **_k: False)
        anew.setattr(built.service, "adversarial", lambda m: None)                                 # nobody verified the whole product yet: QLT-2 has nothing to refer to
        built.service.security(built.rid)
    assert len(asked) == 5
    for n, found in enumerate(({"outcome": "FAIL"}, {"risky": ["tsk_1"]}, {"of": {"record": "another run"}}), 6):          # another answer of SEC-2 is another question
        monkeypatch.setattr(built.service, "adversarial", lambda m, found=found: {"outcome": "PASS", "said": "", "risky": [], "of": {}, **found})
        built.service.security(built.rid)
        assert len(asked) == n, found


def level5(built, check, outcome="PASS", *, at=0, project=W.PROJECT, scope="STAGING_LEVEL5", **subject):
    m = built.handed["manifest"]
    record = {
        "id": new_id("evd"), "version": 1, "project_id": project, "data_class": "EVIDENCE_AUDIT",
        "created_at": stamp(built.judge.clock() + timedelta(seconds=at)), "created_by": {"id": G.VERIFIER, "kind": "service"}, "scope": scope,
        "subject": {"source_commit": m["source_commit"], "artifact_digests": [m["artifacts"][0]["digest"]], **subject},
        "test_suite": {"tier": 2, "suite_id": LEVEL5_SUITE + check, "digest": "sha256:" + "1" * 64}, "environment_digest": "sha256:" + "2" * 64,
        "policy_bundle": BUNDLE, "verifier": {"kind": "service", "identity": G.VERIFIER, "version": "1"}, "execution_profile": "staging", "level": 5,
        "result": {"outcome": outcome, "details": "{}", "logs_digest": "sha256:" + "3" * 64, "gaps": []},
        "observation": {"channel": "CONTROLLER_OBSERVED", "integrity": "NONE"}}
    return built.run.producer.produce(record)


def staging(built, *envelopes, changes_data=True):
    got = results(built.judge.staging(manifest={**built.handed["manifest"], "changes_data": changes_data}, envelopes=envelopes, inputs="x"))
    return {i: o for i, (o, _) in got.items()}


@W.needs_build
def test_the_operations_and_data_items_rest_on_the_latest_level_5_record_of_every_check(built):
    """AT-FR-RL-07: the honest case, then each check absent, failed, failed later, of another file or commit."""
    every = {c: level5(built, c) for c in (*LEVEL5_CHECKS, *DATA_CHECKS)}
    assert staging(built, *every.values()) == {"OPS-1": "PASS", "OPS-2": "PASS", "DAT-1": "PASS"}
    assert staging(built, *every.values(), changes_data=False) == {"OPS-1": "PASS", "OPS-2": "PASS"}
    assert staging(built) == {"OPS-1": "UNVERIFIABLE", "OPS-2": "UNVERIFIABLE", "DAT-1": "UNVERIFIABLE"}
    for c in every:
        item = next(i for i, checks in G.RESTS_ON.items() if c in checks)
        others = [e for k, e in every.items() if k != c]
        assert staging(built, *others)[item] == "UNVERIFIABLE"
        assert staging(built, *others, level5(built, c, "FAIL"))[item] == "FAIL"
    assert staging(built, *every.values(), level5(built, "smoke", "FAIL", at=5))["OPS-1"] == "FAIL"
    rest = [e for k, e in every.items() if k != "smoke"]
    for wrong in ({"artifact_digests": ["sha256:" + "4" * 64]}, {"source_commit": "9" * 40}):
        assert staging(built, *rest, level5(built, "smoke", **wrong))["OPS-1"] == "UNVERIFIABLE"
    forged = {**every["smoke"], "payload": base64.b64encode(base64.b64decode(every["smoke"]["payload"]).replace(b'"PASS"', b'"FAIL"')).decode()}
    with pytest.raises(AsmhError):
        staging(built, *rest, forged)


@W.needs_build
def test_a_release_record_is_read_by_the_plane_and_not_taken_from_the_caller(built):
    """Avoid-list 57: the caller names a release and nothing else."""
    with built.run.store.read() as u:
        assert ReadView(u).projection("release", built.rid) is not None
    with pytest.raises((AsmhError, AttributeError, KeyError)):
        built.service.supply_chain("rel_01J00000000000000000000009")
