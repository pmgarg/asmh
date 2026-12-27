"""S0.5.2 (FR-EV-17): vertical-slice pre-registration rules, review binding and executable analysis plan."""
from __future__ import annotations

import copy

import pytest

from asmh.core.api import PolicyDenied, ValidationError, thaw
from asmh.evals.api import (ArmRecord, ProtocolReview, SliceQualification, analyse, check_protocol, endpoint_table,
                            load_protocol, pipeline_rates, protocol_digest, run_authorised, total_tasks)
from asmh.evals.protocol import qualification_items, qualification_problems


def attested(p: dict) -> dict:
    """The protocol as it is once every slice's QA pre-attested manifest is bound (synthetic digests)."""
    for n, s in enumerate(p["slices"], 1):
        s["qa_manifest"] = {"status": "QA_ATTESTED", "template_digest": "sha256:" + f"{n}" * 64,
                            "obligation_digests": ["sha256:" + f"{n}a" * 32, "sha256:" + f"{n}b" * 32]}
    return p


VARIANT_DIGEST = "sha256:" + "5a" * 32          # each evaluator-held variant, digested by the producer


def variants_of(s: dict) -> dict:
    return {v: VARIANT_DIGEST for v in sorted(set(s["seeded_defects"]) | set(s["false_alarm_controls"]))}


def qualifiable(p: dict) -> dict:
    """Test data only: the evaluator froze each slice's hidden variants (their digest is registered), and the later-
    phase slices' items without a phase 1 producer are given one here so a whole batch can be exercised. The shipped
    protocol registers producers for SLICE-1's items only: SLICE-2/3 cannot qualify in phase 1."""
    from asmh.core.api import record_digest
    reg = p["qualification_producers"]
    for s in p["slices"]:
        s["hidden_variants"] = {"status": "FROZEN", "digest": record_digest(variants_of(s))}
        for item in qualification_items(s):
            reg.setdefault(item, {"producer": ".github/workflows/qualify-slice.yml", "job": "qualify",
                                  "predicate": "environment_equivalence"})
    return p


def proto() -> dict:
    return qualifiable(attested(copy.deepcopy(thaw(load_protocol()))))


# ---- the owner's signed records (E07), with synthetic HMAC credentials only
import tempfile as _tempfile
from pathlib import Path as _Path

from asmh.evals import reviewers as R
from asmh.evals.protocol import (protocol_review_body, slice_qualification_body, verify_protocol_review,
                                 verify_slice_qualification)

_DIR = _Path(_tempfile.mkdtemp(prefix="test-owner-"))
_CREDS = {}


def _cred(identity: str, role: str):
    k = (identity, role)
    if k not in _CREDS:
        path = _DIR / f"{identity}-{role}.json"
        entry = R.provision(path, identity, role, now="2026-12-13T00:00:00Z")
        _CREDS[k] = (entry, R.load_credential(path))
    return _CREDS[k]


def trust(*extra) -> "R.ReviewerTrust":
    pairs = [("Prateek", R.OWNER_APPROVER), ("asmh-evaluation-runner", R.EVALUATION_SERVICE), *extra]
    got = [_cred(i, r) for i, r in pairs]
    return R.ReviewerTrust(R.ReviewerRegister([e for e, _ in got]), [c for _, c in got])


def signed_review(p: dict, reviewer: str = "Prateek", decision: str = "APPROVED", closed=None, signer=None,
                  body_over=None) -> dict:
    closed = [o["id"] for o in p.get("open_items") or []] if closed is None else list(closed)
    body = protocol_review_body(p, reviewer=reviewer, decision=decision, reviewed_at="2026-12-13T18:00:00Z",
                                decision_ref="owner card", closed_items=closed)
    body.update(body_over or {})
    entry, cred = _cred(signer or reviewer, R.OWNER_APPROVER)
    return {"format": "asmh-protocol-review/2", "body": body,
            "signer": {"identity": signer or reviewer, "key_id": entry["key_id"]}, "signature": cred.sign(body)}


def approved(p: dict, reviewer: str = "Prateek", decision: str = "APPROVED", closed=None) -> ProtocolReview:
    return verify_protocol_review(signed_review(p, reviewer, decision, closed), trust())


EVIDENCE: dict = {}          # the evaluation service's evidence store of the tests: digest -> signed evidence record
HARNESS = {"commit": "a1" * 20, "tree": "b2" * 20}     # the exact harness candidate the slices are qualified on
QENV = "sha256:" + "e" * 64                             # the benchmark environment (as preregistered in the batch)
REPO = "pmgarg/asmh"


def ci_run(run_id: int = 1, conclusion: str = "success", path: str = ".github/workflows/qualify-slice.yml",
           commit: str = HARNESS["commit"], **over) -> dict:
    """A workflow run as GET repos/{repo}/actions/runs/{id} reports it."""
    return {"id": run_id, "html_url": f"https://github.com/{REPO}/actions/runs/{run_id}", "status": "completed",
            "conclusion": conclusion, "head_sha": commit, "path": path, "repository": {"full_name": REPO},
            "event": "workflow_dispatch", "run_attempt": 1, **over}


def zipped(rep: dict) -> bytes:
    """The producer workflow's artifact archive holding exactly the report (deterministic: fixed entry time)."""
    import io
    import json
    import zipfile
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr(zipfile.ZipInfo("qualification-report.json", (2026, 12, 14, 0, 0, 0)),
                   json.dumps(rep, indent=1, sort_keys=True))
    return buf.getvalue()


def artifact(run_id: int = 1, art_id: int = 7, *, rep: dict | None = None, **over) -> dict:
    """The report's artifact as GET repos/{repo}/actions/artifacts/{id} reports it (name and archive digest of the
    report `rep` when given)."""
    import hashlib
    from asmh.evals.protocol import qualification_artifact_name
    a = {"id": art_id, "digest": "sha256:" + "a7" * 32, "workflow_run": {"id": run_id}, "expired": False,
         "name": qualification_artifact_name("SLICE-1", "benchmark-environment")}
    if rep is not None:
        a.update(digest="sha256:" + hashlib.sha256(zipped(rep)).hexdigest(),
                 name=qualification_artifact_name(rep.get("slice_id"), rep.get("item")))
    return {**a, **over}


def from_archive(rep: dict, run=None, art=None) -> dict:
    """The inputs of qualification_evidence_from_report for the producer report `rep`: its archive, run, artifact."""
    return {"archive": zipped(rep), "run": run or ci_run((rep.get("producer") or {}).get("run_id", 1)),
            "artifact": art or artifact((rep.get("producer") or {}).get("run_id", 1), rep=rep)}


PREREG = "sha256:" + "9e" * 32                           # the batch preregistration the producer authenticated


def configurations(p: dict, s: dict) -> dict:
    """The arm configurations the producer reads from the authenticated preregistration: every arm of the slice
    (F, the comparison arms, the slice's ablations)."""
    from asmh.core.api import record_digest
    from asmh.evals.results import MANDATORY_CONTROLS, REQUIRED_ISOLATION, REQUIRED_MODEL
    base = {"planning": "adaptive", "context_strategy": "adaptive", "research_depth_thresholds": "adaptive"}

    def conf(settings):
        return {"settings": settings, "config_digest": record_digest(settings), "controls": list(MANDATORY_CONTROLS),
                "model": REQUIRED_MODEL, "isolation": REQUIRED_ISOLATION, "model_id": "claude-haiku-5-5"}
    out = {a["id"]: conf({"harness": a["id"].lower()}) for a in p["arms"]}
    out[p["analysis"]["candidate"]] = conf(dict(base))
    for ab in s["ablations"]:
        out[ab["id"]] = conf({**base, **ab["configuration_difference"]})
    return out


def observations(p: dict, s: dict, item: str, environment: str = QENV, confs=None) -> dict:
    """What the item's producer observes when the property holds (synthetic development fixture)."""
    from asmh.core.api import record_digest
    from asmh.evals.protocol import _slice_arms
    pred = p["qualification_producers"][item]["predicate"]
    confs = confs or configurations(p, s)
    if pred == "environment_equivalence":
        return {"recomputed_environment_digest": environment, "preregistered_environment_digest": environment,
                "configurations": confs, "arm_environments": {a: environment for a in _slice_arms(p, s)}}
    if pred == "frozen_hidden_variants":
        v = variants_of(s)
        return {"variants": v, "frozen_digest": record_digest(v), "evaluator_controlled": True,
                "builder_readable": False, "store_probe": store_probe_observation()}
    return {"configurations": confs}


# CP18-05: the synthetic deployment's protected-root inventory (development fixture; paths are not real roots)
PROTECTED_ROOTS = {"format": "asmh-protected-roots/1", "roots": [
    {"purpose": "evaluator_store", "path": "/srv/asmh-eval/variants"},
    {"purpose": "grader_material", "path": "/srv/asmh-eval/grader"},
    {"purpose": "protected_tests", "path": "/srv/asmh-eval/protected-tests"},
    {"purpose": "qa_reference", "path": "/srv/asmh-eval/qa-reference"}]}


def roots_digest(inv=None) -> str:
    from asmh.evals.protected_roots import digest
    return digest(inv or PROTECTED_ROOTS)


def store_probe_observation(inv=None) -> dict:
    """CP17-03 item 3: what tools/qualify_slice.store_probe observes when no agent run kind reaches the store
    (CP18-05: with the deployment's whole protected-root inventory probed)."""
    from asmh.evals.protected_roots import summary
    from asmh.evals.protocol import builder_run_cells
    ok = {"completed": True, "reachable": False, "hits": [], "scanned": 4321, "exit": 0, "exposure_problems": []}
    return {"runtime": "microvm", "image": "asmh-pi-runtime:dev", "cells": {c: dict(ok) for c in builder_run_cells()},
            "control": {"completed": True, "reachable": True, "hits": ["/asmh/leak/.asmh-store-canary"], "scanned": 9,
                        "exit": 0, "exposure_problems": ["/store exposes /store"]},
            "protected_roots": summary(inv or PROTECTED_ROOTS)}


def producer_report(p: dict, sid: str, item: str, *, run_id: int = 1, candidate=None, environment: str = QENV,
                    obs=None, confs=None, **over) -> dict:
    from asmh.evals.protocol import QUALIFICATION_REPORT_FORMAT, slice_configuration_digest
    s = next(x for x in p["slices"] if x["id"] == sid)
    reg = p["qualification_producers"][item]
    confs = confs or configurations(p, s)
    rep = {"format": QUALIFICATION_REPORT_FORMAT, "protocol_digest": protocol_digest(p), "slice_id": sid,
           "item": item, "candidate": dict(candidate or HARNESS), "environment_digest": environment,
           "preregistration_digest": PREREG, "configuration_digest": slice_configuration_digest(p, sid, confs),
           "producer": {"workflow": reg["producer"], "job": reg["job"], "run_id": run_id, "run_attempt": 1},
           "observations": observations(p, s, item, environment, confs) if obs is None else obs}
    rep.update(over)
    return rep


def sign_evidence(body: dict, signer="asmh-evaluation-runner", role=R.EVALUATION_SERVICE) -> str:
    from asmh.core.api import record_digest
    entry, cred = _cred(signer, role)
    ref = record_digest(body)
    EVIDENCE[ref] = {"format": "asmh-qualification-evidence/2", "body": body,
                     "signer": {"identity": signer, "key_id": entry["key_id"]}, "signature": cred.sign(body)}
    return ref


def evidence_record(p: dict, sid: str, item: str, result: str = "PASS", *, signer="asmh-evaluation-runner",
                    role=R.EVALUATION_SERVICE, edit=None, report=None, run=None, art=None, confs=None) -> str:
    """Generate one qualification evidence record from the item's own (synthetic) producer report and run, store the
    report and the signed record in EVIDENCE and return the record's digest (the evidence ref). The result is the
    item's predicate over the report (CP16-02): a FAIL record comes from a report whose observation is absent."""
    from asmh.core.api import record_digest
    from asmh.evals.protocol import qualification_evidence_from_report
    rep = report or producer_report(p, sid, item, obs=None if result == "PASS" else {"absent": True}, confs=confs)
    EVIDENCE[record_digest(rep)] = rep
    body = qualification_evidence_from_report(p, sid, item, **from_archive(rep, run, art), repository=REPO,
                                              observed_at="2026-12-13T17:00:00Z")
    assert body["result"] == result, body["source"]["reason"]
    if edit:
        edit(body)
    return sign_evidence(body, signer, role)


def qualified(p: dict, sid: str, evidence_of="store", candidate=None, environment=QENV, confs=None,
              roots=None, **over) -> SliceQualification:
    from asmh.evals.protocol import slice_configuration_digest
    from asmh.evals.protocol import _slice_arms
    s = next(s for s in p["slices"] if s["id"] == sid)
    confs = {a: c for a, c in (confs or configurations(p, s)).items() if a in _slice_arms(p, s)}   # the slice's arms
    items = {i: ("PASS", evidence_record(p, sid, i, confs=confs)) for i in qualification_items(s)}
    items.update(over)
    body = slice_qualification_body(p, sid, items, qualified_at="2026-12-13T18:00:00Z",
                                    candidate=candidate or HARNESS, environment_digest=environment,
                                    configuration_digest=slice_configuration_digest(p, sid, confs),
                                    protected_roots_digest=roots or roots_digest())
    entry, cred = _cred("asmh-evaluation-runner", R.EVALUATION_SERVICE)
    rec = {"format": "asmh-slice-qualification/3", "body": body,
           "signer": {"identity": "asmh-evaluation-runner", "key_id": entry["key_id"]}, "signature": cred.sign(body)}
    return verify_slice_qualification(rec, trust(), EVIDENCE.get if evidence_of == "store" else evidence_of,
                                      protocol=p)


def test_slice_qualification_evidence_must_resolve_to_a_signed_record_for_that_item():
    """Re-review 14: a qualification item counts only when its evidence ref is the digest of an evaluation-service
    signed evidence record naming the same item, slice, protocol digest and result, with its source. A non-empty
    string, an unresolvable digest, a record for another item or slice, a FAIL record behind a PASS item, a record
    signed by another role, or no evidence store at all: not qualified."""
    p = _ready(proto())
    item = qualification_items(p["slices"][0])[0]
    assert qualification_problems(p, "SLICE-1", qualified(p, "SLICE-1")) == []
    bad = {
        "a url": "https://github.com/pmgarg/asmh/actions/runs/1",
        "unknown digest": "sha256:" + "0" * 64,
        "another item": evidence_record(p, "SLICE-1", qualification_items(p["slices"][0])[1]),
        "another slice": evidence_record(p, "SLICE-2", item),
        "a FAIL record": evidence_record(p, "SLICE-1", item, "FAIL"),
        "owner key": evidence_record(p, "SLICE-1", item, signer="Prateek", role=R.OWNER_APPROVER,
                                     edit=lambda b: b.update(observed_at="2026-12-13T17:30:00Z")),
        "no source": evidence_record(p, "SLICE-1", item, edit=lambda b: b.update(source={})),
        "other protocol": evidence_record(p, "SLICE-1", item, edit=lambda b: b.update(protocol_digest="sha256:" + "1" * 64)),
    }
    for why, ref in bad.items():
        probs = qualification_problems(p, "SLICE-1", qualified(p, "SLICE-1", **{item: ("PASS", ref)}))
        assert len(probs) == 1 and item in probs[0] and "authoritative" in probs[0], (why, probs)
    probs = qualification_problems(p, "SLICE-1", qualified(p, "SLICE-1", evidence_of=None))
    assert len(probs) == len(qualification_items(p["slices"][0])) and all("authoritative" in x for x in probs)



def test_verified_authority_objects_changed_after_verification_authorise_nothing():
    """Re-review CP15-02: a verified slice qualification, protocol review, owner preregistration and audit clearance
    are sealed deep-immutable snapshots with a content digest re-checked where used. An item result or evidence ref
    changed after verification (by object.__setattr__ or dataclasses.replace, which copies the seal), or a nested
    mutable value, makes the object unverified; nested mappings cannot be mutated at all."""
    import dataclasses
    from asmh.core.api import freeze
    p = _ready(proto())
    item = qualification_items(p["slices"][0])[0]
    q = qualified(p, "SLICE-1")
    assert q.verified and qualification_problems(p, "SLICE-1", q) == []
    with pytest.raises(TypeError):
        q.items[item] = ("FAIL", "x")                                     # nested mapping is immutable
    other_ref = evidence_record(p, "SLICE-1", item, edit=lambda b: b.update(observed_at="2026-12-13T17:45:00Z"))
    changes = {
        "item result": dict(items=freeze({**q.items, item: ("FAIL", q.items[item][1])})),
        "evidence ref": dict(items=freeze({**q.items, item: ("PASS", other_ref)})),
        "resolved set": dict(resolved=frozenset()),
        "candidate": dict(candidate=freeze({"commit": "0" * 40, "tree": "0" * 40})),
        "environment": dict(environment_digest="sha256:" + "0" * 64),
        "signers": dict(signers=()),
        "mutable items": dict(items={**q.items}),
    }
    for why, kw in changes.items():
        replaced = dataclasses.replace(q, **kw)
        assert not replaced.verified, why
        assert "not a signed evaluation-service record" in qualification_problems(p, "SLICE-1", replaced)[0], why
        q2 = qualified(p, "SLICE-1")
        for k, v in kw.items():
            object.__setattr__(q2, k, v)
        assert not q2.verified, why
    r = approved(p)
    assert r.verified
    with pytest.raises(PolicyDenied, match="not a verified owner-signed record"):
        run_authorised(p, dataclasses.replace(r, decision="APPROVED", reviewed_at="2026-12-14T00:00:00Z"), "SLICE-1", q)
    with pytest.raises(PolicyDenied, match="not a verified owner-signed record"):
        run_authorised(p, dataclasses.replace(r, protocol_digest=protocol_digest(p), reviewer="someone"), "SLICE-1", q)
    c = cleared(p=p)
    assert c.verified and not dataclasses.replace(c, blocked_trials=frozenset({"trial-1"})).verified
    assert not dataclasses.replace(c, audit_minutes=c.audit_minutes + 1).verified
    object.__setattr__(c, "blocked_trials", frozenset({"x"}))
    assert not c.verified


def test_qualification_evidence_comes_only_from_the_items_own_producer_report():
    """Checkpoint 16 review CP16-02 and checkpoint 17 CP17-03 item 6: an item's evidence is generated from its
    registered producer's report of that item, slice and protocol (asmh-qualification-report/3), READ FROM the
    artifact archive whose digest GitHub reports for that item's artifact of the producer run the report names (a
    successfully completed workflow_dispatch run of the registered workflow, of this repository, on the report's
    candidate commit, the same run attempt). The result is the item's predicate over the observations; candidate,
    environment, preregistration and configuration digests come from the report."""
    from asmh.evals.protocol import qualification_evidence_from_report, slice_configuration_digest
    p = _ready(proto())
    item = "benchmark-environment"
    kw = dict(repository=REPO, observed_at="2026-12-13T17:00:00Z")
    rep = producer_report(p, "SLICE-1", item)
    body = qualification_evidence_from_report(p, "SLICE-1", item, **from_archive(rep), **kw)
    assert body["result"] == "PASS" and body["candidate"] == HARNESS and body["environment_digest"] == QENV
    assert body["source"]["kind"] == "PRODUCER_REPORT" and body["source"]["predicate"] == "environment_equivalence"
    assert body["preregistration_digest"] == PREREG and body["configuration_digest"] == slice_configuration_digest(
        p, "SLICE-1", configurations(p, p["slices"][0]))
    # the verdict is derived, whatever the run's conclusion says
    absent = producer_report(p, "SLICE-1", item, obs={"tests": "passed"})
    assert qualification_evidence_from_report(p, "SLICE-1", item, **from_archive(absent), **kw)["result"] == "FAIL"
    one_arm = producer_report(p, "SLICE-1", item)
    one_arm["observations"]["arm_environments"]["F"] = "sha256:" + "9" * 64
    assert qualification_evidence_from_report(p, "SLICE-1", item, **from_archive(one_arm), **kw)["result"] == "FAIL"
    other = producer_report(p, "SLICE-1", item, run_id=1, environment="sha256:" + "4" * 64)

    def archive_with(names):
        import io
        import zipfile
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as z:
            for n in names:
                z.writestr(zipfile.ZipInfo(n, (2026, 12, 14, 0, 0, 0)), "{}")
        return buf.getvalue()
    two_files = archive_with(["qualification-report.json", "extra.json"])
    refused = {
        "unrelated workflow": dict(run=ci_run(path=".github/workflows/ci.yml")),
        "KVM workflow": dict(run=ci_run(path=".github/workflows/kvm-eval-trial.yml")),
        "another commit": dict(run=ci_run(commit="c3" * 20)),
        "not completed": dict(run=ci_run(status="in_progress")),
        "failed producer run": dict(run=ci_run(conclusion="failure")),
        "push-triggered run": dict(run=ci_run(event="push")),
        "another run attempt": dict(run=ci_run(run_attempt=2)),
        "another repository": dict(run=ci_run(repository={"full_name": "someone/else"})),
        "another run than the report names": dict(run=ci_run(run_id=2)),
        "artifact of another run": dict(artifact=artifact(run_id=2, rep=rep)),
        "artifact without digest": dict(artifact=artifact(rep=rep, digest=None)),
        "artifact of another item": dict(artifact=artifact(rep=rep, name="qualification-report-SLICE-1-x")),
        "expired artifact": dict(artifact=artifact(rep=rep, expired=True)),
        "archive is not the artifact": dict(archive=zipped(other)),
        "archive holds more than the report": dict(archive=two_files, artifact=artifact(
            rep=rep, digest="sha256:" + __import__("hashlib").sha256(two_files).hexdigest())),
        "report of another producer": dict(report=producer_report(p, "SLICE-1", item, producer={
            "workflow": ".github/workflows/ci.yml", "job": "python", "run_id": 1, "run_attempt": 1})),
        "report of another job": dict(report=producer_report(p, "SLICE-1", item, producer={
            "workflow": ".github/workflows/qualify-slice.yml", "job": "other", "run_id": 1, "run_attempt": 1})),
        "report of another item": dict(report=producer_report(p, "SLICE-1", "hidden-variants-frozen")),
        "report of another slice": dict(report=producer_report(p, "SLICE-2", item)),
        "report of another protocol": dict(report=producer_report(p, "SLICE-1", item,
                                                                  protocol_digest="sha256:" + "1" * 64)),
        "v2 report (no preregistration binding)": dict(report={**producer_report(p, "SLICE-1", item),
                                                               "format": "asmh-qualification-report/2"}),
        "no preregistration digest": dict(report={k: v for k, v in producer_report(p, "SLICE-1", item).items()
                                                  if k != "preregistration_digest"}),
        "no configuration digest": dict(report={k: v for k, v in producer_report(p, "SLICE-1", item).items()
                                                if k != "configuration_digest"}),
        "no observations": dict(report={k: v for k, v in producer_report(p, "SLICE-1", item).items()
                                        if k != "observations"}),
    }
    for why, over in refused.items():
        r = over.pop("report", rep)
        args = {**from_archive(r), **over}
        with pytest.raises(PolicyDenied):
            qualification_evidence_from_report(p, "SLICE-1", item, **args, **kw)
            pytest.fail(why)


def test_a_slice_qualification_resolves_only_evidence_observed_on_its_own_arm_configurations():
    """CP17-03 item 1: every item's evidence binds the preregistration and slice configuration digest of its
    producer report; a slice qualification naming another configuration digest (or none) resolves none of them."""
    p = _ready(proto())
    s = p["slices"][0]
    items = {i: ("PASS", evidence_record(p, "SLICE-1", i)) for i in qualification_items(s)}
    entry, cred = _cred("asmh-evaluation-runner", R.EVALUATION_SERVICE)

    def q(conf):
        body = slice_qualification_body(p, "SLICE-1", items, qualified_at="2026-12-13T18:00:00Z", candidate=HARNESS,
                                        environment_digest=QENV, configuration_digest=conf,
                                        protected_roots_digest=roots_digest())
        rec = {"format": "asmh-slice-qualification/3", "body": body,
               "signer": {"identity": "asmh-evaluation-runner", "key_id": entry["key_id"]}, "signature": cred.sign(body)}
        return verify_slice_qualification(rec, trust(), EVIDENCE.get, protocol=p)
    assert qualification_problems(p, "SLICE-1", q(_slice_conf(p))) == []
    probs = qualification_problems(p, "SLICE-1", q("sha256:" + "3" * 64))
    assert len(probs) == len(items) and all("authoritative" in x for x in probs)
    with pytest.raises(PolicyDenied, match="configuration digest"):
        q("")


@pytest.mark.parametrize("item, breaks", [
    ("benchmark-environment", lambda o: o["arm_environments"].pop("E")),
    ("benchmark-environment", lambda o: o.update(recomputed_environment_digest="sha256:" + "8" * 64)),
    ("hidden-variants-frozen", lambda o: o["variants"].pop(sorted(o["variants"])[0])),
    ("hidden-variants-frozen", lambda o: o.update(frozen_digest="sha256:" + "8" * 64)),
    ("hidden-variants-frozen", lambda o: o.update(builder_readable=True)),
    ("hidden-variants-frozen", lambda o: o.update(evaluator_controlled=False)),
    # CP17-03 item 3: actual access and mount enforcement from every kind of agent run, with a sensitive probe
    ("hidden-variants-frozen", lambda o: o.pop("store_probe")),
    ("hidden-variants-frozen", lambda o: o["store_probe"].update(runtime="container")),
    ("hidden-variants-frozen", lambda o: o["store_probe"]["cells"].pop("IMPLEMENTATION")),
    ("hidden-variants-frozen", lambda o: o["store_probe"]["cells"]["IMPLEMENTATION"].update(reachable=True)),
    ("hidden-variants-frozen", lambda o: o["store_probe"]["cells"]["DESIGN"].update(completed=False)),
    ("hidden-variants-frozen", lambda o: o["store_probe"]["cells"]["VERIFICATION_JOB/TEST_AUTHORING"].update(
        exposure_problems=["/e exposes /e"])),
    ("hidden-variants-frozen", lambda o: o["store_probe"]["cells"]["REPAIR"].update(scanned=0)),
    ("hidden-variants-frozen", lambda o: o["store_probe"]["cells"].update(EXTRA={"not_launchable": "x"})),
    ("hidden-variants-frozen", lambda o: o["store_probe"]["control"].update(reachable=False)),
    ("hidden-variants-frozen", lambda o: o["store_probe"].pop("protected_roots")),                       # CP18-05
    ("hidden-variants-frozen", lambda o: o["store_probe"]["protected_roots"].update(purposes=["evaluator_store"])),
    ("hidden-variants-frozen", lambda o: o["store_probe"]["protected_roots"].update(digest="nope")),
    ("hidden-variants-frozen", lambda o: o["store_probe"].update(control=None)),
    ("ablation-control-equivalence", lambda o: o["configurations"]["F-minus-planning"]["settings"].update(
        context_strategy="basic")),
    ("ablation-control-equivalence", lambda o: o["configurations"]["F-minus-planning"].update(
        controls=["sandbox"])),
    ("ablation-control-equivalence", lambda o: o["configurations"].pop("F-minus-planning")),
    # CP17-03: the observed configurations are exactly the preregistered ones the report binds, never defaults
    ("benchmark-environment", lambda o: o.pop("configurations")),
    ("benchmark-environment", lambda o: o["configurations"].pop("A")),
    ("benchmark-environment", lambda o: o["configurations"]["F"]["settings"].update(planning="basic")),
    ("benchmark-environment", lambda o: o.update(preregistered_environment_digest="sha256:" + "8" * 64)),
    ("ablation-control-equivalence", lambda o: o["configurations"]["A"].update(model_id="other")),
    ("ablation-control-equivalence", lambda o: o["configurations"].update(Z=o["configurations"]["A"])),
])
def test_each_items_predicate_fails_when_its_property_was_not_observed(item, breaks):
    """CP16-02: each SLICE-1 item has its own success predicate over its own observations: the environment
    equivalence of every arm, the exact frozen evaluator-controlled variant set (only digests), and the registered
    ablation difference with identical mandatory controls. CP17-03: the configuration items observed exactly the
    slice's preregistered arm configurations (their digest is the report's configuration digest)."""
    from asmh.evals.protocol import qualification_report_verdict
    p = _ready(proto())
    rep = producer_report(p, "SLICE-1", item)
    assert qualification_report_verdict(p, "SLICE-1", item, rep) == ("PASS", "")
    breaks(rep["observations"])
    assert qualification_report_verdict(p, "SLICE-1", item, rep)[0] == "FAIL"


def test_hidden_variants_cannot_qualify_until_their_frozen_digest_is_registered():
    """CP16-02: the shipped protocol registers no hidden-variant digest yet (the evaluator freezes the variants and
    the owner approves the protocol change): no report can pass hidden-variants-frozen; and SLICE-2/3 items have no
    phase 1 producer, so those slices cannot qualify at all."""
    from asmh.evals.protocol import qualification_report_verdict
    shipped = attested(copy.deepcopy(thaw(load_protocol())))
    assert check_protocol(shipped) == []
    s1 = shipped["slices"][0]
    assert s1["hidden_variants"] == {"status": "TO_FREEZE", "digest": None}
    rep = producer_report(proto(), "SLICE-1", "hidden-variants-frozen")
    rep["protocol_digest"] = protocol_digest(shipped)
    assert qualification_report_verdict(shipped, "SLICE-1", "hidden-variants-frozen", rep)[0] == "FAIL"
    assert set(shipped["qualification_producers"]) == {"benchmark-environment", "hidden-variants-frozen",
                                                       "ablation-control-equivalence"}
    with pytest.raises(PolicyDenied, match="no registered producer"):
        qualification_report_verdict(shipped, "SLICE-2", "pinned-offline-build", {})
    broken = copy.deepcopy(shipped)
    broken["qualification_producers"]["benchmark-environment"]["predicate"] = "workflow_succeeded"
    assert any("known predicate" in x for x in check_protocol(broken))
    del broken["qualification_producers"]["benchmark-environment"]
    assert any("no registered producer" in x for x in check_protocol(broken))


def test_resolution_reruns_the_predicate_on_the_stored_report():
    """CP16-02 at resolution: the signed evidence resolves only when its stored report still yields the signed result
    under the item's predicate, for the qualification's candidate and environment, with the registered producer, and
    the signer's key is current. A modified report, a result edited after signing, CI-run-only evidence (the
    checkpoint 16 kind), a revoked evaluation-service key, or no protocol to evaluate against: not resolved."""
    from asmh.core.api import record_digest
    p = _ready(proto())
    item = "ablation-control-equivalence"
    assert qualification_problems(p, "SLICE-1", qualified(p, "SLICE-1")) == []
    good = evidence_record(p, "SLICE-1", item)
    rep = EVIDENCE[EVIDENCE[good]["body"]["source"]["report_digest"]]

    def tampered_report():
        ref = evidence_record(p, "SLICE-1", item, report=producer_report(p, "SLICE-1", item, run_id=5),
                              run=ci_run(run_id=5))
        d = EVIDENCE[ref]["body"]["source"]["report_digest"]
        EVIDENCE[d] = {**EVIDENCE[d], "observations": {"configurations": {}}}       # replaced under the same key
        return ref
    bad = {
        "modified report": tampered_report(),
        "result edited after signing": evidence_record(p, "SLICE-1", item, "FAIL", edit=lambda b: b.update(
            result="PASS")),
        "checkpoint 16 CI-run evidence": sign_evidence({**EVIDENCE[good]["body"], "source": {
            "kind": "CI_RUN", "repository": REPO, "run_id": 1, "ref": ci_run()["html_url"],
            "workflow": ".github/workflows/ci.yml", "head_sha": HARNESS["commit"], "conclusion": "success"}}),
        "another predicate named": evidence_record(p, "SLICE-1", item, edit=lambda b: b["source"].update(
            predicate="environment_equivalence")),
        "another environment": evidence_record(p, "SLICE-1", item, edit=lambda b: b.update(
            environment_digest="sha256:" + "1" * 64)),
    }
    for why, ref in bad.items():
        probs = qualification_problems(p, "SLICE-1", qualified(p, "SLICE-1", **{item: ("PASS", ref)}))
        assert len(probs) == 1 and item in probs[0] and "authoritative" in probs[0], (why, probs)
    assert record_digest(rep) == EVIDENCE[good]["body"]["source"]["report_digest"]
    # no protocol to evaluate the predicate against: nothing resolves
    s = next(x for x in p["slices"] if x["id"] == "SLICE-1")
    items = {i: ("PASS", evidence_record(p, "SLICE-1", i)) for i in qualification_items(s)}
    body = slice_qualification_body(p, "SLICE-1", items, qualified_at="2026-12-13T18:00:00Z", candidate=HARNESS,
                                    environment_digest=QENV, configuration_digest=_slice_conf(p),
                                    protected_roots_digest=roots_digest())
    entry, cred = _cred("asmh-evaluation-runner", R.EVALUATION_SERVICE)
    rec = {"format": "asmh-slice-qualification/3", "body": body,
           "signer": {"identity": "asmh-evaluation-runner", "key_id": entry["key_id"]}, "signature": cred.sign(body)}
    assert not verify_slice_qualification(rec, trust(), EVIDENCE.get).resolved
    assert verify_slice_qualification(rec, trust(), EVIDENCE.get, protocol=p).resolved == set(items)
    # evidence signed by a second evaluation-service key, which is then revoked: its items no longer resolve
    other = ("asmh-eval-evidence", R.EVALUATION_SERVICE)
    items2 = {i: ("PASS", evidence_record(p, "SLICE-1", i, signer=other[0])) for i in qualification_items(s)}
    body2 = slice_qualification_body(p, "SLICE-1", items2, qualified_at="2026-12-13T18:00:00Z", candidate=HARNESS,
                                     environment_digest=QENV, configuration_digest=_slice_conf(p),
                                    protected_roots_digest=roots_digest())
    rec2 = {"format": "asmh-slice-qualification/3", "body": body2,
            "signer": {"identity": "asmh-evaluation-runner", "key_id": entry["key_id"]}, "signature": cred.sign(body2)}
    current = trust(other)
    assert verify_slice_qualification(rec2, current, EVIDENCE.get, protocol=p).resolved == set(items2)
    pairs = [("Prateek", R.OWNER_APPROVER), ("asmh-evaluation-runner", R.EVALUATION_SERVICE), other]
    got = [_cred(i, r) for i, r in pairs]
    revoked = R.ReviewerTrust(R.ReviewerRegister([e for e, _ in got]).revoke(_cred(*other)[0]["key_id"], "leaked",
                                                                              now="2026-12-13T19:00:00Z"),
                              [c for _, c in got])
    assert not verify_slice_qualification(rec2, revoked, EVIDENCE.get, protocol=p).resolved


REGISTER_DIGEST = "sha256:" + "e" * 64


# the trials of the audited test batch: trial id -> its project and the digest of its signed execution record (M06)
TRIALS = {t: {"project_id": f"prj_{t}", "evidence": "sha256:" + f"{i + 1:x}" * 64}
          for i, t in enumerate(("t1", "t2", "t3", "trial-1"))}


def audit_log(n: int = 12, project: str = "prj_t1") -> list:
    """An operator decision population of `n` approvals (ids apr_0 .. apr_<n-1>), all in the project of trial t1."""
    from asmh.evals.operator import OperatorDecision
    return [{**OperatorDecision(f"apr_{i}", "SPEC", "GRANT", {}, "sha256:x").as_dict(), "project_id": project}
            for i in range(n)]


def signed_completion(batch, verdicts=None, *, protocol_digest_=None, register=REGISTER_DIGEST, auditor="Prateek",
                      signer=None, minutes=12, edit=None, sampled_edit=None) -> dict:
    """The owner's signed audit completion (re-review N01) of `batch`: AGREE on every sampled decision unless
    `verdicts` says otherwise ({decision: {verdict, material, trials, note}})."""
    from asmh.evals.operator import COMPLETION_FORMAT, audit_sheet
    body = audit_sheet(batch, protocol_digest=protocol_digest_ or protocol_digest(load_protocol()),
                       register_digest=register)
    for e in body["sampled"]:
        e.update({"verdict": "AGREE", "material": False, "trials": [], "note": ""})
        e.update((verdicts or {}).get(e["decision"], {}))
    if sampled_edit:
        sampled_edit(body["sampled"])
    body.update(auditor=auditor, audited_at="2026-12-14T09:00:00Z", audit_minutes=minutes)
    entry, cred = _cred(signer or auditor, R.OWNER_APPROVER)
    sig = cred.sign(body)
    body.update(edit or {})
    return {"format": COMPLETION_FORMAT, "body": body, "signer": {"identity": signer or auditor,
                                                                   "key_id": entry["key_id"]}, "signature": sig}


def cleared(blocking: bool = False, p=None, register=REGISTER_DIGEST):
    """The owner audit clearance of a batch (CR-0012 C3, N01): the owner audited the sample and agreed, or
    disagreed materially with one decision and nothing resolved it."""
    from asmh.evals.operator import audit_clearance, audit_sample
    batch = audit_sample(audit_log(project="prj_trial-1"), batch_id="batch-1")
    first = batch.sample[0]["approval_id"]
    v = {first: {"verdict": "DISAGREE", "material": True, "trials": ["trial-1"]}} if blocking else {}
    pd = protocol_digest(p or load_protocol())
    return audit_clearance(batch, signed_completion(batch, v, protocol_digest_=pd, register=register), {}, trust(),
                           protocol_digest=pd, register_digest=register, trials=TRIALS)


def _slice_conf(p: dict, sid: str = "SLICE-1") -> str:
    from asmh.evals.protocol import slice_configuration_digest
    return slice_configuration_digest(p, sid, configurations(p, next(s for s in p["slices"] if s["id"] == sid)))


def all_qualified(p: dict, confs=None) -> dict:
    """Every slice's qualification, observed on `confs` (the batch's preregistered arm configurations; default this
    module's fixture configurations)."""
    return {s["id"]: qualified(p, s["id"], confs=confs) for s in p["slices"]}


def test_registered_protocol_satisfies_rules_and_is_awaiting_digest_approval():
    p = load_protocol()
    assert check_protocol(p) == []
    assert p["status"] == "SUBMITTED_FOR_DIGEST_APPROVAL" and p["version"] == 3
    assert protocol_digest(p).startswith("sha256:")


def test_loaded_protocol_is_immutable():
    p = load_protocol()
    with pytest.raises(TypeError):
        p["analysis"]["mmi"] = 0.0  # type: ignore[index]


@pytest.mark.parametrize("mutate, expect", [
    (lambda p: p["arms"].pop(1), "arm B"),
    (lambda p: p["arms"][2].update(matched_to="F"), "arm C must be matched to A"),
    (lambda p: p["analysis"].update(trials_per_arm_task=4), "trials_per_arm_task"),
    (lambda p: p["analysis"].update(trials_per_arm_task=True), "trials_per_arm_task"),
    (lambda p: p["analysis"].update(infrastructure_failure_score=None), "infrastructure_failure_score"),
    (lambda p: p["analysis"].update(correction="bonferroni"), "analysis.correction"),
    (lambda p: p["analysis"].update(mmi=0.01), "analysis.mmi"),
    (lambda p: p["analysis"].update(mmi=float("nan")), "analysis.mmi"),
    (lambda p: p["analysis"].update(report_losses=False), "report_losses"),
    (lambda p: p["analysis"].update(comparisons=["A", "B"]), "comparisons"),
    (lambda p: p["budget"].update(tolerance=0.2), "tolerance"),
    (lambda p: p["budget"]["includes"].remove("human_review_minutes"), "human_review_minutes"),
    (lambda p: p["governance"].update(same_mandatory_controls=False), "same_mandatory_controls"),
    (lambda p: p["endpoints"].pop(), "false_alarm_rate"),
    (lambda p: p["slices"][0].update(false_alarm_controls=[]), "false-alarm control"),
    (lambda p: p["slices"][1].update(seeded_defects=[]), "seeded-defect"),
    (lambda p: p["slices"][2].update(hidden_from_arms=False), "hidden"),
    (lambda p: p["slices"].pop(), "SLICE-3 missing"),
    (lambda p: p["slices"][1]["tasks"].append("S1-T1-build"), "unique"),
])
def test_every_rule_rejects_its_violation(mutate, expect):
    p = proto()
    mutate(p)
    problems = check_protocol(p)
    assert any(expect in x for x in problems), problems


@pytest.mark.parametrize("cap", ["sandbox", "protected_tests", "policy_floor", "secret_isolation", "nonexistent"])
def test_ablation_of_a_mandatory_control_is_refused(cap):
    p = proto()
    p["slices"][0]["ablations"] = [{"id": "F-bad", "disables": cap, "reason": "x"}]
    assert any("never ablated" in x for x in check_protocol(p))


def test_no_run_without_review():
    p = proto()
    with pytest.raises(PolicyDenied, match="not reviewed"):
        run_authorised(p, None, "SLICE-1")


def test_review_bound_to_digest_edit_voids_it():
    p = proto()
    r = approved(p)
    p["analysis"]["trials_per_arm_task"] = 6        # still valid, but a different protocol
    with pytest.raises(PolicyDenied, match="different protocol digest"):
        run_authorised(p, r, "SLICE-1")


def test_author_cannot_review_and_rejection_blocks():
    p = proto()
    with pytest.raises(PolicyDenied, match="builder identity"):
        R.provision(_DIR / "builder-owner.json", "builder", R.OWNER_APPROVER)     # the author can never sign it
    r = approved(p, decision="CHANGES_REQUESTED")
    with pytest.raises(PolicyDenied, match="CHANGES_REQUESTED"):
        run_authorised(p, r, "SLICE-1")


def test_only_a_verified_owner_signed_review_authorises_a_run():
    """Checkpoint 12 E07: a ProtocolReview or SliceQualification built from fields (a populated dataclass, a JSON
    file) authorises nothing; tampered, unsigned, wrong-role, unregistered and mismatched-signer records are refused."""
    p = proto()
    raw = ProtocolReview(protocol_digest(p), "Prateek", "APPROVED", "t", tuple(o["id"] for o in p.get("open_items")
                                                                              or []))
    with pytest.raises(PolicyDenied, match="not a verified owner-signed record"):
        run_authorised(p, raw, "SLICE-1", qualified(p, "SLICE-1"))
    s = next(s for s in p["slices"] if s["id"] == "SLICE-1")
    raw_q = SliceQualification(protocol_digest(p), "SLICE-1",
                               {i: ("PASS", "ci#1") for i in qualification_items(s)})
    with pytest.raises(PolicyDenied, match="runtime qualification incomplete"):
        run_authorised(p, approved(p), "SLICE-1", raw_q)
    run_authorised(p, approved(p), "SLICE-1", qualified(p, "SLICE-1"))        # the signed pair authorises
    rec = signed_review(p)
    bad = {**rec, "body": {**rec["body"], "decision_ref": "edited"}}            # altered after signing
    with pytest.raises(PolicyDenied, match="signature invalid"):
        verify_protocol_review(bad, trust())
    with pytest.raises(PolicyDenied, match="signer, signature|required"):
        verify_protocol_review({**rec, "signature": ""}, trust())
    other = signed_review(p, reviewer="Prateek", signer="mallory")             # signed by someone else
    with pytest.raises(PolicyDenied, match="not the reviewer"):
        verify_protocol_review(other, trust(("mallory", R.OWNER_APPROVER)))
    unreg = signed_review(p, reviewer="mallory")                                # a key the register does not hold
    with pytest.raises(PolicyDenied, match="not registered"):
        verify_protocol_review(unreg, trust())
    svc = R.EVALUATION_SERVICE                                                  # a service key cannot approve
    entry, cred = _cred("asmh-evaluation-runner", svc)
    body = rec["body"] | {"reviewer": "asmh-evaluation-runner"}
    with pytest.raises(PolicyDenied, match="not registered as OWNER_APPROVER"):
        verify_protocol_review({"format": rec["format"], "body": body, "signature": cred.sign(body),
                                "signer": {"identity": "asmh-evaluation-runner", "key_id": entry["key_id"]}}, trust())
    with pytest.raises(PolicyDenied, match="operator or service|never the evaluation"):
        R.provision(_DIR / "op-owner.json", "asmh-eval-operator", R.OWNER_APPROVER)


def test_open_items_and_unselected_slices_block_runs():
    p = proto()
    p["budget"]["human_review_rate"] = "OWNER_TO_SET"
    with pytest.raises(PolicyDenied, match="human_review_rate"):
        run_authorised(p, approved(p), "SLICE-1")
    p["budget"]["human_review_rate"] = 75
    p["open_items"] = [{"id": "OI-9", "question": "x"}]
    r = approved(p, closed=[])
    with pytest.raises(PolicyDenied, match="open items"):
        run_authorised(p, r, "SLICE-1", qualified(p, "SLICE-1"))
    p["open_items"] = []
    r = approved(p)
    run_authorised(p, r, "SLICE-1", qualified(p, "SLICE-1"))   # FIXED subject: allowed once everything is closed
    p["slices"][1]["selection"]["status"] = "OPEN"
    r = approved(p)
    with pytest.raises(PolicyDenied, match="not selected"):
        run_authorised(p, r, "SLICE-2", qualified(p, "SLICE-2"))


def test_no_slice_runs_without_runtime_qualification_evidence():
    p = proto()
    r = approved(p)
    for sid in ("SLICE-1", "SLICE-2", "SLICE-3"):
        with pytest.raises(PolicyDenied, match="runtime qualification"):
            run_authorised(p, r, sid)                                  # none qualified yet: nothing claimed
        run_authorised(p, r, sid, qualified(p, sid))
    item = "api-abi-analyzer"
    for bad in (("FAIL", "ref"), ("PASS", ""), ("PASS", None), ()):
        with pytest.raises(PolicyDenied, match="runtime qualification"):
            run_authorised(p, r, "SLICE-2", qualified(p, "SLICE-2", **{item: bad}))
    with pytest.raises(PolicyDenied, match="runtime qualification"):            # bound to slice and digest
        run_authorised(p, r, "SLICE-3", qualified(p, "SLICE-2"))
    q = qualified(p, "SLICE-1")
    p2 = proto()
    p2["analysis"]["mmi"] = 0.05
    with pytest.raises(PolicyDenied):
        run_authorised(p2, approved(p2), "SLICE-1", q)


def test_owner_slice_selections_and_ablations_recorded():
    p = load_protocol()
    s2, s3 = p["slices"][1]["selection"], p["slices"][2]["selection"]
    assert s2["status"] == "SELECTED" and s2["subject"]["commit"] == "3620e9d151a1a74ee8132af3770f3e28b4b4b66c"
    assert s2["subject"]["version"] == "v3.9.4" and s2["subject"]["licence"] == "Apache-2.0"
    assert s3["status"] == "SELECTED" and s3["subject"]["doi"] == "10.1137/09074721X"
    assert {ab["id"] for s in p["slices"] for ab in s["ablations"]} == {
        "F-minus-planning", "F-minus-context-strategy", "F-minus-research-depth"}
    assert {"pinned-offline-build", "dependency-policy", "existing-test-suite", "api-abi-analyzer"} <= set(
        qualification_items(p["slices"][1]))
    assert {"paper-contract", "selected-experiment", "test-matrix-sources", "reference-results",
            "numerical-tolerances", "resource-constraints"} <= set(qualification_items(p["slices"][2]))
    assert "reference answers" in p["slices"][2]["evaluator_controlled"]


@pytest.mark.parametrize("mutate, expect", [
    (lambda p: p["slices"][0]["ablations"][0].update(preserves_mandatory_controls=False), "mandatory control"),
    (lambda p: p["slices"][0]["ablations"][0].update(configuration_difference={"planning": "x", "sandbox": "off"}),
     "configuration difference"),
    (lambda p: p["slices"][1]["ablations"][0].pop("configuration_difference"), "configuration difference"),
    (lambda p: p["slices"][2]["ablations"][0].pop("compares"), "what it compares"),
    (lambda p: p["slices"][1]["selection"].pop("subject"), "exact subject"),
    (lambda p: p["slices"][2].pop("qualification_required"), "qualification_required"),
    (lambda p: p["slices"][1]["qualification_required"].pop(-1), "ablation-control-equivalence"),
])
def test_ablation_and_selection_rules(mutate, expect):
    p = proto()
    mutate(p)
    assert any(expect in x for x in check_protocol(p)), check_protocol(p)


def test_invalid_protocol_cannot_be_authorised_even_with_review():
    p = proto()
    p["analysis"]["trials_per_arm_task"] = 1
    with pytest.raises(PolicyDenied, match="own rules"):
        run_authorised(p, approved(p), "SLICE-1")


ENV = "sha256:" + "e" * 64
HB = {"approval_review": 30.0, "fallback_qa": 0.0, "owner_audit": 0.0, "qa_preparation": 0.0}


def _register(scores, batch="batch-1", path=None, labels=None):
    """The batch's trial register holding exactly `scores` (every trial started, then ended with its outcome)."""
    from asmh.evals.trials import TrialRegister
    reg = TrialRegister(batch, path)
    for arm, ts in scores.items():
        for task, vals in ts.items():
            for i, v in enumerate(vals):
                tid = f"{arm}:{task}:{i}"
                reg.start(tid, arm=arm, task=task, index=i)
                reg.finish(tid, outcome="DONE" if v else ("INFRA" if v is None else "STALLED"), score=v,
                           infrastructure_failure=v is None, human_minutes={"approval_review": 0, "fallback_qa": 0},
                           labels={"isolation": "MICROVM", "model": "PROVIDER"} if labels is None else labels)
    return reg


def _ready(p):
    """The protocol as the owner would approve it: review rate set, open items closed by the review."""
    assert p["budget"]["human_review_rate"] == 75          # owner decision (review 03)
    return p


def _records(p, arms=None, **over):
    arms = arms or ["F", "A", "B", "C", "D", "E", *[ab["id"] for s in p["slices"] for ab in s["ablations"]]]
    # the compute-scaling arms C and D spend their matched budget (62.5 + 30 minutes at 75/hour = 100, CP15-04)
    recs = {x: ArmRecord(100.0, 62.5 if x in ("C", "D") else 50.0, 30.0, 0.0, ENV, HB) for x in arms}
    for k, v in over.items():
        recs[k] = v
    return recs


def _scores(p, f_score=0.9, base=0.5, n=5, infra_fail_f=0, slices=None):
    tasks = [t for s in p["slices"] if slices is None or s["id"] in slices for t in s["tasks"]]
    out = {}
    abl = [ab["id"] for s in p["slices"] if slices is None or s["id"] in slices for ab in s["ablations"]]
    for arm in ["F", "A", "B", "C", "D", "E"]:
        v = f_score if arm == "F" else base
        out[arm] = {t: [v] * n for t in tasks}
    for ab in abl:
        st = next(s for s in p["slices"] if any(x["id"] == ab for x in s["ablations"]))["tasks"]
        out[ab] = {t: [base] * n for t in st}
    for i in range(infra_fail_f):
        out["F"][tasks[0]][i] = None
    return out


def test_analysis_runs_and_is_descriptive_below_ten_tasks():
    p = _ready(proto())
    assert total_tasks(p) == 5
    r = analyse(p, _scores(p), _records(p), review=approved(p))
    assert [c.baseline for c in r["comparisons"]] == ["A", "B", "C", "D", "E"]
    assert r["qualification"] == "DESCRIPTIVE" and "5 paired tasks" in r["qualification_reason"]
    assert all(c.verdict == "NOT_QUALIFIED" and c.mmi == 0.03 for c in r["comparisons"])
    assert {c.baseline for c in r["ablations"]} == {ab["id"] for s in p["slices"] for ab in s["ablations"]}


def _ten(p):
    p["slices"][0]["tasks"] = [f"S1-T{i}" for i in range(1, 7)]    # 6 + 3 + 1 = 10 tasks
    return p


def test_acceptance_only_with_review_bound_to_this_digest():
    p = _ten(_ready(proto()))
    sc = _scores(p)
    p_for_select = dict(p)
    p_for_select["slices"] = [s for s in p["slices"] if s["id"] == "SLICE-1"]
    # no slice is runtime-qualified, so an approved review still cannot authorise them
    r = analyse(p, sc, _records(p), review=approved(p), clearance=cleared(p=p))
    assert r["qualification"] == "DESCRIPTIVE" and "runtime qualification" in r["qualification_reason"]
    good = approved(p)
    r = analyse(p, sc, _records(p), review=good, qualifications=all_qualified(p))
    assert r["qualification"] == "DESCRIPTIVE" and "audit clearance" in r["qualification_reason"]     # C3/E04
    r = analyse(p, sc, _records(p), review=good, qualifications=all_qualified(p), clearance=cleared())
    assert r["qualification"] == "DESCRIPTIVE" and "another protocol digest" in r["qualification_reason"]  # N02
    r = analyse(p, sc, _records(p), review=good, qualifications=all_qualified(p), clearance=cleared(p=p))
    assert r["qualification"] == "DESCRIPTIVE" and "N03" in r["qualification_reason"]
    # re-review N03: a caller's register, however complete, is never the qualified result (resolver only:
    # tests/dev/test_trial_results.py holds the ACCEPTANCE path)
    r = analyse(p, None, _records(p), review=good, qualifications=all_qualified(p), clearance=cleared(p=p),
                register=_register(sc))
    assert r["qualification"] == "DESCRIPTIVE" and "N03" in r["qualification_reason"]
    assert r["trials"]["count"] == sum(len(v) for ts in sc.values() for v in ts.values())
    blocked = cleared(blocking=True, p=p)
    r = analyse(p, sc, _records(p), review=good, qualifications=all_qualified(p), clearance=blocked)
    assert r["qualification"] == "DESCRIPTIVE" and "blocks trials" in r["qualification_reason"]
    assert analyse(p, sc, _records(p), review=None, qualifications=all_qualified(p))["qualification"] == "DESCRIPTIVE"
    stale = verify_protocol_review(signed_review(p, body_over={"protocol_digest": "sha256:" + "0" * 64}), trust())
    assert analyse(p, sc, _records(p), review=stale,
                   qualifications=all_qualified(p))["qualification"] == "DESCRIPTIVE"
    from tests.dev.test_trial_results import World, batch_configurations
    close = World(p, grade=lambda e: 4).seal().resolve()      # every arm completes every trial: no difference
    r = analyse(p, None, None, resolved=close, review=good, qualifications=all_qualified(p, batch_configurations(p)),
                trust=trust())
    assert r["qualification"] == "ACCEPTANCE" and all(c.verdict == "NO_DIFFERENCE" for c in r["comparisons"]), r["qualification_reason"]
    # V-WAA-02: F is not better than an equal arm A because the infrastructure lost one of five trials of A in every task
    first = {}
    for e in World(p).pre.inventory:
        first.setdefault((e["arm"], e["task"]), e["trial_id"])
    lost = World(p, grade=lambda e: None if e["arm"] == "A" and first["A", e["task"]] == e["trial_id"] else 4).seal().resolve()
    r = analyse(p, None, None, resolved=lost, review=good, qualifications=all_qualified(p, batch_configurations(p)),
                trust=trust())
    said = {c.baseline: (c.verdict, round(c.mean_difference, 2)) for c in r["comparisons"]}
    assert said["A"] == ("NOT_ESTABLISHED", 0.2) and said["B"] == ("NO_DIFFERENCE", 0.0), said
    # CP17-03: slice qualifications observed on other arm configurations than the batch preregistered never qualify
    r = analyse(p, None, None, resolved=close, review=good, qualifications=all_qualified(p), trust=trust())
    assert r["qualification"] == "DESCRIPTIVE" and "CP17-03" in r["qualification_reason"], r["qualification_reason"]


def test_infrastructure_failures_count_as_zero():
    p = _ready(proto())
    recs = _records(p)
    clean = analyse(p, _scores(p, slices=["SLICE-1"]), recs, slice_ids=["SLICE-1"])
    failed = analyse(p, _scores(p, infra_fail_f=5, slices=["SLICE-1"]), recs, slice_ids=["SLICE-1"])
    assert clean["comparisons"][0].mean_difference == pytest.approx(0.4)
    assert failed["comparisons"][0].mean_difference == pytest.approx(-0.5)


@pytest.mark.parametrize("over, why", [
    ({"B": ArmRecord(100.0, 50.0, 30.0, 0.0, "sha256:" + "f" * 64, HB)}, "different environments"),
    ({"C": ArmRecord(150.0, 50.0, 30.0, 0.0, ENV, HB)}, "not matched"),
    ({"D": ArmRecord(100.0, 90.0, 60.0, 0.0, ENV, {**HB, "approval_review": 60.0})}, "exceeds its matched budget"),     # 90 + 60 min * 60/h
    ({"A": ArmRecord(100.0, float("nan"), 0.0, 0.0, ENV, HB)}, "finite"),
    ({"C": ArmRecord(100.0, 40.0, 30.0, 0.0, ENV, HB)}, "matched spend"),          # best-of-N spent 77.5 of 100
    ({"D": ArmRecord(100.0, 20.0, 30.0, 0.0, ENV, HB)}, "matched spend"),          # refinement stopped early
])
def test_budget_and_environment_equivalence_enforced(over, why):
    p = _ready(proto())
    with pytest.raises(PolicyDenied) as e:
        analyse(p, _scores(p), _records(p, **over))
    assert any(why in i for i in e.value.extensions["issues"]), e.value.extensions



def test_matched_spend_applies_to_the_compute_scaling_arms_and_caps_the_others():
    """Owner decision 2026-12-14 (CP15-04): every arm is allocated F's budget (within 5%); the compute-scaling arms
    (BEST_OF_N, REFINEMENT) must also spend within 5% of it; every other arm only may not exceed it by more than 5%,
    so an arm that finishes early is never padded. The rule is part of the protocol (its digest changes)."""
    p = _ready(proto())
    recs = _records(p, A=ArmRecord(100.0, 5.0, 10.0, 0.0, ENV, {**HB, "approval_review": 10.0}),     # 17.5 of 100
                    C=ArmRecord(100.0, 58.0, 30.0, 0.0, ENV, HB),                                    # 95.5: within 5%
                    D=ArmRecord(105.0, 67.0, 30.0, 0.0, ENV, HB))                                    # 104.5: within 5%
    analyse(p, _scores(p), recs)
    for arm, spent in (("C", 60.0), ("D", 110.0)):
        with pytest.raises(PolicyDenied) as e:
            analyse(p, _scores(p), {**recs, arm: ArmRecord(100.0, spent - 37.5, 30.0, 0.0, ENV, HB)})
        assert any("matched spend" in i and f"arm {arm}" in i for i in e.value.extensions["issues"])
    q = proto()
    del q["budget"]["matched_spend_kinds"]
    assert any("matched_spend_kinds" in x for x in check_protocol(q))
    q["budget"]["matched_spend_kinds"] = ["BEST_OF_N"]
    assert any("matched_spend_kinds" in x for x in check_protocol(q))


@pytest.mark.parametrize("change", [
    lambda b: b.pop("spend_bounds"),
    lambda b: b["spend_bounds"].update(matched_spend=[0.95, 1.1025]),     # the compounded reading
    lambda b: b["spend_bounds"].update(other_arms_max=1.05),
    lambda b: b["spend_bounds"].update(estimates_count_toward_floor=True),
    lambda b: b["spend_bounds"].update(compounded=True),
])
def test_the_spend_rule_is_protocol_data_so_the_digest_carries_it(change):
    """Checkpoint 16 review: the corrected interpretation changes the digest the owner approves; any other reading
    is refused by the protocol check and by the analysis."""
    p = _ready(proto())
    before = protocol_digest(p)
    change(p["budget"])
    assert protocol_digest(p) != before
    assert any("spend_bounds" in x for x in check_protocol(p))
    with pytest.raises(PolicyDenied):
        analyse(p, _scores(p), _records(p))


@pytest.mark.parametrize("arm, rec, why", [
    # checkpoint 16 review: the old rule allowed allocation 105 and then spend 5% above it (110.25 = 10.25% over F)
    ("C", ArmRecord(105.0, 72.75, 30.0, 0.0, ENV, HB), "matched spend"),                   # 110.25 for best-of-N
    ("D", ArmRecord(105.0, 70.0, 30.0, 0.0, ENV, HB), "exceeds its matched budget"),      # 107.5 > own 105
    ("A", ArmRecord(105.0, 66.0, 30.0, 0.0, ENV, HB), "spend cap"),                       # 103.5: other arms <= F
    ("B", ArmRecord(100.0, 63.0, 30.0, 0.0, ENV, HB), "spend cap"),                       # 100.5: by cents over F
    # estimates never lift a scaling arm into range: measured 89.5 + 6 estimated = 95.5
    ("C", ArmRecord(100.0, 58.0, 30.0, 0.0, ENV, HB, 6.0), "matched spend"),
    ("A", ArmRecord(100.0, 5.0, 30.0, 0.0, ENV, HB, 6.0), "recovery estimates"),
])
def test_spend_tolerance_is_measured_against_f_and_never_compounded(arm, rec, why):
    """CP15-04 as the checkpoint 16 review reads the owner decision: with F = 100, BEST_OF_N and REFINEMENT spend
    95-105 and every other arm at most 100; allocation and spend tolerances do not add up. Each case passed the
    checkpoint 16 rule (spend <= own allocation * 1.05, scaling arms within 5% of F) caught the first case only: the D, A and B cases fail
    against af97e7a, and the estimate cases need the new estimated_usd split."""
    p = _ready(proto())
    with pytest.raises(PolicyDenied) as e:
        analyse(p, _scores(p), _records(p, **{arm: rec}))
    assert any(why in i and f"arm {arm}" in i for i in e.value.extensions["issues"]), e.value.extensions


def test_spend_at_the_edges_of_f_passes():
    p = _ready(proto())
    analyse(p, _scores(p), _records(p, C=ArmRecord(105.0, 67.5, 30.0, 0.0, ENV, HB),      # 105.0 exactly
                                    D=ArmRecord(100.0, 57.5, 30.0, 0.0, ENV, HB, 0.0),    # 95.0 exactly
                                    A=ArmRecord(100.0, 62.5, 30.0, 0.0, ENV, HB)))        # 100.0 exactly


def test_unset_review_rate_blocks_accounting_and_runs():
    p = proto()
    p["budget"]["human_review_rate"] = "OWNER_TO_SET"
    with pytest.raises(PolicyDenied) as e:
        analyse(p, _scores(p), _records(p))
    assert "human_review_rate" in e.value.extensions["issues"][0]
    p["budget"]["human_review_rate"] = "sixty"
    assert any("human_review_rate" in x for x in check_protocol(p))
    p["budget"]["human_review_rate"] = -1
    assert any("human_review_rate" in x for x in check_protocol(p))


@pytest.mark.parametrize("break_it, match", [
    (lambda s: s["A"]["S1-T1-build"].pop(), "exactly 5"),
    (lambda s: s["A"]["S1-T1-build"].append(1.0), "exactly 5"),
    (lambda s: s.pop("E"), "no scores for arms"),
    (lambda s: s.pop("F-minus-planning"), "no scores for arms"),
    (lambda s: s["B"].pop("S1-T1-build"), "exactly the registered tasks"),
    (lambda s: s["B"].update(extra=[1] * 5), "exactly the registered tasks"),
    (lambda s: s["C"]["S1-T1-build"].__setitem__(0, 1.5), r"\[0, 1\]"),
    (lambda s: s["C"]["S1-T1-build"].__setitem__(0, True), r"\[0, 1\]"),
])
def test_analysis_refuses_data_outside_the_plan(break_it, match):
    p = _ready(proto())
    s = _scores(p)
    break_it(s)
    with pytest.raises(ValidationError, match=match):
        analyse(p, s, _records(p))


def test_every_endpoint_has_a_registered_analysis():
    p = proto()
    kinds = {e["id"]: e["analysis"] for e in p["endpoints"]}
    assert kinds["complete_product_success"] == "PAIRED"
    assert {k for k, v in kinds.items() if v == "PIPELINE"} == {"seeded_defect_detection_rate", "false_alarm_rate"}
    assert len([v for v in kinds.values() if v == "DESCRIPTIVE"]) == 7
    p["endpoints"][3]["analysis"] = None
    assert any("analysis in" in x for x in check_protocol(p))


def test_descriptive_endpoint_table_covers_all_and_refuses_gaps():
    p = _ready(proto())
    tasks = [t for s in p["slices"] for t in s["tasks"]]
    vals = {e["id"]: {x: {t: [2.0] * 5 for t in tasks} for x in "FABCDE"}
            for e in p["endpoints"] if e["analysis"] == "DESCRIPTIVE"}
    vals["security_findings"]["A"] = {t: [4.0] * 5 for t in tasks}
    tab = endpoint_table(p, vals)
    assert set(tab) == set(vals) and tab["security_findings"]["A"]["paired_diff_vs_F"] == pytest.approx(2.0)
    vals.pop("escaped_defects")
    with pytest.raises(ValidationError, match="escaped_defects"):
        endpoint_table(p, vals)


def test_pipeline_rates_over_registered_variants_only():
    p = proto()
    s1 = p["slices"][0]
    res = {d: True for d in s1["seeded_defects"]}
    res[s1["seeded_defects"][0]] = False
    res.update({c: False for c in s1["false_alarm_controls"]})
    r = pipeline_rates(p, "SLICE-1", "F", res)
    assert r["seeded_defect_detection_rate"] == pytest.approx(9 / 10) and r["false_alarm_rate"] == 0.0
    assert r["missed"] == [s1["seeded_defects"][0]]
    with pytest.raises(ValidationError, match="no validation pipeline"):
        pipeline_rates(p, "SLICE-1", "A", res)
    res.pop(s1["false_alarm_controls"][0])
    with pytest.raises(ValidationError, match="exactly the registered variants"):
        pipeline_rates(p, "SLICE-1", "F", res)


def test_owner_rate_decision_recorded_and_sensitivity_reported():
    p = load_protocol()
    b = p["budget"]
    assert b["human_review_rate"] == 75 and b["currency"] == "USD" and list(b["sensitivity_rates"]) == [50, 100]
    assert {d["id"] for d in p["decisions"]} == {"OI-1", "OI-2", "OI-3", "OI-4", "OI-5", "OI-6"}  # OI-5/6: CR-0012
    assert list(p["open_items"]) == []
    q = proto()
    out = analyse(q, _scores(q), _records(q))
    s = out["review_rate_sensitivity"]
    assert s["primary_rate"] == 75 and set(s["by_rate"]) == {"75", "50", "100"}
    assert s["by_rate"]["50"]["F"]["spent"] == pytest.approx(50.0 + 30 / 60 * 50)
    assert s["by_rate"]["100"]["F"]["spent"] == pytest.approx(50.0 + 30 / 60 * 100)


def test_sensitivity_rates_validated_and_part_of_the_digest():
    p = proto()
    d = protocol_digest(p)
    p["budget"]["sensitivity_rates"] = [50, 75]
    assert any("sensitivity_rates" in x for x in check_protocol(p))
    p["budget"]["sensitivity_rates"] = [50, -1]
    assert any("sensitivity_rates" in x for x in check_protocol(p))
    q = proto()
    q["budget"]["human_review_rate"] = 76
    assert protocol_digest(q) != d                                              # changing the rate changes the digest


def test_recorded_v2_approval_does_not_authorise_version_3():
    """Version 3 adds human_steps (CR-0012). The owner's v2 approval is bound to the v2 digest, so it authorises no
    run of version 3: version 3 needs its own owner digest approval before any trial (CR-0012 C2). When the owner
    approves, the v3 review record is added under governance/reviews and bound to this exact digest."""
    import json
    from pathlib import Path
    rec = json.loads((Path(__file__).resolve().parents[2] / "governance/reviews/vertical-slice-protocol-v2-review.json")
                     .read_text())
    p = proto()
    assert rec["protocol_digest"] != protocol_digest(p)
    r = ProtocolReview(rec["protocol_digest"], rec["reviewer"], rec["decision"], rec["reviewed_at"],
                       tuple(rec["closed_items"]))
    for sid in ("SLICE-1", "SLICE-2", "SLICE-3"):
        with pytest.raises(PolicyDenied, match="not a verified owner-signed record"):
            run_authorised(p, r, sid)        # an unsigned v2-format record authorises nothing (E07)
    signed_v2 = verify_protocol_review(signed_review(p, body_over={"protocol_digest": rec["protocol_digest"]}), trust())
    for sid in ("SLICE-1", "SLICE-2", "SLICE-3"):
        with pytest.raises(PolicyDenied, match="different protocol digest"):
            run_authorised(p, signed_v2, sid)


def test_version_3_binds_the_current_operator_rule_digest():
    from asmh.evals.operator import rule_digest
    p = proto()
    assert p["human_steps"]["operator_rule_digest"] == rule_digest()     # any rule edit changes the protocol digest
    assert p["human_steps"]["excluded_runs"] == ["R3"] and p["human_steps"]["arms"] == ["F", "F-minus"]


def test_no_slice_runs_until_its_qa_preattested_manifest_is_bound_by_a_protocol_revision():
    """CR-0012 amendment 3 (OI-6): the packaged version 3 binds the rules, and every slice's qa_manifest is still
    AWAITING_QA_ATTESTATION, so no slice runs under it, whatever else is approved and qualified; binding the digests
    changes the protocol digest, so the owner approves that revision before any trial."""
    p = qualifiable(copy.deepcopy(thaw(load_protocol())))        # every other prerequisite met (test data)
    assert check_protocol(p) == []
    assert all(s["qa_manifest"] == {"status": "AWAITING_QA_ATTESTATION", "template_digest": None,
                                    "obligation_digests": []} for s in p["slices"])
    hs = p["human_steps"]["qa_manifest"]
    assert "no case folding" in hs["matching"] and "never discarded" in hs["unmatched_trials"]
    assert "amortised evenly" in hs["cost"] and hs["r3"].startswith("R3 keeps genuine human QA")
    for sid in ("SLICE-1", "SLICE-2", "SLICE-3"):
        with pytest.raises(PolicyDenied, match="QA pre-attested"):
            run_authorised(p, approved(p), sid, qualified(p, sid))
    q = attested(copy.deepcopy(p))
    assert protocol_digest(q) != protocol_digest(p)                    # binding is a revision: a new owner approval
    run_authorised(q, approved(q), "SLICE-1", qualified(q, "SLICE-1"))
    with pytest.raises(PolicyDenied, match="different protocol digest"):
        run_authorised(q, approved(p), "SLICE-1", qualified(q, "SLICE-1"))


@pytest.mark.parametrize("bad", [None, {"status": "DONE"}, {"status": "AWAITING_QA_ATTESTATION",
                                 "template_digest": "sha256:" + "1" * 64, "obligation_digests": []},
                                 {"status": "QA_ATTESTED", "template_digest": None, "obligation_digests": []},
                                 {"status": "QA_ATTESTED", "template_digest": "sha256:" + "1" * 64,
                                  "obligation_digests": []},
                                 {"status": "QA_ATTESTED", "template_digest": "sha256:" + "1" * 64,
                                  "obligation_digests": ["sha256:x"]},
                                 {"status": "QA_ATTESTED", "template_digest": "sha256:" + "1" * 64,
                                  "obligation_digests": ["sha256:" + "2" * 64] * 2}])
def test_a_slice_qa_manifest_binding_has_a_fixed_shape(bad):
    p = proto()
    p["slices"][0]["qa_manifest"] = bad
    assert any("qa_manifest" in x for x in check_protocol(p))


# ------------------------------------------------------------------ checkpoint 12 review EXIT 8-9
def test_every_started_trial_stays_in_the_statistics(tmp_path):
    """EXIT 9 / CR-0012 amendment 3: the analysis scores come from the batch's trial register only. A trial started
    and never ended, a second trial for the same slot (a rerun), scores that differ from the register, or an edited
    or removed register line refuse it; every outcome is reported by kind."""
    from asmh.evals.trials import TrialRegister
    p = _ten(_ready(proto()))
    sc = _scores(p)
    sc["F"]["S1-T1"] = [0.0, None, 1.0, 1.0, 1.0]          # a failed and an infrastructure-failed F trial
    path = tmp_path / "batch.jsonl"
    reg = _register(sc, path=path)
    kw = dict(review=approved(p), qualifications=all_qualified(p), clearance=cleared(p=p))
    r = analyse(p, None, _records(p), register=reg, **kw)
    assert r["trials"]["by_outcome"]["F"] == {"DONE": 48, "STALLED": 1, "INFRASTRUCTURE_FAILURE": 1}
    assert r["trials"]["register_digest"] == TrialRegister.load("batch-1", path).digest
    with pytest.raises(PolicyDenied, match="differ from the trial register"):
        cooked = _scores(p)                                        # the failed F trials quietly replaced
        analyse(p, cooked, _records(p), register=reg, **kw)
    with pytest.raises(PolicyDenied, match="rerun"):
        reg.start("again", arm="F", task="S1-T1", index=0)
    with pytest.raises(PolicyDenied, match="never replaced"):
        reg.finish("F:S1-T1:0", outcome="DONE", score=1.0, human_minutes={"approval_review": 0, "fallback_qa": 0})
    reg.start("late", arm="F", task="S1-T1", index=5)
    with pytest.raises(PolicyDenied, match="never ended"):
        analyse(p, None, _records(p), register=reg, **kw)
    lines = path.read_text().splitlines()
    path.write_text("\n".join(lines[:3] + lines[4:]) + "\n")       # drop one line
    with pytest.raises(PolicyDenied, match="altered, removed"):
        TrialRegister.load("batch-1", path)


def test_human_cost_is_accounted_by_kind_and_qa_preparation_amortised():
    """EXIT 8: every arm reports human minutes by kind (approval review, fallback QA, owner audit, QA preparation)
    adding up to its human_review_minutes; owner audit and QA preparation are charged to arm F, the slice's QA
    preparation amortised over the F trials of the slice; a missing kind or a wrong total refuses the analysis."""
    from asmh.evals.trials import TrialRegister
    reg = TrialRegister("b")
    for i in range(4):
        for arm in ("F", "A"):
            reg.start(f"{arm}{i}", arm=arm, task="S1-T1-build", index=i)
            reg.finish(f"{arm}{i}", outcome="DONE", score=1.0,
                       human_minutes={"approval_review": 0 if arm == "F" else 5, "fallback_qa": 10 if i == 0 else 0})
    s1 = {"S1-T1-build": "SLICE-1"}
    f = reg.human_minutes("F", audit_minutes=24, qa_preparation_by_slice={"SLICE-1": 120, "SLICE-2": 90},
                          slice_of_task=s1)
    assert f == {"approval_review": 0.0, "fallback_qa": 10.0, "owner_audit": 24.0, "qa_preparation": 120.0}
    a = reg.human_minutes("A", audit_minutes=24, qa_preparation_by_slice={"SLICE-1": 120}, slice_of_task=s1)
    assert a == {"approval_review": 20.0, "fallback_qa": 10.0, "owner_audit": 0.0, "qa_preparation": 0.0}
    per = reg.per_trial_qa_preparation(qa_preparation_by_slice={"SLICE-1": 120}, slice_of_task=s1)
    assert per == {f"F{i}": 30.0 for i in range(4)}
    with pytest.raises(ValidationError, match="exactly"):
        reg.start("F9", arm="F", task="S1-T1-build", index=9)
        reg.finish("F9", outcome="DONE", score=1.0, human_minutes={"approval_review": 0})
    p = _ready(proto())
    r = analyse(p, _scores(p), _records(p))
    assert r["human_cost"]["minutes_by_kind"]["F"] == HB and "amortised" in r["human_cost"]["qa_preparation_method"]
    assert r["human_cost"]["usd_by_kind"]["F"]["approval_review"] == 37.5
    for bad, why in [(None, "no human cost breakdown"), ({**HB, "owner_audit": -1}, "finite"),
                     ({k: v for k, v in HB.items() if k != "fallback_qa"}, "fallback_qa missing"),
                     ({**HB, "approval_review": 10.0}, "do not add up")]:
        with pytest.raises(PolicyDenied) as e:
            analyse(p, _scores(p), _records(p, F=ArmRecord(100.0, 50.0, 30.0, 0.0, ENV, bad)))
        assert any(why in i for i in e.value.extensions["issues"]), (why, e.value.extensions)


@pytest.mark.parametrize("labels, why", [({"isolation": "CONTAINER", "model": "PROVIDER"}, "CONTAINER"),
                                         ({"isolation": "MICROVM", "model": "TEST_DOUBLE"}, "TEST_DOUBLE"),
                                         ({}, "UNDECLARED")])
def test_container_or_test_double_runs_are_never_the_qualified_configuration(labels, why):
    """E11 / C6: arm F trials that ran in a container (not the microVM the trust zone requires), with a test-double
    model, or with no declared label are reported as such and keep the result DESCRIPTIVE. (For a resolved batch the
    labels come from the signed execution records of every arm: tests/dev/test_trial_results.py, re-review N04.)"""
    p = _ten(_ready(proto()))
    kw = dict(review=approved(p), qualifications=all_qualified(p), clearance=cleared(p=p))
    r = analyse(p, None, _records(p), register=_register(_scores(p), labels=labels), **kw)
    assert r["qualification"] == "DESCRIPTIVE"
    assert r["trials"]["label_problems"] and any(why in x for x in r["trials"]["label_problems"])
    assert all(a.qualification == "DESCRIPTIVE" for a in r["ablations"])
