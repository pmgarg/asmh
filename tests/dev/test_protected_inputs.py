"""Checkpoint 16 CP16-06: an evaluation project's protected-input declaration is resolved from authenticated records
(asmh.context protected_inputs), never from a caller-supplied collection: the project's immutable evaluation data,
the protocol, the owner-signed preregistration (hidden suite and criteria digests per task), the held-out corpus, the
human QA's signed pre-attestation and D's protected store. Negative tests per review section 5. Synthetic keys and
synthetic held-out material only."""
from __future__ import annotations

import copy

import pytest

from asmh.adapters.trial import record_context_scan
from asmh.context.api import (SCAN_WRITER, BundleStore, TaskContext, context_scan_problems, declaration_problems,
                              declare_protected_inputs,
                              declare_protected_inputs_from_records, hidden_criteria_digest, hidden_suite_digest,
                              plane_protected_of)
from asmh.core.api import TRIAL_RUNNER, PolicyDenied, new_id, thaw
from asmh.evals.api import protocol_digest, verify_preregistration
from asmh.verify.api import CONTROLLER
from asmh.verify.protected_store import ProtectedTestStore
from tests.dev.test_integration_flow import (PROJECT_BUDGET, SVC, Platform, fire_project, qa_register, run_task,
                                             signed_preattestation, slice_preattestation, store)  # noqa: F401
from tests.dev.test_runflow import MODEL
from tests.dev.test_trial_results import authorization, prereg
from tests.dev.test_vertical_slice_protocol import proto, trust
from tests.dev.k5_fixtures import k5_project

SLICE = "SLICE-1"
CONDUCTOR = {"id": "asmh-trial-conductor", "kind": "service"}
BUILDER = {"id": "asmh-builder", "kind": "service"}


def corpus_for(tasks):
    """The held-out corpus (synthetic): per task a hidden suite and its criterion ids."""
    return {t: {"files": {"step-1/test_hidden.py": f"def test_{i}(c):\n    assert c.get('/x/{t}') == 7\n".encode()},
                "criteria": ["AC1", "AC2"]} for i, t in enumerate(tasks)}


class Fixture:
    def __init__(self, store):
        self.plat = p = Platform(store)
        self.template, digests = slice_preattestation()
        self.protocol = proto()
        sl = next(s for s in self.protocol["slices"] if s["id"] == SLICE)
        sl["qa_manifest"] = {"status": "QA_ATTESTED", "template_digest": digests["template_digest"],
                             "obligation_digests": sorted(digests["obligations"].values())}
        self.pd = protocol_digest(self.protocol)
        self.tasks = sorted(sl["tasks"])
        self.corpus = corpus_for(self.tasks)
        self.prereg = self.preregistration(self.corpus)
        self.attestation = signed_preattestation(self.template, self.pd)
        self.trial = self.entry(self.prereg)["trial_id"]
        self.auth = self.authorize(self.prereg)
        p.prj = new_id("prj")
        p.eng.create("project", p.prj, project_id=p.prj, actor=TRIAL_RUNNER, idempotency_key="c",
                     data=k5_project(**{"project_id": p.prj, "request_accepted": True, "owner": "olivia", "risk_class": "LOW",
                           "budget": PROJECT_BUDGET, "evaluation": {"protocol_digest": self.pd,
                                                                    "trial_id": self.trial, "arm": "F",
                                                                    "slice": SLICE}}))
        self.ps = ProtectedTestStore(p.prj, lambda: "2026-12-14T09:00:00Z")

    def preregistration(self, corpus):
        def edit(body):
            for t, c in corpus.items():
                body["grading"]["suites"][t] = {"suite_digest": hidden_suite_digest(c["files"]),
                                                "criteria_digest": hidden_criteria_digest(c["criteria"])}
        return prereg(self.protocol, (SLICE,), edit=edit)

    def entry(self, record):
        pre = verify_preregistration(record, trust(), self.protocol)
        return next(e for e in pre.inventory if e["arm"] == "F" and e["task"] == self.tasks[0] and e["index"] == 0)

    def authorize(self, record, trial=None):
        """The trial's verified authorization (CP16-03) under preregistration `record`."""
        pre = verify_preregistration(record, trust(), self.protocol)
        e = pre.entry(trial or self.trial)
        return authorization(self.protocol, pre, e)

    def sources(self, **over):
        s = {"protocol": self.protocol, "preregistration": self.prereg, "owner_trust": trust(),
             "qa_attestation": self.attestation, "qa_register": qa_register(),
             "held_out": lambda t: self.corpus[t], "protected_store": self.ps, "controller": CONTROLLER,
             "authorization": self.auth}
        s.update(over)
        return s

    def declare(self, actor=CONDUCTOR, **over):
        return declare_protected_inputs_from_records(self.plat.eng, self.plat.prj, actor=actor, **self.sources(**over))


@pytest.fixture
def f(store):
    return Fixture(store)


def decl(f):
    return thaw(f.plat.proj("record:protected_inputs", f.plat.prj).data)


def test_the_declaration_is_resolved_from_the_authenticated_records_and_bound_to_protocol_and_project(f):
    res = f.declare()
    d = decl(f)
    assert d["format"] == "asmh-protected-inputs/3" and d["declaration_digest"] == res.digest
    assert d["authorization"]["digest"] == f.auth.digest and d["batch_id"] == f.auth.batch_id
    assert (d["authorization"]["trial_id"], d["authorization"]["task"]) == (f.trial, f.tasks[0])
    assert d["preregistration"] == f.auth.preregistration_digest
    assert declaration_problems(f.plat.store, f.plat.prj, authorization=f.auth) == []
    assert (d["project_id"], d["protocol_digest"], d["slice"], d["arm"]) == (f.plat.prj, f.pd, SLICE, "F")
    assert set(d["tasks"]) == set(f.tasks) and d["qa_reference_criteria"]["count"] == 1
    assert d["grader_material"]["count"] == len(f.tasks)
    assert "assert c.get" not in str(d)                                   # digests only, never the material
    f.declare()                                                            # restart: the same declaration, no-op
    assert f.plat.proj("record:protected_inputs", f.plat.prj).version == 1


@pytest.mark.parametrize("case,over,needle", [
    ("empty corpus substituted for the registered one", lambda f: {"held_out": lambda t: {"files": {}, "criteria": []}},
     "empty corpus"),
    ("substituted hidden suite", lambda f: {"held_out": lambda t: {**f.corpus[t], "files": {"x.py": b"pass"}}},
     "substituted"),
    ("missing protected criterion", lambda f: {"held_out": lambda t: {**f.corpus[t], "criteria": ["AC1"]}},
     "missing or added criterion"),
    ("wrong protocol", lambda f: {"protocol": {**copy.deepcopy(f.protocol), "title": "another"}},
     "not the one evaluation project"),
    ("QA attestation for another protocol", lambda f: {"qa_attestation": signed_preattestation(
        f.template, "sha256:" + "9" * 64)}, "not for this protocol"),
    ("QA attestation for another slice", lambda f: {"qa_attestation": signed_preattestation(
        f.template, f.pd, scope="SLICE-2")}, "not for this protocol"),
    ("QA attestation edited after signing", lambda f: {"qa_attestation": {
        **f.attestation, "body": {**f.attestation["body"], "criteria": {}}}}, "QA pre-attestation"),
    ("preregistration not signed by the owner", lambda f: {"preregistration": {
        **f.prereg, "signature": "0" * 64}}, "signature|verif|trial preregistration"),
    ("no protected store", lambda f: {"protected_store": None}, "no protected test store"),
])
def test_missing_substituted_or_unbound_material_is_refused(f, case, over, needle):
    with pytest.raises(PolicyDenied, match=needle):
        f.declare(**over(f))
    assert f.plat.proj("record:protected_inputs", f.plat.prj) is None, case


def test_a_project_that_is_not_this_evaluation_is_refused(f):
    p = f.plat
    other = new_id("prj")
    p.eng.create("project", other, project_id=other, actor=SVC, idempotency_key="c2",
                 data=k5_project(**{"project_id": other, "request_accepted": True, "owner": "olivia", "risk_class": "LOW",
                       "budget": PROJECT_BUDGET}))
    with pytest.raises(PolicyDenied, match="not an evaluation project"):
        declare_protected_inputs_from_records(p.eng, other, actor=CONDUCTOR, **f.sources())


def test_only_the_trial_conductor_declares_and_a_builder_never_reads_protected_material(f):
    with pytest.raises(PolicyDenied, match="may not declare"):
        f.declare(actor=BUILDER)
    for read in (lambda: f.ps.inventory(BUILDER, purpose="x"), lambda: f.ps.manifest(
            BUILDER, suite_id="s", version=1, created_at="2026-12-14T09:00:00Z", purpose="x")):
        with pytest.raises(PolicyDenied):
            read()


def test_the_declaration_cannot_be_replaced_once_the_trial_has_started(f):
    p = f.plat
    f.declare()
    fire_project(p.eng, p.prj, "P01", actor=SVC, key="p01")
    p.tick()                                                   # the DISCOVERY run exists: the trial has started
    new = f.corpus | {f.tasks[0]: {**f.corpus[f.tasks[0]], "files": {"step-1/test_hidden.py": b"def test_y(): pass"}}}
    pre2 = f.preregistration(new)
    with pytest.raises(PolicyDenied, match="frozen once the trial has started"):
        f.declare(preregistration=pre2, held_out=lambda t: new[t], authorization=f.authorize(pre2))
    assert p.proj("record:protected_inputs", p.prj).version == 1


def test_an_evaluation_scan_refuses_a_caller_supplied_collection_and_replaced_material(f):
    """The original defect (af97e7a): declare_protected_inputs recorded the digest of whatever collection the caller
    passed (an empty one too), and an evaluation scan accepted it. Now the caller-collection declaration is refused
    for an evaluation project (CP17-05), a squatting record by any other writer is never accepted nor replaced, an
    evaluation scan accepts only the declaration resolved from the records, and the material it reads must be the
    declared material."""
    p = f.plat
    p.bundles = BundleStore()
    with pytest.raises(PolicyDenied, match="never from a caller's collection"):
        declare_protected_inputs(p.eng, p.prj, qa_reference=[], grader_material=[], actor=CONDUCTOR,
                                 idempotency_key="caller-collection")
    task = {"id": new_id("tsk"), "project_id": p.prj, "objective": "build", "requirement_refs": [],
            "kind": "IMPLEMENTATION", "role": "builder"}
    run = {"id": "run_01ARZ3NDEKTSV4RRFFQ69G5FAV", "project_id": p.prj}
    held = {"qa": [], "grader": []}

    def ctx(fx):
        return TaskContext(fx.plat.store, bundles=p.bundles, model_of=lambda t: (MODEL, {
            **MODEL, "data_class_permissions": ["SPEC", "SOURCE_CODE"]}), gateway_allows=lambda dc: True,
            proposal_kinds_of=lambda r, k: [],
            protected_of=plane_protected_of(fx.plat.store, lambda pid: fx.ps, CONTROLLER,
                                            qa_reference_of=lambda pid: held["qa"],
                                            grader_material_of=lambda pid: held["grader"], require_declaration=True),
            scan_evidence=lambda r, scan: record_context_scan(fx.plat.eng, r, scan))
    p.eng.put_record("protected_inputs", p.prj, {"qa_reference_criteria": {"count": 0, "digest": "x"},
                                                 "grader_material": {"count": 0, "digest": "x"}},
                     project_id=p.prj, actor=BUILDER, idempotency_key="squat")       # another writer squats
    with pytest.raises(PolicyDenied, match="not resolved from authenticated records"):
        ctx(f).build(run, task)
    with pytest.raises(PolicyDenied, match="never replaced"):
        f.declare()
    g = Fixture(p.store)                          # a clean evaluation project of the same protocol
    res = g.declare()
    held.update(qa=list(res.qa_reference), grader=list(res.grader_material))
    run2, task2 = {"id": "run_01ARZ3NDEKTSV4RRFFQ69G5FAW", "project_id": g.plat.prj}, {**task, "project_id": g.plat.prj}
    ctx(g).build(run2, task2)
    scan = thaw(g.plat.proj("record:context_scan", run2["id"]).data)
    assert scan["binding"]["declaration"]["digest"] == res.digest
    assert scan["binding"]["declaration"]["authorization"] == g.auth.digest
    held["grader"] = [b"replaced grader material"] + list(res.grader_material[1:])
    with pytest.raises(PolicyDenied, match="not the material the project declared"):
        ctx(g).build(run2, task2)


def _started_discovery(f):
    p = f.plat
    fire_project(p.eng, p.prj, "P01", actor=SVC, key="p01")
    p.tick()
    disc = p.task_of("DISCOVERY")
    run_task(p, disc.entity_id)
    return thaw(p.proj("task", disc.entity_id).data)["current_run_id"]


def _scan(f, run, res, inv=None, digest=None, auth="default", actor=None, run_id=None):
    p = f.plat
    d = decl(f)
    inv = inv or {k: d[k] for k in ("qa_reference_criteria", "grader_material")}
    b = {"id": p.prj, "version": 1, "digest": digest or res.digest,
         "authorization": f.auth.digest if auth == "default" else auth}
    data = {"project_id": p.prj, "inventory": inv, "binding": {"declaration": b}}
    if actor is None:
        return record_context_scan(p.eng, {"id": run, "project_id": p.prj}, data)
    prev = p.proj("record:context_scan", run)
    return p.eng.put_record("context_scan", run, {"run_id": run_id or run, "inventory": inv,
                                                  "binding": {"declaration": b}},
                            project_id=p.prj, actor=actor, idempotency_key="x-" + new_id("evt"),
                            expected_version=0 if prev is None else prev.version)


def test_missing_or_inconsistent_scan_evidence_is_found_for_every_started_worker_run(f):
    res = f.declare()
    run = _started_discovery(f)
    assert context_scan_problems(f.plat.store, f.plat.prj) == [f"run {run}: no context-scan evidence"]
    _scan(f, run, res)
    assert context_scan_problems(f.plat.store, f.plat.prj, authorization=f.auth) == []


@pytest.mark.parametrize("case", ["stale declaration", "inventory", "unauthorized writer", "other authorization",
                                  "substituted run"])
def test_every_historical_scan_version_is_checked_not_only_the_latest(f, case):
    """CP17-05: a bad scan version stays a problem even after a correct later version (the latest projection alone
    would hide it): stale, substituted, unauthorized or unbound scans are each refused."""
    res = f.declare()
    run = _started_discovery(f)
    d = decl(f)
    inv = {k: d[k] for k in ("qa_reference_criteria", "grader_material")}
    bad = {"stale declaration": lambda: _scan(f, run, res, digest="sha256:" + "0" * 64),
           "inventory": lambda: _scan(f, run, res, inv={**inv, "grader_material": {"count": 0, "digest": "x"}}),
           "unauthorized writer": lambda: _scan(f, run, res, actor=BUILDER),
           "other authorization": lambda: _scan(f, run, res, auth="sha256:" + "4" * 64),
           "substituted run": lambda: _scan(f, run, res, actor=dict(SCAN_WRITER), run_id="run_other")}[case]
    bad()
    _scan(f, run, res)                                         # a correct later version does not erase it
    probs = context_scan_problems(f.plat.store, f.plat.prj, authorization=f.auth)
    assert len(probs) == 1 and run in probs[0], (case, probs)


def test_a_scan_of_a_run_that_is_not_a_worker_run_of_the_project_is_refused(f):
    res = f.declare()
    _scan(f, "run_01ARZ3NDEKTSV4RRFFQ69G5FAX", res)
    assert "foreign or substituted scan" in context_scan_problems(f.plat.store, f.plat.prj)[0]


def _prereg_batch(f, batch_id, corpus):
    """A second owner preregistration of the SAME protocol and slice, under another batch, freezing another corpus."""
    from tests.dev import test_trial_results as TR
    p = f.protocol
    body = TR.preregistration_body(p, batch_id=batch_id, slice_ids=[SLICE],
                                   budgets={a: 1000.0 for a in TR.batch_arms(p, (SLICE,))},
                                   arm_configurations=TR.configurations(p, (SLICE,)),
                                   qa_preparation_minutes={SLICE: 30.0}, environment_digest=TR.ENV,
                                   grading=TR.grading_plan(p, (SLICE,)), harness_candidate=TR.HARNESS,
                                   registrar="Prateek", registered_at="2026-12-14T08:00:00Z")
    for t, c in corpus.items():
        body["grading"]["suites"][t] = {"suite_digest": hidden_suite_digest(c["files"]),
                                        "criteria_digest": hidden_criteria_digest(c["criteria"])}
    return TR._sign("Prateek", TR.R.OWNER_APPROVER, TR.PREREG_FORMAT, body)


def test_two_authorized_batches_under_one_protocol_are_never_mixed(f):
    """CP17-05: two separately authorized batches of the same protocol and slice, each with its own registered
    protected corpus. Each project declares only with its own trial's authorization, preregistration and corpus;
    every cross-combination is refused, and a declaration is checked against the exact authorization."""
    corpus_b = corpus_for(f.tasks)
    for t in corpus_b:
        corpus_b[t]["files"]["step-2/test_batch_b.py"] = b"def test_b(c):\n    assert c.get('/b') == 1\n"
    pre_b = _prereg_batch(f, "batch-8", corpus_b)
    vb = verify_preregistration(pre_b, trust(), f.protocol)
    trial_b = next(e for e in vb.inventory if e["arm"] == "F" and e["task"] == f.tasks[0] and e["index"] == 0)
    auth_b = authorization(f.protocol, vb, trial_b)
    assert vb.batch_id == "batch-8" and auth_b.batch_id != f.auth.batch_id
    assert auth_b.preregistration_digest != f.auth.preregistration_digest
    p = f.plat
    prj_b = new_id("prj")
    p.eng.create("project", prj_b, project_id=prj_b, actor=TRIAL_RUNNER, idempotency_key="cb",
                 data=k5_project(**{"project_id": prj_b, "request_accepted": True, "owner": "olivia", "risk_class": "LOW",
                       "budget": PROJECT_BUDGET, "evaluation": {"protocol_digest": f.pd, "trial_id": trial_b["trial_id"],
                                                                "arm": "F", "slice": SLICE}}))
    ps_b = ProtectedTestStore(prj_b, lambda: "2026-12-14T09:00:00Z")

    def declare_b(**over):
        s = f.sources(preregistration=pre_b, held_out=lambda t: corpus_b[t], protected_store=ps_b,
                      authorization=auth_b)
        s.update(over)
        return declare_protected_inputs_from_records(p.eng, prj_b, actor=CONDUCTOR, **s)
    # batch A's project: batch B's preregistration (with its own corpus) under batch A's authorization
    with pytest.raises(PolicyDenied, match="never mixed"):
        f.declare(preregistration=pre_b, held_out=lambda t: corpus_b[t])
    with pytest.raises(PolicyDenied, match="not this project's|never mixed"):
        f.declare(preregistration=pre_b, held_out=lambda t: corpus_b[t], authorization=auth_b)
    # batch B's project: batch A's corpus, batch A's preregistration or batch A's authorization
    with pytest.raises(PolicyDenied, match="substituted"):
        declare_b(held_out=lambda t: f.corpus[t])
    with pytest.raises(PolicyDenied, match="never mixed"):
        declare_b(preregistration=f.prereg, held_out=lambda t: f.corpus[t])
    with pytest.raises(PolicyDenied, match="not this project's"):
        declare_b(authorization=f.auth)
    assert p.proj("record:protected_inputs", p.prj) is None and p.proj("record:protected_inputs", prj_b) is None
    a, b = f.declare(), declare_b()
    assert a.digest != b.digest and a.grader_material != b.grader_material
    assert declaration_problems(p.store, p.prj, authorization=f.auth) == []
    assert declaration_problems(p.store, prj_b, authorization=auth_b) == []
    assert "another authorization" in declaration_problems(p.store, p.prj, authorization=auth_b)[0]


def test_a_registered_execution_needs_the_declaration_bound_to_its_authorization(f):
    """Without an authorization the declaration records none, and a registered execution's checks refuse it."""
    f.declare(authorization=None)
    assert decl(f)["authorization"] is None
    assert "not bound to a trial authorization" in declaration_problems(f.plat.store, f.plat.prj,
                                                                        authorization=f.auth)[0]
    with pytest.raises(PolicyDenied, match="frozen once the trial has started"):
        f.declare()                             # the bound one is a different declaration: never a replacement


def test_an_unverified_or_foreign_authorization_is_refused(f):
    import dataclasses
    forged = dataclasses.replace(f.auth, task="S9-other-task")                 # an altered copy loses its seal
    with pytest.raises(PolicyDenied, match="not a verified"):
        f.declare(authorization=forged)
    other = f.authorize(f.prereg, trial=next(e["trial_id"] for e in verify_preregistration(
        f.prereg, trust(), f.protocol).inventory if e["trial_id"] != f.trial and e["arm"] == "F"))
    with pytest.raises(PolicyDenied, match="not this project's"):
        f.declare(authorization=other)
    assert f.plat.proj("record:protected_inputs", f.plat.prj) is None


def test_a_declaration_version_by_another_writer_or_a_second_version_is_not_authoritative(f):
    res = f.declare()
    d = decl(f)
    f.plat.eng.put_record("protected_inputs", f.plat.prj, d, project_id=f.plat.prj, actor=BUILDER,
                          idempotency_key="rewrite", expected_version=1)          # same content, another writer
    probs = declaration_problems(f.plat.store, f.plat.prj)
    assert any("2 versions" in x for x in probs) and any("not the trial conductor" in x for x in probs)
    assert context_scan_problems(f.plat.store, f.plat.prj)[:2] == probs[:2]
    with pytest.raises(PolicyDenied, match="never replaced"):
        f.declare()
    assert res.digest == d["declaration_digest"]
