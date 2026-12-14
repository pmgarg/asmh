"""Checkpoint 16 CP16-06: an evaluation project's protected-input declaration is resolved from authenticated records
(asmh.context protected_inputs), never from a caller-supplied collection: the project's immutable evaluation data,
the protocol, the owner-signed preregistration (hidden suite and criteria digests per task), the held-out corpus, the
human QA's signed pre-attestation and D's protected store. Negative tests per review section 5. Synthetic keys and
synthetic held-out material only."""
from __future__ import annotations

import copy

import pytest

from asmh.adapters.trial import record_context_scan
from asmh.context.api import (BundleStore, TaskContext, context_scan_problems, declare_protected_inputs,
                              declare_protected_inputs_from_records, hidden_criteria_digest, hidden_suite_digest,
                              plane_protected_of)
from asmh.core.api import TRIAL_RUNNER, PolicyDenied, new_id, thaw
from asmh.evals.api import protocol_digest
from asmh.verify.api import CONTROLLER
from asmh.verify.protected_store import ProtectedTestStore
from tests.dev.test_integration_flow import (PROJECT_BUDGET, SVC, Platform, fire_project, qa_register, run_task,
                                             signed_preattestation, slice_preattestation, store)  # noqa: F401
from tests.dev.test_runflow import MODEL
from tests.dev.test_trial_results import prereg
from tests.dev.test_vertical_slice_protocol import proto, trust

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
        p.prj = new_id("prj")
        p.eng.create("project", p.prj, project_id=p.prj, actor=TRIAL_RUNNER, idempotency_key="c",
                     data={"project_id": p.prj, "request_accepted": True, "owner": "olivia", "risk_class": "LOW",
                           "budget": PROJECT_BUDGET, "evaluation": {"protocol_digest": self.pd, "trial_id": "T-1",
                                                                    "arm": "F", "slice": SLICE}})
        self.ps = ProtectedTestStore(p.prj, lambda: "2026-12-14T09:00:00Z")

    def preregistration(self, corpus):
        def edit(body):
            for t, c in corpus.items():
                body["grading"]["suites"][t] = {"suite_digest": hidden_suite_digest(c["files"]),
                                                "criteria_digest": hidden_criteria_digest(c["criteria"])}
        return prereg(self.protocol, (SLICE,), edit=edit)

    def sources(self, **over):
        s = {"protocol": self.protocol, "preregistration": self.prereg, "owner_trust": trust(),
             "qa_attestation": self.attestation, "qa_register": qa_register(),
             "held_out": lambda t: self.corpus[t], "protected_store": self.ps, "controller": CONTROLLER}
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
    assert d["format"] == "asmh-protected-inputs/2" and d["declaration_digest"] == res.digest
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
                 data={"project_id": other, "request_accepted": True, "owner": "olivia", "risk_class": "LOW",
                       "budget": PROJECT_BUDGET})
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
    with pytest.raises(PolicyDenied, match="frozen once the trial has started"):
        f.declare(preregistration=f.preregistration(new), held_out=lambda t: new[t])
    assert p.proj("record:protected_inputs", p.prj).version == 1


def test_an_evaluation_scan_refuses_a_caller_supplied_collection_and_replaced_material(f):
    """The original defect (af97e7a): declare_protected_inputs recorded the digest of whatever collection the caller
    passed (an empty one too), and an evaluation scan accepted it. Now an evaluation scan accepts only a declaration
    resolved from the records, and the material it reads must be the declared material."""
    p = f.plat
    p.bundles = BundleStore()
    declare_protected_inputs(p.eng, p.prj, qa_reference=[], grader_material=[], actor=CONDUCTOR,
                             idempotency_key="caller-collection")               # empty: the defect
    task = {"id": new_id("tsk"), "project_id": p.prj, "objective": "build", "requirement_refs": [],
            "kind": "IMPLEMENTATION", "role": "builder"}
    run = {"id": "run_01ARZ3NDEKTSV4RRFFQ69G5FAV", "project_id": p.prj}
    held = {"qa": [], "grader": []}

    def ctx():
        return TaskContext(p.store, bundles=p.bundles, model_of=lambda t: (MODEL, {**MODEL, "data_class_permissions": [
            "SPEC", "SOURCE_CODE"]}), gateway_allows=lambda dc: True, proposal_kinds_of=lambda r, k: [],
            protected_of=plane_protected_of(p.store, lambda pid: f.ps, CONTROLLER,
                                            qa_reference_of=lambda pid: held["qa"],
                                            grader_material_of=lambda pid: held["grader"], require_declaration=True),
            scan_evidence=lambda r, scan: record_context_scan(p.eng, r, scan))
    with pytest.raises(PolicyDenied, match="not resolved from authenticated records"):
        ctx().build(run, task)
    res = f.declare()                       # replaces the collection declaration (no run has started yet)
    held.update(qa=list(res.qa_reference), grader=list(res.grader_material))
    ctx().build(run, task)
    scan = thaw(p.proj("record:context_scan", run["id"]).data)
    assert scan["binding"]["declaration"]["digest"] == res.digest
    held["grader"] = [b"replaced grader material"] + list(res.grader_material[1:])
    with pytest.raises(PolicyDenied, match="not the material the project declared"):
        ctx().build(run, task)


def test_missing_or_inconsistent_scan_evidence_is_found_for_every_started_worker_run(f):
    p = f.plat
    res = f.declare()
    fire_project(p.eng, p.prj, "P01", actor=SVC, key="p01")
    p.tick()
    disc = p.task_of("DISCOVERY")
    run_task(p, disc.entity_id)
    run = thaw(p.proj("task", disc.entity_id).data)["current_run_id"]
    assert context_scan_problems(p.store, p.prj) == [f"run {run}: no context-scan evidence"]
    d = decl(f)
    inv = {k: d[k] for k in ("qa_reference_criteria", "grader_material")}
    record_context_scan(p.eng, {"id": run, "project_id": p.prj},
                        {"project_id": p.prj, "inventory": inv,
                         "binding": {"declaration": {"id": p.prj, "version": 1, "digest": "sha256:" + "0" * 64}}})
    assert "names declaration" in context_scan_problems(p.store, p.prj)[0]
    record_context_scan(p.eng, {"id": run, "project_id": p.prj},
                        {"project_id": p.prj, "inventory": {**inv, "grader_material": {"count": 0, "digest": "x"}},
                         "binding": {"declaration": {"id": p.prj, "version": 1, "digest": res.digest}}})
    assert "inventory differs" in context_scan_problems(p.store, p.prj)[0]
    record_context_scan(p.eng, {"id": run, "project_id": p.prj},
                        {"project_id": p.prj, "inventory": inv,
                         "binding": {"declaration": {"id": p.prj, "version": 1, "digest": res.digest}}})
    assert context_scan_problems(p.store, p.prj) == []
