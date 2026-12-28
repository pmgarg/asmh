"""S1.8.1 task context port (asmh.context TaskContext) on A's composed control plane: what the RequestBuilder's
context(run, task) puts in a run's bundle per task kind, from committed state only. The real Pi run that reads such a
bundle is in tests/dev/test_pi_proposals_composed.py."""
from __future__ import annotations

import dataclasses
import json
import types
import re
from pathlib import Path

import pytest

from asmh.adapters.api import proposal_kinds_for
from asmh.context.api import ADR_RULE, CONSUMES, DELIVERABLES, BundleStore, TaskContext, objective_text
from asmh.context.task_context import (BUILDER_LAUNCH_RULE, DISK_FIELDS, LARGE_ITEM_CHARS, STARTUP_SETTINGS_RULE,
                                       TEST_DISK_RULE, TEST_LAUNCH_RULE)
from asmh.core.api import NotFound, ValidationError, freeze, new_id, thaw
from asmh.core.entities import EntitySchemaViolation
from asmh.core.interfaces import bytes_digest
from asmh.req.api import request_ref_of
from tests.dev.test_integration_flow import (SVC, Platform, approved_requirement, manual_design, store,  # noqa: F401
                                             to_design, to_requirements)
from tests.dev.test_runflow import MODEL
from tests.dev.k5_fixtures import k5_project

CONTRACT_KINDS = {k for r in ("planner", "builder", "research", "verifier") for t in DELIVERABLES
                  for k in proposal_kinds_for(r, t)}
PROFILE_DOC = {**MODEL, "data_class_permissions": ["SPEC", "SOURCE_CODE"]}
REQUEST = "Build an expense approval API with an audit log."


@pytest.fixture
def p(store):
    plat = Platform(store)
    plat.bundles = BundleStore()
    plat.ctx = TaskContext(store, bundles=plat.bundles, model_of=lambda t: (MODEL, PROFILE_DOC),
                           gateway_allows=lambda dc: True, proposal_kinds_of=proposal_kinds_for,
                                        protected_of=_protected_of(plat, store))
    return plat


def contents(p, task_proj, run="run_01ARZ3NDEKTSV4RRFFQ69G5FAV"):
    ref = p.ctx({"id": run}, {**thaw(task_proj.data), "id": task_proj.entity_id})
    blob = p.bundles.resolve(ref["ref"])
    assert bytes_digest(blob) == ref["digest"]                     # what the adapter's K1 start check verifies
    out = json.loads(blob)
    assert not [k for k, v in out["contents"].items() if "FrozenDict(" in str(v)]   # run 46: data renders as JSON
    return out


def with_request(p):
    rid = new_id("art")
    rec = p.eng.put_record("project_request", rid, {"artifact_type": "PROJECT_REQUEST", "project_id": p.prj,
                                                    "status": "ACCEPTED", "text": REQUEST, "submitted_by": SVC},
                           project_id=p.prj, actor=SVC, idempotency_key="req")
    proj = p.proj("project", p.prj)
    p.eng.record_data("project", p.prj, {"request_ref": request_ref_of(rec)}, expected_version=proj.version,
                      project_id=p.prj, actor=SVC, note="test: accepted request")
    return rid


def rebind_request(p, rid):
    """The owner re-accepts the changed request: the project's request_ref binds its current digest."""
    proj = p.proj("project", p.prj)
    p.eng.record_data("project", p.prj, {"request_ref": request_ref_of(p.proj("record:project_request", rid))},
                      expected_version=proj.version, project_id=p.prj, actor=SVC, note="test: request re-accepted")


def test_every_task_kind_has_a_deliverable_naming_only_kinds_its_planner_or_builder_may_propose():
    from asmh.context.task_context import PHASE2_DELIVERABLES
    assert set(CONSUMES) == set(DELIVERABLES) | {k.split("/")[0] for k in PHASE2_DELIVERABLES}      # OPERATIONS has only its two own texts (phase 6)
    for kind, text in DELIVERABLES.items():
        named = set(re.findall(r"`([a-z_]+\.[a-z_]+)`", text)) & set(CONTRACT_KINDS)
        role = {"IMPLEMENTATION": "builder", "REPAIR": "builder", "RESEARCH": "research",
                "VERIFICATION_JOB": "verifier"}.get(kind, "planner")
        assert named <= set(proposal_kinds_for(role, kind)), (kind, named)
    t = {"kind": "PLANNING", "role": "planner", "objective": "Plan it", "completion_check": "graph admitted"}
    text = objective_text(t, proposal_kinds_for("planner", "PLANNING"))
    assert "Deliver exactly one `task_graph.update`" in text and "Objective: Plan it" in text
    assert "Kinds you may propose: task_graph.update, memory.propose, consultation.request." in text


def test_elicitation_bundle_has_objective_request_discovery_report_and_drafts_with_their_state(p):
    elic = to_requirements(p)
    with_request(p)
    rid, _ = approved_requirement(p, elic)                         # PROPOSED, awaiting the SPEC approval
    c = contents(p, p.proj("task", elic.entity_id))
    kinds = [i["kind"] for i in c["manifest"]["items"]]
    assert kinds[0] == "OBJECTIVE" and c["manifest"]["items"][0]["pinned"] is True
    assert c["manifest"]["role"] == "planner" and c["manifest"]["task_kind"] == "ELICITATION"
    obj = c["contents"]["objective"]
    assert "requirement.draft" in obj and "elicitation_report.submit" in obj and "Do not write code" in obj
    req = [v for k, v in c["contents"].items() if k.startswith("request/")]
    assert len(req) == 1 and REQUEST in req[0] and "[state: ACCEPTED]" in req[0] and "submitted_by" not in req[0]
    assert "Discovery report [state: recorded]" in c["contents"]["discovery-report"]
    (draft,) = [v for k, v in c["contents"].items() if k.startswith(f"requirement/{rid}@")]
    assert "[state: PROPOSED]" in draft                                 # a draft is never shown as approved


def test_design_and_planning_bundles_carry_only_approved_requirements_and_the_design(p):
    elic = to_requirements(p)
    with_request(p)
    rid, apr = approved_requirement(p, elic)
    p.grant(apr)
    p.fire("requirement", rid, "Q02")
    to_design(p)                                                   # a new product: RESEARCH, then DESIGN
    p.tick()
    design = p.task_of("DESIGN")
    c = contents(p, design)
    assert "Deliver exactly one `design_compilation.submit`" in c["contents"]["objective"]
    assert any(k.startswith(f"requirement/{rid}@") and "[state: APPROVED]" in v for k, v in c["contents"].items())
    assert "discovery-report" in c["contents"]
    ids = c["contents"]["id-references"]                           # run 9: what each id field may hold, pinned
    crit = p.proj("requirement", rid).data["criteria"]
    first = crit[0]["id"] if isinstance(crit[0], dict) else crit[0]
    assert "adr.draft options[].evidence_claims[]" in ids and "There are none in this project now" in ids
    assert first in ids and f"project_id = {p.prj}" in ids and f"task_id = {design.entity_id}" in ids
    # run 12: the ADR acceptance rule (SR-04) and "no claim: no ADR" are stated before the agent submits
    assert ADR_RULE in c["contents"]["objective"] and "do not submit an ADR" in ids
    assert ADR_RULE in DELIVERABLES["RESEARCH"]
    assert [k for k, v in DELIVERABLES.items() if "adr.draft" in v] == ["DESIGN", "RESEARCH"]
    # run 16: interface contracts only after the accepted compilation, interface copied exactly
    from asmh.context.task_context import INTERFACE_RULE
    assert INTERFACE_RULE in c["contents"]["objective"]
    from asmh.context.task_context import CLI_CRITERION_RULE        # CR-0018: packaging criteria, CLI_COMMAND
    assert CLI_CRITERION_RULE in c["contents"]["objective"] and "tier 1" in CLI_CRITERION_RULE
    assert "CLI_COMMAND" in CLI_CRITERION_RULE and "No protected test" in CLI_CRITERION_RULE
    assert [k for k, v in DELIVERABLES.items() if "interface_contract.update" in v] == ["DESIGN"]
    assert "startup-settings" not in c["contents"]                     # CR-0020 overlay not composed: no item
    p.ctx.launch_configuration = True
    rule = contents(p, design)["contents"]["startup-settings"]
    assert rule == STARTUP_SETTINGS_RULE and "`configuration`" in rule and '`channel`: "ENV"' in rule
    assert "`criteria`" in rule and "`interfaces`" in rule and "`sensitive`: false" in rule
    assert "never both" in rule and "`launch_settings`" in rule and "KEY, TOKEN, SECRET" in rule
    p.ctx.launch_configuration = False
    did = manual_design(p, {"interfaces": ["POST /expenses/{id}:approve"], "requirements": [rid]})
    c = contents(p, p.proj("task", design.entity_id))
    assert any(k.startswith(f"design_compilation/{did}@") for k in c["contents"])
    # an implementation task naming a requirement that is not in its project is refused, never silently empty
    t = {**thaw(design.data), "id": design.entity_id, "kind": "IMPLEMENTATION", "role": "builder",
         "requirement_refs": [{"id": new_id("req"), "version": 1}]}
    with pytest.raises(NotFound):
        p.ctx({"id": "run_01ARZ3NDEKTSV4RRFFQ69G5FAV"}, t)
    t["requirement_refs"] = [{"id": rid, "version": 1}]
    blob = json.loads(p.bundles.resolve(p.ctx({"id": "run_01ARZ3NDEKTSV4RRFFQ69G5FAV"}, t)["ref"]))
    assert "discovery-report" not in blob["contents"]                    # implementation does not consume it
    assert any(k.startswith(f"requirement/{rid}@") for k in blob["contents"])
    assert "The harness commits your changes" in blob["contents"]["objective"]
    # run 46: a record item's body is compact JSON of the committed data, never Python FrozenDict(...) text
    item = next(v for k, v in blob["contents"].items() if k.startswith(f"requirement/{rid}@"))
    data = json.loads(item.split("\n", 1)[1])
    assert data["version"] == 1 and "FrozenDict" not in item


def test_items_are_capped_and_secrets_never_enter_the_bundle(p):
    elic = to_requirements(p)
    rid = with_request(p)
    rec = p.proj("record:project_request", rid)
    p.eng.put_record("project_request", rid, {**thaw(rec.data), "text": "x" * 50000 + " sk-ant-" + "a" * 40},
                     project_id=p.prj, actor=SVC, idempotency_key="req2", expected_version=rec.version)
    rebind_request(p, rid)
    p.ctx.max_chars = 1000
    c = contents(p, p.proj("task", elic.entity_id))
    (req,) = [v for k, v in c["contents"].items() if k.startswith("request/")]
    assert "sk-ant-" not in req and "[asmh: cut at 1000 of" in req          # the cut removed the key material
    p.ctx.max_chars = 100000
    c = contents(p, p.proj("task", elic.entity_id))
    assert not any(k.startswith("request/") for k in c["contents"])      # secret material: excluded (C12.1)
    p.eng.put_record("project_request", rid, {**thaw(rec.data), "text": "y" * 50000}, project_id=p.prj, actor=SVC,
                     idempotency_key="req3", expected_version=rec.version + 1)
    rebind_request(p, rid)
    p.ctx.max_chars = 1000
    c = contents(p, p.proj("task", elic.entity_id))
    (req,) = [v for k, v in c["contents"].items() if k.startswith("request/")]
    assert len(req) < 1200 and "[asmh: cut at 1000 of" in req
    # cp21 scale preflight (A): the default cap is sized to the gateway, not to one small record, so a 50 KB request
    # (and every other growing item) reaches the agent whole; the request-statements item likewise
    p.ctx.max_chars = TaskContext(None, bundles=None, model_of=None, gateway_allows=None,
                                  proposal_kinds_of=None).max_chars
    assert p.ctx.max_chars == LARGE_ITEM_CHARS == p.ctx.max_large_chars
    c = contents(p, p.proj("task", elic.entity_id))
    (req,) = [v for k, v in c["contents"].items() if k.startswith("request/")]
    assert "y" * 50000 in req and not any("[asmh: cut at" in v for v in c["contents"].values())
    # the name of A's first patch sets the same single cap
    assert TaskContext(None, bundles=None, model_of=None, gateway_allows=None, proposal_kinds_of=None,
                       max_large_item_chars=7).max_chars == 7


def test_the_request_item_names_the_k5_ref_to_cite_and_only_the_current_accepted_request_is_shown(p):
    """Batch 22 (A's dev run 2): the request item tells the worker the K5 artifactRef {artifact_id, digest} to cite.
    A request changed after acceptance, not ACCEPTED, of another project or named by an old {id, version} ref is
    never shown (a worker could only cite a request the discovery check then refuses)."""
    elic = to_requirements(p)
    rid = with_request(p)
    ref = thaw(p.proj("project", p.prj).data)["request_ref"]
    assert set(ref) == {"artifact_id", "digest"} and ref["artifact_id"] == rid
    assert ref == request_ref_of(p.proj("record:project_request", rid))
    c = contents(p, p.proj("task", elic.entity_id))
    (item,) = [v for k, v in c["contents"].items() if k.startswith("request/")]
    assert item.startswith(f'Accepted project request (cite as request_ref {{"artifact_id": "{rid}", '
                           f'"digest": "{ref["digest"]}"}})')

    def shown():
        c = contents(p, p.proj("task", elic.entity_id))
        return any(k.startswith("request/") for k in c["contents"])
    rec = p.proj("record:project_request", rid)
    p.eng.put_record("project_request", rid, {**thaw(rec.data), "text": REQUEST + " (edited)"}, project_id=p.prj,
                     actor=SVC, idempotency_key="req-edit", expected_version=rec.version)
    assert not shown()                                       # changed after acceptance: digest mismatch
    rebind_request(p, rid)
    assert shown()
    rec = p.proj("record:project_request", rid)
    p.eng.put_record("project_request", rid, {**thaw(rec.data), "status": "SUBMITTED"}, project_id=p.prj,
                     actor=SVC, idempotency_key="req-unaccept", expected_version=rec.version)
    rebind_request(p, rid)
    assert not shown()                                       # not ACCEPTED
    proj = p.proj("project", p.prj)
    with pytest.raises(EntitySchemaViolation, match="request_ref"):   # FR-DT-01: not written, nothing committed
        p.eng.record_data("project", p.prj, {"request_ref": {"id": rid, "version": 1}}, expected_version=proj.version,
                          project_id=p.prj, actor=SVC, note="test: legacy ref")
    assert p.proj("project", p.prj) == proj
    with p.store.transaction() as u:                         # a project a store held before the K5 check
        u.projections.put(dataclasses.replace(proj, data=freeze({**thaw(proj.data),
                                                                 "request_ref": {"id": rid, "version": 1}})),
                          expected_version=proj.version)
    assert not shown()                                       # the old {id, version} shape is not a K5 artifactRef
    with p.store.transaction() as u:                         # back to the K5 project as it was
        u.projections.put(proj, expected_version=proj.version)
    other = new_id("prj")
    orec = p.eng.put_record("project_request", new_id("art"), {"artifact_type": "PROJECT_REQUEST",
                                                               "project_id": other, "status": "ACCEPTED",
                                                               "text": REQUEST}, project_id=other, actor=SVC,
                            idempotency_key="req-other")
    proj = p.proj("project", p.prj)
    p.eng.record_data("project", p.prj, {"request_ref": request_ref_of(orec)}, expected_version=proj.version,
                      project_id=p.prj, actor=SVC, note="test: another project's request")
    assert not shown()                                       # another project's request


def test_a_task_without_a_project_gets_no_bundle(p):
    with pytest.raises(ValidationError):
        p.ctx({"id": "run_01ARZ3NDEKTSV4RRFFQ69G5FAV"}, {"kind": "DISCOVERY", "role": "planner"})
    with pytest.raises(NotFound):
        p.ctx({"id": "run_01ARZ3NDEKTSV4RRFFQ69G5FAV"}, {"kind": "DISCOVERY", "role": "planner",
                                                         "project_id": new_id("prj")})


# ------------------------------------------------------------------------- C4: no protected material in a context
HIDDEN = ("def test_manager_approval_is_audited(client):\n"
          "    r = client.post('/expenses/e-17/approve', headers={'X-User': 'mgr-hidden-7'})\n"
          "    assert r.json()['audit'][-1]['actor'] == 'mgr-hidden-7'\n")


def _builder_task(p, design, rid):
    return {**thaw(design.data), "id": design.entity_id, "kind": "IMPLEMENTATION", "role": "builder",
            "requirement_refs": [{"id": rid, "version": 1}]}


def test_a_builder_context_carries_no_protected_test_reference_criterion_or_grader_material(p):
    """C4 (checkpoint 12; SR-15): with the plane's protected material for the project (D's protected test bodies,
    QA reference criteria, hidden grader data), a builder's bundle is scanned before it is sealed. A clean bundle is
    built and holds none of it (lines a protected test shares with the APPROVED requirement it tests are public);
    material planted in any consumed record makes the context fail closed, for every worker kind but the assurance
    job that authored it."""
    from asmh.core.api import PolicyDenied
    elic = to_requirements(p)
    with_request(p)
    rid, apr = approved_requirement(p, elic)
    p.grant(apr)
    p.fire("requirement", rid, "Q02")
    to_design(p)
    p.tick()
    design = p.task_of("DESIGN")
    crit = thaw(p.proj("requirement", rid).data)["acceptance_criteria"][0]
    public_line = f"# {crit['then']}" if len(crit["then"]) >= 24 else f"# the expense status is {crit['then']}"
    reference = "Reference criterion RC-9: an approval by a manager of another department is refused with 403."
    p.ctx.protected_of = lambda pid: [HIDDEN + public_line + "\n", reference] if pid == p.prj else []
    manual_design(p, {"interfaces": ["POST /expenses/{id}:approve"], "requirements": [rid]})
    t = _builder_task(p, design, rid)
    blob = json.loads(p.bundles.resolve(p.ctx({"id": "run_01ARZ3NDEKTSV4RRFFQ69G5FAV"}, t)["ref"]))
    text = json.dumps(blob)
    assert "mgr-hidden-7" not in text and "RC-9" not in text and "test_manager_approval_is_audited" not in text
    for line, where in ((HIDDEN.splitlines()[1], "test body"), (reference, "reference criterion")):
        planted = {"interfaces": ["POST /expenses/{id}:approve"], "requirements": [rid], "notes": f"{where}: {line}"}
        manual_design(p, planted, rid=new_id("art"))
        for kind, role in (("IMPLEMENTATION", "builder"), ("REPAIR", "builder"), ("DESIGN", "planner")):
            with pytest.raises(PolicyDenied, match="protected test, reference-criterion or grader material"):
                p.ctx({"id": "run_01ARZ3NDEKTSV4RRFFQ69G5FAV"}, {**t, "kind": kind, "role": role})
        for rec in p.listing("record:design_compilation"):             # remove the plant for the next case
            if "notes" in thaw(rec.data).get("content", {}):
                p.eng.put_record("design_compilation", rec.entity_id,
                                 {"project_id": p.prj, "content": {"interfaces": [], "requirements": [rid]}},
                                 project_id=p.prj, actor=SVC, idempotency_key=new_id("evt"),
                                 expected_version=rec.version)


def test_a_contract_older_than_the_design_in_force_is_shown_only_when_it_says_the_same(p):
    """FR-02-6: the design was revised and only one of its two contracts still says what it says."""
    from asmh.sched import design_stage as DS
    from tests.dev.test_integration_flow import DESIGNER, ROOT, compilation
    elic = to_requirements(p)
    with_request(p)
    rid, apr = approved_requirement(p, elic)
    p.grant(apr)
    p.fire("requirement", rid, "Q02")
    to_design(p)
    p.tick()
    first = compilation(p, ("IF-APPROVE", "IF-REJECT"))
    did = manual_design(p, first)
    sample = json.loads((ROOT / "asmh/schemas/examples/artifacts/interface-contract/valid-min.json").read_text())

    builder = types.SimpleNamespace(entity_id=p.task_of("DESIGN").entity_id, data=_builder_task(p, p.task_of("DESIGN"), rid))

    def send(iface):
        return DS.put_artifact(p.eng, DS.INTERFACE_CONTRACT, dict(sample, project_id=p.prj, interface=iface), project_id=p.prj,
                               actor=DESIGNER, idempotency_key=new_id("evt")).entity_id
    kept, changed = (send(i) for i in first["interfaces"])
    revised = json.loads(json.dumps(first))
    revised["interfaces"][1]["signature"] = {"key0": "another"}
    manual_design(p, revised, rid=did, version=p.proj("record:design_compilation", did).version)
    shown = " ".join(contents(p, builder)["contents"])
    assert kept in shown and changed not in shown
    again = send(revised["interfaces"][1])
    shown = " ".join(contents(p, builder)["contents"])
    assert again in shown and kept in shown and changed not in shown


def test_protected_leaks_matches_whole_texts_and_distinctive_lines_but_not_public_ones():
    from asmh.context.api import protected_leaks
    public = ["When the manager approves a pending expense the expense status is APPROVED"]
    prot = [HIDDEN + "# When the manager approves a pending expense the expense status is APPROVED\n"]
    assert protected_leaks({"a": "nothing here", "b": public[0]}, prot, public) == []
    assert protected_leaks({"c": "x " + HIDDEN.splitlines()[2].replace("    ", "\t")}, prot, public) == ["c"]
    assert protected_leaks({"d": "short line: r.json()"}, ["r.json()"], []) == []          # too generic to match


def test_no_context_reader_reads_a_protected_source():
    import inspect
    import asmh.context.task_context as TC
    src = inspect.getsource(TC.TaskContext)
    read = set(re.findall(r'_records\(u, "([a-z_]+)"', src)) | set(re.findall(r'record:([a-z_]+)', src)) \
        | set(re.findall(r'f"record:\{([A-Z_]+)\}"', src))
    assert read and not {r for r in read if any(r.startswith(s) for s in TC.PROTECTED_SOURCES)}, read


def _protected_of(plat, store):
    """C4: the plane's protected material (D's store through the composed control plane, when it has one)."""
    from asmh.context.api import plane_protected_of
    from asmh.verify.api import CONTROLLER
    return plane_protected_of(store, lambda pid: plat.cp.protected_store_of(pid), CONTROLLER,   # read when used
                              qa_reference_of=lambda pid: [], grader_material_of=lambda pid: [])   # none held here


# ------------------------------------------------------------------ checkpoint 13 C4: required, from the plane
APPLICABLE = (("ELICITATION", "planner"), ("DESIGN", "planner"), ("PLANNING", "planner"), ("RESEARCH", "planner"),
              ("IMPLEMENTATION", "builder"), ("REPAIR", "builder"))


def test_no_worker_context_is_built_without_the_protected_source_port(p):
    """C4 (checkpoint 13): the protected-source check is not optional. Without a protected_of port every worker kind
    (all but the assurance job) is refused before anything is sealed; the assurance job, which reads only its own
    assurance inputs, is still built."""
    from asmh.core.api import PolicyDenied
    to_requirements(p)
    with_request(p)
    p.ctx.protected_of = None
    task = {"id": new_id("tsk"), "project_id": p.prj, "objective": "x", "requirement_refs": []}
    for kind, role in APPLICABLE:
        with pytest.raises(PolicyDenied, match="no protected-source port"):
            p.ctx({"id": "run_01ARZ3NDEKTSV4RRFFQ69G5FAV"}, {**task, "kind": kind, "role": role})
    p.ctx.build({"id": "run_01ARZ3NDEKTSV4RRFFQ69G5FAV"}, {**task, "kind": "VERIFICATION_JOB", "role": "verifier"})


def test_the_planes_protected_store_bodies_are_what_every_worker_context_is_checked_against(p):
    """C4 (checkpoint 13): plane_protected_of reads D's REAL protected test store (as the verification controller,
    purpose CONTEXT_LEAK_SCAN, every read in the store's access log) for every criterion of the project's
    requirements. A clean context is built; a protected body line planted in a consumed record refuses the context
    of every applicable kind that consumes it, and the request (consumed by every worker kind) refuses them all."""
    from asmh.context.api import plane_protected_of
    from asmh.core.api import PolicyDenied
    from asmh.verify.api import CONTROLLER
    from asmh.verify.protected_store import ProtectedTestStore
    from tests.dev.test_verify_protected_store import obligation, ptest
    elic = to_requirements(p)
    with_request(p)
    rid, apr = approved_requirement(p, elic)
    p.grant(apr)
    p.fire("requirement", rid, "Q02")
    crit = thaw(p.proj("requirement", rid).data)["criteria"][0]
    body = HIDDEN.encode()
    ps = ProtectedTestStore(p.prj, lambda: "2026-12-13T10:00:00Z")
    ps.admit(CONTROLLER, ptest(criterion=crit, body=body, project_id=p.prj, requirement={"id": rid, "version": 1}),
             body, obligation=obligation(criteria=[crit]), approved_criteria=[crit], critical=False)
    p.ctx.protected_of = plane_protected_of(p.store, lambda pid: ps if pid == p.prj else None, CONTROLLER,
                                            qa_reference_of=lambda pid: [], grader_material_of=lambda pid: [])
    assert p.ctx.protected_of(p.prj) == [body]
    with pytest.raises(PolicyDenied, match="no protected test store"):      # a project without its store: refused
        p.ctx.protected_of("prj_01J00000000000000000000077")
    assert {(r.action, r.purpose, r.allowed) for r in ps.access_log()[1:]} >= {
        ("criterion_subset", "CONTEXT_LEAK_SCAN", True), ("blackbox_subset", "CONTEXT_LEAK_SCAN", True)}
    task = {"id": new_id("tsk"), "project_id": p.prj, "objective": "build", "requirement_refs": [{"id": rid, "version": 1}]}
    for kind, role in APPLICABLE:                                     # clean: built
        p.ctx.build({"id": "run_01ARZ3NDEKTSV4RRFFQ69G5FAV"}, {**task, "kind": kind, "role": role})
    planted = new_id("art")                       # a request whose text carries one protected body line
    rec = p.eng.put_record("project_request", planted, {"artifact_type": "PROJECT_REQUEST", "project_id": p.prj,
                                                        "status": "ACCEPTED", "submitted_by": SVC,
                                                        "text": REQUEST + "\n" + HIDDEN.splitlines()[1]},
                           project_id=p.prj, actor=SVC, idempotency_key="req-planted")
    proj = p.proj("project", p.prj)
    p.eng.record_data("project", p.prj, {"request_ref": request_ref_of(rec)}, expected_version=proj.version,
                      project_id=p.prj, actor=SVC, note="test: planted request")
    for kind, role in APPLICABLE:
        with pytest.raises(PolicyDenied, match="protected test, reference-criterion or grader material"):
            p.ctx({"id": "run_01ARZ3NDEKTSV4RRFFQ69G5FAV"}, {**task, "kind": kind, "role": role})



def test_an_incomplete_protected_input_inventory_refuses_every_worker_context(p):
    """C4 (checkpoint 14): every protected-input source (protected tests, QA reference criteria, grader material) is
    required. A source not composed, a project without its protected store, or a source answering None refuses every
    worker context; material from the QA reference or grader source is caught like a protected test; the scan
    records which sources it checked (count and digest per source)."""
    from asmh.context.api import PROTECTED_INPUTS, plane_protected_of
    from asmh.core.api import PolicyDenied
    from asmh.verify.api import CONTROLLER
    from asmh.verify.protected_store import ProtectedTestStore
    to_requirements(p)
    with_request(p)
    ps = ProtectedTestStore(p.prj, lambda: "2026-12-14T10:00:00Z")
    none = lambda pid: []                                                       # noqa: E731
    task = {"id": new_id("tsk"), "project_id": p.prj, "objective": "x", "requirement_refs": []}
    incomplete = {
        "protected_tests": plane_protected_of(p.store, None, CONTROLLER, qa_reference_of=none, grader_material_of=none),
        "qa_reference_criteria": plane_protected_of(p.store, lambda pid: ps, CONTROLLER, qa_reference_of=None,
                                                    grader_material_of=none),
        "grader_material": plane_protected_of(p.store, lambda pid: ps, CONTROLLER, qa_reference_of=none,
                                              grader_material_of=None),
        "no store": plane_protected_of(p.store, lambda pid: None, CONTROLLER, qa_reference_of=none,
                                       grader_material_of=none),
        "None answer": plane_protected_of(p.store, lambda pid: ps, CONTROLLER, qa_reference_of=lambda pid: None,
                                          grader_material_of=none)}
    assert set(PROTECTED_INPUTS) <= set(incomplete)
    for name, src in incomplete.items():
        p.ctx.protected_of = src
        for kind, role in APPLICABLE:
            with pytest.raises(PolicyDenied, match="protected|inventory"):
                p.ctx({"id": "run_01ARZ3NDEKTSV4RRFFQ69G5FAV"}, {**task, "kind": kind, "role": role})
    ref = "QA reference RC-12: a second approval by the same manager is refused with 409 Conflict."
    grader = "def test_hidden_grader_case(client): assert client.get('/audit?since=-1').status_code == 400"
    p.ctx.protected_of = plane_protected_of(p.store, lambda pid: ps, CONTROLLER, qa_reference_of=lambda pid: [ref],
                                            grader_material_of=lambda pid: [grader])
    p.ctx.build({"id": "run_01ARZ3NDEKTSV4RRFFQ69G5FAV"}, {**task, "kind": "IMPLEMENTATION", "role": "builder"})
    inv = p.ctx.last_scan["inventory"]
    assert set(inv) == set(PROTECTED_INPUTS) and inv["qa_reference_criteria"]["count"] == 1 \
        and inv["grader_material"]["count"] == 1 and inv["protected_tests"]["count"] == 0
    for planted in (ref, grader):
        rid = new_id("art")
        rec = p.eng.put_record("project_request", rid, {"artifact_type": "PROJECT_REQUEST", "project_id": p.prj,
                                                        "status": "ACCEPTED", "submitted_by": SVC,
                                                        "text": REQUEST + "\n" + planted},
                               project_id=p.prj, actor=SVC, idempotency_key=f"req-{rid}")
        proj = p.proj("project", p.prj)
        p.eng.record_data("project", p.prj, {"request_ref": request_ref_of(rec)},
                          expected_version=proj.version, project_id=p.prj, actor=SVC, note="test: planted request")
        for kind, role in APPLICABLE:
            with pytest.raises(PolicyDenied, match="protected test, reference-criterion or grader material"):
                p.ctx({"id": "run_01ARZ3NDEKTSV4RRFFQ69G5FAV"}, {**task, "kind": kind, "role": role})


def test_the_inventory_is_bound_to_the_projects_actual_protected_material_and_recorded_per_run(p):
    """C4 (checkpoint 15): the inventory is the project's ACTUAL protected material, not a caller's list.
    * protected tests: every live test of D's store (its controller manifest, each body checked against its file
      digest), also one admitted under a criterion no current requirement names;
    * QA reference / grader material: must be exactly what the project declared (record:protected_inputs, written by
      the evaluation composition); other material, or none declared in an evaluation trial, refuses the context;
    * each run's scan is durable run evidence (record:context_scan <run>: per-source digests, the store's suite
      digest, the declaration version)."""
    from asmh.adapters.trial import record_context_scan
    from asmh.context.api import declare_protected_inputs, plane_protected_of
    from asmh.core.api import PolicyDenied
    from asmh.verify.api import CONTROLLER
    from asmh.verify.protected_store import ProtectedTestStore
    from tests.dev.test_verify_protected_store import obligation, ptest
    elic = to_requirements(p)
    with_request(p)
    rid, apr = approved_requirement(p, elic)
    p.grant(apr)
    p.fire("requirement", rid, "Q02")
    orphan = f"{rid}.AC99"                       # a criterion no current requirement names
    body = HIDDEN.encode()
    ps = ProtectedTestStore(p.prj, lambda: "2026-12-14T10:00:00Z")
    ps.admit(CONTROLLER, ptest(criterion=orphan, body=body, project_id=p.prj, requirement={"id": rid, "version": 1}),
             body, obligation=obligation(criteria=[orphan]), approved_criteria=[orphan], critical=False)
    ref = "QA reference RC-12: a second approval by the same manager is refused with 409 Conflict."
    grader = "def test_hidden_grader_case(client): assert client.get('/audit?since=-1').status_code == 400"
    held = {"qa": [ref], "grader": [grader]}
    task = {"id": new_id("tsk"), "project_id": p.prj, "objective": "build", "requirement_refs": [{"id": rid, "version": 1}],
            "kind": "IMPLEMENTATION", "role": "builder"}
    run = {"id": "run_01ARZ3NDEKTSV4RRFFQ69G5FAV", "project_id": p.prj}

    def src(require=False):
        return plane_protected_of(p.store, lambda pid: ps if pid == p.prj else None, CONTROLLER,
                                  qa_reference_of=lambda pid: held["qa"], grader_material_of=lambda pid: held["grader"],
                                  require_declaration=require)
    p.ctx.protected_of = src()
    assert body in p.ctx.protected_of(p.prj)                               # the orphan test is scanned too
    assert ("read_body", "CONTEXT_LEAK_SCAN", True) in {(r.action, r.purpose, r.allowed) for r in ps.access_log()}
    p.ctx.protected_of = src(require=True)                                 # evaluation: no declaration, no context
    with pytest.raises(PolicyDenied, match="no protected-input declaration"):
        p.ctx.build(run, task)
    declare_protected_inputs(p.eng, p.prj, qa_reference=[ref], grader_material=[grader], actor=SVC,
                             idempotency_key="decl-1")
    p.ctx.scan_evidence = lambda r, scan: record_context_scan(p.eng, r, scan)
    with pytest.raises(PolicyDenied, match="not resolved from authenticated records"):
        p.ctx.build(run, task)            # CP16-06: an evaluation scan never accepts a caller-collection declaration
    p.ctx.protected_of = src()            # (the records path is tests/dev/test_protected_inputs.py); bound as declared
    p.ctx.build(run, task)                                                  # the declared material: built
    rec = thaw(p.proj("record:context_scan", run["id"]).data)
    assert rec["binding"] == {"suite_digest": ps.suite_digest(), "manifest_tests": 1,
                              "declaration": {"id": p.prj, "version": 1, "digest": None, "authorization": None}}
    assert rec["inventory"]["protected_tests"]["count"] == 1 and rec["inventory"]["grader_material"]["count"] == 1
    p.ctx.build(run, task)                                                  # same scan again: no new version
    assert p.proj("record:context_scan", run["id"]).version == 1
    for swap in ({"qa": []}, {"grader": [grader + " # changed"]}, {"qa": [ref, "extra"]}):
        saved = dict(held)
        held.update(swap)
        with pytest.raises(PolicyDenied, match="not the material the project declared"):
            p.ctx.build(run, task)
        held.update(saved)
    p.ctx.protected_of = src()                     # a declaration binds even where it is not required
    held["grader"] = []
    with pytest.raises(PolicyDenied, match="not the material the project declared"):
        p.ctx.build(run, task)
    held["grader"] = [grader]

    def failing(r, scan):
        raise PolicyDenied("evidence store down")
    p.ctx.scan_evidence = failing                  # no durable scan record, no context
    with pytest.raises(PolicyDenied, match="evidence store down"):
        p.ctx(run, task)


@pytest.mark.parametrize("data, kind", [({"kind": "GREENFIELD"}, "GREENFIELD"),
                                        ({"kind": "BROWNFIELD", "repository": "https://example.invalid/r.git"},
                                         "BROWNFIELD"),
                                        ({"kind": "GREENFIELD", "repository": "https://example.invalid/r.git"},
                                         "BROWNFIELD"),
                                        ({}, "BROWNFIELD")])
def test_the_discovery_context_states_the_project_kind_as_the_discovery_check_judges_it(p, data, kind):
    """Batch 23 (A's Haiku run 3): the agent sent brownfield_baseline null because nothing told it the kind. The
    DISCOVERY context names the kind exactly as is_brownfield judges it, and what the report must carry."""
    from asmh.req.proposals import is_brownfield
    to_requirements(p)
    proj = p.proj("project", p.prj)
    full = {**thaw(proj.data), "kind": None, "repository": None}
    full = {k: v for k, v in {**full, **data}.items() if v is not None}
    assert "repository" not in proj.data                     # the flow's project names no repository
    if "kind" in full:
        p.eng.record_data("project", p.prj, {k: full[k] for k in ("kind", "repository") if k in full},
                          expected_version=proj.version, project_id=p.prj, actor=SVC, note="test: project kind")
    else:
        # FR-DT-01: a K5 project always records its kind; one without is refused at write and nothing is committed
        with pytest.raises(EntitySchemaViolation, match="kind"):
            p.eng.record_data("project", p.prj, {"kind": None}, expected_version=proj.version, project_id=p.prj,
                              actor=SVC, note="test: project kind")
        assert p.proj("project", p.prj) == proj
        with p.store.transaction() as u:                     # a project a store held before the K5 check
            u.projections.put(dataclasses.replace(proj, data=freeze(full)), expected_version=proj.version)
    assert is_brownfield(thaw(p.proj("project", p.prj).data)) == (kind == "BROWNFIELD")
    task = {"id": new_id("tsk"), "project_id": p.prj, "kind": "DISCOVERY", "role": "planner", "objective": "discover"}
    blob = json.loads(p.bundles.resolve(p.ctx({"id": "run_01ARZ3NDEKTSV4RRFFQ69G5FAV"}, task)["ref"]))
    assert "project/kind" in blob["contents"], (list(blob["contents"]), blob["manifest"].get("excluded"))
    text = blob["contents"]["project/kind"]
    assert f"Project kind: {kind}" in text
    if kind == "GREENFIELD":
        assert "Omit `brownfield_baseline`" in text and "not even as null" in text
    else:
        assert "MUST carry `brownfield_baseline`" in text and "never invent an index_ref" in text
        if data.get("repository"):
            assert data["repository"] in text
    assert "project" in CONSUMES["DISCOVERY"] and "project" not in CONSUMES["IMPLEMENTATION"]


def _denied_design(p):
    """A DESIGN task, its design record and a reviewer's DENIED REVIEW of exactly that digest (CR-0016)."""
    from asmh.arch.api import design_record_digest
    from tests.dev.test_integration_flow import REVIEWER
    elic = to_requirements(p)
    with_request(p)
    rid, apr = approved_requirement(p, elic)
    p.grant(apr)
    p.fire("requirement", rid, "Q02")
    to_design(p)
    p.tick()
    design = p.task_of("DESIGN")
    did = manual_design(p, {"interfaces": ["POST /expenses/{id}:approve"], "requirements": [rid]}, review=False)
    dig = design_record_digest(p.proj("record:design_compilation", did).data)
    review = p.approvals.request(project_id=p.prj, kind="REVIEW", scope={"action": "approve.REVIEW",
                                 "target": f"artifact/{did}"}, binds={"artifact_digests": [dig]},
                                 subject=("artifact", did), requested_by=SVC, required_role="reviewer")
    p.approvals.deny(review, REVIEWER)
    return design, did, dig, review


def test_a_rework_design_context_states_the_verified_denial_its_findings_and_where_the_denied_design_is(p):
    design, did, dig, review = _denied_design(p)
    findings = {"criteria_without_test_obligation": ["req_01ARZ3NDEKTSV4RRFFQ69G5FAV.AC1"]}
    reason = [{"type": "REVIEW_DENIED", "id": review, "record": did, "digest": dig, "findings": findings}]
    c = contents(p, design)
    assert not [k for k in c["contents"] if k.startswith("rework/")]           # no reason: no rework item
    t = {**thaw(design.data), "id": design.entity_id, "reason": reason}
    blob = json.loads(p.bundles.resolve(p.ctx({"id": "run_01ARZ3NDEKTSV4RRFFQ69G5FAV"}, t)["ref"]))
    text = blob["contents"][f"rework/{review}"]
    ref = f"design_compilation/{did}@1"
    assert ref in blob["contents"] and ref in text and "still the denied version" in text
    assert "criteria_without_test_obligation" in text and dig in text and "`design_compilation.submit`" in text
    entry = next(e for e in blob["manifest"]["items"] if e["ref"] == f"rework/{review}")
    assert entry["pinned"] and entry["kind"] == "DEFECT_REPORT"
    # a reason that does not match the committed denial is never shown
    for bad in ({"digest": "sha256:" + "0" * 64}, {"id": new_id("apr")}, {"record": new_id("art")},
                {"type": "SOMETHING_ELSE"}):
        t2 = {**t, "reason": [{**reason[0], **bad}]}
        blob = json.loads(p.bundles.resolve(p.ctx({"id": "run_01ARZ3NDEKTSV4RRFFQ69G5FAV"}, t2)["ref"]))
        assert not [k for k in blob["contents"] if k.startswith("rework/")], bad
    # the record changed after the denial: the item says so and points at the current version
    rec = p.proj("record:design_compilation", did)
    p.eng.put_record("design_compilation", did, {**thaw(rec.data), "note": "revised"}, project_id=p.prj, actor=SVC,
                     idempotency_key=new_id("evt"), expected_version=rec.version)
    blob = json.loads(p.bundles.resolve(p.ctx({"id": "run_01ARZ3NDEKTSV4RRFFQ69G5FAV"}, t)["ref"]))
    text = blob["contents"][f"rework/{review}"]
    assert "has changed since the denial" in text and f"design_compilation/{did}@2" in text


def test_a_rework_context_is_only_for_the_stage_kinds_that_are_reviewed():
    from asmh.context.api import REWORK_RECORDS
    assert set(REWORK_RECORDS) == {"DESIGN", "RESEARCH", "DISCOVERY", "VERIFICATION_JOB/TEST_AUTHORING"}
    role = {"RESEARCH": "research", "VERIFICATION_JOB/TEST_AUTHORING": "verifier"}
    assert all(REWORK_RECORDS[k][2] in proposal_kinds_for(role.get(k, "planner"), k.split("/")[0])
               for k in REWORK_RECORDS)


def test_every_kind_a_deliverable_names_has_a_phase_1_committer():
    """Real-model run 5: the RESEARCH instruction named research_evidence.add, which no phase 1 owner commits, so the
    run's proposal was refused and it delivered nothing. Every kind an instruction names is committed by an owner."""
    from asmh.req.api import proposal_committers as req_committers
    from asmh.sched.proposals import design_committers, planner_committers
    from asmh.thread.api import proposal_committers as thread_committers
    composed = (set(planner_committers(None, None)) | set(design_committers(None, lambda: None))
                | set(req_committers(None)) | set(thread_committers(None, current_of=lambda *a: None, clock=str)))
    named = {k for text in DELIVERABLES.values() for k in re.findall(r"`([a-z_]+\.[a-z_]+)`", text)} & CONTRACT_KINDS
    assert named <= composed, sorted(named - composed)


def test_only_composed_kinds_are_offered_and_named_in_the_objective():
    from asmh.adapters.api import proposal_kinds_for
    full = proposal_kinds_for("research", "RESEARCH")
    assert "research_evidence.add" in full
    composed = {"research_plan.update", "adr.draft"}
    offered = proposal_kinds_for("research", "RESEARCH", composed)
    assert offered and set(offered) <= composed and "research_evidence.add" not in offered
    text = objective_text({"kind": "RESEARCH", "role": "research"}, offered)
    assert "research_evidence.add" not in text and "`research_plan.update`" in text
    assert proposal_kinds_for("research", "RESEARCH", frozenset()) == []


def test_the_discovery_instruction_states_what_the_discovery_approval_checks():
    """Real-model run 6: a schema-valid report with no journeys or seeds was DENIED by a rule the agent never saw, and
    an instruction naming "risks" led to a top-level `risks` field. The instruction names only schema fields and the
    approval's checks (asmh.evals.operator discovery_report_has_journeys_and_seeds; asmh.req intake persona rule)."""
    text = DELIVERABLES["DISCOVERY"]
    for must in ("journey", "`persona`", "`users[].persona`", "`requirement_seeds`", "`journey_ids`", "`metric_ids`",
                 "no other top-level field", "denied"):
        assert must in text, must
    props = json.loads((Path(__file__).resolve().parents[2]
                        / "asmh/schemas/k5/artifacts/discovery-report.schema.json").read_text())["properties"]
    assert "risks" not in props and "and risks" not in text


def test_a_rework_discovery_context_states_the_verified_denial_and_the_approval_checks(p):
    """CR-0016 amendment 1: a DENIED DISCOVERY approval of the project's current discovery_report_digest opens a
    rework DISCOVERY task (A); its context pins the verified denial and points at the denied report."""
    from tests.dev.test_integration_flow import (OWNER, PROJECT_BUDGET, accept_request, discovery_report,
                                                 fire_project)
    p.prj = new_id("prj")
    ref = accept_request(p.eng, p.prj)
    p.eng.create("project", p.prj, project_id=p.prj, actor=SVC, idempotency_key="c",
                 data=k5_project(**{"project_id": p.prj, "request_accepted": True, "request_ref": ref, "owner": "olivia",
                       "risk_class": "LOW", "budget": PROJECT_BUDGET}))
    fire_project(p.eng, p.prj, "P01", actor=SVC, key="p01")
    p.tick()
    disc = p.task_of("DISCOVERY")
    apr = p.req.submit_discovery({**thaw(disc.data), "id": disc.entity_id}, discovery_report(p.prj), brownfield=False)
    p.approvals.deny(apr, OWNER)
    dig = p.proj("project", p.prj).data["discovery_report_digest"]
    reason = [{"type": "REVIEW_DENIED", "id": apr, "record": p.prj, "digest": dig, "findings": {}}]
    t = {**thaw(disc.data), "id": disc.entity_id, "reason": reason}
    c = json.loads(p.bundles.resolve(p.ctx({"id": "run_01ARZ3NDEKTSV4RRFFQ69G5FAV"}, t)["ref"]))
    text = c["contents"][f"rework/{apr}"]
    assert "DENIED DISCOVERY approval" in text and dig in text and "still the denied version" in text
    assert "discovery-report" in text and "approval records no reasons" in text
    assert "`discovery_report.submit`" in text and "discovery-report" in c["contents"]
    assert "requirement_seeds" in c["contents"]["objective"]                  # the checks it is pointed to
    for bad in ({"digest": "sha256:" + "0" * 64}, {"record": new_id("prj")}, {"id": new_id("apr")}):
        t2 = {**t, "reason": [{**reason[0], **bad}]}
        c = json.loads(p.bundles.resolve(p.ctx({"id": "run_01ARZ3NDEKTSV4RRFFQ69G5FAV"}, t2)["ref"]))
        assert not [k for k in c["contents"] if k.startswith("rework/")], bad


def test_the_elicitation_instruction_names_the_review_rules_and_the_schemas_checkers():
    """Real-model run 7: drafts failed the spec review the run never saw, constraint.add bodies used checker names
    outside the K5 enum, and drafts cited assumptions no earlier report recorded."""
    text = DELIVERABLES["ELICITATION"]
    ent = json.loads((Path(__file__).resolve().parents[2]
                      / "asmh/schemas/k5/entities/constraint.schema.json").read_text())
    assert ent["properties"]["checker"]["properties"]["name"]["enum"]
    from asmh.context.task_context import CONSTRAINT_RULE_PHASE1, CONSTRAINT_RULE_PHASE2
    assert "Do not send `constraint.add`" in CONSTRAINT_RULE_PHASE1 and "CR-0023" in CONSTRAINT_RULE_PHASE1
    assert CONSTRAINT_RULE_PHASE2 in text and "check_kind MANUAL" in text and "rewrite it ONCE" in text      # phase 2
    for must in ("Given", "When", "Then", "observable outcome", "vague", "`quality_characteristic`", "`target`",
                 "title", "`assumption_ids`", "first report", "UNANSWERED"):
        assert must in text, must


def _spec_review_failure(view, project_id):
    """A's asmh.sched.design_stage.spec_review_failure (phase1/ws-a-cp18d 9fcdf0c), copied for this C branch until
    asmh.sched.api exports it: (digest, {verdicts, findings}) of the attached review of a non-PASS DRAFT set."""
    from asmh.sched.design_stage import content_digest       # test only: the digest A's function uses
    drafts = sorted((q for q in view.projections("requirement") if q.data.get("project_id") == project_id
                     and q.state == "DRAFT" and not q.data.get("derived_from")), key=lambda q: q.entity_id)
    if not drafts:
        return None
    reviews = {content_digest({"review": thaw(q.data).get("review") or {},
                               "set": sorted(thaw(q.data).get("review_set") or ())}) for q in drafts}
    if len(reviews) != 1:
        return None
    d = thaw(drafts[0].data)
    review, members = d.get("review") or {}, sorted(d.get("review_set") or ())
    if members != [q.entity_id for q in drafts]:
        return None
    verdicts = {k: review.get(k) for k in ("unambiguity", "completeness", "consistency", "testability")}
    if all(v == "PASS" for v in verdicts.values()):
        return None
    return reviews.pop(), {"verdicts": verdicts, "findings": list(review.get("findings") or [])}


def test_a_spec_review_rework_context_is_verified_against_the_recomputed_failure_and_names_the_drafts(p, monkeypatch):
    """CP18-01 / CR-0016 rev 2: an ELICITATION rework task whose reason is SPEC_REVIEW_FAILED {record <project>,
    digest} gets a pinned item with the verdicts, the findings, the drafts to revise and how to revise them, only when
    recomputing spec_review_failure from committed state gives the same digest. Without the function: fail closed."""
    import asmh.sched.api as sched
    from tests.dev.test_req_proposals import draft_body
    elic = to_requirements(p)
    t = {**thaw(elic.data), "id": elic.entity_id}
    a = p.req.draft(t, draft_body(), idempotency_key="d1")
    b = p.req.draft(t, draft_body(statement="A manager approves an expense of a direct report quickly."),
                    idempotency_key="d2")                                     # same title + a vague term
    p.req.attach_review(p.prj)
    run = {"id": "run_01ARZ3NDEKTSV4RRFFQ69G5FAV"}

    def rework(reason):
        c = json.loads(p.bundles.resolve(p.ctx(run, {**t, "reason": reason})["ref"]))
        return {k: v for k, v in c["contents"].items() if k.startswith("rework/")}

    monkeypatch.delattr(sched, "spec_review_failure", raising=False)
    with p.store.read() as u:
        from asmh.core.api import ReadView
        dig, found = _spec_review_failure(ReadView(u), p.prj)
    reason = [{"type": "SPEC_REVIEW_FAILED", "record": p.prj, "digest": dig, "findings": found}]
    assert rework(reason) == {}                                         # no recomputation available: not shown
    monkeypatch.setattr(sched, "spec_review_failure", _spec_review_failure, raising=False)
    (text,) = rework(reason).values()
    assert found["verdicts"]["consistency"] == "FAIL" and '"consistency":"FAIL"' in text
    assert all(f in text for f in found["findings"]) and "same title" in text
    assert a in text and b in text and "Drafts to revise" in text and "SAME title" in text
    for bad in ({"digest": "sha256:" + "0" * 64}, {"record": new_id("prj")}, {"type": "REVIEW_DENIED"}):
        assert rework([{**reason[0], **bad}]) == {}, bad


def test_a_spec_denial_rework_context_is_verified_by_recomputation_and_names_each_denied_requirement(p, monkeypatch):
    """A's bounded ELICITATION rework after a DENIED SPEC approval (cp18f): the reason {type SPEC_DENIED, record
    <project>, digest, findings} is shown only when asmh.sched.api.spec_denial recomputed from committed state gives the
    same digest; the item names each denied requirement, its approval and the recorded failed checks (none for a human
    denial) and says how to revise (same-title requirement.draft). A's real spec_denial is exercised on its composed
    branch (test_integration_flow); here a stand-in reads the same committed denials."""
    import asmh.sched.api as sched
    from asmh.core.api import ReadView
    from asmh.core.interfaces import record_digest
    from tests.dev.test_integration_flow import OWNER
    elic = to_requirements(p)
    t = {**thaw(elic.data), "id": elic.entity_id}
    rid, apr = approved_requirement(p, elic)
    p.approvals.deny(apr, OWNER)
    checks = {apr: {"testability": "criterion AC1 has no observable outcome"}}

    def spec_denial(view, project_id):                   # stand-in: the committed DENIED SPEC approvals
        found = {}
        for a in view.projections("approval"):
            d = thaw(a.data)
            if a.state == "DENIED" and d.get("kind") == "SPEC" and d.get("project_id") == project_id:
                found[d["subject"]["id"]] = {"approval": a.entity_id, "checks": checks.get(a.entity_id, {})}
        return (record_digest({"spec_denied": {r: f["approval"] for r, f in found.items()}}), found) if found else None

    run = {"id": "run_01ARZ3NDEKTSV4RRFFQ69G5FAV"}

    def rework(reason):
        c = json.loads(p.bundles.resolve(p.ctx(run, {**t, "reason": reason})["ref"]))
        return {k: v for k, v in c["contents"].items() if k.startswith("rework/")}

    monkeypatch.delattr(sched, "spec_denial", raising=False)
    with p.store.read() as u:
        dig, found = spec_denial(ReadView(u), p.prj)
    reason = [{"type": "SPEC_DENIED", "record": p.prj, "digest": dig, "version": 1, "findings": found}]
    assert rework(reason) == {}                                          # nothing to recompute with: not shown
    monkeypatch.setattr(sched, "spec_denial", spec_denial, raising=False)
    (key, text), = rework(reason).items()
    assert key.startswith("rework/spec-denied/") and rid in text and apr in text and '"Approve expense"' in text
    assert "no observable outcome" in text and "SAME title" in text and "elicitation_report.submit" in text
    checks.clear()                                                       # a human denial records no reasons
    with p.store.read() as u:
        dig2, _ = spec_denial(ReadView(u), p.prj)
    (text,) = rework([{**reason[0], "digest": dig2}]).values()
    assert "recorded no reasons" in text
    for bad in ({"digest": "sha256:" + "0" * 64}, {"record": new_id("prj")}, {"type": "SPEC_REVIEW_FAILED"}):
        assert rework([{**reason[0], **bad}]) == {}, bad



def test_a_test_review_rework_context_shows_the_verified_denial_and_never_the_test(p):
    """CR-0016 rev 2 (D cp27): a rework TEST_AUTHORING job after a DENIED TEST_REVIEW. Its reason is shown only when
    the approval is a DENIED TEST_REVIEW of this project for that test handle, binding that body digest and
    requirement, and D's controller record:test_rework named by the task's test_order.rework agrees for this task;
    the item names the denial, requirement and findings, never the protected test body."""
    from asmh.verify.jobs import CONTROLLER, order_verification_job
    from tests.dev.test_integration_flow import REVIEWER
    elic = to_requirements(p)
    with_request(p)
    rid, apr = approved_requirement(p, elic)
    p.grant(apr)
    p.fire("requirement", rid, "Q02")
    handle, body_digest = "pt_handle_1", "sha256:" + "5" * 64
    req = {"id": rid, "version": p.proj("requirement", rid).version}
    review = p.approvals.request(project_id=p.prj, kind="TEST_REVIEW",
                                 scope={"action": "approve.TEST_REVIEW", "target": f"protected_test/{handle}"},
                                 binds={"artifact_digests": [body_digest], "requirement_versions": [req]},
                                 subject=("protected_test", handle), requested_by=SVC, required_role="reviewer")
    p.approvals.deny(review, REVIEWER)
    tid, rec_id = new_id("tsk"), new_id("art")
    findings = {"assertions": "the test asserts only the status code"}
    p.eng.put_record("test_rework", rec_id, {"id": rec_id, "key": "k", "obligation_id": "TO-1", "handle": handle,
                                             "approval": review, "digest": body_digest, "findings": findings,
                                             "attempt": 1, "status": "REWORK_TASK", "task": tid},
                     project_id=p.prj, actor=dict(CONTROLLER), idempotency_key="rw-1")
    reason = [{"type": "REVIEW_DENIED", "id": review, "record": handle, "digest": body_digest, "requirement": req,
               "findings": findings}]
    job = order_verification_job(
        ordered_by=CONTROLLER, task_id=tid, project_id=p.prj, assurance_type="TEST_AUTHORING",
        subject_ref={"artifact_id": rid, "digest": "sha256:" + "1" * 64},
        request_ref={"artifact_id": rid, "digest": "sha256:" + "2" * 64},
        objective="rework the protected test", completion_check="protected_test.submit accepted",
        requirement_refs=[req], risk_class="LOW", budget={"tokens": 1000, "cost_usd": 1.0, "wall_seconds": 60},
        created_at="2026-12-15T03:00:00Z")
    t = {**{k: v for k, v in job.items() if k not in ("version", "state")}, "id": tid,
         "test_order": {"key": "k", "obligation_id": "TO-1", "rework": {"attempt": 1, "record": rec_id}},
         "reason": reason}
    run = {"id": "run_01ARZ3NDEKTSV4RRFFQ69G5FAV"}

    def rework(task):
        c = json.loads(p.bundles.resolve(p.ctx(run, task)["ref"]))
        return {k: v for k, v in c["contents"].items() if k.startswith("rework/")}
    (key, text), = rework(t).items()
    assert key == f"rework/{review}" and "DENIED TEST_REVIEW" in text and handle in text and body_digest in text
    assert rid in text and "TO-1" in text and "only the status code" in text and "protected_test.submit" in text
    assert "is not shown" in text
    for bad in ({"digest": "sha256:" + "6" * 64}, {"record": "pt_other"}, {"id": new_id("apr")},
                {"id": apr}, {"requirement": {"id": rid, "version": req["version"] + 1}}, {"type": "OTHER"}):
        assert rework({**t, "reason": [{**reason[0], **bad}]}) == {}, bad
    assert rework({**t, "test_order": {**t["test_order"], "rework": {"attempt": 2, "record": rec_id}}}) == {}
    assert rework({**t, "id": new_id("tsk")}) == {}                     # the record names another task
    # the protected-leak scan covers the denial item: a finding quoting the denied protected test refuses the context
    from asmh.context.api import plane_protected_of
    from asmh.core.api import PolicyDenied
    from asmh.verify.protected_store import ProtectedTestStore
    body = "def test_second_approval_by_same_manager(client): assert client.post('/x').status_code == 409"
    ps = ProtectedTestStore(p.prj, lambda: "2026-12-15T03:00:00Z")
    p.ctx.protected_of = plane_protected_of(p.store, lambda pid: ps, CONTROLLER, qa_reference_of=lambda pid: [],
                                            grader_material_of=lambda pid: [body])
    rework(t)                                                        # clean findings: built, and the scan was recorded
    assert p.ctx.last_scan["inventory"]["grader_material"]["count"] == 1
    rec = p.proj("record:test_rework", rec_id)
    p.eng.put_record("test_rework", rec_id, {**thaw(rec.data), "findings": {"quote": body}}, project_id=p.prj,
                     actor=dict(CONTROLLER), idempotency_key="rw-2", expected_version=rec.version)
    with pytest.raises(PolicyDenied, match="protected test, reference-criterion or grader material"):
        rework(t)
    p.ctx.protected_of = None                                        # no protected-source port: no rework context
    with pytest.raises(PolicyDenied, match="protected-source port"):
        rework(t)


def test_a_disputed_test_rework_context_shows_the_verified_dispute_and_never_the_test(p):
    """Run 35 (D cp44): a protected test that failed TEST_FAILED on distinct candidates is DISPUTED and one rework
    TEST_AUTHORING job is ordered with reason TEST_DISPUTED. Its context shows the dispute only when D's
    record:test_dispute of this project is DISPUTED for that handle, digest and obligation and D's record:test_rework
    agrees for this task; never the test body, the candidates or their runs."""
    from asmh.verify.jobs import CONTROLLER, order_verification_job
    elic = to_requirements(p)
    with_request(p)
    rid, apr = approved_requirement(p, elic)
    p.grant(apr)
    p.fire("requirement", rid, "Q02")
    handle, body_digest = "pt_handle_9", "sha256:" + "7" * 64
    req = {"id": rid, "version": p.proj("requirement", rid).version}
    cands = ["a" * 40, "b" * 40]
    did, tid, rec_id = new_id("art"), new_id("tsk"), new_id("art")
    p.eng.put_record("test_dispute", did, {"id": did, "obligation_id": "TO-1", "task": new_id("tsk"),
                                           "candidates": cands, "runs": ["run_x", "run_y"], "tests": [body_digest],
                                           "handles": [handle], "criteria": [f"{rid}.AC1"], "status": "DISPUTED"},
                     project_id=p.prj, actor=dict(CONTROLLER), idempotency_key="dis-1")
    findings = {"failed_on_distinct_candidates": 2}
    p.eng.put_record("test_rework", rec_id, {"id": rec_id, "key": "k", "obligation_id": "TO-1", "handle": handle,
                                             "dispute": did, "digest": body_digest, "findings": findings,
                                             "attempt": 1, "status": "REWORK_TASK", "task": tid},
                     project_id=p.prj, actor=dict(CONTROLLER), idempotency_key="rw-d1")
    reason = [{"type": "TEST_DISPUTED", "id": did, "record": handle, "digest": body_digest, "requirement": req,
               "findings": findings}]
    job = order_verification_job(
        ordered_by=CONTROLLER, task_id=tid, project_id=p.prj, assurance_type="TEST_AUTHORING",
        subject_ref={"artifact_id": rid, "digest": "sha256:" + "1" * 64},
        request_ref={"artifact_id": rid, "digest": "sha256:" + "2" * 64},
        objective="rework the disputed test", completion_check="protected_test.submit accepted",
        requirement_refs=[req], risk_class="LOW", budget={"tokens": 1000, "cost_usd": 1.0, "wall_seconds": 60},
        created_at="2026-12-16T13:00:00Z")
    t = {**{k: v for k, v in job.items() if k not in ("version", "state")}, "id": tid,
         "test_order": {"key": "k", "obligation_id": "TO-1", "rework": {"attempt": 1, "record": rec_id, "dispute": did}},
         "reason": reason}
    run = {"id": "run_01ARZ3NDEKTSV4RRFFQ69G5FAV"}

    def rework(task):
        c = json.loads(p.bundles.resolve(p.ctx(run, task)["ref"]))
        return {k: v for k, v in c["contents"].items() if k.startswith("rework/")}
    (key, text), = rework(t).items()
    assert key == f"rework/{did}" and "DISPUTED protected test" in text and handle in text and body_digest in text
    assert rid in text and "TO-1" in text and "2 distinct candidates" in text and f"{rid}.AC1" in text
    assert "is not shown" in text and "protected_test.submit" in text and "stays mandatory" in text
    assert not any(c in text for c in cands) and "run_x" not in text
    for bad in ({"digest": "sha256:" + "6" * 64}, {"record": "pt_other"}, {"id": new_id("art")},
                {"requirement": None}, {"type": "OTHER"}):
        assert rework({**t, "reason": [{**reason[0], **bad}]}) == {}, bad
    assert rework({**t, "test_order": {**t["test_order"], "obligation_id": "TO-2"}}) == {}
    assert rework({**t, "test_order": {**t["test_order"], "rework": {"attempt": 2, "record": rec_id}}}) == {}
    assert rework({**t, "id": new_id("tsk")}) == {}                     # the rework record names another task
    d = p.proj("record:test_dispute", did)
    p.eng.put_record("test_dispute", did, {**thaw(d.data), "status": "RESOLVED"}, project_id=p.prj,
                     actor=dict(CONTROLLER), idempotency_key="dis-2", expected_version=d.version)
    assert rework(t) == {}                                              # no longer DISPUTED: not shown


def test_a_test_authoring_context_carries_its_obligation_interface_and_every_delivery_rule(p):
    """Run 11: 22 protected_test.submit were refused because the test author was never told how to hand back the
    test file (outputs/<name> and {{output:<name>}}) or which values the test fields take. The job's context now
    carries the obligation and interfaces it was ordered on (AUTH-4 allow-list) and a pinned item with every rule
    and this job's exact values; a design record changed since the order gives no obligation item."""
    from asmh.arch.api import design_record_digest
    from asmh.verify.jobs import CONTROLLER, order_verification_job
    from tests.dev.test_integration_flow import DESIGNER, compilation
    elic = to_requirements(p)
    with_request(p)
    rid, apr = approved_requirement(p, elic)
    p.grant(apr)
    p.fire("requirement", rid, "Q02")
    content = compilation(p, ("IF-APPROVE",))
    did = new_id("art")
    rec = p.eng.put_record("design_compilation", did, {"project_id": p.prj, "content": content}, project_id=p.prj,
                           actor=DESIGNER, idempotency_key=new_id("evt"))
    ob = next(o for o in content["test_obligations"] if o.get("tier") == 2)
    tid = new_id("tsk")
    version = p.proj("requirement", rid).data["version"]
    job = order_verification_job(
        ordered_by=CONTROLLER, task_id=tid, project_id=p.prj, assurance_type="TEST_AUTHORING",
        subject_ref={"artifact_id": did, "digest": design_record_digest(rec.data)},
        request_ref={"artifact_id": did, "digest": "sha256:" + "2" * 64}, objective=f"author the test for {ob['id']}",
        completion_check="protected_test.submit accepted", requirement_refs=[{"id": rid, "version": version}],
        risk_class="LOW", budget={"tokens": 1000, "cost_usd": 1.0, "wall_seconds": 60},
        created_at="2026-12-15T09:00:00Z")
    order = {"key": "k", "obligation_id": ob["id"], "design_record": did, "design_digest": design_record_digest(rec.data),
             "criteria": list(ob["criteria"]), "interfaces": list(ob.get("interfaces") or [])}
    t = {**{k: v for k, v in job.items() if k not in ("version", "state")}, "test_order": order}
    run = {"id": "run_01ARZ3NDEKTSV4RRFFQ69G5FAV"}
    c = json.loads(p.bundles.resolve(p.ctx(run, t)["ref"]))["contents"]
    how = c["test-authoring"]
    assert f"test-obligation/{ob['id']}" in c and all(f"interface/{i}" in c for i in order["interfaces"])
    assert "`outputs/<name>`" in how and "{{output:<name>}}" in how and "Never compute or type a digest" in how
    assert f"test.obligation_id = {ob['id']}" in how and f"job_task_id: {tid}" in how and str(ob["criteria"]) in how
    assert f"'id': '{rid}', 'version': {version}" in how and "inputs_digest: sha256:" in how
    assert "contract.polarity NEGATIVE" in how and "saw_candidate: false" in how
    assert "calls the interface's own operation" in how and "every value the Then names" in how and "answers every call alike" in how   # rule 4
    assert "test-environment" not in c                                  # no driver mapping composed: no item
    # run 25: how D's driver runs a black-box test (environment facts), pinned for the job
    p.ctx.test_environment = lambda task: {"runner": "pytest", "target_env": "ASMH_TARGET",
                                           "host_env": "ASMH_TARGET_HOST", "port_env": "ASMH_TARGET_PORT"}
    env = json.loads(p.bundles.resolve(p.ctx(run, t)["ref"]))["contents"]["test-environment"]
    assert 'os.environ["ASMH_TARGET"]' in env and 'int(os.environ["ASMH_TARGET_PORT"])' in env
    assert "Never localhost, 127.0.0.1, a fixed port" in env and "urllib.error.HTTPError" in env
    assert "already up" in env and "standard library only" in env and "pytest" in env
    assert "launch_settings" not in env                                 # CR-0020 not composed: never told
    p.ctx.launch_configuration = True                                   # CR-0020: D's overlay composed
    env = json.loads(p.bundles.resolve(p.ctx(run, t)["ref"]))["contents"]["test-environment"]
    assert TEST_LAUNCH_RULE in env and '`launch` = {"settings": {NAME: "value"}}' in env and "BLACK_BOX" in env
    assert "one fresh product instance per distinct configuration" in env and "default launch" in env
    assert "invalid value" in env and "vacuous" in env and "LD_, PYTHON, ASMH_, DOCKER_, SSL_" in env
    assert TEST_DISK_RULE not in env                                    # CR-0022 not composed: never told
    p.ctx.candidate_disk = True                                         # CR-0022: D's `disk` overlay composed
    env = json.loads(p.bundles.resolve(p.ctx(run, t)["ref"]))["contents"]["test-environment"]
    assert TEST_DISK_RULE in env and TEST_LAUNCH_RULE in env
    p.ctx.candidate_disk = False
    p.ctx.launch_configuration = False
    p.ctx.test_environment = lambda task: {"runner": "pytest"}
    with pytest.raises(ValidationError, match="target_env"):
        p.ctx(run, t)
    p.ctx.test_environment = None
    stale = {**t, "test_order": {**order, "design_digest": "sha256:" + "9" * 64}}
    c = json.loads(p.bundles.resolve(p.ctx(run, stale)["ref"]))["contents"]
    assert not [k for k in c if k.startswith(("test-obligation/", "interface/"))] and "test-authoring" in c


def test_the_planner_sees_observed_run_spend_per_task_kind_and_the_free_project_budget(store):
    """Real-model run 15: an IMPLEMENTATION task budgeted with no evidence was suspended BUDGET_EXHAUSTED. The planner's
    project-parameters item carries this project's run spend per task kind (from the ledger's own run accounts,
    spent + reserved) and the project budget still free (limit - spent - reserved)."""
    from asmh.context.task_context import _spend_view
    from tests.dev.test_budget_ledger import BUDGET, CALL, world
    from tests.dev.test_task_run_machines import PRJ
    w, ctl = world(store)
    def run_of(kind):
        t = w.task("RUNNING", "RUNNING", lease_token=1, lease_id="x#1", lease_expires=2000.0, budget=BUDGET, kind=kind)
        return w.get("task", t).data["current_run_id"]
    runs = [run_of("DESIGN"), run_of("DESIGN"), run_of("PLANNING")]
    for i, (r, tok, usd) in enumerate(zip(runs, (300, 500, 100), (0.2, 0.4, 0.1))):
        a = ctl.ledger.reserve(r, CALL, purpose="model", idempotency_key=f"k{i}")
        ctl.ledger.settle(a, {"tokens": tok, "cost_usd": usd, "wall_seconds": 30})
    ctl.ledger.reserve(runs[2], CALL, purpose="model", idempotency_key="held")      # in flight: counted at its maximum
    with store.read() as u:
        v = _spend_view(u, PRJ)
    d, p = v["observed_run_spend_by_task_kind"]["DESIGN"], v["observed_run_spend_by_task_kind"]["PLANNING"]
    assert d["runs"] == 2 and d["runs_ended"] == 0 and d["max"] == {"tokens": 500, "cost_usd": 0.4, "wall_seconds": 30}
    assert d["total"] == {"tokens": 800, "cost_usd": 0.6, "wall_seconds": 60} and p["max"]["tokens"] == 500
    assert v["project_budget_remaining"] == {"tokens": 3700, "cost_usd": 4.0, "wall_seconds": 3450}
    assert "BUDGET_EXHAUSTED" in v["task_budget_rule"] and "project_budget_remaining" in v["task_budget_rule"]
    # run 22: the gateway's per-call worst-case reservation, from its own reservations, and the rule that a task
    # budget holds at least one on top of the expected spend
    r = v["model_call_reservation"]
    assert r["by_task_kind"]["DESIGN"] == {"calls": 2, "tokens": 400, "cost_usd": 0.3}
    assert r["by_task_kind"]["PLANNING"]["calls"] == 2 and r["largest"]["cost_usd"] == 0.3
    assert "PLUS at least one `model_call_reservation`" in v["task_budget_rule"]
    assert "refuses the call" in v["task_budget_rule"]
    prof = {"max_output_tokens": 64000, "pricing": {"input_per_mtok": 3.0, "output_per_mtok": 15.0}}
    with store.read() as u:
        empty = _spend_view(u, "prj_01ARZ3NDEKTSV4RRFFQ69G5FAX", prof)["model_call_reservation"]
    assert empty["largest"]["tokens"] == 4096 + 64000
    assert empty["largest"]["cost_usd"] == round((4096 * 3.0 * 1.25 + 64000 * 15.0) / 1e6, 6)
    assert empty["profile"]["max_output_tokens"] == 64000
    with store.read() as u:
        assert _spend_view(u, "prj_01ARZ3NDEKTSV4RRFFQ69G5FAX")["observed_run_spend_by_task_kind"] == {}
    with store.read() as u:                                    # the planner's item carries it
        item = TaskContext(store, bundles=None, model_of=None, gateway_allows=None,
                           proposal_kinds_of=None)._parameters(u, PRJ, {}, {})[0]
    assert "observed_run_spend_by_task_kind" in item.text and "project_budget_remaining" in item.text
    assert '"first_increment":true' in item.text                    # CR-0019: no verified baseline yet
    w.eng.put_record("verified_baseline", new_id("art"), {"project_id": PRJ}, project_id=PRJ,
                     actor={"id": "asmh-integration-controller", "kind": "service"}, idempotency_key="vb")
    with store.read() as u:
        item = TaskContext(store, bundles=None, model_of=None, gateway_allows=None,
                           proposal_kinds_of=None)._parameters(u, PRJ, {}, {})[0]
    assert '"first_increment":false' in item.text                   # after the first merged increment
    from asmh.context.task_context import FIRST_INCREMENT_RULE
    assert FIRST_INCREMENT_RULE in DELIVERABLES["PLANNING"] and "CR-0019" in FIRST_INCREMENT_RULE
    assert "EVERY acceptance criterion" in FIRST_INCREMENT_RULE and "depends_on" in FIRST_INCREMENT_RULE


def _delivered(view, task_id):
    """The reader shape of D's asmh.verify.api.delivered_reports (ws-d-cp31): delivered records -> report bodies."""
    out = []
    for r in view.projections("record:defect_report_delivery"):
        if r.data.get("task_id") == task_id:
            rep = view.projection("record:defect_report", r.data.get("report_id"))
            if rep is not None:
                out.append(thaw(rep.data))
    return sorted(out, key=lambda x: (x.get("report_no") or 0, x.get("id")))


def test_a_build_task_retried_after_failed_verification_sees_its_delivered_defect_reports(p):
    """Real-model run 19: D routes a candidate that fails verification to a sanitized defect report and T13; the next
    run of the build task sees the delivered reports, pinned, with the failing criteria's own text and the statement
    that the protected tests are not visible. Undelivered reports, other tasks' and other projects' are not shown."""
    from asmh.verify.api import CONTROLLER
    elic = to_requirements(p)
    with_request(p)
    rid, apr = approved_requirement(p, elic)
    p.grant(apr)
    p.fire("requirement", rid, "Q02")
    rq = p.proj("requirement", rid)
    crit = rq.data["acceptance_criteria"][0]
    tid = new_id("tsk")

    def report(n, task=tid, deliver=True, project=None):
        rep_id = new_id("art")
        p.eng.put_record("defect_report", rep_id, {
            "id": rep_id, "version": 1, "project_id": project or p.prj, "data_class": "SPEC",
            "created_at": "2026-12-15T17:00:00Z", "created_by": dict(CONTROLLER), "task_id": task, "attempt": n,
            "report_no": n, "requirement_ref": {"id": rid, "version": rq.data["version"]},
            "criterion_ref": crit["id"], "failure_class": "LOCAL_DEFECT", "error_class": "HTTP_500",
            "failing_criteria": [crit["id"]]}, project_id=project or p.prj, actor=dict(CONTROLLER),
            idempotency_key=f"r{rep_id}")
        if deliver:
            p.eng.put_record("defect_report_delivery", new_id("art"), {"task_id": task, "report_id": rep_id},
                             project_id=p.prj, actor=dict(CONTROLLER), idempotency_key=f"d{rep_id}")
    p.ctx.delivered_reports = _delivered
    t = {"id": tid, "project_id": p.prj, "kind": "IMPLEMENTATION", "role": "builder", "objective": "build approve",
         "completion_check": "tests pass", "requirement_refs": [{"id": rid, "version": rq.data["version"]}]}
    run = {"id": "run_01ARZ3NDEKTSV4RRFFQ69G5FAV"}

    def defects(task):
        c = json.loads(p.bundles.resolve(p.ctx(run, task)["ref"]))
        return {k: v for k, v in c["contents"].items() if k.startswith("defects/")}
    assert defects(t) == {}
    report(1, deliver=False)
    report(1, task=new_id("tsk"))
    report(1, project="prj_01ARZ3NDEKTSV4RRFFQ69G5FAX")
    assert defects(t) == {}                                   # undelivered, another task's, another project's
    report(1)
    report(2)
    (text,) = defects(t).values()
    assert "Independent verification refused your previous candidate" in text and "2 defect report(s)" in text
    assert "report 1 (attempt 1)" in text and "report 2 (attempt 2)" in text and "LOCAL_DEFECT" in text
    assert f"criterion {crit['id']} of requirement {rid}" in text and "HTTP_500" in text
    assert f"- {crit['id']}: given {crit['given']}, when {crit['when']}, then {crit['then']}" in text

    # the words of the person who failed the source review of that criterion go with it; an answered or passed one's do not
    def judged(check, state, criterion, at):
        aid = new_id("apr")
        with p.store.transaction() as u:
            u.projections.put(dataclasses.replace(next(iter(u.projections.list("approval"))), entity_id=aid, state=state, version=1, data={
                "project_id": p.prj, "kind": "REVIEW", "created_at": at, "approver": {"kind": "human", "id": "rita"},
                "decision_notes": f"words on {check} at {at}"}))
        p.eng.put_record("judged_review", new_id("art"), {"check": check, "status": "DECIDED", "criteria": [criterion], "approval": aid},
                         project_id=p.prj, actor=dict(CONTROLLER), idempotency_key=aid)

    def words():
        c = json.loads(p.bundles.resolve(p.ctx(run, t)["ref"]))
        return " ".join(v for k, v in c["contents"].items() if k.endswith("/approver-words"))
    judged("L4", "DENIED", crit["id"], "2026-12-15T17:00:00Z")
    judged("other", "DENIED", "crt-other", "2026-12-15T17:00:00Z")
    assert "rita" in words() and "words on L4 at 2026-12-15T17:00:00Z" in words() and "words on other" not in words()
    judged("L4", "GRANTED", crit["id"], "2026-12-15T18:00:00Z")
    assert words() == ""
    assert "protected acceptance tests that found these defects are not visible" in text
    p.ctx.delivered_reports = None
    assert defects(t) == {}                                   # no reader composed: nothing shown


def test_a_build_run_is_told_how_independent_verification_runs_its_product(p):
    """Real-model run 24: the builder's server bound 127.0.0.1 and passed its own checks, but the verifier reaches it
    from another container at http://candidate:8080, so every obligation failed. Every IMPLEMENTATION/REPAIR run gets
    the environment facts from the verifier's product mapping, pinned; other kinds never; a half mapping is refused."""
    env = {"service_command": ["python", "-I", "/ws/server.py"], "service_port": 8080, "host": "candidate",
           "workspace": "/ws", "read_only": True, "user": "non-root"}
    p.ctx.verification_environment = lambda task: env
    to_requirements(p)
    with_request(p)
    t = {"id": new_id("tsk"), "project_id": p.prj, "kind": "IMPLEMENTATION", "role": "builder", "objective": "build",
         "completion_check": "tests pass", "requirement_refs": []}
    run = {"id": "run_01ARZ3NDEKTSV4RRFFQ69G5FAV"}

    def item(task):
        return json.loads(p.bundles.resolve(p.ctx(run, task)["ref"]))["contents"].get("verification-environment")
    text = item(t)
    assert "`python -I /ws/server.py`" in text and "READ-ONLY" in text and "http://candidate:8080" in text
    assert "0.0.0.0" in text and "never only on 127.0.0.1 or localhost" in text and "No PORT" in text
    assert "write nothing under /ws" in text and "/tmp" in text and "non-root" in text
    assert "Startup settings" not in text                               # CR-0020 not composed: never told
    p.ctx.launch_configuration = True
    assert BUILDER_LAUNCH_RULE in item(t) and item(t).startswith(text)
    assert "fresh instance" in item(t) and "declared default when it is unset" in item(t)
    p.ctx.launch_configuration = False
    assert item({**t, "kind": "REPAIR"}) == text
    # run 29: the merge rule with this run's own source branch, never the target
    c = json.loads(p.bundles.resolve(p.ctx(run, t)["ref"]))["contents"]
    rule = c["merge-request-rule"]
    assert f"`source_branch` = `task/{t['id']}/{run['id']}`" in rule and "`target_branch` = `main`" in rule
    assert "Never check out, create, reset or commit to `main`" in rule and "git rev-parse HEAD" in rule
    assert "-c user.name=asmh-builder -c user.email=builder@asmh.invalid commit" in rule
    assert "merge-request-rule" not in json.loads(p.bundles.resolve(
        p.ctx(run, {**t, "kind": "PLANNING", "role": "planner"})["ref"]))["contents"]
    assert item({**t, "kind": "PLANNING", "role": "planner"}) is None
    p.ctx.verification_environment = lambda task: {**env, "host": ""}
    with pytest.raises(ValidationError, match="host"):
        item(t)
    p.ctx.verification_environment = None
    assert item(t) is None


def test_the_planner_sees_why_the_integration_controller_refused_a_verified_build(store):
    """D batch 58: a build task whose candidate the integration controller refused after it SUCCEEDED carries
    integration_refusal {merge_request, reasons} and is invalidated (T20), opening a PLANNING task. The planner's
    context lists each such task of the project with the reasons; tasks without one, or of another project, are not."""
    from tests.dev.test_budget_ledger import world
    from tests.dev.test_task_run_machines import PRJ
    w, _ = world(store)
    bad = w.task("INVALIDATED", kind="IMPLEMENTATION", objective="approve expenses",
                 integration_refusal={"merge_request": "art_01ARZ3NDEKTSV4RRFFQ69G5FAV",
                                      "reasons": ["the source branch of a merge request is never its target branch"]})
    w.task("SUCCEEDED", kind="IMPLEMENTATION", objective="other")
    ctx = TaskContext(store, bundles=None, model_of=None, gateway_allows=None, proposal_kinds_of=None)
    with store.read() as u:
        (item,) = ctx._integration_refusals(u, PRJ, {}, {})
        assert ctx._integration_refusals(u, "prj_01ARZ3NDEKTSV4RRFFQ69G5FAX", {}, {}) == []
    assert item.ref == "integration-refusals" and item.pinned and bad in item.text and "INVALIDATED" in item.text
    assert "art_01ARZ3NDEKTSV4RRFFQ69G5FAV" in item.text and "never its target branch" in item.text
    assert "approve expenses" in item.text and '"other"' not in item.text
    assert "integration_refusals" in CONSUMES["PLANNING"]


def test_the_planner_sees_the_build_tasks_that_exist_and_which_are_in_the_product(store):
    """V-PAA-03: without them a second planner could only plan the whole product again."""
    from tests.dev.test_budget_ledger import world
    from tests.dev.test_task_run_machines import PRJ
    w, _ = world(store)
    ctx = TaskContext(store, bundles=None, model_of=None, gateway_allows=None, proposal_kinds_of=None)
    with store.read() as u:
        assert ctx._build_tasks(u, PRJ, {}, {}) == []
    done = w.task("SUCCEEDED", kind="IMPLEMENTATION", objective="approve expenses", acceptance_criteria_refs=["req_01M9MRT67F3AF3YG7ZXSA47NTW.AC1"])
    todo = w.task("PENDING", kind="REPAIR", objective="mend it")
    w.task("PENDING", kind="DESIGN", objective="design it")
    w.eng.put_record("merge_request", "art_01ARZ3NDEKTSV4RRFFQ69G5FAV", {"project_id": PRJ, "task": done, "status": "MERGED"}, project_id=PRJ,
                     actor={"id": "asmh-integration-controller", "kind": "service"}, idempotency_key="m")
    with store.read() as u:
        (item,) = ctx._build_tasks(u, PRJ, {}, {})
        assert ctx._build_tasks(u, "prj_01ARZ3NDEKTSV4RRFFQ69G5FAX", {}, {}) == []
    rows = {r["task"]: r for r in json.loads(item.text[item.text.index("\n") + 1:])}
    assert set(rows) == {done, todo} and rows[done]["merged"] and not rows[todo]["merged"]
    assert rows[done]["acceptance_criteria_refs"] == ["req_01M9MRT67F3AF3YG7ZXSA47NTW.AC1"] and "build_tasks" in CONSUMES["PLANNING"]


def test_the_launch_setting_texts_name_every_reserved_launch_name_class_of_the_verifier():
    """CR-0020: the reserved names the agents are told match D's asmh.verify.api lists, once D's overlay is composed
    (D batch 66); until then the words in RESERVED_LAUNCH_NAMES are the contract D announced."""
    import asmh.verify.api as verify
    from asmh.context.task_context import RESERVED_LAUNCH_NAMES
    words = " ".join(RESERVED_LAUNCH_NAMES)
    names = getattr(verify, "RESERVED_LAUNCH_NAMES", ("PATH", "HOME", "USER", "LOGNAME", "SHELL", "PWD", "OLDPWD",
                                                      "TMPDIR", "HOSTNAME", "TZ", "TERM", "HTTP_PROXY"))
    prefixes = getattr(verify, "RESERVED_LAUNCH_PREFIXES", ("LD_", "PYTHON", "ASMH_", "DOCKER_"))
    markers = getattr(verify, "RESERVED_LAUNCH_MARKERS", ("KEY", "TOKEN", "SECRET", "PASSWORD", "PASSWD",
                                                          "CREDENTIAL"))
    assert all(n in words for n in names)
    assert all(x in words for x in (*prefixes, *markers)) and "proxy" in words
    for rule in (STARTUP_SETTINGS_RULE, TEST_LAUNCH_RULE):
        assert all(x in rule for x in (*prefixes, *markers))


def test_the_disk_rule_names_exactly_the_cr0022_fields_and_the_no_files_shape():
    """CR-0022 (owner 2026-12-17 02:17 UTC): the test author declares the file effect in `disk` (D's names); the
    controller observes it. The rule states the "0 new files" shape and that the test never asserts files itself."""
    rule = TEST_DISK_RULE
    assert '`disk`' in rule
    for word in (DISK_FIELDS["scope"], *DISK_FIELDS["starts"], *DISK_FIELDS["lists"], DISK_FIELDS["allow_other"]):
        assert f'"{word}"' in rule, word
    assert '"allow_other": false' in rule and "expected.side_effects" in rule and "BLACK_BOX only" in rule
    assert '"created": [], "changed": [] and "removed": []' in rule and "refused at submit" in rule
    assert "never files" in rule
    # owner conditions 1 and 2: final state of the working directory only, never "nothing was ever written"
    assert "only the FINAL state of the working directory" in rule and "never an attempted write" in rule
    assert "nothing outside the working directory" in rule and "transient or attempted writes" in rule


def test_every_kind_a_phase_2_stage_row_names_has_a_committer_on_the_phase_2_plane():
    from asmh.context.task_context import PHASE2_DELIVERABLES
    from tests.dev.test_integration_flow import Platform, ProposalDecider
    from asmh.core.api import InMemoryStateStore
    composed = Platform(InMemoryStateStore(), deployed_phase=2).cp.proposal_pipeline(decide=ProposalDecider()).committers
    later = {"OPERATIONS/INCIDENT", "OPERATIONS/MAINTENANCE", "RESEARCH/REPRODUCTION"}                    # of phases 6 and 5: no such task is made here
    assert set(PHASE2_DELIVERABLES) - later == {"RESEARCH/LEVEL1", "RESEARCH/LEVEL2", "RESEARCH/EXPERIMENT", "VERIFICATION_JOB/CLAIM_CHECK"}
    assert later <= set(PHASE2_DELIVERABLES) and "artifact.register" not in composed
    for key, text in ((k, t) for k, t in PHASE2_DELIVERABLES.items() if k not in later):
        named = set(re.findall(r"`([a-z_]+\.[a-z_]+)`", text)) & CONTRACT_KINDS
        assert named and named <= set(composed), (key, sorted(named - set(composed)))


def test_a_compiled_design_refers_to_the_criteria_instead_of_repeating_their_words():
    from asmh.context.task_context import design_view
    given = "Claims of one cost centre are decided by the line manager of the claimant"
    crit = {"R.AC1": {"id": "R.AC1", "given": given, "when": "approved", "then": "one audit entry"}}
    contract = {"preconditions": [given], "trigger": {"ref": "POST /x"}}
    d = {"nodes": [{"id": "RN-1", "scenarios": [{"criterion": "R.AC1", "steps": [{"given": given, "when": "approved"}]}]}],
         "interfaces": [{"id": "IF-1", "name": given}],
         "test_obligations": [{"id": "T2", "tier": 2, "criteria": ["R.AC1"], "contract": contract},
                              {"id": "T1", "tier": 1, "criteria": ["R.AC1"], "contract": contract}]}
    v = design_view(d, crit)
    assert v["nodes"][0]["scenarios"][0]["steps"][0] == {"given": "[R.AC1 given]", "when": "approved"}
    t2, t1 = v["test_obligations"]
    assert t2["contract"] == {"preconditions": ["[R.AC1 given]"], "trigger": {"ref": "POST /x"}}
    # what the design owner writes (tier 1 obligations, interfaces) is shown exactly as committed
    assert t1 == d["test_obligations"][1] and v["interfaces"] == d["interfaces"] and "criterion_text" in v
    assert design_view(d, {}) == d


def test_the_instructions_follow_the_planes_deployed_phase_and_not_this_codes(p, monkeypatch):
    """Review 4, D-7. The deployed phase is the plane's; nothing an agent writes reaches it."""
    from asmh.context import task_context as T
    rules = {"ELICITATION": [T.NFR_PHASE2_RULE, T.STATUS_CRITERION_RULE, T.CRITERION_COUNT_RULE, T.TEST_SIGHT_RULE, T.CONSTRAINT_RULE_PHASE2], "PLANNING": [T.COMPILED_ORDER_RULE],
             "DESIGN": [T.NFR_PHASE2_RULE, T.CLI_OUTPUT_RULE, T.REALISATION_RULE, T.PROTOCOL_RULE, T.BEHAVIOUR_RULE]}
    for kind in DELIVERABLES:
        t = {"kind": kind, "role": "planner", "objective": "o"}
        one, two = (objective_text(t, [], phase=n) for n in (1, 2))
        assert all(r in two and r not in one for r in rules.get(kind, ())), kind
        assert (one == two) is (kind not in rules), kind
    elic = {"kind": "ELICITATION", "role": "planner", "objective": "o"}
    assert T.CONSTRAINT_RULE_PHASE1 in objective_text(elic, [], phase=1) and "no constraint.add in phase 1" in objective_text(elic, [], phase=1)
    assert T.NFR_PHASE1_RULE in objective_text(elic, [], phase=1) and T.NFR_PHASE1_RULE not in objective_text(elic, [], phase=2)
    run, task = {"id": "run_1"}, {"id": "tsk_1"}
    assert T.PROVENANCE_RULE in T._merge_rule(run, task, 2).text and T.PROVENANCE_RULE not in T._merge_rule(run, task, 1).text

    def context(phase):
        return TaskContext(None, bundles=None, model_of=None, gateway_allows=None, proposal_kinds_of=None, deployed_phase=phase,
                           test_environment=lambda t: {"runner": "pytest", "target_env": {"host_env": "H", "port_env": "P"}},
                           verification_environment=lambda t: {"service_command": ["x"], "host": "candidate", "service_port": 8080, "workspace": "/ws"})
    for phase in (1, 2):
        c = context(phase)
        assert (T.TEST_BEHAVIOUR_RULE in c._test_environment({"kind": "VERIFICATION_JOB"})[0].text) is (phase == 2)
        assert (T.BUILDER_PROTOCOL_RULE in c._verification_environment({"kind": "IMPLEMENTATION"})[0].text) is (phase == 2)


def test_the_phase_2_text_on_quality_targets_says_what_the_gate_measures():
    """The text is this code's constant; what is measured is read from the gate's own reader (quality_route.measures)."""
    import re as _re
    from asmh.context.task_context import NFR_PHASE2_RULE as text
    from asmh.verify.quality_route import MEASURED, UNSEEN, measures

    def how(target):
        return measures({"kind": "NON_FUNCTIONAL", "quality_characteristic": "performance efficiency", "target": target})
    quoted = _re.findall(r"`([^`]+)`", text)
    examples = {q: how(q) for q in quoted if _re.search(r"[<>]=? \d", q)}
    assert list(examples.values()) == ["RESPONSE_TIME", "MEMORY", "THROUGHPUT"], examples
    for stat in ("median", "mean", "max"):
        assert how(f"{stat} response time <= 200 ms") == how(f"{stat} latency < 200 ms") == "RESPONSE_TIME"
    assert how("p95 response time >= 200 ms") is how("peak memory >= 256 MB") is how("throughput <= 50 requests/s") is None
    counted = [q for q in quoted if q in MEASURED]
    assert len(counted) == 6 and all(how(f"{q} <= 10 count") == "TREE" for q in counted)
    assert all(how(f"{q} <= 10 {u}") == "TREE" for q in ("source size", "largest file size") if q in quoted for u in ("bytes", "KB", "MB"))
    assert set(UNSEEN["PRODUCT_JOURNEY"]) == {"RESPONSE_TIME", "MEMORY", "THROUGHPUT"}               # a command line product shows none
    assert how("availability >= 99.9 %") is how("throughput under load >= 50 requests/s") is how("p95 latency <= 200 ms at 50 users") is None


# ----------------------------------------------- V-UC-07: a common number does not take the approver's reason away
UC07_TEST = """def test_units(client):
    r = client.post('/convert', json={'c': 37.5})
    assert r.status_code == 200
    assert r.json()['f'] == 99.5
    assert client.get('/units/kilogram').json()['table'] == 'measurement_units'
    assert client.post('/login', json={'user': 'olivia', 'password': 'right'}).status_code == 429
"""


@pytest.mark.parametrize("said, shown", [
    ("Answer 200 for a good request, not 201.", True), ("The page is slow, load it in under 200 ms.", True),
    ("Split the module, it has 200 lines too many.", True), ("The hidden test expects 200.", True),
    ("The hidden test posts c=37.5 to /convert.", False), ("Status must be 429 at the fourth login.", True),
    ("The table is measurement_units.", False)])
def test_v_uc_07_an_http_status_every_web_test_holds_reveals_nothing(said, shown):
    from asmh.context.task_context import words_reveal
    assert words_reveal(said, [UC07_TEST], ["A POST to /convert returns the result."]) is not shown


@pytest.mark.parametrize("said, shown", [
    ("The total must be 500.", False), ("For 25 pieces at 20 it is 500.", False), ("Answer 404 when nothing is there.", True),
    ("The page has 5000 rows too many.", True), ("The reference is INV-\n7731.", False), ("The reference is INV-7731.", False),
    ("Keep the page.\nSplit the module.", True)])
def test_v_wc_03_a_common_number_is_common_only_as_a_status(said, shown):
    from asmh.context.task_context import words_reveal
    test = ("def test_total(client):\n    response = client.post('http://localhost/orders', json={'qty': 25})\n"
            "    assert response.json()['total'] == 500\n    assert response.json()['ref'] == 'INV-7731'\n"
            "    assert client.get('/orders/9').status_code == 404\n")
    assert words_reveal(said, [test], ["A POST to /orders returns the total."]) is not shown


@pytest.mark.parametrize("line, common", [
    ("assert (r.status_code, r.json()['total']) == (200, 500)", False), ("assert r.status_code == 200 and r.json()['total'] == 500", False),
    ("assert r.status_code == 500 and r.json()['total'] == 500", False), ("assert sum(codes) == 500", False), ("assert x.status_count == 500", False),
    ("assert barcode == 500", False), ("assert total == 500  # status", False), ("assert error_code == 500", False),
    ("assert r.json() == {'status': 'open', 'total': 500}", False), ("f(r.status_code, total, 500)", False),
    ("assert client.get('http://x/y').json()['n'] == 500", False), ("assert r.status_code == 200, 500", False),
    ("assert r.status_code == 500, r.text", True), ("assert r.status == 500 and r.json()['total'] == 7", True), ("assert r['status'] == '500'", True),
    ("assert r.status_code in (200, 500)", True), ("assert r.status_code not in [500, 502]", True), ("assert 500 == r.status_code", True),
    ("self.assertEqual(r.status_code, 500)", True), ("self.assertEqual(500, r.status_code)", True), ("assert_status(r, 500)", True),
    ("abort(500)", True), ("raise HTTPException(500)", True), ("expect(res.status).toBe(500)", True), ('[ "$code" -eq 500 ]', True),
    ("assert line == b'HTTP/1.1 500 Internal'", True), ("respx.get('/x').respond(status_code=500)", True), ("assert exc.value.code == 500", True)])
def test_v_xc_05_only_the_number_that_is_compared_with_a_status_is_common(line, common):
    from asmh.context.task_context import words_reveal
    assert words_reveal("The hidden test expects 500.", [f"def test_x(client):\n    {line}\n"], ["Orders page."]) is not common


@pytest.mark.parametrize("line, said, shown", [
    ("assert r.status_code in (400, 422)", "Bad input answers 400.", True), ("assert r.status_code in (400, 422)", "Bad input answers 422.", True),
    ("assert r.status_code == 409", "A second order answers 409.", True), ("assert r.status_code == 429", "Too many answer 429.", True),
    ("assert r.status_code == 409 and r.json()['left'] == 409", "It is 409.", False),
    ("assert r.status_code in (200, 299)", "It answers 200.", True), ("assert r.status_code in (200, 299)", "It is 299.", False)])      # no HTTP number
def test_v_waa_04_every_number_of_the_http_standard_is_a_status_and_no_other_is(line, said, shown):
    from asmh.context.task_context import words_reveal
    assert words_reveal(said, [f"def test_x(r):\n    {line}\n"], ["Orders page."]) is not shown


_STATUS_CASES = json.loads((Path(__file__).parent / "data/status_number_cases.json").read_text())


@pytest.mark.parametrize("form", [lambda x: x, lambda x: "r = c.get('/x')\n" + x + "\n", lambda x: x.replace("\n", "\r\n")], ids=["alone", "after a request", "crlf"])
@pytest.mark.parametrize("kind,line", [(k, x) for k in ("tells", "common") for x in _STATUS_CASES[k]])
def test_a_common_number_is_common_only_where_the_test_holds_it_as_a_status(kind, line, form):
    """V-ZC-02 (FR-VR-15): the compared elements are paired; a comma beside a status is no comparison."""
    from asmh.context.task_context import words_reveal
    if kind == "tells":
        assert words_reveal("The hidden test expects the total to be 500.", [form(line)], ["Orders page."])
    else:
        assert not words_reveal("A missing page answers 404.", [form(line)], ["Orders page."])


def test_v_xc_05_a_value_over_the_end_of_a_line_whatever_ends_it():
    from asmh.context.task_context import words_reveal
    for end in ("\n", "\r\n", "\r", "\u2028"):
        assert words_reveal(f"The reference is INV-{end}7731.", ["assert ref == 'INV-7731'"])
        assert words_reveal(f"It says 'order not{end} found here'.", ["assert m == 'order not found here'"])


def test_v_xc_05_long_material_is_read_in_a_moment():
    import time

    from asmh.context.task_context import words_reveal
    t0 = time.monotonic()
    for text in ("status" + "'" * 40_000, "status == (" + "200, " * 20_000, "200" + " " * 40_000 + "x", "200 == " + "a." * 20_000,
                 "HTTP" * 10_000 + "(", "a status " * 5_000):
        words_reveal("The page is slow.", [text])
    assert time.monotonic() - t0 < 10


def test_v_uc_07_only_the_sentence_that_tells_something_is_withheld():
    from asmh.context.task_context import WITHHELD_SENTENCE as W, without_revealing, words_reveal

    def rest(said):
        return without_revealing(said, lambda x: words_reveal(x, [UC07_TEST], of=said))
    assert rest("Keep one table. The result for 37.5 must be 99.5. Use kelvin too.\nNo second service.") == \
        f"Keep one table.\n{W}\nUse kelvin too.\nNo second service."
    assert rest("It must be 99.5! So c is 37.5. Fix the page.") == f"{W}\nFix the page."
    assert rest("Read the test. It says 5 and olivia_x.") == "Read the test.\nIt says 5 and olivia_x."      # nothing of it
    # a quotation over several sentences, or nothing left: the words go as a whole
    assert rest("The value is 99.5.") is None
    split = "Look at client.\nPost login json user\nolivia password right."
    assert words_reveal(split, [UC07_TEST]) and rest(split) is None
    # what the sentence before says of a test counts for a short value
    short = "def test_a():\n    assert f(4) == 7\n"
    assert not words_reveal("It gives 7.", [short]) and words_reveal("It gives 7.", [short], of="See the test. It gives 7.")
