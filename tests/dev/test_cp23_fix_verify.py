"""Checkpoint 23 fix wave, full review area "verify" (Fverify-01..04).

* Fverify-01 (P1): routing read only each criterion's given/when/then. The approved requirement's own ``statement``, and
  for a NON_FUNCTIONAL requirement its ``quality_characteristic`` and ``target`` (K5 requirement.schema.json), never
  reached it, so a 200 ms / 50 concurrent clients / Kafka NFR with a plain criterion routed BLACK_BOX_TEST.
  Now every criterion text carries its requirement's binding {id, version, kind, statement, quality_characteristic,
  target} read from the same committed APPROVED record (one builder, asmh.verify.capabilities.criterion_text_entry,
  used by product_loop.criteria_texts, design_stage.approved_criterion_texts and the archive replay's criteria). The
  requirement-level text is scanned like criterion text (every need class), and a NON_FUNCTIONAL requirement, or any
  requirement with a quality characteristic or target, is refused for every phase 1 route (NEED_NFR_ACCEPTANCE, a
  capability gap: P07 escalates it; no phase 1 route measures an NFR acceptance).
* Fverify-02 (P2): SystemVerification.verify(expected=None) skipped the committed-state re-route; verify_task re-routed
  only the ids its caller passed. Both now derive the expected obligation set from committed state and refuse a caller
  set that differs (missing or extra ids) or is absent, before any attempt or verifier call.
* Fverify-03 (P2): the currency readers (verification_versions, system_evidence, product_qualification,
  system_versions) defaulted to the record's own historical environment. ``environment_digest_of`` (and
  system_versions' ``environment_digest``) is now REQUIRED; None means "no live environment": nothing is current. The
  verification plane registers its env-bound readers on the control plane per project (ControlPlane.register_currency;
  T12/T22/P10/P12 read them), and QualifiedTrialRunner refuses a plane whose control-plane currency providers are not
  the plane's readers bound to the plane's own EnvironmentCurrency (plane.currency_problem).
* Fverify-04 (P2): the product-validation environment was image TAG strings. It now carries the image content ids
  (``docker image inspect {{.Id}}`` of the PV runner image and of the browser image, read live, cached for a few
  seconds); an image that cannot be inspected makes the environment Unavailable: product_suite is None (CLI-only
  criterion evidence reads STALE) and the merge check WAITs. A rebuilt image under the same tag changes the digest.

TRUST ANCHORS (owner standing rule). What each check trusts, and who can write it:
* routing: the committed APPROVED requirement record (statement, kind, quality_characteristic, target, criteria,
  version), written by the requirements committer after the owner's approval; the design compilation (agent-written,
  K5-validated; its prose only adds needs); its requirement_versions pins (compared with the binding).
  ABSENT: a binding without the requirement's kind/statement is refused (test_binding_must_carry_the_requirement);
  EMPTY: an empty statement or an unknown kind is refused (same test); OLDER COPY: an NFR target added in a newer
  requirement version than the design pins is refused as stale (test_nfr_target_in_a_newer_version_is_stale);
  CONSISTENT FORGERY: a binding that claims FUNCTIONAL but carries a target, or whose statement names Kafka, is refused
  (test_binding_must_carry_the_requirement, test_functional_statement_needs_are_read); ALTERNATE PATH: both production
  builders and the archive replay give the same binding (test_every_builder_carries_the_requirement_fields), and P07,
  route_coverage and obligation_route refuse the NFR (test_nfr_statement_and_target_are_read_by_routing).
* system/task verification: the committed design compilation and requirement records (task_expected/system_scope from
  committed state), never the caller's ``expected``. ABSENT (expected=None), EMPTY ([]) and SUBSET (one id left out)
  callers are refused (test_system_verify_derives_expected_from_committed_state,
  test_verify_task_refuses_a_caller_expected_set_that_differs_from_committed_state).
* environment currency: the live executor identity (EnvironmentCurrency), never the record. ABSENT provider:
  TypeError at composition, None provider: STALE (test_currency_readers_require_a_live_environment_provider);
  ALTERNATE ROUTE: a control-plane provider other than the plane's env-bound reader is refused by the qualified runner
  (test_control_plane_currency_is_the_planes_env_bound_reader).
* PV environment: the live image content id of each tag (Docker daemon). ABSENT (not inspectable): Unavailable /
  STALE / WAIT; OLDER COPY / REBUILT SAME TAG: another digest (test_pv_environment_binds_image_content).
  Residual: a Docker daemon that lies about image ids is outside the trust boundary (the same anchor as the verifier
  executor's identity)."""
from __future__ import annotations

import inspect
from types import SimpleNamespace

import pytest

from asmh.core.api import PolicyDenied, ReadView, Unavailable
from asmh.sched import design_stage as DS
from asmh.verify import capabilities as CAP
from asmh.verify.capabilities import obligation_route
from asmh.verify.product_loop import criteria_texts as pl_criteria_texts
from tests.dev.test_cp22_route_all_needs import AC, PRJ, R, design, ob
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401 (B's synthetic-key fixtures)
from tests.dev.test_verify_service import needs_grader

NFR_STATEMENT = ("The service shall answer every POST /readings within 200 ms at the 95th percentile, with 50 concurrent "
                 "clients, and publish a reading.created event to Kafka")


class View:
    def __init__(self, reqs):
        self.reqs = reqs

    def projections(self, kind):
        return self.reqs if kind == "requirement" else []


def _req(kind="NON_FUNCTIONAL", version=1, then="the response is 201", **extra):
    data = {"id": R, "version": version, "project_id": PRJ, "title": "Fast readings", "kind": kind,
            "priority": "MANDATORY", "state": "APPROVED", "statement": NFR_STATEMENT,
            "quality_characteristic": "Performance efficiency",
            "target": "p95 latency < 200 ms at 50 concurrent clients",
            "acceptance_criteria": [{"id": AC[1], "given": "a running service", "when": "a client sends POST /readings",
                                     "then": then}]}
    data.update(extra)
    data = {k: v for k, v in data.items() if v is not None}
    return SimpleNamespace(entity_id=R, version=version, state="APPROVED", data=data)


def _route(texts, versions=((R, 1),)):
    o = ob("TO-NFR", ["IF-API"], [AC[1]], trigger=("CALL", "POST /readings"))
    comp = design([o], versions=versions)
    return o, comp, obligation_route(o, comp, criteria_texts=texts)


PLAIN = dict(kind="FUNCTIONAL", statement="A client can record a reading.", quality_characteristic=None, target=None)


# ------------------------------------------------------------------------------------------------ Fverify-01 routing
def test_nfr_statement_and_target_are_read_by_routing():
    """The reviewer's probe: an approved NFR (200 ms p95, 50 concurrent clients, Kafka) with a plain criterion."""
    view = View([_req()])
    for texts in (pl_criteria_texts(view, PRJ), DS.approved_criterion_texts(view, PRJ)):
        o, comp, route = _route(texts)
        assert route[0] is None, route                       # was ('BLACK_BOX_TEST', None): the NFR 'covered'
        assert CAP.route_reason_kind(route[1]) == CAP.CAPABILITY_GAP
        cov = CAP.route_coverage(CAP.BLACK_BOX_TEST, o, comp, criteria_texts=texts)
        assert any(cov.values()), cov
        assert DS.capability_gaps(comp, criteria_texts=texts), "P07 must escalate the NFR as a capability gap"
        for r in (CAP.BLACK_BOX_TEST, CAP.IN_PROCESS_TEST, CAP.PRODUCT_JOURNEY):
            codes = {getattr(w, "code", None) for ws in CAP.route_coverage(r, o, comp, criteria_texts=texts).values()
                     for w in ws}
            assert "NEED_NFR_ACCEPTANCE" in codes, (r, codes)  # refused for every phase 1 route


def test_plain_functional_requirement_still_routes():
    view = View([_req(**PLAIN)])
    for texts in (pl_criteria_texts(view, PRJ), DS.approved_criterion_texts(view, PRJ)):
        _o, _comp, route = _route(texts)
        assert route == (CAP.BLACK_BOX_TEST, None), route


@pytest.mark.parametrize("statement,code", [
    ("A client records a reading and it is published to Kafka.", "NEED_DEPENDENCY"),
    ("A client records a reading; two clients may record readings at the same time.", "NEED_CONCURRENCY"),
    ("A client records a reading within 200 ms.", "NEED_TIMING"),
    ("A client records a reading immediately.", "NEED_CLARIFICATION"),
])
def test_functional_statement_needs_are_read(statement, code):
    """A FUNCTIONAL requirement whose need is written only in its statement (the criterion is plain)."""
    view = View([_req(**dict(PLAIN, statement=statement))])
    for texts in (pl_criteria_texts(view, PRJ), DS.approved_criterion_texts(view, PRJ)):
        o, comp, route = _route(texts)
        assert route[0] is None, (statement, route)
        codes = {getattr(w, "code", None) for ws in CAP.route_coverage(CAP.BLACK_BOX_TEST, o, comp,
                                                                       criteria_texts=texts).values() for w in ws}
        assert code in codes, (statement, codes)


def test_binding_must_carry_the_requirement():
    base = pl_criteria_texts(View([_req(**PLAIN)]), PRJ)[AC[1]]
    assert base["requirement"]["kind"] == "FUNCTIONAL" and base["requirement"]["statement"]
    cases = {
        "ABSENT kind/statement": dict(base, requirement={"id": R, "version": 1}),
        "EMPTY statement": dict(base, requirement=dict(base["requirement"], statement="  ")),
        "unknown kind": dict(base, requirement=dict(base["requirement"], kind="WHATEVER")),
        "FUNCTIONAL with a target": dict(base, requirement=dict(base["requirement"], target="p95 < 200 ms")),
        "FUNCTIONAL with a quality characteristic": dict(base, requirement=dict(base["requirement"],
                                                                                quality_characteristic="Security")),
    }
    for name, t in cases.items():
        _o, _comp, route = _route({AC[1]: t})
        assert route[0] is None, (name, route)


def test_nfr_target_in_a_newer_version_is_stale():
    """OLDER COPY: the design compiled v1 (plain); the requirement is now v2 with an NFR target: stale, refused."""
    texts = pl_criteria_texts(View([_req(version=2)]), PRJ)
    o, comp, route = _route(texts, versions=((R, 1),))
    assert route[0] is None, route
    codes = {w.code for ws in CAP.route_coverage(CAP.BLACK_BOX_TEST, o, comp, criteria_texts=texts).values()
             for w in ws}
    assert {"NEED_CRITERION_CURRENT", "NEED_NFR_ACCEPTANCE"} <= codes, codes


def test_every_builder_carries_the_requirement_fields():
    """ALTERNATE PATH: the production builders and the archive replay's criteria give the same binding."""
    from asmh.evals.run_archive import _criteria
    req = _req()
    a = pl_criteria_texts(View([req]), PRJ)[AC[1]]["requirement"]
    b = DS.approved_criterion_texts(View([req]), PRJ)[AC[1]]["requirement"]
    # checkpoint 23 pass 2 P3-RV-05: the archive replay's _criteria takes the project (evals fix 99492c9) and reads the
    # row's version; the merged test called the old signature and never reached the comparison
    rows = [{"type": "requirement", "state": "APPROVED", "id": R, "entity_id": R, "version": 1, "data": dict(req.data)}]
    c = _criteria(rows, PRJ)[AC[1]]["requirement"]
    for x in (a, b, c):
        assert {k: x.get(k) for k in ("id", "version", "kind", "statement", "quality_characteristic", "target")} == {
            "id": R, "version": 1, "kind": "NON_FUNCTIONAL", "statement": NFR_STATEMENT,
            "quality_characteristic": "Performance efficiency",
            "target": "p95 latency < 200 ms at 50 concurrent clients"}, x


# ------------------------------------------------------------------------------- Fverify-02 committed expected sets
@needs_grader
def test_system_verify_derives_expected_from_committed_state(producer, verifier, tmp_path):  # noqa: F811
    """The reviewer's probe: the composed CP23 fixture, criterion re-approved with the overlap text, then the system job
    with unrouted=[] and expected=None (or [] or a subset): refused before any attempt, never PASS."""
    from asmh.arch.api import current_design_record
    from asmh.verify.api import SystemVerification, system_jobs
    from tests.dev.test_cp23_route_completeness import OVERLAP_THEN, PRODUCT, _patch_criterion
    from tests.dev.test_verify_build_jobs import Build
    b = Build(producer, verifier, tmp_path)
    try:
        b.design()
        (act,) = b.vc.work(b.p.prj, build_job=b.jobs())
        assert act["action"] == "T12", act
        sysv = SystemVerification(b.p.eng, b.verifier, b.vc.publisher, b.p.clock.iso)
        sjobs = system_jobs(b.p.eng, repo_of=lambda pid: b.repo, product_of=lambda pid: PRODUCT,
                            protected_store_of=lambda pid: b.store)
        _patch_criterion(b.p, b.rid, OVERLAP_THEN)
        with b.p.store.read() as u:
            view = ReadView(u)
            comp = DS.compilation_of(current_design_record(view, b.p.prj))[0]
            assert DS.capability_gaps(comp, criteria_texts=DS.approved_criterion_texts(view, b.p.prj))
        kw = sjobs({"request_id": "art_01J00000000000000000000043", "subject": {"machine": "project", "id": b.p.prj}})
        assert kw["unrouted"]
        for n, exp in enumerate((None, [])):
            rid = f"art_01J0000000000000000000005{n}"
            try:
                out = sysv.verify(b.p.prj, rid, **dict(kw, unrouted=[], expected=exp))
            except PolicyDenied as e:
                assert "committed" in str(e), e
            else:
                pytest.fail(f"expected={exp!r} was served: {out['outcome']} {out.get('problems')}")
        with b.p.store.read() as u:
            assert not [r for r in sysv._records(ReadView(u), b.p.prj) if r["request_id"].startswith("art_01J00000000000000000000005")]
    finally:
        b.evidence.close()


@needs_grader
def test_verify_task_refuses_a_caller_expected_set_that_differs_from_committed_state(producer, verifier,  # noqa: F811
                                                                                      tmp_path):
    """Two obligations cover the task's criterion; the second becomes unroutable. A caller that passes only the first
    (SUBSET), none (EMPTY) or an extra id is refused before any attempt; the committed set is re-routed in full."""
    from asmh.verify.protected_store import CONTROLLER
    from tests.dev import test_verify_isolation as TVI
    from tests.dev import test_verify_service as TVS
    from tests.dev.test_cp23_route_completeness import _patch_criterion
    from tests.dev.test_verify_build_jobs import Build
    b = Build(producer, verifier, tmp_path)
    try:
        rec = TVS.ptest(b.crit, TVI.BB_TEST, "TO-TWO")
        rec.update(project_id=b.p.prj, requirement={"id": b.rid, "version": 1}, mode="BLACK_BOX")
        b.store.admit(CONTROLLER, rec, TVI.BB_TEST, critical=False, approved_criteria=[b.crit],
                      obligation={"id": "TO-TWO", "criteria": [b.crit], "contract": {"polarity": "POSITIVE"}})
        b.design([("TO-ADD", 2, [b.crit]), ("TO-TWO", 2, [b.crit])])
        (req,) = b.vc.pending(b.p.prj)
        kw = b.jobs()(req)
        assert sorted(e["id"] for e in kw["expected"]) == ["TO-ADD", "TO-TWO"]
        for exp in ([e for e in kw["expected"] if e["id"] == "TO-ADD"], [],
                    [*kw["expected"], dict(kw["expected"][0], id="TO-EXTRA")]):
            with pytest.raises(PolicyDenied, match="committed"):
                b.vc.verify_task(b.task, **dict(kw, expected=exp))
        assert "attempts" not in str(b.p.proj("task", b.task).data.get("verification_job") or "")
        _patch_criterion(b.p, b.rid, "the response is 201 immediately")
        with pytest.raises(PolicyDenied, match="CP22-05"):
            b.vc.verify_task(b.task, **kw)
    finally:
        b.evidence.close()


# ---------------------------------------------------------------------------------- Fverify-03 environment currency
def test_currency_readers_require_a_live_environment_provider():
    from asmh.verify import build_jobs as BJ
    from asmh.verify import product_qualification as PQ
    from asmh.verify import system as SYS
    for fn in (BJ.verification_versions, SYS.system_evidence, PQ.product_qualification):
        p = inspect.signature(fn).parameters["environment_digest_of"]
        assert p.default is inspect.Parameter.empty, (fn.__name__, p.default)      # was None (record's own)
    p = inspect.signature(SYS.system_versions).parameters["environment_digest"]
    assert p.default is inspect.Parameter.empty, p.default                          # was RECORDED
    OLD = "sha256:" + "0" * 64
    rec = {"candidate": "c" * 40, "candidate_digest": "sha256:" + "1" * 64, "environment_digest": OLD}
    keep = SYS.in_scope_criteria
    SYS.in_scope_criteria = lambda view, pid: ((), {})
    try:
        cur = SYS.system_versions(None, "prj", rec, None, "sha256:" + "2" * 64, None)
    finally:
        SYS.in_scope_criteria = keep
    assert cur.environment_digest is None            # no live environment: nothing is current (never the record's)
    # verification_versions with a None provider: the job's recorded environment is NOT taken
    from asmh.core.api import InMemoryStateStore
    eng = SimpleNamespace(store=InMemoryStateStore())
    vv = BJ.verification_versions(eng, lambda pid: None, policy_digest_of=lambda pid: None, environment_digest_of=None)
    d = {"current_run_id": "run_1", "verification_job": {"run_id": "run_1", "environment_digest": OLD,
                                                         "candidate": "c" * 40}}
    assert vv("prj", d).environment_digest is None


def test_control_plane_currency_is_the_planes_env_bound_reader(store, evidence, tmp_path):  # noqa: F811
    from asmh.evals.production import QualifiedTrialRunner
    from asmh.sched.integration.plane import currency_problem, verification_plane
    from asmh.thread.api import evidence_status
    from asmh.verify.api import system_evidence, verification_versions
    from tests.dev import test_integration_flow as IF
    from tests.dev.test_verification_plane import _ports
    p = IF.Platform(store, evidence=evidence)
    IF.to_implementation(p)
    plane = verification_plane(p.cp, p.prj, **_ports(p, evidence, tmp_path, merges=False, host=None))
    # checkpoint 23 pass 2 P3-RV-05: a plane composed without merges has no `integration` worker, so the runner refused
    # it on CP19-07 before it ever reached the currency check this test is about; a stand-in integration worker lets
    # the runner get to the currency check (the good case below proves it passes there)
    orig = plane.workers
    plane.workers = lambda: {**orig(), "integration": lambda pid: []}
    assert p.cp.currency_ports[p.prj] == (plane.versions, plane.system_evidence)
    assert p.cp.versions_provider(p.prj) is plane.versions                     # T12/T22/P10 read the plane's
    assert currency_problem(p.cp, plane) is None
    good = p.cp.currency_ports[p.prj]
    runner = SimpleNamespace(verification_plane_of=lambda pid: plane, cp=p.cp, qa_signers=None,
                             test_review=SimpleNamespace(bind_product_qualification=lambda *a: None))
    assert sorted(QualifiedTrialRunner._plane_workers(runner, p.prj)) == ["integration", "system", "verification"]
    # ALTERNATE ROUTE: a reader with no live environment, or bound to another environment, is refused
    unbound = verification_versions(p.eng, p.cp.protected_store_of, policy_digest_of=lambda pid: IF.POL,
                                    environment_digest_of=None)
    other_env = verification_versions(p.eng, p.cp.protected_store_of, policy_digest_of=lambda pid: IF.POL,
                                      environment_digest_of=lambda: "sha256:" + "9" * 64)
    for bad in ((unbound, good[1]), (other_env, good[1]),
                (good[0], system_evidence(evidence_store_of=evidence.store, protected_store_of=p.cp.protected_store_of,
                                          evidence_status=evidence_status, policy_digest_of=lambda pid: IF.POL,
                                          environment_digest_of=None))):
        p.cp.currency_ports[p.prj] = bad
        assert currency_problem(p.cp, plane), bad
        runner = SimpleNamespace(verification_plane_of=lambda pid: plane, cp=p.cp, qa_signers=None,
                                 test_review=SimpleNamespace(bind_product_qualification=lambda *a: None))
        with pytest.raises(PolicyDenied, match="currency"):
            QualifiedTrialRunner._plane_workers(runner, p.prj)
    del p.cp.currency_ports[p.prj]                                              # ABSENT
    assert currency_problem(p.cp, plane)
    with pytest.raises(PolicyDenied, match="currency"):
        QualifiedTrialRunner._plane_workers(runner, p.prj)
    # CONSISTENT FORGERY: a wrapper carrying the plane's own environment_digest_of attribute is not the plane's reader
    fake = lambda pid, d: good[0](pid, d)  # noqa: E731
    fake.environment_digest_of = plane.environment.current_digest
    p.cp.currency_ports[p.prj] = (fake, good[1])
    with pytest.raises(PolicyDenied, match="currency"):
        QualifiedTrialRunner._plane_workers(runner, p.prj)
    p.cp.currency_ports[p.prj] = good


from tests.dev.test_integration_flow import evidence, store  # noqa: E402,F401 (fixtures)


# ---------------------------------------------------------------------------------- Fverify-04 PV image identity
def test_pv_environment_binds_image_content():
    from asmh.verify.product_loop import ProductValidation
    from asmh.verify.product_runtime import BROWSER_IMAGE
    ids = {"asmh-eval-runner:dev": "sha256:" + "a" * 64, BROWSER_IMAGE: "sha256:" + "b" * 64}

    def inspect_id(tag):
        if tag not in ids:
            raise Unavailable(f"image {tag} cannot be inspected")
        return ids[tag]
    pv = ProductValidation(engine=None, clock=lambda: "t", services_of=lambda pid: {}, image="asmh-eval-runner:dev")
    pv.image_id_of = inspect_id
    pv.runtime_interfaces = lambda pid: ["API_OPERATION", "UI_VIEW"]
    pv.requirements = lambda pid: SimpleNamespace(digest="sha256:" + "3" * 64)
    pv.registry = lambda pid: SimpleNamespace(active=lambda d: SimpleNamespace(digest="sha256:" + "4" * 64),
                                              current_problems=lambda req, signers=None: [])
    env = pv.environment("prj")
    assert "sha256:" + "a" * 64 in str(env) and "sha256:" + "b" * 64 in str(env), env      # content, not tags only
    before = pv.product_suite("prj")
    ids["asmh-eval-runner:dev"] = "sha256:" + "c" * 64                       # rebuilt PV runner, same tag
    pv._image_ids.clear() if hasattr(pv, "_image_ids") else None
    after_runner = pv.product_suite("prj")
    assert after_runner[0] == before[0] and after_runner[1] != before[1]   # CLI-only evidence of `before` is STALE
    ids[BROWSER_IMAGE] = "sha256:" + "d" * 64                                # rebuilt browser image, same tag
    pv._image_ids.clear() if hasattr(pv, "_image_ids") else None
    assert pv.product_suite("prj")[1] != after_runner[1]
    del ids[BROWSER_IMAGE]                                                   # ABSENT: cannot be inspected
    pv._image_ids.clear() if hasattr(pv, "_image_ids") else None
    with pytest.raises(Unavailable):
        pv.environment("prj")
    assert pv.product_suite("prj") is None                                   # nothing of the PV suite is current
    ok, why, _ = pv.merge_check("prj")("task_1", "t" * 40)
    assert ok is False and why.code == "PV_ENVIRONMENT_UNAVAILABLE"
    from asmh.sched.integration.controller import WAIT, refusal_kind
    assert refusal_kind(why) == WAIT
