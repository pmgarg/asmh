"""Checkpoint 24 round 2 (cp24-x2): composition of the S1.9 / S1.17 verification components into the production plane,
each proven clause by clause on the real ControlPlane (tests.dev.test_integration_flow.Platform / trial, memory and
durable SQLite stores) with the real isolated verifier.

TRUST ANCHORS (owner standing rule), per check:

* AT-FR-VR-07 (``asmh.verify.attempts.regression_problems``) trusts only the ``record:verification_attempt`` versions
  read from the hash-chained EVENT LOG by ``attempts_of`` (never the projection): written by the verification
  controller (actor ``asmh-verification-controller``) in ``finish_attempt``; any other writer, a second terminal version
  or an EXECUTED entry whose environment digest is not its executor's is an attempt problem, and a problem fails the
  check. Probes below: ABSENT (no regression recorded), EMPTY (a FULL_SUITE that ran nothing / no outcomes), OLDER COPY
  (the system record names the attempt it came from; a regression copied from another attempt does not match it),
  ALTERED TOGETHER WITH ITS METADATA (a consistent forged attempt written by a non-controller actor), ALTERNATE PATH (a
  task-scope run offered as the release run, a release run that selected less than the full suite).
* AT-FR-VR-29 (``asmh.verify.test_plan.project_test_plan`` / ``plan_problems`` in the release-scope system run) trusts
  committed state only: B's ``record:risk`` entries, asmh.req's APPROVED NON_FUNCTIONAL requirements, the project's
  committed profile ids (``ControlPlane.active_profiles``), the packaged digest-checked profile bundle, and the
  environments the composed runner object reports (never a record field or the candidate). Probes in
  ``test_fr_vr_29_plan_inputs_trust_anchors`` and the composed test.
* S1.9.3 retry path: see the test's docstring.
"""
from __future__ import annotations

import copy

import pytest

from asmh.core.api import InMemoryStateStore, SqliteStateStore, ValidationError, new_id, thaw
from asmh.verify.api import attempts_of, regression_problems
from tests.dev import test_integration_flow as IF
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401 (B's synthetic-key fixtures)
from tests.dev.test_verify_service import needs_grader
from tests.dev.test_verify_system import s  # noqa: F401 (the built, verified task of test_verify_system)


def _store(kind, tmp_path):
    return InMemoryStateStore() if kind == "memory" else SqliteStateStore(tmp_path / "plane.db")


# ============================================================================== AT-FR-VR-07 (S1.9.1)
@needs_grader
@pytest.mark.parametrize("kind", ["sqlite"])
def test_at_fr_vr_07_each_task_shows_its_affected_set_run_and_the_release_scope_its_full_suite_run(
        kind, tmp_path, producer, verifier, base_registry):  # noqa: F811
    """Proves AT-FR-VR-07 on the composed plane: "evidence shows (a) affected-set runs per task and (b) a full-suite run
    per release candidate".
    The whole phase 1 loop runs on the real ControlPlane driven only by the conductor (verification, system and
    integration workers of asmh.sched.integration.plane, real isolated verifier, B's signed evidence store), to P12.
    (a) Every verified build task's controller-written verification attempt records its regression selection and the
        level 1 outcome of every selected candidate test. No impact analysis exists in phase 1 (C08.3 is S2.1.2), so the
        FR-VR-07 fallback holds: the affected set is the FULL suite, reason "no impact analysis available", every
        candidate test file selected and run (PASS).
    (b) The system verification of the integrated product (K2 P10 -> P12, the release scope in phase 1) records a
        release-scope FULL_SUITE run: every candidate test file at level 1 (PASS) plus the protected suite of every
        in-scope criterion; the system record carries the same selection and names the attempt it came from.
    Trust-anchor probes on the recorded attempts: absent, empty, older copy, consistent forgery by another writer,
    alternate path (task run offered as release run; release run with less than the full suite)."""
    store = _store(kind, tmp_path)
    (tmp_path / "ev").mkdir()
    ev = IF.Evidence(producer, verifier, tmp_path / "ev")
    try:
        p, rec, _op, _agents = IF.trial(store, evidence=ev, rounds=60, work=tmp_path / "w", merges=True,
                                        policy_registry=base_registry)
        _check_fr_vr_07(p, rec)
    finally:
        ev.close()


def _check_fr_vr_07(p, rec):
    from asmh.verify.system import SYSTEM_RECORD
    assert not rec.errors and rec.outcome == "DONE", (rec.errors, rec.outcome, rec.blockers)
    atts = [a for a in attempts_of(p.eng, p.prj) if a["status"] == "EXECUTED"]
    builds = {t.entity_id for t in p.tasks() if t.data.get("kind") in ("IMPLEMENTATION", "REPAIR")}
    task_runs = [a for a in atts if a["data"]["subject"]["kind"] == "task" and a["data"]["subject"]["id"] in builds]
    sys_runs = [a for a in atts if a["data"]["subject"]["kind"] == "system_request"]
    assert task_runs and {a["data"]["subject"]["id"] for a in task_runs} == builds          # (a) one per build task
    for a in task_runs:
        assert regression_problems(a, release=False) == [], (a["id"], regression_problems(a, release=False))
        reg = a["data"]["regression"]
        assert reg["scope"] == "FULL_SUITE" and reg["reason"] == "no impact analysis available" and not reg["release"]
        assert reg["tests"] == reg["suite"] and reg["tests"] and reg["build"] == "PASS"
        assert set(reg["outcomes"].values()) == {"PASS"}
    assert sys_runs                                                                           # (b) the release scope
    for a in sys_runs:
        assert regression_problems(a, release=True) == [], (a["id"], regression_problems(a, release=True))
        reg = a["data"]["regression"]
        assert reg["scope"] == "FULL_SUITE" and reg["release"] and reg["tests"] == reg["suite"] and reg["tests"]
        assert set(reg["outcomes"].values()) == {"PASS"} and a["data"]["evidence_ids"]       # + the protected suite
    records = p.listing(f"record:{SYSTEM_RECORD}")
    assert records and all(r.data["outcome"] == "PASS" for r in records)
    by_id = {a["id"]: a for a in sys_runs}
    for r in records:
        assert thaw(r.data["regression"]) == by_id[r.data["attempt_id"]]["data"]["regression"]

    # ---------------------------------------------------------------- trust-anchor probes
    good = sys_runs[-1]

    def probe(mut, **kw):
        a = copy.deepcopy(good)
        mut(a["data"])
        return regression_problems(a, **kw)
    assert probe(lambda d: d.pop("regression"), release=True)                                   # ABSENT
    assert probe(lambda d: d["regression"].update(tests=[], outcomes={}), release=True)         # EMPTY
    assert probe(lambda d: d["regression"].update(outcomes={}), release=True)                   # ran nothing
    assert probe(lambda d: d["regression"].update(outcomes={t: "NOT_RUN" for t in d["regression"]["tests"]}),
                 release=True)
    older = task_runs[0]                                                                         # OLDER COPY
    assert thaw(records[-1].data["regression"]) != older["data"]["regression"] \
        or records[-1].data["attempt_id"] != older["id"]
    assert regression_problems(older, release=True)              # a task-scope run is never the release run
    assert probe(lambda d: d["regression"].update(scope="SELECTED", tests=d["regression"]["tests"][:1],
                                                  outcomes={}), release=True)                  # ALTERNATE PATH
    # ALTERED TOGETHER WITH ITS METADATA: a consistent forged attempt (STARTED + EXECUTED, full-suite regression)
    # written by anyone but the verification controller is an attempt problem, so it shows nothing
    fid = new_id("art")
    forged = dict(copy.deepcopy(good["data"]))
    actor = {"id": "builder", "kind": "agent_role"}
    p.eng.put_record("verification_attempt", fid, dict(forged, status="STARTED"), project_id=p.prj, actor=actor,
                     idempotency_key=f"forge:{fid}:1")
    p.eng.put_record("verification_attempt", fid, forged, project_id=p.prj, actor=actor,
                     idempotency_key=f"forge:{fid}:2", expected_version=1)
    (f,) = [a for a in attempts_of(p.eng, p.prj) if a["id"] == fid]
    assert regression_problems(f, release=True)


# ============================================================================== AT-FR-VR-29 (S1.17.6)
def _plane_ports(s, tmp_path):
    """The verification plane composed by production code (asmh.sched.integration.plane) on the fixture's real
    ControlPlane, around the fixture's own verification controller and isolated executor."""
    from asmh.sched.integration.plane import verification_plane
    from asmh.thread.api import evidence_status
    from tests.dev.test_verification_plane import _ports
    plane = verification_plane(s.p.cp, s.p.prj, **_ports(s.p, s.evidence, tmp_path, merges=False, host=None,
                                                         controller=s.vc, executor=s.verifier.executor,
                                                         evidence_status=evidence_status))
    assert callable(plane.system.test_plan_of) and callable(plane.system.environments_of)
    # the release-scope run of the fixture (its protected store) takes exactly the plane's composed ports
    s.sys.test_plan_of, s.sys.environments_of = plane.system.test_plan_of, plane.system.environments_of
    return plane


def _make_nfr(s, target="p95 response time <= 200 ms", characteristic="performance efficiency"):
    """Fixture setup only: the project's approved requirement is recorded as a NON_FUNCTIONAL requirement of asmh.req
    with its quality characteristic and target (as an approved NFR draft would carry them)."""
    with s.p.store.transaction() as u:
        pr = u.projections.get("requirement", s.rid)
        d = thaw(pr.data)
        d.update(kind="NON_FUNCTIONAL", quality_characteristic=characteristic, target=target)
        from dataclasses import replace

        from tests.dev.test_verify_build_jobs import _reviewed
        u.projections.put(replace(pr, data=d))
        _reviewed(u, s.rid)


def _risk(s, key="R-TENANT", likelihood="HIGH", impact="HIGH"):
    from asmh.policy.api import RiskRegister
    RiskRegister(s.p.eng, project_id=s.p.prj, now=s.p.clock.iso).register(
        risk_key=key, title="tenant data crosses accounts", source="THREAT_MODEL",
        owner={"id": "alice", "kind": "human"}, likelihood=likelihood, impact=impact, treatment="MITIGATE",
        controls=["tenant-scoped queries"], residual="MEDIUM", review_date="2027-06-01T00:00:00Z",
        actor={"id": "alice", "kind": "human"})


def _system(s, request):
    kw = s.sjobs({"request_id": request, "subject": {"machine": "project", "id": s.p.prj}})
    return s.sys.verify(s.p.prj, request, **kw)


@needs_grader
def test_at_fr_vr_29_missing_e2e_environment_fails_the_web_saas_release_scope_run_never_skipped(s, tmp_path):  # noqa: F811
    """Proves AT-FR-VR-29 (phase 1 acceptance for Web/SaaS; story S1.17.6 "missing E2E environment fails, never
    skipped") on the plane's composition: the verification plane composes the project's risk-based test plan into the
    release-scope system verification, from (a) workstream B's RiskRegister entries (priority, levels, techniques, exit
    criteria per risk), (b) asmh.req's APPROVED NON_FUNCTIONAL requirements with their ISO/IEC 25010 characteristic
    and measurable acceptance, (c) the project's active executable domain profile (web-saas, packaged bundle) and (d) the
    environments the verification runner reports. Clauses:
    (1) with no browser environment reported, browser-e2e (and every domain-mandatory check without its environment)
        is FAIL ENVIRONMENT_UNAVAILABLE and the system verification FAILs (never skipped, never not-applicable), so P12
        (system_evidence_current) cannot hold; the record names the plan digest, its RISK/NFR/PROFILE obligations and
        each check's outcome;
    (2) with every environment reported but no controller result, the checks are UNVERIFIABLE: never PASS (results are
        never assumed);
    (3) an NFR whose target is not a measurable acceptance refuses the plan: the run is UNVERIFIABLE, never PASS;
    (4) a project without a domain profile, risk or NFR keeps the earlier rule (PASS).
    The gate clause (the profile's WEB-* gate items failing at the release gate) is release-bound: cp23 CR draft
    "release-bound gate items" (owner decision pending); not claimed here."""
    from asmh.core.api import ReadView
    from asmh.verify.api import system_evidence
    from asmh.thread.api import evidence_status
    from tests.dev.test_verify_build_jobs import POLICY
    _plane_ports(s, tmp_path)
    # (4) no profile, no risk, no NFR: unchanged
    rec = _system(s, "art_01J00000000000000000000101")
    assert rec["outcome"] == "PASS" and rec["test_plan"]["digest"] is None, rec["problems"]
    # (1) Web/SaaS with a HIGH risk and a measurable NFR; the Docker runner reports no domain environment
    s.p.cp.profiles_of = lambda pid: ("web-saas",)
    _risk(s)
    _make_nfr(s)
    rec = _system(s, "art_01J00000000000000000000102")
    tp = rec["test_plan"]
    assert rec["outcome"] == "FAIL", rec
    assert tp["profile"] == "web-saas" and tp["digest"].startswith("sha256:")  # AT-FR-VR-29: POSITIVE web-saas-executable-profile-active-in-the-release-scope-run
    assert {"TP-R-R-TENANT", f"TP-N-{s.rid}", "TP-P-browser-e2e"} <= set(tp["obligations"])  # AT-FR-VR-29: POSITIVE web-saas-test-plan-derived-from-risk-nfr-and-profile
    assert tp["checks"]["browser-e2e"] == {"outcome": "FAIL", "failure_class": "ENVIRONMENT_UNAVAILABLE"}  # AT-FR-VR-29: NEGATIVE missing-e2e-environment-fails-never-skipped
    assert all(c["outcome"] == "FAIL" for c in tp["checks"].values()) and set(tp["checks"]) == {
        "browser-e2e", "accessibility-scan-wcag-2.2-aa", "api-contract-tests", "multi-tenancy-isolation",
        "load-and-resilience", "asvs-derived-security-requirements"}
    assert any("browser-e2e" in p and "ENVIRONMENT_UNAVAILABLE" in p for p in rec["problems"])
    assert {"obligation_id": "TP-P-browser-e2e", "level": 2, "criterion": None,
            "failure_class": "ENVIRONMENT_UNAVAILABLE"} in rec["failures"]
    read = system_evidence(evidence_store_of=s.evidence.store, protected_store_of=lambda pid: s.store,
                           evidence_status=evidence_status, policy_digest_of=lambda pid: POLICY["digest"],
                           environment_digest_of=s.versions_env)
    with s.p.store.read() as u:
        outs = read(ReadView(u), s.p.prj)
    assert "FAIL" in outs and set(outs) != {"PASS"}                               # P12 cannot hold  AT-FR-VR-29: NEGATIVE missing-environment-system-evidence-cannot-pass
    # (2) the runner reports every environment but no check result exists: UNVERIFIABLE, never PASS
    s.sys.environments_of = lambda: {"browser": True, "product_runtime": True, "load_generator": True}
    rec = _system(s, "art_01J00000000000000000000103")
    assert rec["outcome"] == "UNVERIFIABLE" and {c["outcome"] for c in rec["test_plan"]["checks"].values()} == {
        "UNVERIFIABLE"}
    # (3) an NFR without a measurable acceptance refuses the plan
    _make_nfr(s, target="fast")
    rec = _system(s, "art_01J00000000000000000000104")
    assert rec["outcome"] == "UNVERIFIABLE" and "test plan refused" in " ".join(rec["problems"])
    assert "no metric" in rec["test_plan"]["problem"]  # AT-FR-VR-29: NEGATIVE nfr-without-measurable-acceptance-refuses-the-plan
    # ALTERNATE PATH: a plane on a control plane without the profile reader is refused at composition (fail closed)
    s.p.cp.active_profiles = None
    (tmp_path / "again").mkdir()
    with pytest.raises(ValidationError, match="active_profiles"):
        _plane_ports(s, tmp_path / "again")


def test_fr_vr_29_plan_inputs_trust_anchors(tmp_path):
    """Trust anchors of the FR-VR-29 composition (module doc): the plan reads committed state only.
    ABSENT: a runner that reports nothing has no environment (FAIL); EMPTY: a characteristic outside ISO/IEC 25010 or
    an empty target is no NFR (refused); OLDER COPY: a changed risk register makes the earlier plan not current
    (inputs digest); ALTERED WITH ITS METADATA: only an explicit True counts as an available environment ("yes", 1 do
    not); ALTERNATE PATH: a second executable profile, or a plane on a control plane without the profile reader, is
    refused (fail closed; the plane probe is in the composed test above)."""
    from asmh.core.api import ValidationError as VE
    from asmh.verify import test_plan as TP
    assert TP.runner_environments(object()) == {}                                            # ABSENT
    plan = TP.derive_test_plan("prj_x", [], [], TP.profile_definition_of(("web-saas",)))
    assert {o for o, _c in TP.profile_check_outcomes(plan, TP.runner_environments(object()), {}).values()} == {"FAIL"}

    class Odd:
        def environments(self):
            return {"browser": "yes", "product_runtime": 1, "load_generator": True}
    assert TP.runner_environments(Odd()) == {"browser": False, "product_runtime": False, "load_generator": True}
    for bad in ({"quality_characteristic": "speed", "target": "p95 <= 2 s"},
                {"quality_characteristic": "reliability", "target": ""}):                   # EMPTY / not 25010
        n = TP.nfr_of_requirement("req_1", bad)
        assert TP.nfr_problems(n)
        with pytest.raises(VE):
            TP.derive_test_plan("prj_x", [], [n])
    good = TP.nfr_of_requirement("req_1", {"quality_characteristic": "Performance-Efficiency",
                                           "target": "p95 response time <= 200 ms"})
    assert good == {"id": "req_1", "characteristic": "PERFORMANCE_EFFICIENCY", "metric": "p95 response time",
                    "comparator": "<=", "target": 200.0, "unit": "ms"}
    risk = {"risk_key": "R1", "source": "REQUIREMENT", "likelihood": "LOW", "impact": "HIGH", "residual": "LOW"}
    p1 = TP.derive_test_plan("prj_x", [risk], [good])
    assert not TP.plan_current(p1, [dict(risk, likelihood="HIGH")], [good], None)            # OLDER COPY
    assert TP.profile_definition_of(("WEB-SAAS ", "web-saas"))["profile_id"] == "web-saas"     # one profile, normalised
    assert TP.profile_definition_of(("no-such-profile",)) is None                             # not executable: none


# ============================================================================== S1.9.3 (FR-VR-03, FR-VR-04)
BAD_CALC = "def add(a, b):\n    return a - b\n"


def _rebuild(p, t):
    """The scripted builder's retry: tests.dev.test_integration_flow._build, continuing the task's own branch (its
    previous, refused candidate) with the corrected product, as a builder repairs its candidate."""
    from tests.dev import test_verify_service as TVS
    ws, branch = p.work / t.entity_id, f"task/{t.entity_id}"
    TVS.git(p.work, "clone", "-q", str(p.product_repo), str(ws))
    TVS.git(ws, "checkout", "-q", "-B", branch, f"origin/{branch}")
    for k, v in {"calc/__init__.py": TVS.GOOD, "tests/test_calc.py": TVS.VISIBLE, **IF.TRIAL_FILES}.items():
        (ws / k).parent.mkdir(parents=True, exist_ok=True)
        (ws / k).write_text(v)
    TVS.git(ws, "add", "-A")
    TVS.git(ws, "-c", "user.name=b", "-c", "user.email=b@x", "commit", "-q", "-m", f"repair {t.entity_id}")
    TVS.git(ws, "push", "-q", "origin", branch)
    sha = TVS.git(ws, "rev-parse", "HEAD")
    p.repos[t.data["current_run_id"]] = ws
    crit = thaw(t.data["acceptance_criteria_refs"])[0]
    return [("merge.request", "task", {"source_branch": branch, "target_branch": "main", "commit": sha}),
            ("result", None, {"commit": sha, "claims": [f"{crit}: a manager can approve a pending expense"]})]


@needs_grader
def test_s1_9_3_a_failing_builder_candidate_is_reported_retried_and_its_next_run_context_shows_the_report(
        tmp_path, producer, verifier, base_registry):  # noqa: F811
    """S1.9.3 open integration item, $0 scripted model (the model double is the only double; no paid run): on the
    composed plane driven only by the conductor, the builder's FIRST candidate fails a protected obligation (its add
    service subtracts). Proves, clause by clause:
    (1) the task goes VERIFYING -> FAILED_RETRYABLE by K2 T13 with exactly ONE sanitized defect report (requirement,
        criterion, failure class; no test text), delivered by T13's outbox effect (record:defect_report_delivery);
    (2) the scheduler re-readies it by K2 T14 (READY) once the backoff passed, and it is leased again with a new run;
    (3) the NEXT run's context, built by C's TaskContext with D's real reader asmh.verify.api.delivered_reports (as
        asmh.adapters.trial.PiTrial composes it), shows the delivered report and the failing criterion, never test text;
    (4) the second (correct) candidate verifies, its merge request is merged and the loop reaches its verified
        increment (DONE). Failing before (checkpoint 24): the retried run's merge request was closed SUPERSEDED at once
        (the integration checks read the task's candidate from the verification job of the EARLIER run), so P10
        stalled on "SUCCEEDED build tasks not merged"; the merge checks now ignore a verification job of an earlier run
        (trusts: the controller-written job and the K2-maintained current_run_id of the task; an older job is treated
        as no candidate yet, an absent or foreign job as before)."""
    import json
    from asmh.adapters.trial import _delivered_reports
    from asmh.context.bundle import BundleStore
    from asmh.context.api import plane_protected_of
    from asmh.context.task_context import TaskContext
    from asmh.verify.api import CONTROLLER as VCONTROLLER
    from asmh.verify.failure_route import DELIVERY_RECORD, REPORT_RECORD
    from tests.dev import test_verify_service as TVS
    world, calls, seen = [], {"n": 0}, {}
    reader = _delivered_reports()
    assert reader is not None and reader.__module__.startswith("asmh.verify")      # D's reader, not a stand-in

    def build(p, t):
        calls["n"] += 1
        if calls["n"] == 1:                         # the model double's first candidate is wrong
            good, TVS.GOOD = TVS.GOOD, BAD_CALC
            try:
                out = IF._build(p, t)
            finally:
                TVS.GOOD = good
            world[0][1].done.discard(t.entity_id)   # the double answers the task's next run too
            return out
        bundles = BundleStore()
        # as PiTrial composes it: the plane's protected-input inventory (C4) and D's delivered-report reader; the
        # scripted trial has no QA reference or grader material
        protected = plane_protected_of(p.cp.store, p.cp.protected_store_of, VCONTROLLER,
                                       qa_reference_of=lambda _pid: (), grader_material_of=lambda _pid: ())
        from tests.dev.test_runflow import MODEL
        profile = {**MODEL, "data_class_permissions": ["SPEC", "SOURCE_CODE"]}
        ctx = TaskContext(p.store, bundles=bundles, model_of=lambda _t: (MODEL, profile), gateway_allows=lambda _c: True,
                          proposal_kinds_of=lambda _r, _k: (), protected_of=protected, delivered_reports=reader)
        ref = ctx({"id": t.data["current_run_id"]}, {**thaw(t.data), "id": t.entity_id})
        seen["contents"] = json.loads(bundles.resolve(ref["ref"]))["contents"]
        seen["run"] = t.data["current_run_id"]
        # the double's earlier clone of this task keeps its own work tree (its run's), the new run clones afresh
        import shutil
        old = p.work / t.entity_id
        moved = old.with_name(old.name + "-attempt1")
        shutil.move(str(old), str(moved))
        p.repos.update({r: moved for r, w in list(p.repos.items()) if w == old})
        return _rebuild(p, t)

    (tmp_path / "ev").mkdir()
    ev = IF.Evidence(producer, verifier, tmp_path / "ev")
    try:
        p, rec, _op, _agents = IF.trial(InMemoryStateStore(), evidence=ev, rounds=160, work=tmp_path / "w",
                                        merges=True, policy_registry=base_registry, world=world,
                                        script=dict(IF.TRIAL_SCRIPT, IMPLEMENTATION=build),
                                        # the plane's clock moves while the conductor waits (as on a runner), so the
                                        # retry backoff (C03.5) elapses and the scheduler fires T14
                                        conductor_opts={"wait": lambda sec: world[0][0].clock.advance(seconds=sec)})
        assert not rec.errors, rec.errors
        (impl,) = [t for t in p.tasks() if t.data.get("kind") == "IMPLEMENTATION"]
        tid = impl.entity_id
        moves = [e.envelope.get("transition_id") for e in p.store.iter_events()
                 if e.envelope["subject"]["type"] == "task" and e.envelope["subject"]["id"] == tid]
        moves = [m for m in moves if m]
        # (1) + (2): VERIFYING -T13-> FAILED_RETRYABLE -T14-> READY, leased again, verified (T12)
        i13 = moves.index("T13")
        assert moves[i13 - 1] == "T06" and moves[i13 + 1] == "T14" and "T03" in moves[i13 + 2:], moves
        assert moves.count("T13") == 1 and moves[-1] == "T12" and impl.state == "SUCCEEDED", moves
        reports = [r for r in p.listing(f"record:{REPORT_RECORD}") if r.data.get("task_id") == tid]
        assert len(reports) == 1, reports
        rep = thaw(reports[0].data)
        assert rep["failure_class"] and rep["criterion_ref"] and "def test" not in json.dumps(rep)
        (dl,) = [d for d in p.listing(f"record:{DELIVERY_RECORD}") if d.data.get("task_id") == tid]
        assert dl.data["report_id"] == reports[0].entity_id
        # (3) the next run's context shows the delivered report, from D's reader
        assert calls["n"] == 2 and seen["run"] != thaw(impl.data).get("verification_job", {}).get("candidate_run")
        defects = {k: v for k, v in seen["contents"].items() if k.startswith("defects/")}
        (text,) = defects.values()
        assert "Independent verification refused your previous candidate" in text and "1 defect report(s)" in text
        assert f"criterion {rep['criterion_ref']}" in text and str(rep["failure_class"]) in text
        assert "def test" not in text and "assert" not in text
        # (4) the loop still reaches its verified increment
        mrs = [(m.entity_id, m.data.get("status"), m.data.get("requested_commit"), m.data.get("reason"))
               for m in p.listing("record:merge_request")]
        acks = [a for a in _agents.acks if a[1] == "merge.request"]
        assert rec.outcome == "DONE", (rec.outcome, mrs, acks, rec.blockers)
    finally:
        ev.close()
