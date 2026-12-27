"""build_jobs: the build_job port of VerificationController.work (C13.2, K2 T12) on A's composed control plane.

An IMPLEMENTATION task in VERIFYING is verified end to end by one worker turn: the candidate is the commit of the task's
current run result, expected obligations are the CURRENT design compilation's obligations covering the task's criteria, the
plan's build and test interface come from the controller's product configuration, the protected black-box test runs against
the candidate in the isolated Docker executor, evidence is signed into B's store, the obligation set recorded and T12 fired
as the controller; the composed guards let it succeed. Missing inputs leave the request WAITING with nothing recorded."""
from __future__ import annotations

import pytest

from asmh.core.api import InMemoryStateStore, new_id, thaw
from asmh.verify.api import EvidencePublisher, ProtectedTestStore, build_jobs, verification_versions
from asmh.verify.build_jobs import claims_of
from asmh.verify.protected_store import CONTROLLER
from asmh.verify.service import DockerExecutor, VerifierService
from tests.dev import test_integration_flow as IF
from tests.dev import test_verify_isolation as TVI
from tests.dev import test_verify_service as TVS
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401 (B's synthetic-key fixtures)
from tests.dev.test_verify_service import needs_grader
from tests.dev.test_verify_test_jobs import compilation

POLICY = {"version": "1.0.0-phase1.1", "digest": "sha256:" + "5" * 64}
PRODUCT = {"build_command": ("python", "-m", "compileall", "-q", "."), "service_command": ("python", "-I", "/ws/server.py"),
           "service_port": 8080, "timeout_s": 60}


class Build:
    def __init__(self, producer, verifier, tmp_path):  # noqa: F811
        self.evidence = IF.Evidence(producer, verifier, tmp_path)
        self.evidence.versions = lambda pid, task_data: self.versions(pid, task_data)   # composed below
        self.p = IF.Platform(InMemoryStateStore(), evidence=self.evidence)
        self.rid, self.task = IF.to_implementation(self.p)
        self.crit = f"{self.rid}.AC1"
        self.p.tick()
        tok = IF.run_task(self.p, self.task)
        self.p.fire("task", self.task, "T06", IF.RUNTIME, token=tok)
        self.store = ProtectedTestStore(self.p.prj, lambda: "2026-12-13T10:00:00Z")
        rec = TVS.ptest(self.crit, TVI.BB_TEST, "TO-ADD")
        rec.update(project_id=self.p.prj, requirement={"id": self.rid, "version": 1}, mode="BLACK_BOX")
        self.store.admit(CONTROLLER, rec, TVI.BB_TEST, critical=False, approved_criteria=[self.crit],
                         obligation={"id": "TO-ADD", "criteria": [self.crit], "contract": {"polarity": "POSITIVE"}})
        (tmp_path / "work").mkdir(exist_ok=True)
        self.verifier = VerifierService(DockerExecutor(), self.store, tmp_path / "work")
        pub = EvidencePublisher(producer, self.evidence.store(self.p.prj), self.p.prj, self.p.clock.iso, POLICY, "0.1.0")
        self.vc = self.p.cp.verification(self.verifier, pub)
        self.p.clock.advance(days=30)                              # outbox rows are stamped with wall time
        self.p.cp.dispatcher.drain()                               # verification.enqueue -> the controller's request
        self.repo, self.sha = TVS.make_repo(tmp_path, TVS.GOOD, {"server.py": TVI.SERVER % {"probes": [], "skew": 0}})
        self.result = {"commit": self.sha, "claims": [f"{self.crit}: a manager can approve a pending expense"]}

        # B's current_versions_of from committed state: what the controller's job recorded + requirements + store now
        # (checkpoint 23 Fverify-03 setup: the live environment is a required port: this fixture's Docker executor's
        # identity read now, never the job's recorded digest)
        from asmh.core.api import record_digest
        self.versions = verification_versions(self.p.eng, lambda pid: self.store if pid == self.p.prj else None,
                                              policy_digest_of=lambda pid: POLICY["digest"],
                                              environment_digest_of=self.versions_env)

    def versions_env(self):
        from asmh.core.api import record_digest
        return record_digest(self.verifier.executor.identity())

    def design(self, obligations=None):
        obligations = obligations or [("TO-ADD", 2, [self.crit])]
        self.approve_criteria({c for _o, _t, cs in obligations for c in cs})
        c = compilation(self.p.prj, self.rid, obligations)
        # CP23 (CP22-05) setup: a design pins every APPROVED requirement version (as P07's requirement_version_problems
        # requires); task and system verification now refuse an obligation whose criterion is not current under it
        from asmh.core.api import ReadView
        from asmh.sched import design_stage as DS
        with self.p.store.read() as u:
            c["requirement_versions"] = [{"id": k, "version": v} for k, v in
                                         sorted(DS.approved_requirement_versions(ReadView(u), self.p.prj).items())]
        IF.manual_design(self.p, c, review=False)

    def approve_criteria(self, ids):
        """CP23 (CP22-05) setup: a criterion of the task's own requirement that a fixture obligation covers is an
        approved criterion of it, with given/when/then (routing refuses an unknown criterion)."""
        from dataclasses import replace
        own = sorted(c for c in ids if c.startswith(f"{self.rid}."))
        with self.p.store.transaction() as u:
            pr = u.projections.get("requirement", self.rid)
            d = thaw(pr.data)
            have = {a.get("id") for a in d.get("acceptance_criteria") or ()}
            add = [dict(IF.crit(), id=c) for c in own if c not in have]
            if add:
                d["acceptance_criteria"] = [*(d.get("acceptance_criteria") or ()), *add]
                d["criteria"] = sorted({*(d.get("criteria") or ()), *(a["id"] for a in add)})
                u.projections.put(replace(pr, data=d))
                _reviewed(u, self.rid)                      # what is approved was reviewed with this content (VER-06)

    def jobs(self, **over):
        kw = dict(repo_of=lambda d: self.repo, product_of=lambda pid: PRODUCT,
                  protected_store_of=lambda pid: self.store if pid == self.p.prj else None,
                  run_result_of=lambda view, d, run_id: self.result if run_id == d.get("current_run_id") else None)
        kw.update(over)
        return build_jobs(self.p.eng, **kw)


def commit_design(p, rid, obligation_ids):
    """Checkpoint 23 Fverify-02 setup: verify_task verifies the expected obligation set derived from committed state
    (the task's criteria under the CURRENT design), never a caller's list. A fixture that verifies obligations
    ``obligation_ids`` commits the design that expects exactly them (tier 2, covering the task's criterion)."""
    from asmh.core.api import ReadView
    from asmh.sched import design_stage as DS
    c = compilation(p.prj, rid, [(o, 2, [f"{rid}.AC1"]) for o in obligation_ids])
    with p.store.read() as u:
        c["requirement_versions"] = [{"id": k, "version": v} for k, v in
                                     sorted(DS.approved_requirement_versions(ReadView(u), p.prj).items())]
    IF.manual_design(p, c, review=False)


@pytest.fixture
def b(producer, verifier, tmp_path):  # noqa: F811
    x = Build(producer, verifier, tmp_path)
    yield x
    x.evidence.close()


def test_claims_name_the_criterion_they_claim():
    c = "req_01J00000000000000000000001.AC1"
    assert claims_of({"claims": [f"{c} passes", "all tests pass", f"{c} and {c[:-1]}2"]}, (c, c[:-1] + "2")) == (
        {"text": f"{c} passes", "criterion": c}, {"text": "all tests pass", "criterion": None},
        {"text": f"{c} and {c[:-1]}2", "criterion": None})


@needs_grader
def test_one_worker_turn_verifies_the_build_task_end_to_end_and_t12_succeeds(b):
    b.design()
    (act,) = b.vc.work(b.p.prj, build_job=b.jobs())
    assert act["action"] == "T12" and act["run_outcome"] == "PASS", act
    assert b.p.state("task", b.task) == "SUCCEEDED"
    obs = thaw(b.p.proj("task", b.task).data["obligation_set"])
    assert obs["candidate"] == b.sha and [e["id"] for e in obs["expected"]] == ["TO-ADD"]
    assert obs["expected"][0]["requires_controller_observation"] and not obs["gaps"]
    assert {o["channel"] for o in obs["observed"]} == {"CONTROLLER_OBSERVED"} and all(o["current"] for o in obs["observed"])
    job = thaw(b.p.proj("task", b.task).data["verification_job"])
    assert job["candidate"] == b.sha and job["run_id"] == b.p.proj("task", b.task).data["current_run_id"]
    assert b.vc.pending(b.p.prj) == []
    cur = b.versions(b.p.prj, b.p.proj("task", b.task).data)
    assert cur.source_commit == b.sha and job["candidate_digest"] in cur.artifact_digests
    assert cur.environment_digest == job["environment_digest"] and cur.requirements == {b.rid: 1}
    assert cur.suites == {"protected": b.store.suite_digest()} == {job["suite"]["suite_id"]: job["suite"]["digest"]}


@needs_grader
def test_a_changed_protected_suite_makes_the_recorded_evidence_stale_for_t12(b):
    b.design()
    (req,) = b.vc.pending(b.p.prj)
    b.vc.verify_task(b.task, **b.jobs()(req))
    rec = TVS.ptest(b.crit, b"def test_more():\n    assert True\n", "TO-ADD")
    rec.update(project_id=b.p.prj, requirement={"id": b.rid, "version": 1})
    b.store.admit(CONTROLLER, rec, b"def test_more():\n    assert True\n", critical=False, approved_criteria=[b.crit],
                  obligation={"id": "TO-ADD", "criteria": [b.crit], "contract": {"polarity": "POSITIVE"}})
    act = b.vc.complete(b.task)                                   # the suite in force is not the one the run used
    assert act["action"] == "T12_REFUSED" and b.p.state("task", b.task) == "VERIFYING"


def test_versions_name_no_candidate_for_a_job_of_another_run(b):
    d = dict(thaw(b.p.proj("task", b.task).data))
    d["verification_job"] = {"by": "asmh-verification-controller", "run_id": "run_01J00000000000000000000009",
                             "candidate": "a" * 40, "candidate_digest": "sha256:" + "1" * 64}
    cur = b.versions(b.p.prj, d)
    assert cur.source_commit is None and cur.artifact_digests == frozenset()
    # checkpoint 23 Fverify-03: the environment is the live one (required port), never any job's recorded digest; the
    # old assertion (None for another run's job) tested the removed record fallback
    assert cur.environment_digest == b.versions_env() and "environment_digest" not in d["verification_job"]
    assert cur.policy_bundle_digest == POLICY["digest"]


@needs_grader
def test_an_unsupported_claim_is_a_gap_and_t12_is_refused(b):
    b.design()
    b.result = dict(b.result, claims=["everything works"])
    (act,) = b.vc.work(b.p.prj, build_job=b.jobs())
    assert act["action"] == "T12_REFUSED" and any("no_unresolved_gap" in f for f in act["failed"]), act
    # run 19 (D cp31): a refusal that is no failure of the candidate escalates by T10, never stays VERIFYING
    assert act["route"]["action"] == "T10" and b.p.state("task", b.task) == "FAILED_TERMINAL"


def test_missing_inputs_leave_the_request_waiting_with_nothing_recorded(b):
    def waiting(**over):
        (act,) = b.vc.work(b.p.prj, build_job=b.jobs(**over))
        assert act["action"] == "WAITING" and b.p.proj("task", b.task).data.get("obligation_set") is None
    bad = compilation(b.p.prj, b.rid, [("TO-ADD", 2, [b.crit])])
    del bad["artifact_type"]                                                       # the current design record is not K5
    IF.manual_design(b.p, bad, review=False)
    waiting()                                                                      # -> no compilation: nothing to verify
    b.design()
    waiting(run_result_of=lambda view, d, run_id: None)                            # no run result
    waiting(run_result_of=lambda view, d, run_id: {"claims": []})                  # a result without a commit
    waiting(repo_of=lambda d: None)
    waiting(product_of=lambda pid: None)
    waiting(product_of=lambda pid: {"service_command": ["x"]})                      # no build command
    waiting(protected_store_of=lambda pid: None)


def test_the_job_is_derived_from_committed_state(b):
    b.design([("TO-ADD", 2, [b.crit]), ("TO-UNIT", 1, [b.crit]), ("TO-OTHER", 2, ["req_01J00000000000000000000077.AC1"])])
    (req,) = b.vc.pending(b.p.prj)
    kw = b.jobs()(req)
    d = thaw(b.p.proj("task", b.task).data)
    assert kw["candidate"] == b.sha and kw["candidate_run"] == d["current_run_id"] != kw["verifying_run"]
    assert kw["verifying_run"].startswith("run_") and kw["builder"] == {"id": "builder", "kind": "agent_role"}
    assert [(e["id"], e["requires_controller_observation"]) for e in kw["expected"]] == [("TO-ADD", True), ("TO-UNIT", False)]
    assert kw["requirement_versions"] == {b.rid: 1} and kw["suite"] == {"suite_id": "protected", "digest": b.store.suite_digest()}
    p = kw["plan"]
    assert p.task_id == b.task and p.criteria == (b.crit,) and p.service_command == PRODUCT["service_command"]
    assert p.claims == ({"text": b.result["claims"][0], "criterion": b.crit},)
    assert b.jobs()({"subject": {"machine": "task", "id": new_id("tsk")}}) is None


def test_the_plan_names_the_commit_the_task_began_with(b):
    """CR-0088: the redaction check looks at the task's own change, from its recorded checkout. A project that never integrated:
    test_vwb_data_protection.py."""
    from asmh.adapters.workspaces import ACTOR, RECORD
    from asmh.verify.build_jobs import start_commit
    b.design()
    assert start_commit(b.p.eng, b.task, b.p.prj, b.sha) is None
    assert _plan(b).start_commit is None
    b.p.eng.put_record(RECORD, b.task, {"task_id": b.task, "ref": f"inc/{b.task}", "workspace_commit": "3" * 40}, project_id=b.p.prj,
                       actor=ACTOR, idempotency_key="checkout")
    assert _plan(b).start_commit == "3" * 40


def _plan(b):
    return b.jobs()({"subject": {"machine": "task", "id": b.task}, "request_id": "r"})["plan"]


def _set(b, reviewed=True, answer=None, **changes):
    """The requirement with other content, and its decided review of that content (``reviewed``) with this security ``answer``."""
    from dataclasses import replace
    with b.p.store.transaction() as u:
        pr = u.projections.get("requirement", b.rid)
        u.projections.put(replace(pr, data={**thaw(pr.data), **changes}))
        if reviewed:
            _reviewed(u, b.rid, answer)


def _reviewed(u, rid, answer=None):
    """The decided requirement review covers the requirement as it is now."""
    from dataclasses import replace
    from asmh.req.api import spec_binding
    data = u.projections.get("requirement", rid).data
    r = u.projections.get("record:requirement_review", data["quality_review"]["review_id"])
    rec = thaw(r.data)
    rec["set"] = [{**e, "spec_binding": spec_binding(data)} if e["id"] == rid else e for e in rec["set"]]
    if answer is not None:
        rec["security"][rid], rec["security_by"] = {"relevant": answer, "why": "read by a person"}, "PERSON"
    u.projections.put(replace(r, data=rec))


def _security_model(b, tm, *, seq=1, id="art_tm", reviewed_by=None):
    b.p.eng.put_record("threat_model", new_id("art"), {"id": id, "seq": seq, "project_id": b.p.prj, "model": tm,
                       "digest": "x", "author": "a", "reviewed_by": reviewed_by}, project_id=b.p.prj,
                       actor={"id": "c", "kind": "service"}, idempotency_key=f"tm{seq}")


def test_a_security_relevant_change_selects_level_3(b):
    """VER-06 (FR-VR-05, LLD C13.4): the trigger is computed from committed facts at every risk class; before, no plan
    ever set it. The job of a project whose threat model names the interface the task's obligation covers."""
    from asmh.core.api import ReadView
    from asmh.verify.build_jobs import current_design_record, _compilation
    from asmh.verify.service import select_levels
    from tests.dev.test_threat_model import model
    b.design()
    plan = _plan(b)
    assert not plan.security_relevant and plan.risk_class in ("LOW", "MEDIUM")
    with b.p.store.read() as u:
        comp, _why = _compilation(current_design_record(ReadView(u), b.p.prj))
    iface = next(o for o in comp["test_obligations"] if o["id"] == "TO-ADD")["interfaces"][0]
    import json
    _security_model(b, json.loads(json.dumps(model(project_id=b.p.prj)).replace('"api"', json.dumps(iface))))
    plan = _plan(b)
    assert plan.security_relevant and iface in plan.security_reason
    assert 3 in select_levels(task_kind=plan.task_kind, risk_class=plan.risk_class, has_criteria=True,
                              security_relevant=plan.security_relevant)


def test_a_security_quality_requirement_is_security_relevant(b):
    from asmh.core.api import ReadView
    from asmh.verify.build_jobs import security_trigger
    for name, want in (("Performance efficiency", False), ("Security", True), ("security/confidentiality", True),
                       ("Non_Repudiation", True), (None, False)):
        _set(b, quality_characteristic=name)
        with b.p.store.read() as u:
            assert security_trigger(ReadView(u), b.p.prj, [b.crit], None)[0] is want, name


def test_the_answer_of_the_requirement_review_decides_and_a_missing_one_counts_as_yes(b):
    """CR-0084 (owner's choice C): a sentence whose words the rule does not know, a word that means something else, no answer."""
    b.design()
    comp = _design(b)
    _plain(b)
    assert _trigger(b, comp)[0] is False
    odd = "Der Nutzer meldet sich mit seinem Kennwort an."
    _set(b, statement=odd)
    assert _trigger(b, comp)[0] is False                                               # development: only the words answer
    _set(b, answer=True)
    got, why = _trigger(b, comp)
    assert got and "by the answer of" in why and "read by a person" in why
    _set(b, answer=False, statement="The word password is the ninth of the list.")
    got, why = _trigger(b, comp)
    assert got is False and "which a person answered for" in why
    _set(b, reviewed=False, statement="The word password is the tenth of the list.")   # the answer was for other content
    got, why = _trigger(b, comp)
    assert got and "no recorded answer" in why
    _set(b, data_class="SECRET", answer=False)                                         # nobody's no takes back what is certain
    assert _trigger(b, comp)[0] and "SECRET" in _trigger(b, comp)[1]
    _set(b, data_class="SPEC", quality_review=None, reviewed=False)
    assert "no recorded answer" in _trigger(b, comp)[1]


def _trigger(b, comp, criteria=None, project=None):
    from asmh.core.api import ReadView
    from asmh.verify.build_jobs import security_trigger
    with b.p.store.read() as u:
        return security_trigger(ReadView(u), project or b.p.prj, criteria or [b.crit], comp)


def _design(b, interface="api"):
    return {"interfaces": [{"id": interface}, {"id": "csv"}, {"id": "internal"}],
            "test_obligations": [{"id": "TO-ADD", "criteria": [b.crit], "interfaces": [interface]},
                                 {"id": "TO-X", "criteria": ["req_x.AC1"], "interfaces": ["internal"]}]}


def _plain(b):
    """The requirement says nothing of an asset of the threat model."""
    with b.p.store.read() as u:
        plain = [{**thaw(c), "when": "a value is converted", "then": "the result is shown"}
                 for c in u.projections.get("requirement", b.rid).data["acceptance_criteria"]]
    _set(b, title="Convert units", statement="Units are converted.", acceptance_criteria=plain)


def test_a_change_at_an_interface_of_the_threat_model_is_security_relevant(b):
    from tests.dev.test_threat_model import model
    b.design()
    _plain(b)
    comp = _design(b)
    got, why = _trigger(b, comp)
    assert got is False and "the project has no threat model" in why
    _security_model(b, model(project_id=b.p.prj))
    got, why = _trigger(b, comp)
    assert got and "TO-ADD covers interface api" in why
    assert _trigger(b, None)[0] is True and "no person has answered" in _trigger(b, None)[1]
    _set(b, answer=False)
    assert _trigger(b, None)[0] is False and "no design in force" in _trigger(b, None)[1]
    comp["test_obligations"][0]["interfaces"] = ["csv"]                                # inside, in no abuse case
    assert _trigger(b, comp)[0] is False
    _set(b, title="Expense claims of a manager")                                       # an operation on data rated HIGH, at any interface
    got, why = _trigger(b, comp)
    assert got and "rates HIGH" in why
    _set(b, title="Convert units")
    comp["test_obligations"][0]["interfaces"] = ["api"]
    assert _trigger(b, comp, ["req_x.AC1"])[0] is False                                # the change is elsewhere
    assert "no recorded answer" in _trigger(b, comp, project=new_id("prj"))[1]         # another project has no model and no review of it


def test_a_design_that_names_its_interfaces_otherwise_than_the_model_does_not_switch_level_3_off(b):
    """VER-06 left 1: the model (made before the design) says api, the design IF-LOGIN."""
    from tests.dev.test_threat_model import model
    b.design()
    _security_model(b, model(project_id=b.p.prj))
    alone = {**_design(b, "IF-LOGIN"), "test_obligations": _design(b, "IF-LOGIN")["test_obligations"][:1]}
    got, why = _trigger(b, alone)                                                      # the change is the whole design
    assert got and "IF-LOGIN" in why and "['api'] are not in the design" in why
    _plain(b)
    assert "no person has answered" in _trigger(b, _design(b, "IF-LOGIN"))[1]
    _set(b, answer=False)
    got, why = _trigger(b, _design(b, "IF-LOGIN"))                                     # one task of several: what is it about?
    assert got is False and "['api']" in why and "names no asset at them" in why and "named after authentication" in why
    _set(b, title="Expense claims of a manager")                                       # the model's asset of sensitivity HIGH
    got, why = _trigger(b, _design(b, "IF-LOGIN"))
    assert got and "expense claims" in why
    _set(b, title="Convert units")
    comp = _design(b, "IF-LOGIN")
    comp["test_obligations"][0]["interfaces"] = ["csv"]                                # the model knows it, as an internal one
    assert _trigger(b, comp)[0] is False
    comp["interfaces"].append({"id": "api"})                                           # every exposed interface is in the design
    comp["test_obligations"][0]["interfaces"] = ["internal"]
    assert _trigger(b, comp)[0] is False


def test_a_newer_open_model_never_takes_level_3_away(b):
    """V-IB-02: a reviewed model names the interface; an agent's newer, unreviewed one leaves it out."""
    from tests.dev.test_threat_model import model
    b.design()
    _plain(b)
    with_api, without = model(project_id=b.p.prj), model(project_id=b.p.prj)
    without["interfaces"][0]["exposure"] = "INTERNAL"
    without["abuse_cases"] = [{k: v for k, v in a.items() if k != "interface"} for a in without["abuse_cases"]]
    without["data_flows"][0]["crosses"] = []
    comp = _design(b)
    _security_model(b, with_api, seq=1, id="art_a")
    _security_model(b, without, seq=2, id="art_b")
    _security_model(b, with_api, seq=3, id="art_a", reviewed_by="human:sam")
    assert _trigger(b, comp)[0] is True
    _security_model(b, without, seq=4, id="art_c")
    assert _trigger(b, comp)[0] is True
    _security_model(b, without, seq=5, id="art_c", reviewed_by="human:sam")             # a person decided it
    assert _trigger(b, comp)[0] is False
    _security_model(b, with_api, seq=6, id="art_d")                                     # a newer open one may add
    assert _trigger(b, comp)[0] is True


@needs_grader
def test_the_level_1_suite_holds_both_test_file_names(b, tmp_path):
    """VER-08: a builder's `*_test.py` is a test file (mutation.is_test_file) and runs at level 1; `conftest.py` is not."""
    from tests.dev.test_verify_service import GOOD
    b.design()
    b.repo, b.sha = TVS.make_repo(tmp_path / "r2", GOOD, {
        "server.py": TVI.SERVER % {"probes": [], "skew": 0}, "tests/test_a.py": "def test_a():\n    assert True\n",
        "tests/b_test.py": "def test_b():\n    assert False\n", "conftest.py": "", "test_notes.txt": "x"})
    b.result = {"commit": b.sha, "claims": []}
    job = b.jobs()({"subject": {"machine": "task", "id": b.task}, "request_id": "r"})
    run = b.verifier.verify(repo=job["repo"], commit=job["candidate"], plan=job["plan"], builder=job["builder"],
                            candidate_run=job["candidate_run"], verifying_run=job["verifying_run"])
    level1 = {r.check: r.outcome for r in run.results if r.level == 1}
    assert level1.get("tests/b_test.py") == "FAIL" and level1.get("tests/test_a.py") == "PASS"
    assert not {"conftest.py", "test_notes.txt"} & set(level1) and run.outcome == "FAIL"
