"""S1.18.3 and S1.18.4: product validation sessions, defect tickets, regression replay and the APV gate items.

Service logic is tested over the reference kernel's simulated product (fault injection keyed by subject) through the same act()
contract; the real sample product, with the five S1.18.3 seeded defects, runs in the Docker product sandbox (never skipped in CI)."""
from __future__ import annotations

import copy
import json
import shutil
import sys
from dataclasses import dataclass
from pathlib import Path

import pytest

from asmh.core.api import PolicyDenied, ValidationError
from asmh.gates.api import ApplicabilityContext, GateRecords, ItemEvidence, core_catalogue, evaluate_gate
from asmh.verify import journeys as J
from asmh.verify.manifest import RequirementsView, RuntimeManifestRegistry
from asmh.verify.product_store import ProductEvidenceStore
from asmh.verify.product_validation import ASSURANCE_KINDS, ProductValidationService, assurance_report
from asmh.verify.service import CONTROLLER, DockerExecutor, freeze, parse_junit

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "design" / "baseline" / "tools"))
from asmh_ref import product_validation as RPV  # noqa: E402

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_product_runtime import SAMPLE, SERVICES, git, needs_grader  # noqa: E402

PROJECT = "prj_01J00000000000000000000001"
REQ = "req_01J00000000000000000000001"
C1 = f"{REQ}.AC1"
QA = {"kind": "human", "id": "qa-1"}
AGENT = {"kind": "agent_role", "id": "builder"}
ROLES = {"qa-1": {"qa"}, "dev-1": {"developer"}}
CLOCK = lambda: "2026-12-12T12:00:00Z"  # noqa: E731
ENV = {"image": "asmh-eval-runner:dev", "services": ["ledger"]}
REQV = RequirementsView("sha256:" + "1" * 64, (C1,), frozenset({C1}))
GOOD = {"verdict": "PASS"}
SEP = {"network_internal": True}


def full(m):
    base = {"build": {}, "install": {"script": "install.sh"}, "startup": {}, "readiness": {}, "resource_budgets": {}, "monitoring": {},
            "cleanup": {}, "environment": {"network": "DENY_EXCEPT_DECLARED"}, "checks": []}
    out = dict(base, **copy.deepcopy(m))
    out["interfaces"] = dict({"page_views": {}, "cli": [], "devices": []}, **out["interfaces"])
    return out


SIM_MANIFEST = full({
    "profile": {"category": "WEB_APPLICATION", "adapters": ["BROWSER", "API"], "oracles": ["STATE_MODEL"]},
    "dependencies": [{"name": "db", "role": "DATASTORE"}], "interfaces": copy.deepcopy(RPV.SAMPLE_PRODUCT["interfaces"]),
    "journeys": [{"id": "J-add", "criteria": [C1], "mandatory": True,
                  "steps": [{"do": "ui", "control": "add-expense", "body": {"amount": 12, "payer": "alice"}},
                            {"do": "expect_listed", "op": "list_expenses"}, {"do": "restart"},
                            {"do": "expect_listed", "op": "list_expenses"}, {"do": "expect_stored", "entity": "expense"}]}]})


@dataclass
class Snap:
    commit: str


def sim_runner(faults_by_subject, packaged_faults=None):
    def run(snapshot, m, packaged):
        f = set(faults_by_subject.get(snapshot.commit, ())) | (set((packaged_faults or {}).get(snapshot.commit, ())) if packaged else set())
        p = RPV.SimProduct(RPV.SAMPLE_PRODUCT, f, packaged=packaged)
        obs = J.validate(m, p.act)
        return obs, J.derive_product_verdict(obs, m), SEP, f"art:{snapshot.commit}:{packaged}", []
    return run


def service(faults=None, packaged=None, manifest=SIM_MANIFEST, register=True):
    reg = RuntimeManifestRegistry(PROJECT, CLOCK, human_roles=lambda i: ROLES.get(i, ()))
    if register:
        reg.attest_obligations(manifest["journeys"] + manifest["checks"], QA)
        reg.register(manifest, REQV, produced_by=AGENT)
    store = ProductEvidenceStore(PROJECT, CLOCK, human_roles=lambda i: ROLES.get(i, ()))
    return ProductValidationService(PROJECT, CLOCK, reg, store, {}, human_roles=lambda i: ROLES.get(i, ()),
                                    runner=sim_runner(faults or {}, packaged))


# ------------------------------------------------------------------ sessions and stages
def test_apv16_and_disabled_stages_are_refused():
    with pytest.raises(ValidationError, match="no current application runtime manifest"):
        service(register=False).validate(Snap("a"), "INCREMENT", REQV, environment=ENV)
    s = service()
    for stage in ("STAGING", "PRODUCTION_HEALTH"):
        with pytest.raises(PolicyDenied, match="phase 4"):
            s.validate(Snap("a"), stage, REQV, environment=ENV)
    with pytest.raises(ValidationError):
        s.validate(Snap("a"), "SOMEDAY", REQV, environment=ENV)


def test_passing_session_is_a_bound_k5_record_and_evidence_is_protected():
    s = service()
    sess = s.validate(Snap("good"), "RELEASE_CANDIDATE", REQV, environment=ENV)
    r = sess.record
    assert r["verdict"] == "PASS" and r["defect_tickets"] == [] and r["comparisons"]["development_build"]["verdict"] == "PASS"
    assert r["runtime"] == "PRODUCT_SANDBOX" and r["coding_agent_access"] is False
    b = r["binding"]
    assert b["artifact"] == "good" and b["manifest"]["version"] == 1 and b["requirements_digest"] == REQV.digest
    assert r["claims"]["verified"] == [C1] and r["exploration"]["completed"]
    assert s.store.get(QA, "evidence", r["evidence_digest"], purpose="review")["subject"] == "good"
    with pytest.raises(PolicyDenied):
        s.store.get(AGENT, "session", sess.id, purpose="peek")
    assert s.validation_ok("good", "RELEASE_CANDIDATE", REQV, ENV)


@pytest.mark.parametrize("stamp", [1766770000123456789, float("nan"), float("-inf"), "half \ud83d"])
def test_a_correct_product_whose_answers_canonical_json_refuses_passes_and_its_evidence_is_kept(monkeypatch, stamp):
    """SW2-02: a nanosecond time stamp (19 digits) in every listed record raised out of validate and ended the trial."""
    real, log = RPV.SimProduct.act, []

    def act(self, action):
        o = real(self, action)
        if action.get("op") == "api" and isinstance(o.get("records"), dict):
            o = {**o, "records": {k: {**r, "stamp": stamp} for k, r in o["records"].items()}}
        log.append({"action": dict(action), "observation": o})
        return o
    monkeypatch.setattr(RPV.SimProduct, "act", act)
    s = service()
    plain = s.runner
    s.runner = lambda *a: (*plain(*a)[:4], list(log))                  # the real sandbox keeps every exchange
    sess = s.validate(Snap("good"), "RELEASE_CANDIDATE", REQV, environment=ENV)
    assert sess.verdict == "PASS", sess.record["reasons"]
    kept = json.dumps(s.store.get(QA, "evidence", sess.record["evidence_digest"], purpose="review"), default=str)
    assert '"stamp"' in kept


@pytest.mark.parametrize("fault,cls,route", [
    ("DEAD_CONTROL:add-expense", "CONTROL_NO_EFFECT", "IMPLEMENTATION_REPAIR"),
    ("FE_BE_MISMATCH:create_expense", "INTERFACE_MISMATCH", "ARCHITECTURE_REDESIGN"),
    ("LOST_ON_RESTART", "STATE_LOST_ON_RESTART", "ARCHITECTURE_REDESIGN"),
    ("CRASH_ON:create_expense", "CRASH", "IMPLEMENTATION_REPAIR"),
    ("NO_START", "START_FAILURE", "IMPLEMENTATION_REPAIR"),
])
def test_defects_become_routed_tickets(fault, cls, route):
    s = service({"bad": [fault]})
    sess = s.validate(Snap("bad"), "INCREMENT", REQV, environment=ENV)
    assert sess.verdict == "FAIL"
    found = {(s.tickets[t].record["class"], s.tickets[t].record["route"]) for t in sess.record["defect_tickets"]}
    assert (cls, route) in found
    assert all(s.tickets[t].record["regression_test"].startswith("RT-") for t in sess.record["defect_tickets"])
    assert s.open_mandatory_defects("bad")


def test_packaged_release_difference_is_a_mandatory_defect():
    s = service(packaged={"rc": ["PACKAGED_DIFFERS"]})
    sess = s.validate(Snap("rc"), "RELEASE_CANDIDATE", REQV, environment=ENV)
    assert sess.verdict == "FAIL" and sess.record["comparisons"]["development_build"]["verdict"] == "PASS"
    assert "PACKAGING_DIFFERENCE" in {s.tickets[t].record["class"] for t in sess.record["defect_tickets"]}


def test_merge_candidate_compares_with_the_candidate_alone():
    s = service({"tree": ["BROKEN_OP:list_expenses"]})
    sess = s.validate(Snap("tree"), "MERGE_CANDIDATE", REQV, environment=ENV, candidate_alone=Snap("cand"))
    assert "REGRESSION_AFTER_INTEGRATION" in {s.tickets[t].record["class"] for t in sess.record["defect_tickets"]}
    with pytest.raises(ValidationError):
        s.validate(Snap("tree"), "MERGE_CANDIDATE", REQV, environment=ENV)


# ------------------------------------------------------------------ tickets (FR-VR-38, K09)
def test_ticket_closes_only_on_later_pass_of_same_subject_with_qa_decision():
    faults = {"x": ["DEAD_CONTROL:add-expense"]}
    s = service(faults)
    first = s.validate(Snap("x"), "INCREMENT", REQV, environment=ENV)
    tid = first.record["defect_tickets"][0]
    with pytest.raises(ValidationError):
        s.close_ticket(tid, QA, "no later session")
    s.validate(Snap("x"), "INCREMENT", REQV, environment=ENV)          # recurs: still failing
    with pytest.raises(ValidationError):
        s.close_ticket(tid, QA, "recurred")
    faults["x"] = []                                                    # intermittent: the same artifact passes later
    later = s.validate(Snap("x"), "INCREMENT", REQV, environment=ENV)
    assert later.verdict == "PASS" and later.record["regressions"][s.tickets[tid].record["regression_test"]] == "NOT_RECURRED"
    for who, why in [(AGENT, "x"), ({"kind": "human", "id": "dev-1"}, "x"), (QA, " ")]:
        with pytest.raises(PolicyDenied):
            s.close_ticket(tid, who, why)
    s.close_ticket(tid, QA, "environmental: ledger restarted during the session")
    assert s.tickets[tid].status == "CLOSED" and s.tickets[tid].record["closed_by"] == later.id


def test_fixed_build_is_a_new_subject_and_defective_one_stays_blocked():
    s = service({"v1": ["DEAD_CONTROL:add-expense"]})
    tids = s.validate(Snap("v1"), "RELEASE_CANDIDATE", REQV, environment=ENV).record["defect_tickets"]
    tid = tids[0]
    fixed = s.validate(Snap("v2"), "RELEASE_CANDIDATE", REQV, environment=ENV)
    assert fixed.verdict == "PASS" and s.tickets[tid].record["verified_fixed_in"] == ["v2"]
    assert s.tickets[tid].status == "OPEN" and s.open_mandatory_defects("v1") == tids and not s.open_mandatory_defects("v2")
    assert not s.validation_ok("v1", "RELEASE_CANDIDATE", REQV, ENV) and s.validation_ok("v2", "RELEASE_CANDIDATE", REQV, ENV)
    # the same defect found again on a third build joins the same ticket (stable identity)
    s.runner = sim_runner({"v3": ["DEAD_CONTROL:add-expense"]})
    s.validate(Snap("v3"), "RELEASE_CANDIDATE", REQV, environment=ENV)
    assert s.tickets[tid].record["affected"] == ["v1", "v3"]


def test_open_defect_not_replayed_makes_a_new_build_unverifiable():
    s = service({"v1": ["DEAD_CONTROL:add-expense"]})
    first = s.validate(Snap("v1"), "INCREMENT", REQV, environment=ENV)
    tid = first.record["defect_tickets"][0]
    s.tickets[tid].record["where"] = "J-retired"          # a defect this session cannot re-check (its journey no longer runs)
    s.tickets[tid].record["class"] = "JOURNEY_FAILED"
    later = s.validate(Snap("v2"), "INCREMENT", REQV, environment=ENV)
    rt = s.tickets[tid].record["regression_test"]
    assert later.record["regressions"][rt] == "NOT_CHECKED"
    assert later.verdict == "UNVERIFIABLE" and any("regression replay" in r for r in later.record["reasons"])
    # a packaging defect is replayable only where packaging is compared: not required at INCREMENT, required at RELEASE_CANDIDATE
    s2 = service(packaged={"v1": ["PACKAGED_DIFFERS"]})
    s2.validate(Snap("v1"), "RELEASE_CANDIDATE", REQV, environment=ENV)
    assert s2.validate(Snap("v2"), "INCREMENT", REQV, environment=ENV).verdict == "PASS"
    rc = s2.validate(Snap("v2"), "RELEASE_CANDIDATE", REQV, environment=ENV)
    assert rc.verdict == "PASS" and set(rc.record["regressions"].values()) == {"NOT_RECURRED"}


# ------------------------------------------------------------------ gate items, guards and the merge check (FR-VR-37)
def _functionality(items):
    cat = core_catalogue()
    ev = [ItemEvidence(f"evd_{i.replace('-', '')}", "FUNCTIONALITY", i, o, "CURRENT", True, "asmh-verification-controller")
          for i, o in items.items()]
    return evaluate_gate(cat, GateRecords("FUNCTIONALITY", "PRE_STAGING_CHECKS", ApplicabilityContext("MEDIUM", {"CODE"}), ev),
                         "2026-12-12T12:00:00Z")


def test_apv1_blocks_release_with_fun1_pass_and_failing_session():
    s = service({"rel": ["DEAD_CONTROL:add-expense"]})
    s.validate(Snap("rel"), "RELEASE_CANDIDATE", REQV, environment=ENV)
    items = s.apv_items("rel", REQV, ENV)
    assert items["APV-1"]["outcome"] == "FAIL" and items["APV-2"]["outcome"] == "FAIL" and items["APV-3"]["outcome"] == "UNVERIFIABLE"
    ev = _functionality({"FUN-1": "PASS", "FUN-2": "PASS", "FUN-3": "PASS", "APV-1": items["APV-1"]["outcome"],
                         "APV-2": items["APV-2"]["outcome"]})
    assert ev.state == "FAIL" and {"APV-1", "APV-2"} <= set(ev.failing_items)
    good = service()
    good.validate(Snap("rel"), "RELEASE_CANDIDATE", REQV, environment=ENV)
    gi = good.apv_items("rel", REQV, ENV)
    ev = _functionality({"FUN-1": "PASS", "FUN-2": "PASS", "FUN-3": "PASS", "APV-1": gi["APV-1"]["outcome"], "APV-2": gi["APV-2"]["outcome"]})
    assert ev.state == "PASS"
    ok, why = good.product_evidence_current("rel", REQV, ENV)
    assert not ok and any("STAGING" in w for w in why)          # staging validation is not possible in phase 1


def test_stale_manifest_requirements_or_environment_stop_counting():
    s = service()
    s.validate(Snap("rel"), "RELEASE_CANDIDATE", REQV, environment=ENV)
    assert s.apv_items("rel", REQV, ENV)["APV-1"]["outcome"] == "PASS"
    assert s.apv_items("rel", REQV, dict(ENV, image="other"))["APV-1"]["outcome"] == "UNVERIFIABLE"
    changed = RequirementsView("sha256:" + "2" * 64, (C1,), frozenset({C1}))
    assert s.apv_items("rel", changed, ENV)["APV-1"]["outcome"] == "UNVERIFIABLE"
    s.registry.register(SIM_MANIFEST, REQV, produced_by=AGENT)        # a new manifest version: earlier evidence never counts
    assert s.apv_items("rel", REQV, ENV)["APV-1"]["outcome"] == "UNVERIFIABLE"


def test_merge_check_needs_current_pass_merge_tree_session():
    none = service(register=False).merge_check(REQV, ENV)
    assert none("t1", "tree")[0] is False
    s = service({"bad-tree": ["DEAD_CONTROL:add-expense"]})
    check = s.merge_check(REQV, ENV)
    assert check("t1", "tree")[0] is False
    s.validate(Snap("tree"), "MERGE_CANDIDATE", REQV, environment=ENV, candidate_alone=Snap("cand"))
    ok, _, ref = check("t1", "tree")
    assert ok and ref["session"].startswith("pvs-")
    s.validate(Snap("bad-tree"), "MERGE_CANDIDATE", REQV, environment=ENV, candidate_alone=Snap("cand"))
    assert check("t1", "bad-tree")[0] is False


def test_six_assurance_kinds_are_reported_separately():
    s = service({"rel": ["DEAD_CONTROL:add-expense"]})
    s.validate(Snap("rel"), "RELEASE_CANDIDATE", REQV, environment=ENV)
    rep = assurance_report(code_verification="PASS", automated_tests="PASS", product=s.apv_items("rel", REQV, ENV),
                           stakeholder_acceptance=None, operational=None)
    assert tuple(rep) == ASSURANCE_KINDS
    assert rep["AUTOMATED_TEST_EXECUTION"] == "PASS" and rep["COMPLETE_PRODUCT_VALIDATION"] == "FAIL"
    assert rep["INTERACTIVE_EXPLORATORY_VERIFICATION"] == "FAIL" and rep["STAKEHOLDER_ACCEPTANCE"] == "NOT_RUN"


# ------------------------------------------------------------------ real sample product (S1.18.3 acceptance)
UI_SEEDED = {
    "dead_control": ("expenses_app/templates/index.html", '<form id="add-expense" action="/api/expenses" method="post">',
                     '<form id="add-expense" method="post">'),
    "fe_be_mismatch": ("expenses_app/templates/index.html", '<input name="payer">', '<input name="who">'),
    "no_persistence": ("expenses_app/store.py", "        cur = self.db.execute(\"INSERT INTO expense (amount, payer) VALUES (?, ?)\", (amount, payer))\n        self.db.commit()\n",
                       "        cur = self.db.execute(\"INSERT INTO expense (amount, payer) VALUES (?, ?)\", (amount, payer))\n"),
    "state_lost_on_restart": ("expenses_app/server.py", "    global STORE\n",
                              "    global STORE\n    db_file = os.path.join(os.environ.get(\"DATA_DIR\", \"/tmp/data\"), \"expenses.db\")\n"
                              "    if os.path.exists(db_file):\n        os.remove(db_file)\n"),
    "crash_in_journey": ("expenses_app/server.py", "        code, out = logic.create(STORE, body)\n",
                         "        code, out = logic.create(STORE, body)\n        os._exit(70)\n"),
}


def real_manifest():
    return full({
        "build": {"command": ["sh", "build.sh"], "artifact": "dist/expenses_app.tar.gz"},
        "startup": {"command": ["python", "-m", "expenses_app.server"],
                    "env": {"PORT": "8080", "DATA_DIR": "/tmp/data", "LEDGER_URL": "http://ledger:9000"}},
        "readiness": {"port": 8080, "timeout_s": 20},
        "dependencies": [{"name": "ledger", "role": "EXTERNAL_READWRITE"}],
        "environment": {"network": "DENY_EXCEPT_DECLARED",
                        "store": {"kind": "sqlite", "path": "/tmp/data/expenses.db", "entities": {"expense": {"table": "expense", "id": "id"}}}},
        "profile": {"category": "WEB_APPLICATION", "adapters": ["BROWSER", "API"], "oracles": ["STATE_MODEL", "EXPECTED_OUTPUT"]},
        "interfaces": {"pages": {"expenses": [{"id": "add-expense", "api": "create_expense"}]}, "page_routes": {"expenses": "/"},
                       "page_views": {"expenses": "expense"},
                       "api": [{"name": "create_expense", "kind": "create", "entity": "expense", "required": ["amount", "payer"],
                                "http": {"method": "POST", "path": "/api/expenses"}},
                               {"name": "list_expenses", "kind": "list", "entity": "expense",
                                "http": {"method": "GET", "path": "/api/expenses", "list_field": "items"}}]},
        "journeys": [{"id": "J-add", "criteria": [C1], "mandatory": True,
                      "steps": [{"do": "ui", "control": "add-expense", "body": {"amount": 12.5, "payer": "alice"}},
                                {"do": "expect_listed", "op": "list_expenses"}, {"do": "restart"},
                                {"do": "expect_listed", "op": "list_expenses"}, {"do": "expect_stored", "entity": "expense"}]}],
        "checks": [{"id": "home", "criteria": [C1], "channel": "API", "actions": [{"op": "api", "method": "GET", "path": "/"}],
                    "oracle": {"type": "EXPECTED_OUTPUT", "field": "code", "expected": 200}}]})


def real_sample(tmp: Path, variant: str | None = None):
    repo = tmp / "repo"
    shutil.copytree(SAMPLE / "repo", repo)
    if variant:
        f, old, new = UI_SEEDED[variant]
        text = (repo / f).read_text()
        assert old in text, (variant, old)
        (repo / f).write_text(text.replace(old, new))
    git(repo, "init", "-q")
    git(repo, "add", "-A")
    git(repo, "-c", "user.name=b", "-c", "user.email=b@x", "commit", "-q", "-m", variant or "correct")
    return freeze(repo, git(repo, "rev-parse", "HEAD"), tmp / "snap")


def real_service():
    m = real_manifest()
    reg = RuntimeManifestRegistry(PROJECT, CLOCK, human_roles=lambda i: ROLES.get(i, ()))
    reg.attest_obligations(m["journeys"] + m["checks"], QA)
    reg.register(m, REQV, produced_by=AGENT)
    store = ProductEvidenceStore(PROJECT, CLOCK, human_roles=lambda i: ROLES.get(i, ()))
    return ProductValidationService(PROJECT, CLOCK, reg, store, SERVICES, human_roles=lambda i: ROLES.get(i, ()))


@needs_grader
@pytest.mark.parametrize("variant", list(UI_SEEDED))
def test_product_unit_tests_pass_on_every_ui_variant(tmp_path, variant):
    fc = real_sample(tmp_path, variant)
    ws = tmp_path / "ws"
    shutil.copytree(fc.root, ws)
    r = DockerExecutor().pytest(ws, ["tests/unit_checks.py"], ["."], 120)
    cases = parse_junit(r.junit)
    assert r.exit_code == 0 and cases and all(c[2] == "PASS" for c in cases), r.log_tail


@needs_grader
def test_correct_real_product_passes_full_release_candidate_session(tmp_path):
    s = real_service()
    sess = s.validate(real_sample(tmp_path), "RELEASE_CANDIDATE", REQV, environment=ENV)
    r = sess.record
    assert r["verdict"] == "PASS", r["reasons"]
    assert r["journeys"][0]["verdict"] == "PASS" and r["exploration"]["completed"] and not r["exploration"]["incomplete"]
    assert r["comparisons"]["development_build"]["verdict"] == "PASS" and r["state_model"]
    bundle = s.store.get(CONTROLLER, "evidence", r["evidence_digest"], purpose="gate")
    ops = {o["action"]["op"] for o in bundle["observations"]}
    assert {"build", "install", "start", "api", "page", "click", "db", "restart"} <= ops        # API responses, pages, store diffs
    assert bundle["separation"]["network_internal"] and bundle["artifact"].startswith("sha256:")
    assert s.apv_items(sess.record["binding"]["artifact"], REQV, ENV)["APV-1"]["outcome"] == "PASS"


EXPECT = {"dead_control": {"CONTROL_NO_EFFECT"}, "fe_be_mismatch": {"INTERFACE_MISMATCH"},
          "no_persistence": {"NOT_PERSISTED", "STATE_LOST_ON_RESTART"}, "state_lost_on_restart": {"STATE_LOST_ON_RESTART"},
          "crash_in_journey": {"CRASH", "SERVER_ERROR"}}


@needs_grader
@pytest.mark.parametrize("variant", list(UI_SEEDED))
def test_seeded_defect_caught_by_journey_and_exploration_on_real_product(tmp_path, variant):
    s = real_service()
    sess = s.validate(real_sample(tmp_path, variant), "INCREMENT", REQV, environment=ENV)
    r = sess.record
    classes = {s.tickets[t].record["class"] for t in r["defect_tickets"]}
    assert r["verdict"] == "FAIL", r["reasons"]
    assert r["journeys"][0]["verdict"] == "FAIL" and "JOURNEY_FAILED" in classes
    assert EXPECT[variant] & classes, classes
    t = s.tickets[r["defect_tickets"][0]].record
    assert t["reproduction"] and t["affected"] == [r["binding"]["artifact"]]
