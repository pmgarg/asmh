"""Generation, provenance, validate-and-repair rounds and repair tickets of paper-to-code (S5.2.3, S5.3.4; AT-FR-RS-07, AT-FR-RS-12)."""
from __future__ import annotations

import pytest

from asmh.core.api import Conflict, PolicyDenied, Unavailable, ValidationError, bytes_digest
from asmh.research.paper import repair as R
from asmh.research.paper.generate import generate_files, generation_input, provenance_problems, region_problems
from asmh.research.paper.observe import observed_imports, surface_verdict
from asmh.schemas import k5
from asmh.verify.diagnosis import check_diagnosis
from tests.dev.paper_world import EXPERT, FILES, NOW, OWNER, ROLES, World

OF = {"src/newton.py": ["unit_001", "unit_002"], "src/noise.py": ["unit_003"]}
OK = {u: {"verdict": "PASS", "evidence": "read"} for u in ("unit_001", "unit_002", "unit_003")}
QA = {"id": "quinn", "kind": "human"}


def region(path, units, files=FILES, evidence=()):
    return {"path": path, "lines": f"1-{len(files[path].splitlines())}", "realises": list(units), "evidence_ids": list(evidence), "inferred_choices": []}


def regions(files=FILES):
    return [region("src/newton.py", OF["src/newton.py"], files), region("src/noise.py", OF["src/noise.py"], files, ["REF-1"])]


def commit(n):
    return f"{n:040x}"


class Build:
    """A frozen contract and its build; `route` JUDGE stands for a calibrated judge."""

    def __init__(self, route="JUDGE", contract=None, phase=5):
        self.w = World()
        self.frozen = self.w.frozen(contract and contract(self.w))
        self.trees, self.route = {}, route
        roles = {**ROLES, "quinn": ("qa",)}
        self.b = R.PaperBuilds(self.w.engine, self.w.contracts, files_of=lambda _p, c: self.trees[c], clock=lambda: NOW, phase=phase,
                               judge_route=lambda f, j: self.route, human_roles=lambda i: roles.get(i, ()))
        self.where = {"project_id": self.w.prj, "contract_id": self.w.cid}

    def add(self, n, change=None, prov=None, run=None):
        self.trees[commit(n)] = {**FILES, **(change or {})}
        files = self.trees[commit(n)]
        return self.b.add_candidate(**self.where, commit=commit(n), run_id=run or f"run-gen-{n}", idempotency_key=f"c{n}",
                                    provenance=regions(files) if prov is None else prov)

    def review(self, n, bad=None, run="run-rev", units=None):
        units = units or self.step().units
        v = {u: OK[u] for u in units} | {u: {"verdict": x, "evidence": "seen"} for u, x in (bad or {}).items()}
        return self.b.record_review(**self.where, commit=commit(n), run_id=run, judge={"model": "m"}, verdicts=v, idempotency_key=self.w.key())

    def runtime(self, n, bad=None):
        bad = bad or {}
        rows = [{"check": c, "outcome": "PASS", "log_digest": bytes_digest(b""), **({"observed": "CRASH"} if c in bad else {}), **bad.get(c, {})} for c in ("IMPORT", "ENTRY_POINTS", "SMOKE")]
        return self.b.record_runtime(**self.where, commit=commit(n), checks=rows, idempotency_key=self.w.key())

    def diagnose(self):
        return self.b.diagnose(**self.where, idempotency_key=self.w.key())

    def ticket(self):
        if self.step().state == "TICKET":
            self.diagnose()
        return self.b.open_ticket(**self.where, task_id=self.w.task, idempotency_key=self.w.key())

    def step(self):
        return self.b.step(**self.where)


# ------------------------------------------------------------------ generation
def test_each_file_is_written_from_its_own_contract_evidence_and_dependencies():
    """AT-FR-RS-07 (generate): topological order; no evidence of a sibling package reaches an author."""
    f, got = World().frozen(), []

    def produce(ctx):
        got.append(ctx)
        path = ctx["file_contract"]["path"]
        return FILES[path], [region(path, OF.get(path) or ["helper"], evidence=[e["evidence_id"] for e in ctx["evidence"]])] if path in OF else []
    helpers = {p: t for p, t in FILES.items() if p not in {c["path"] for c in f["file_contracts"]}}
    files, regs = generate_files(f, produce, helpers=helpers, phase=5)
    assert files == FILES and not provenance_problems(f, regs, files)
    assert [c["file_contract"]["path"] for c in got] == [c["path"] for c in f["file_contracts"]]
    seen = {c["file_contract"]["path"]: [e["evidence_id"] for e in c["evidence"]] for c in got}
    assert seen["src/noise.py"] == ["REF-1"] and seen["src/newton.py"] == []
    assert all(set(c["dependencies"]) == set(c["file_contract"]["depends_on_files"]) for c in got)


def test_generation_refuses_foreign_provenance_missing_dependencies_and_phase_2():
    f = World().frozen()
    with pytest.raises(ValidationError, match="stated provenance"):
        generate_files(f, lambda c: ("x\n", [region("src/noise.py", ["unit_003"])]), phase=5)
    with pytest.raises(ValidationError, match="no file contract"):
        generation_input(f, "other.py", {})
    f["file_contracts"][-1]["depends_on_files"] = ["src/late.py"]
    with pytest.raises(ValidationError, match="is generated after"):
        generation_input(f, f["file_contracts"][-1]["path"], {})
    with pytest.raises(Unavailable):
        generate_files(f, lambda c: ("", []))


@pytest.mark.parametrize("change, says", [
    ({"lines": "1-9999"}, "has no lines"), ({"lines": "0-2"}, "has no lines"), ({"lines": "5-2"}, "has no lines"), ({"path": "gone.py"}, "not in the candidate"),
    ({"realises": ["unit_003"]}, "does not hold"), ({"evidence_ids": ["REF-1"]}, "not evidence of its package"), ({"extra": 1}, "K5 fields")])
def test_false_provenance_is_named_and_counts_for_no_unit(change, says):
    f = World().frozen()
    bad = [{**region("src/newton.py", OF["src/newton.py"]), **change}]
    assert says in " ".join(region_problems(f, bad, FILES))
    assert {"unit_id": "unit_001", "predicate": "PROVENANCE"} in provenance_problems(f, bad, FILES)


# ------------------------------------------------------------------ what the controller reads
def test_imports_are_read_from_the_text_and_unreadable_ones_are_said():
    deps, unknown = observed_imports({"a.py": "from pkg import b\nimport pkg.c as c\n", "pkg/__init__.py": "", "pkg/b.py": "from . import c\n",
                                      "pkg/c.py": "from .b import x\n", "run.py": "import c\n", "dyn.py": "__import__('pkg.b')\n", "bad.py": "def (", "run.sh": "python a.py"})
    assert deps["a.py"] == ["pkg/__init__.py", "pkg/b.py", "pkg/c.py"] and "pkg/c.py" in deps["pkg/b.py"] and "pkg/b.py" in deps["pkg/c.py"]
    assert deps["run.py"] == ["pkg/c.py"] and unknown == ["bad.py", "dyn.py", "run.sh"]


def test_a_surface_is_missing_only_when_the_text_shows_it():
    files = {"a.py": "class A(Base):\n    def f(self): pass\n", "b.py": "def g(): pass\n", "star.py": "from x import *\n", "if.py": "if 1:\n    def h(): pass\n"}
    assert surface_verdict(files, "a.py", "A.f") is None and surface_verdict(files, "a.py", "A.inherited") is None
    assert surface_verdict(files, "a.py", "g") == "WRONG_SURFACE" and surface_verdict(files, "a.py", "nowhere") == "MISSING"
    assert surface_verdict(files, "none.py", None) == "MISSING"
    assert surface_verdict(files, "star.py", "anything") is None and surface_verdict(files, "if.py", "h") is None


# ------------------------------------------------------------------ rounds
def test_an_honest_candidate_reaches_the_replay_with_both_reports():
    """AT-FR-RS-07: every active unit satisfies ownership, file projection, provenance and verdict; the two typed reports are K5 records."""
    b = Build()
    assert b.step().state == "GENERATE" and b.add(1).state == "REVIEW"
    assert b.review(1).state == "RUNTIME" and b.runtime(1).state == "REPLAY"
    reps = b.b.reports(**b.where)
    assert [r["report_type"] for r in reps] == ["REQUIREMENT_REVIEW", "RUNTIME_VALIDATION"] and all(r["invariant_violations"] == [] for r in reps)
    assert b.b.verdicts(b.w.prj, b.w.cid, commit(1)) == {u: "PASS" for u in OK}
    with pytest.raises(Conflict):
        b.b.verdicts(b.w.prj, b.w.cid, commit(2))
    with pytest.raises(Conflict, match="no candidate"):
        b.add(2)


def test_a_missing_surface_needs_no_judge_and_no_provenance_is_no_pass():
    b = Build()
    s = b.add(1, {"src/noise.py": "def other(seed): return 0\n"})
    assert s.units == ("unit_001", "unit_002")                                  # unit_003 is MISSING by the text
    b.review(1)
    assert b.runtime(1).state == "TICKET" and "unit_003: MISSING" in b.step().why
    b = Build()
    b.add(1, prov=[region("src/noise.py", ["unit_003"], evidence=["REF-1"])])
    b.review(1)
    s = b.runtime(1)
    assert s.state == "TICKET" and set(s.units) == {"unit_001", "unit_002"} and "PROVENANCE" in s.why
    with pytest.raises(Conflict):
        b.b.verdicts(b.w.prj, b.w.cid, commit(1))


def test_the_review_is_independent_complete_and_waits_for_a_person_without_calibration():
    b = Build(route="HUMAN_REVIEW")
    b.add(1)
    with pytest.raises(PolicyDenied, match="independent"):
        b.review(1, run="run-gen-1")
    with pytest.raises(ValidationError, match="exactly the units"):
        b.review(1, units=("unit_001",))
    with pytest.raises(ValidationError, match="a verdict is one of"):
        b.review(1, bad={"unit_001": "FINE"})
    assert b.review(1).state == "PERSON"
    who = {**b.where, "commit": commit(1), "verdicts": OK, "idempotency_key": "p"}
    for p in (OWNER, {"id": "quinn", "kind": "agent_role"}, {"id": "nobody", "kind": "human"}):
        with pytest.raises(PolicyDenied):
            b.b.decide_review(principal=p, **who)
    assert b.b.decide_review(principal=QA, **who).state == "RUNTIME"
    assert EXPERT["id"] in ROLES


def test_a_skipped_or_left_out_runtime_check_is_no_pass():
    b = Build()
    b.add(1), b.review(1)
    with pytest.raises(ValidationError, match="the plan asks for"):
        b.b.record_runtime(**b.where, commit=commit(1), checks=[{"check": "IMPORT", "outcome": "PASS", "log_digest": bytes_digest(b"")}], idempotency_key="r")
    s = b.runtime(1, {"SMOKE": {"outcome": "SKIPPED", "files": ["src/noise.py"]}})
    assert s.state == "TICKET" and s.units == ("check:SMOKE",)


# ------------------------------------------------------------------ repair (SR-20)
def failed_noise(**kw):
    b = Build(**kw)
    b.add(1)
    b.review(1, {"unit_003": "INCONSISTENT_WITH_SOURCE"})
    assert b.runtime(1).state == "TICKET"
    return b


def test_the_ticket_names_target_files_and_protects_what_passed():
    """AT-FR-RS-12 (excursion paper_to_code), AT-FR-RS-07: a repair in its target file passes and only the impact closure is checked again."""
    b = failed_noise()
    s = b.ticket()
    t = s.ticket["ticket"]
    k5().validate("artifacts/repair-ticket.schema.json", dict(t))
    assert s.state == "REPAIR" and list(t["target_files"]) == ["src/noise.py"] and list(t["protected_units"]) == ["unit_001", "unit_002"]
    assert list(t["protected_files"]) == ["src/newton.py"] and list(t["reverify_units"]) == ["unit_003"] and t["budget_remaining"] == 2
    s = b.add(2, {"src/noise.py": FILES["src/noise.py"] + "# fixed\n"}, prov=regions()[1:])
    assert s.state == "REVIEW" and s.units == ("unit_003",)
    b.review(2)
    assert b.runtime(2).state == "REPLAY"


@pytest.mark.parametrize("change, says", [({"src/newton.py": FILES["src/newton.py"] + "\n"}, "changes src/newton.py"),
                                          ({"reproduce.py": "print(1)\n"}, "changes reproduce.py")])
def test_a_repair_outside_its_ticket_is_refused_and_costs_an_attempt(change, says):
    """AT-FR-RS-07: repairs never modify protected units."""
    b = failed_noise()
    b.ticket()
    s = b.add(2, change)
    assert s.state == "TICKET" and s.commit == commit(1)
    build = b.b._open(b.w.prj, b.w.cid)[2]
    assert says in " ".join(build["rounds"][-1]["refused"])
    assert b.ticket().ticket["ticket"]["budget_remaining"] == 1


def test_a_repaired_file_needs_provenance_of_its_own():
    b = failed_noise()
    b.ticket()
    b.add(2, {"src/noise.py": FILES["src/noise.py"] + "#\n"}, prov=[])
    b.review(2)
    s = b.runtime(2)
    assert s.state == "TICKET" and "unit_003: PROVENANCE is empty" in s.why


def test_a_repair_that_removes_a_file_is_refused():
    b = failed_noise()
    b.ticket()
    b.trees[commit(2)] = {k: v for k, v in FILES.items() if k != "reproduce.py"}
    s = b.b.add_candidate(**b.where, commit=commit(2), run_id="r2", provenance=[], idempotency_key="c2")
    assert s.state == "TICKET" and s.commit == commit(1)


def test_a_file_the_repair_adds_brings_the_units_it_may_shadow_back_to_review():
    b = Build()
    b.add(1, {"src/noise.py": "from newton import step\n" + FILES["src/noise.py"]})
    b.review(1, {"unit_001": "INCONSISTENT_WITH_SOURCE", "unit_002": "INCONSISTENT_WITH_SOURCE"})
    b.runtime(1)
    assert list(b.ticket().ticket["ticket"]["reverify_units"]) == ["unit_001", "unit_002", "unit_003"]      # noise needs newton
    b = failed_noise()
    b.ticket()
    s = b.add(2, {"src/noise.py": FILES["src/noise.py"] + "#\n", "src/random.py": "def Random(s): pass\n"}, prov=[])
    assert s.units == ("unit_003",)


def test_an_added_file_that_an_untouched_one_now_finds_brings_its_units_back_to_review():
    b = Build()
    b.add(1, {"src/newton.py": "try:\n    import fast\nexcept ImportError:\n    fast = None\n" + FILES["src/newton.py"]})
    b.review(1, {"unit_003": "INCONSISTENT_WITH_SOURCE"})
    b.runtime(1)
    b.ticket()
    s = b.add(2, {"src/newton.py": b.trees[commit(1)]["src/newton.py"], "src/fast.py": "x = 1\n", "src/noise.py": FILES["src/noise.py"] + "#\n"})
    assert s.state == "REVIEW" and s.units == ("unit_001", "unit_002", "unit_003")


def test_budget_ends_the_rounds_and_the_unresolved_verdicts_stay():
    b = failed_noise()
    for n in (2, 3, 4):
        b.ticket()
        b.add(n, {"src/noise.py": FILES["src/noise.py"] + "#" * n + "\n"}, prov=[])
        b.review(n, {"unit_003": "INCONSISTENT_WITH_SOURCE"})
        s = b.runtime(n)
    assert s.state == "STOPPED" and "unit_003: INCONSISTENT_WITH_SOURCE" in s.why
    assert b.ticket().state == "STOPPED"
    with pytest.raises(Conflict):
        b.add(5)
    assert b.b.reports(**b.where)[-2]["unit_verdicts"][-1]["verdict"] == "INCONSISTENT_WITH_SOURCE"


def failed_sqrt():
    b = Build()
    b.add(1)
    b.review(1, {"unit_002": "INCONSISTENT_WITH_SOURCE"})
    b.runtime(1)
    return b, b.ticket()


def test_an_edit_to_a_unit_that_passed_needs_a_persons_approval_of_this_ticket():
    """AT-FR-RS-12, reviewer CX-6: SR-20 refuses the self-authorised edit; the entry in the ticket alone authorises nothing."""
    b, s = failed_sqrt()
    tid, digest = s.ticket["id"], s.ticket["digest"]
    assert s.state == "APPROVAL" and [e["unit_id"] for e in s.ticket["ticket"]["protected_region_edits"]] == ["unit_001"]
    with pytest.raises(PolicyDenied, match="SR-20"):
        b.b.admit_ticket(**b.where, ticket_id=tid, idempotency_key="a1")
    with pytest.raises(Conflict):
        b.add(2, {"src/newton.py": FILES["src/newton.py"] + "#\n"})
    q = b.b.open_questions(b.w.prj, b.w.cid)[0]
    assert q["kind"] == "REVIEW" and q["binds"] == {"artifact_digests": [digest]}
    b.w.approvals.grant("REVIEW", "another-ticket", digest)
    with pytest.raises(PolicyDenied):
        b.b.admit_ticket(**b.where, ticket_id=tid, idempotency_key="a2")
    b.w.approvals.grant("REVIEW", tid, digest)
    assert b.b.admit_ticket(**b.where, ticket_id=tid, idempotency_key="a3").state == "REPAIR"
    s = b.add(2, {"src/newton.py": FILES["src/newton.py"] + "#\n"}, prov=[])
    assert s.units == ("unit_001", "unit_002")


def test_a_refusal_ends_the_build():
    b, s = failed_sqrt()
    b.w.approvals.no.add((s.ticket["id"], s.ticket["digest"]))
    assert b.step().state == "STOPPED"


def test_a_ticket_needs_a_diagnosis_of_exactly_this_failure():
    """AT-FR-RS-12 (A-R2-6): no diagnosis, one of another failure, an altered one and another task are refused; the diagnosis is a K5 record that
    names contract and commit, and the ticket names the diagnosis."""
    b = failed_noise()
    ticket = lambda **kw: b.b.open_ticket(**{**b.where, "task_id": b.w.task, "idempotency_key": b.w.key(), **kw})
    with pytest.raises(PolicyDenied, match="no diagnosis"):
        ticket()
    d = b.diagnose()
    assert (d["recovery_class"], d["recovery_action"]) == ("LOCAL_DEFECT", "REPAIR") and b.diagnose() == d
    assert check_diagnosis(d["record"]) == [] and {f"contract:{b.frozen['digest']}", f"commit:{commit(1)}"} <= set(d["record"]["labels"][0]["evidence"])
    with pytest.raises(PolicyDenied, match="is the one of task"):
        ticket(task_id="tsk_01J00000000000000000000001")
    frozen, bid, build, version = b.b._open(b.w.prj, b.w.cid)
    build["rounds"][0]["diagnosis"]["failure_key"] = "sha256:" + "0" * 64
    b.b._save(b.w.prj, bid, build, version, "altered")
    with pytest.raises(PolicyDenied, match="exactly this failure"):
        ticket()
    b.diagnose()
    s = ticket()
    assert s.state == "REPAIR" and s.ticket["diagnosis"] == d["failure_key"]
    with pytest.raises(Conflict, match="no failure waits"):
        b.diagnose()
    b.b.phase = 2
    with pytest.raises(Unavailable):
        b.diagnose()


@pytest.mark.parametrize("observed, recovery", [("TIMEOUT", "RETRY"), ("SANDBOX_ERROR", "RETRY"), ("INSTALL_FAILED", "RESEARCH"), ("POLICY_DENIED", "ESCALATE"),
                                                ("NOT_OBSERVED", "DIAGNOSE"), ("something an agent wrote", "DIAGNOSE"), (None, "DIAGNOSE")])
def test_a_failure_that_is_not_the_products_is_never_repaired(observed, recovery):
    """AT-FR-RS-12, FR-VR-21: only the table of C13.10 says REPAIR; what nobody observed is UNKNOWN."""
    b = Build()
    b.add(1), b.review(1), b.runtime(1, {"SMOKE": {"outcome": "FAIL", "observed": observed}})
    assert b.diagnose()["recovery_action"] == recovery
    with pytest.raises(PolicyDenied, match=recovery):
        b.ticket()
    assert b.step().state == "TICKET" and (b.b.stuck(b.w.prj, b.w.cid) is None) == (recovery == "RETRY")


def test_the_checks_run_again_only_for_a_retry_and_not_for_ever():
    """AT-FR-RS-12 (C13.10: RETRY is bounded): each earlier result stays on record; then the build is a person's."""
    b = Build()
    again = lambda: b.b.rerun(**b.where, idempotency_key=b.w.key())
    late = {"SMOKE": {"outcome": "FAIL", "observed": "TIMEOUT"}}
    b.add(1), b.review(1), b.runtime(1, late)
    with pytest.raises(PolicyDenied, match="only after a diagnosis"):
        again()
    for _ in range(R.MAX_RERUNS):
        b.diagnose()
        assert again().state == "RUNTIME"
        b.runtime(1, late)
    b.diagnose()
    with pytest.raises(PolicyDenied, match="a person decides"):
        again()
    assert len(b.b._open(b.w.prj, b.w.cid)[2]["rounds"][0]["reruns"]) == R.MAX_RERUNS and b.b.stuck(b.w.prj, b.w.cid)["recovery_action"] == "RETRY"
    b = failed_noise()
    b.diagnose()
    with pytest.raises(PolicyDenied, match="only after a diagnosis"):
        again()                                                  # its recovery is REPAIR


def test_a_failed_check_without_a_known_file_puts_the_whole_tree_in_reach_and_so_asks_a_person():
    b = Build()
    b.add(1), b.review(1), b.runtime(1, {"SMOKE": {"outcome": "FAIL"}})
    s = b.ticket()
    assert s.state == "APPROVAL" and list(s.ticket["ticket"]["target_files"]) == sorted(FILES)


def test_the_loop_drives_to_the_replay_and_records_every_round():
    """AT-FR-RS-07: LLD C09.12 validate and repair, from nothing to the candidate that is ready for its clean replay."""
    b, made = Build(), []

    def generate(step):
        n = len(made) + 1
        made.append(step.state)
        b.trees[commit(n)] = {**FILES, "src/noise.py": FILES["src/noise.py"] + "#" * n + "\n"}
        return commit(n), f"g{n}", regions(b.trees[commit(n)])

    def review(step):
        return f"rev{len(made)}", {"model": "m"}, {u: {"verdict": "INCONSISTENT_WITH_SOURCE" if len(made) == 1 and u == "unit_003" else "PASS"} for u in step.units}
    checks = [{"check": c, "outcome": "PASS", "log_digest": bytes_digest(b"")} for c in ("IMPORT", "ENTRY_POINTS", "SMOKE")]
    s = R.validate_and_repair(b.b, **b.where, task_id=b.w.task, generate=generate, review=review, runtime=lambda _s: checks)
    assert s.state == "REPLAY" and s.commit == commit(2) and made == ["GENERATE", "REPAIR"] and len(b.b.reports(**b.where)) == 4
