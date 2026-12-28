"""CORE2-12 and P2C-05: every kind of question the controller can put to a person in phase 2 has an answer in the owner's signing round
(tools/owner_round.py), or ends the run at once and says who or what is needed. Nothing waits in silence."""
from __future__ import annotations

import ast
import json
import re
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from asmh.core.api import InMemoryStateStore, thaw
from asmh.evals import approval_review as AR
from asmh.evals.conductor import Conductor
from asmh.evals.reviewers import ReviewerRegister, ReviewerTrust, load_credential
from asmh.sched import phase2_statements as ST
from asmh.sched.phase2_product import ProductDefects
from tests.dev import test_cp23_trial_requirement_review as RR
from tests.dev import test_integration_flow as F
from tests.dev import test_p2_product_defects as TD
from tests.dev import test_product_validation as TPV
from tests.dev.test_p2_statements_composed import NO_PROD, V1

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import owner_round as O  # noqa: E402

OWNER = F.OWNER["id"]

# ---------------------------------------------------------------------------------------------- every kind has a route
NEEDS = AR.NEED_ROUTES
SIGNED_AS = {"owner-question": "owner-operation", "defect-ticket": "owner-operation", "unclear-charge": "owner-operation",
             "task-budget": "owner-operation", "protected-test": "owner-operation"}          # the command of the CLI that signs it, where its name differs
# approvals that have a channel of their own
OWN_CHANNEL = {("REVIEW", "judged_review"): "source-review", ("REVIEW", "requirement_review"): "requirement-review"}
# persistent waits, by the file that raises them: does an APPROVE or DENY of the packet answer it, or a statement (Statements.questions)?
WAITS = {"asmh/req/service.py": 3, "asmh/verify/env_currency.py": 1, "asmh/sched/composition.py": 7, "asmh/sched/convergence.py": 1, "asmh/sched/design_stage.py": 4,
         "asmh/sched/integration/worker.py": 1, "asmh/sched/phase2_adaptation.py": 1, "asmh/sched/phase2_architecture.py": 1, "asmh/sched/phase2_gates.py": 1,
         "asmh/sched/phase2_constraints.py": 1, "asmh/sched/phase2_package.py": 2, "asmh/sched/phase2_product.py": 1,
         "asmh/sched/phase2_statements.py": 1, "asmh/sched/phase2_trace.py": 1, "asmh/sched/phase2_trajectory.py": 1, "asmh/verify/test_jobs.py": 1,
         # from phase 3 on, each a question that an APPROVE or DENY answers and that holds nothing (hold=False)
         "asmh/ops/incidents.py": 1, "asmh/sched/nversion.py": 1, "asmh/sched/release_path.py": 3, "asmh/sched/integration/intake.py": 1,
         "asmh/ops/maintenance.py": 1}
# the kind of an approval, not of a need: the paper stage has a function of the same name as one the conductor reads (open_questions), and what it
# returns is asked as approvals, which the round answers with approval-review
OF_APPROVALS = {"REVIEW"}
STATED = {"asmh/ops/maintenance.py", "asmh/sched/phase2_statements.py", "asmh/sched/phase2_trajectory.py"}


def scan() -> tuple[set, set, dict]:
    """(kinds of a person's work, literal approval roles, persistent waits per file) as the code states them."""
    kinds, roles, waits = set(), set(), {}
    for f in sorted((ROOT / "asmh").rglob("*.py")):
        rel, tree = str(f.relative_to(ROOT)), ast.parse(f.read_text(encoding="utf-8"))
        for n in ast.walk(tree):
            if isinstance(n, ast.Dict):
                d = {k.value: v for k, v in zip(n.keys, n.values) if isinstance(k, ast.Constant)}
                if "action" in d and isinstance(d.get("kind"), ast.Constant) and re.fullmatch(r"[A-Z][A-Z_]+", str(d["kind"].value)):
                    kinds.add(d["kind"].value)
            if isinstance(n, ast.Call):
                name = getattr(n.func, "attr", getattr(n.func, "id", ""))
                for k in n.keywords:
                    if name in ("request", "review") and k.arg in ("required_role", "role"):
                        roles |= {c.value for c in ast.walk(k.value) if isinstance(c, ast.Constant) and re.fullmatch(r"[a-z_]{4,}", str(c.value))}
                if name == "escalate" and ast.unparse(n.func).endswith("waits.escalate"):
                    waits[rel] = waits.get(rel, 0) + 1
        roles |= set(re.findall(r'review_role\b[^\n]*?"([a-z_]{4,})"', f.read_text(encoding="utf-8")))
    for f in (f for pat in ("*.rego", "*.yaml") for f in (ROOT / "asmh").rglob(pat)):       # what the policy bundle asks for
        roles |= set(re.findall(r'"?required_role"?\s*:\s*"?([a-z_]{4,})', f.read_text(encoding="utf-8")))
    return kinds | needs_of_the_conductor(), roles - {"required_role"}, waits


def needs_of_the_conductor() -> set:
    """The kinds in every function that `Conductor.builtin_human_dependencies` reads a person's work from, and in what those call: whether or
    not the row says its action itself (V-ZAE-05: the hold got its action in the conductor, and this list did not see it)."""
    defs, own, constants = {}, [], {}
    for f in sorted((ROOT / "asmh").rglob("*.py")):
        tree = ast.parse(f.read_text(encoding="utf-8"))
        constants |= {(str(f), t.id): n.value.value for n in tree.body if isinstance(n, ast.Assign) and isinstance(n.value, ast.Constant)
                      for t in n.targets if isinstance(t, ast.Name)}
        for n in ast.walk(tree):
            if isinstance(n, ast.FunctionDef):
                defs.setdefault(n.name, []).append((str(f), n))
                own += [(str(f), n)] if n.name in ("builtin_human_dependencies", "pending_human") and f.name == "conductor.py" else []
    names = lambda n: {getattr(x, "attr", getattr(x, "id", "")) for x in ast.walk(n) if isinstance(x, (ast.Attribute, ast.Name))}  # noqa: E731
    assert len(own) == 2
    todo, seen, kinds = own + [(f, n) for _, one in own for name in names(one) for f, n in defs.get(name, ())], [], set()
    while todo:
        f, n = todo.pop()
        if n in seen:
            continue
        seen.append(n)
        said = [v for d in ast.walk(n) if isinstance(d, ast.Dict) for k, v in zip(d.keys, d.values) if isinstance(k, ast.Constant) and k.value == "kind"]
        said = {v.value if isinstance(v, ast.Constant) else constants.get((f, getattr(v, "id", ""))) for v in said}
        kinds |= {k for k in said if isinstance(k, str) and k.isupper()}
        todo += [(g, m) for name in names(n) for g, m in defs.get(name, ()) if g == f]              # what it calls in its own module
    return kinds


def test_every_kind_of_question_has_an_answer_route_or_a_stated_end():
    """A new kind of question fails here until somebody says how the person answers it in the round."""
    kinds, roles, waits = scan()
    assert kinds - OF_APPROVALS == set(NEEDS)
    assert roles <= set(AR.SIGNERS), roles                                  # every role that may be asked has a key role (P2C-05, CR-0079)
    assert waits == WAITS
    assert set(OWN_CHANNEL) == AR.ELSEWHERE
    source, cli = (ROOT / "tools/owner_round.py").read_text(), (ROOT / "tools/reviewer_cli.py").read_text()
    for way in ({*NEEDS.values(), *OWN_CHANNEL.values(), "approval-review"} - {"ENDS", "LATER", "API"}):
        assert f'"{way}"' in source and (way in O.QA_KINDS or f'"{SIGNED_AS.get(way, way)}"' in cli), way
    assert ST.STATED == {ST.WAIT_SCENARIOS, ST.WAIT_ENVIRONMENTS, ST.REPORTED_TEST_WAIT} and len(STATED) == len(ST.STATED)
    raised = {k["kind"] for k in _questions_of_the_code()}
    assert raised == set(AR.STATEMENTS)


def _questions_of_the_code():
    tree = ast.parse((ROOT / "asmh/sched/phase2_statements.py").read_text())
    fn = next(n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef) and n.name == "questions")
    return [{"kind": v.value} for d in ast.walk(fn) if isinstance(d, ast.Dict) for k, v in zip(d.keys, d.values)
            if isinstance(k, ast.Constant) and k.value == "kind"]


# ---------------------------------------------------------------------------------------------- the round itself
class Round:
    """The attended run's human port, and the owner with their key and the three commands."""

    def __init__(self, p, tmp_path):
        self.p, self.tmp, self.n = p, tmp_path, 0
        entry, self.cred = RR._owner(tmp_path / "keys", OWNER)
        self.reviews, self.state = tmp_path / "reviews", tmp_path / "state"
        self.port = AR.RunnerApprovalReviewer(p, SimpleNamespace(decide=lambda a: None), self.reviews / "approvals",
                                              ReviewerTrust(ReviewerRegister([entry])), log=lambda s: None)

    def turn(self):
        """One human turn of the conductor: the statements first, then every open approval."""
        out = self.port.settle(self.p.prj)
        for a in self.p.listing("approval"):
            if a.state == "REQUESTED":
                self.port.decide({**thaw(a.data), "id": a.entity_id, "state": a.state})
        return out

    def asked(self):
        return {i["kind"]: i for i in self.port.waiting()}

    def answer(self, *said):
        """collect, sign, deliver; `said`: what the owner types, in order (the check code and the phrases come by themselves)."""
        self.n += 1
        d, left = self.tmp / f"round-{self.n}", list(said)
        d.mkdir()
        got = O.collect(self.state, self.reviews, "r", d / "b.json", settle_s=0.0)
        text = []

        def ask(t):
            text.append(t)
            return got["code"] if "check code" in t else left.pop(0)
        signed = O.sign(d / "b.json", str(self.cred), d / "a.json", ask=ask,
                        confirm=lambda t: (text.append(t), re.search(r"Type exactly: (.+)\n", t).group(1))[1])
        O.deliver(d / "b.json", d / "a.json", self.state, self.reviews, "r", self.tmp / "register.json")
        self.text = "\n".join(text)
        return signed


@pytest.fixture
def world(tmp_path):
    p = TD.world(InMemoryStateStore())
    p.cp.directory.principals.setdefault(OWNER, {"kind": "human", "roles": ["owner", "reviewer"]})
    return p, Round(p, tmp_path)


def found(p, stage="INCREMENT", faults=("DEAD_CONTROL:add-expense", "BROKEN_OP:list_expenses")):
    TD.service(p, {V1: list(faults)}).validate(TPV.Snap(V1), stage, TD.REQV, environment=TD.ENV)
    ProductDefects(p.cp, p.prj).step()
    p.cp.phase2.statements.step(p.prj)
    return ProductDefects(p.cp, p.prj).phase2.suite(p.prj)


def open_wait(p, key):
    return [x.data for x in p.listing("record:persistent_wait") if x.data["key"] == key][0]


def test_the_owner_decides_regression_scenarios_in_the_round(world):
    p, r = world
    first, second, *rest = sorted(found(p).entries)
    r.turn()
    ask = open_wait(p, ST.WAIT_SCENARIOS)["escalation"]["approval"]
    assert not (r.reviews / "approvals" / ask).exists()                  # an APPROVE of the bare ask would decide nothing
    signed = r.answer("ACCEPT a real defect of this criterion", "9", "1", "SPEC_GAP no requirement says this", *["REJECT covered"] * len(rest))
    assert not signed["left_open"] and "one of the numbers" in r.text and "you state" in r.text
    r.turn()
    e = ProductDefects(p.cp, p.prj).phase2.suite(p.prj).entries
    assert e[first].status == "REVIEWED" and e[first].review["by"]["id"] == OWNER and "(signed decision sha256:" in e[first].review["reason"]
    assert e[first].review["criterion"] and e[second].review["decision"] == "SPEC_GAP"
    assert open_wait(p, ST.WAIT_SCENARIOS)["status"] == "CLEARED" and not r.port.refused
    assert not [w for w in r.port.waiting() if w["kind"] == "REGRESSION_SCENARIO"]


def test_only_the_registered_owners_exact_answer_decides_a_scenario(world, tmp_path):
    p, r = world
    sid = sorted(found(p).entries)[0]
    r.turn()
    d = r.reviews / "approvals" / sid
    packet, cred = json.loads((d / "packet.json").read_text()), load_credential(r.cred)
    RR._owner(tmp_path / "other", OWNER)
    way = packet["content"]["bindings"][0]

    def body(verdict="ACCEPT", packet=packet, cred=cred, **said):
        return AR.decision_body(packet, verdict, identity=cred.identity, role=cred.role, key_id=cred.key_id,
                                statement=said or {"reason": "why", **way})
    for verdict, said, why in (("APPROVE", {"reason": "x"}, "one verdict of ACCEPT/REJECT/SPEC_GAP"), ("ACCEPT", {"reason": "x"}, "states exactly"),
                               ("ACCEPT", {"reason": "", **way}, "states exactly"), ("REJECT", {"reason": "x", "by": "me"}, "states exactly"),
                               ("ACCEPT", {"reason": "x", **way, "criterion": "req_other.AC1"}, "none of the packet's bindings")):
        with pytest.raises(AR.ValidationError, match=why):
            body(verdict, **said)
    good = AR.sign_decision(body(), cred, RR._confirm)
    outsider = load_credential(RR._owner(tmp_path / "third", "mallory")[1])
    altered = {**packet, "content": {**packet["content"], "status": "ADMITTED"}}
    for bad in ({**good, "body": {**good["body"], "verdict": "REJECT", "statement": {"reason": "x"}}},
                AR.sign_decision(body(packet=altered), cred, RR._confirm),
                AR.sign_decision(body(cred=outsider), outsider, RR._confirm)):
        (d / "decision.json").write_text(json.dumps(bad))
        r.turn()
        assert ProductDefects(p.cp, p.prj).phase2.suite(p.prj).entries[sid].status == "PROPOSED" and (d / "refused.txt").exists()
    (d / "decision.json").write_text(json.dumps(good))
    assert any("REGRESSION_SCENARIO" in x and OWNER in x for x in r.turn())
    assert ProductDefects(p.cp, p.prj).phase2.suite(p.prj).entries[sid].status == "REVIEWED"


def test_a_merge_failure_is_asked_once_and_not_again_for_the_comparison(world, monkeypatch):
    """One failed check of a merge session made two tickets, two scenarios and two questions."""
    p, _r = world
    st = p.cp.phase2.statements

    def rows(*recs):
        return {f"dt-{n}": {"record": {"occurrences": [{"session": s} for s in occ], "session": ses, "class": c, "regression_test": t}}
                for n, (c, ses, t, occ) in enumerate(recs)}

    def asked(*recs):
        entries = {t: SimpleNamespace(status="PROPOSED") for _c, _s, t, _o in recs}
        monkeypatch.setattr(ST, "ProductDefects", lambda cp, pid: SimpleNamespace(
            tickets=lambda: rows(*recs), phase2=SimpleNamespace(suite=lambda pid: SimpleNamespace(entries=entries))))
        return st.proposed(p.prj)
    check, merged = ("CHECK_FAILED", "s1", "RT-1", ["s1"]), (ST.MERGE_STAGE, "s1", "RT-2", ["s1"])
    assert asked(check, merged) == ["RT-1"]
    assert asked(merged) == ["RT-2"]                                                       # nothing else explains it: asked
    assert asked(("CHECK_FAILED", "s2", "RT-1", ["s2"]), merged) == ["RT-1", "RT-2"]       # another session's defect explains nothing
    assert asked(("CHECK_FAILED", "s0", "RT-1", ["s0", "s1"]), merged) == ["RT-1"]         # the older ticket this session found again


def test_the_owner_states_the_environments_in_the_round(world):
    p, r = world
    p.cp.waits.escalate(p.prj, ST.WAIT_ENVIRONMENTS, "no environment registry", details={"needed": "the environments"}, hold=False)
    r.turn()
    assert r.asked()["ENVIRONMENT_REGISTRY"]["required_role"] == "owner"
    (d,) = [d for d in (r.reviews / "approvals").iterdir() if json.loads((d / "packet.json").read_text())["approval"]["kind"] == "ENVIRONMENT_REGISTRY"]
    packet, cred = json.loads((d / "packet.json").read_text()), load_credential(r.cred)
    wrong = AR.decision_body(packet, "STATE", identity=cred.identity, role=cred.role, key_id=cred.key_id,
                             statement={"environments": [{"name": "production", "hosts": []}]})
    (d / "decision.json").write_text(json.dumps(AR.sign_decision(wrong, cred, RR._confirm)))
    r.turn()
    assert "environment registry refused" in r.port.refused[-1]["reason"]                   # the plane's own check, and it is asked again
    # the signing tool says the same before anything is signed: a wrong answer would cost a whole round of the running run
    assert not r.answer("no", "https://shop.example.com/", json.dumps([{"name": "production", "hosts": []}]), "[broken", "none")["left_open"]
    assert r.text.count(">>> Not taken") == 4 and "STATE" not in r.text.split("Where does this project")[1].split(">>>")[0]
    r.turn()
    assert open_wait(p, ST.WAIT_ENVIRONMENTS)["status"] == "CLEARED" and "ENVIRONMENT_REGISTRY" not in r.asked()
    (reg,) = [x.data for x in p.listing(f"record:{ST.RECORD}") if x.data["recorded_by"]["id"] == OWNER][-1:]
    assert thaw(reg)["environments"] == NO_PROD


@pytest.mark.parametrize("typed, stated", [
    ("NONE", NO_PROD), ("shop.example.com, 10.0.0.7", [{"name": "production", "kind": "PRODUCTION", "hosts": ["shop.example.com", "10.0.0.7"]}]),
    (json.dumps(BOTH := [*NO_PROD, {"name": "staging", "kind": "STAGING", "hosts": ["st.example.com"]}]), BOTH)])
def test_where_production_is_can_be_typed_in_plain_words(typed, stated):
    left = ["", typed]
    assert O._statement({"approval": {"kind": "ENVIRONMENT_REGISTRY"}, "content": {}}, lambda t: left.pop(0)) == ("STATE", {"environments": stated})


def test_the_owner_reopens_an_escalation_they_denied_in_the_round(world):
    p, r = world
    rid = p.cp.waits.escalate(p.prj, "k", "spent", hold=False)["escalation"]
    a = p.proj("approval", rid)
    p.cp.approvals.deny(rid, {"kind": "human", "id": OWNER})
    r.turn()
    assert p.cp.waits.denied(p.prj) and a is not None
    assert set(r.asked()) == {"DENIED_ESCALATION"}
    assert not r.answer("REOPEN the tool is repaired")["left_open"]
    assert any("DENIED_ESCALATION" in x for x in r.turn())
    assert not p.cp.waits.denied(p.prj) and r.asked() == {}


# ---------------------------------------------------------------------------------------------- nobody can answer
def dependency_ask(p, role):
    return p.cp.approvals.request(project_id=p.prj, kind="ASK", required_role=role, scope={"action": "approve.ASK", "target": f"project/{p.prj}"},
                                  subject=("policy_scope", "sha256:" + "1" * 64), binds={"artifact_digests": ["sha256:" + "1" * 64]},
                                  requested_by={"id": "asmh-dependency-controller", "kind": "service"}, authors=["asmh-dependency-controller"],
                                  expires_in_s=3600)


def conductor(p, port, **kw):
    waited = []                                                  # each wait lets 600 s pass
    c = Conductor(p.cp, p.prj, human=port, wait=waited.append, monotonic=lambda: 600.0 * len(waited), human_wait_s=5400.0, wall_limit_s=1e12, **kw)
    return c, waited


def test_an_approval_no_key_can_sign_says_at_once_who_is_needed(world):
    p, r = world
    rid = dependency_ask(p, "security_approver")
    r.turn()
    (w,) = r.port.waiting()                                       # before: no packet and no word
    assert w["approval"] == rid and "role security_approver" in w["sign"] and "no key" in w["sign"]
    assert O.pending(r.state, r.reviews) == {} and "security_approver" in O.no_signer(r.reviews)[0]
    with pytest.raises(AR.ValidationError, match="needs no signature now; nobody can sign ASK .* security_approver"):
        O.collect(r.state, r.reviews, "r", r.tmp / "b.json", settle_s=0.0)
    packet = json.loads(Path(w["packet"]).read_text())
    cred = load_credential(r.cred)
    with pytest.raises(AR.PolicyDenied, match="signed with a key in one of"):          # the owner's key takes no role it does not have
        AR.decision_body(packet, "APPROVE", identity=cred.identity, role=cred.role, key_id=cred.key_id)
    c, _ = conductor(p, r.port)
    assert "security_approver" in c._nobody_answers([{"approval": rid}])[0]
    assert c._nobody_answers([{"approval": rid}, {"kind": "QA_MANIFEST"}]) == []       # somebody can still go on with the other one
    other = dependency_ask(p, "owner")
    r.turn()
    assert c._nobody_answers([{"approval": rid}, {"approval": other}]) == [] and list(O.pending(r.state, r.reviews)) == [f"approval/{other}"]


def test_a_hold_that_somebody_placed_and_a_kind_nobody_knows_are_named_at_once(world):
    """V-ZAE-05. BEFORE: the run waited its whole human wait for a file nobody can give."""
    p, r = world
    c, _ = conductor(p, r.port)
    pj = p.proj("project", p.prj)
    p.eng.record_data("project", p.prj, {"on_hold": True, "hold_reason": "HUMAN"}, expected_version=pj.version, project_id=p.prj, actor=F.SVC, note="held")
    (held,) = [d for d in c.pending_human() if d["dependency"] == "project on hold"]
    assert "release-hold" in c._nobody_answers([held])[0]
    assert "SOMETHING_NEW" in c._nobody_answers([{"kind": "SOMETHING_NEW", "action": "do it"}])[0]


@pytest.mark.parametrize("kind", sorted(AR.SCOPE_CHANGES))
def test_a_need_that_only_a_change_of_scope_answers_does_not_wait_for_a_file(world, kind):
    p, r = world
    c, _ = conductor(p, r.port)
    assert kind in c._nobody_answers([{"kind": kind, "action": "change the requirement"}])[0]


@pytest.mark.parametrize("escalation, somebody", [("REQUESTED", True), ("DENIED", False), (None, False)])
def test_refused_stage_work_is_answered_with_the_escalation_of_its_task_and_ends_with_its_no(world, escalation, somebody):
    """V-RCA-01 in the signing round. BEFORE: after the owner's no the run waited for an answer that no file could give."""
    p, r = world
    tid = p.tasks("DISCOVERY")[0].entity_id
    if escalation:
        apr = p.cp.approvals.request(project_id=p.prj, kind="ESCALATION", scope={"action": "approve.ESCALATION", "target": f"task/{tid}"},
                                     binds={"artifact_digests": []}, subject=("task", tid), requested_by=F.SVC, required_role="owner", authors=[],
                                     idempotency_key="esc")
        if escalation == "DENIED":
            p.cp.approvals.deny(apr if isinstance(apr, str) else apr.entity_id, dict(F.OWNER))
    c, _ = conductor(p, r.port)
    told = c._nobody_answers([{"kind": "STAGE_WORK_REFUSED", "task": tid, "refused": "it names no route", "action": "-"}])
    assert bool(told) is not somebody and (somebody or "it names no route" in told[0])


@pytest.mark.parametrize("role, waits", [("security_approver", False), ("owner", True)])
def test_the_run_ends_at_once_when_nobody_can_answer_and_waits_when_somebody_can(tmp_path, role, waits):
    p = F.Platform(InMemoryStateStore(), deployed_phase=2)
    F.to_requirements(p)
    r = Round(p, tmp_path)
    rid = dependency_ask(p, role)
    c, waited = conductor(p, r.port, max_rounds=40)
    c._live_runs_to_wait_for = lambda: []                          # no runtime is composed: what was requested never starts
    c.pending_human = lambda: [{"approval": rid, "kind": "ASK", "required_role": role}]
    rec = c.run()
    assert rec.outcome == "AWAITING_HUMAN", (rec.outcome, rec.errors[:2])
    assert bool(waited) is waits
    assert waits or "security_approver" in rec.blockers[0]["needed"]
