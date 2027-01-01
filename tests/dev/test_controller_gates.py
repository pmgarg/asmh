"""The architecture, quality and trace items of a merge tree, evaluated and signed by the verification controller's service (asmh/verify/controller_gates.py;
FR-VR-11, FR-AC-01 to FR-AC-03, FR-DT-05 to FR-DT-07): before, a plane with that service held its own unsigned statement of them.

Trusts: git over the commits that were handed over, the owner's and QA person's signatures, the service's own runs and ledger.
Probes: a passing and a failing tree for each gate, a decision that is left out, another tree, a design or requirement that changed, a mapping that nobody
signed, evidence that was not signed there, was revoked or is of a commit that was not integrated, and every argument with a false value."""
from __future__ import annotations

import json
from types import SimpleNamespace

import pytest

from asmh.arch.api import design_record_digest
from asmh.core.api import PolicyDenied, ValidationError, new_id, record_digest
from asmh.verify.api import RemotePublisher
from asmh.verify import gate_checks as G
from asmh.verify.controller_approved import Approved
from asmh.verify.controller_client import RemoteVerifier
from asmh.verify.controller_gates import GATES
from asmh.verify.controller_phase2 import recorders
from asmh.verify.controller_phase2_client import Deployed
from asmh.verify.env_currency import DEFAULT_LOCKFILE, environment_identity, verification_config
from asmh.verify.protected_store import CONTROLLER
from tests.dev import signed_approvals as SA
from tests.dev import test_verify_service as TVS
from tests.dev import zone_services as Z
from tests.dev.test_controller_constraints import lines, signed
from tests.dev.test_controller_service import NOW, PRJ, RUN, zone  # noqa: F401 (fixture)

SIZE = "req_01J00000000000000000000009"
N1 = f"{SIZE}.AC1"
WANT = {"TO-ADD": [TVS.C1], "TO-MUL": [TVS.C2], "TO-SIZE": [N1]}
TASK = TVS.plan().task_id
MR = "mr_01J00000000000000000000001"
TASKS = {TASK: {"kind": "IMPLEMENTATION", "acceptance_criteria_refs": [TVS.C1, TVS.C2, N1], "depends_on": []}}
LONG = TVS.GOOD + "".join(f"\n\nN{n} = {n}\n" for n in range(30))


def compilation(**versions):
    """A library, whose tests call it in its own process (tier 1)."""
    c = SA.design(PRJ, WANT, {TVS.REQ: 1, SIZE: 1, **versions})
    quiet = {"state_changes": []}
    return {**c, "interfaces": [{**i, "kind": "LIBRARY_API", "signature": {"operation": "add", "symbol": "add", "parameters": {"a": "integer", "b": "integer"}}}
                                for i in c["interfaces"]],
            "test_obligations": [{**o, "tier": 1, "level": "UNIT", "contract": {**o["contract"], "trigger": {"kind": "CALL", "ref": "add"},
                                  "expected": {**(o["contract"].get("expected") or {}), **quiet}}} for o in c["test_obligations"]]}


def parts():
    return {k: compilation()[k] for k in ("interfaces", "test_obligations")}


def small(most=20, **over):
    return SA.requirement(SIZE, (1,), kind="NON_FUNCTIONAL", title="Small modules", statement="No module is long.", quality_characteristic="maintainability",
                          target=f"max module lines <= {most} count", **over)


LAYERS = {"layers": [{"name": "tests", "modules": ["tests"]}, {"name": "core", "modules": ["calc"]}], "forbidden": [{"from": "calc", "to": "pickle"}]}
SHORT = {"kind": "FITNESS_FUNCTION", "ref": "json:" + json.dumps({"metric": "max function lines", "max": 5})}


def decision(*checks, aid=None, version=1, **over):
    return {"id": aid or new_id("adr"), "project_id": PRJ, "version": version, "status": "ACCEPTED", "title": "Short functions and two layers", "checks": list(checks) or [
        {"kind": "MIGRATION_TEST", "ref": "json:" + json.dumps({"command": ["python", "-c", "import calc; assert calc.mul(2, 3) == 6"]})}, SHORT], **over}


@pytest.fixture
def gate(zone, tmp_path):  # noqa: F811
    """A project in phase 2 with two approved requirements, a design, three protected tests, and a candidate that is merged and integrated."""
    from asmh.thread.api import EvidenceStore
    service, store = zone.service, zone.service.store()
    w = SimpleNamespace(tasks=TASKS, approve=lambda *reqs, **kw: SA.keep_shown(service, *reqs, **{"obligations": WANT, **parts(), **kw}))
    w.requirements = [SA.requirement(TVS.REQ), small()]
    w.approve(*w.requirements)
    for crit, body, oid in ((TVS.C1, TVS.PROT1, "TO-ADD"), (TVS.C2, TVS.PROT2, "TO-MUL"), (N1, TVS.PROT1.replace(b"_neg", b"_minus"), "TO-SIZE")):
        store.admit(CONTROLLER, {**TVS.ptest(crit, body, oid), "requirement": {"id": crit.partition(".")[0], "version": 1}, "project_id": PRJ}, body)
    service.ask("check_context", run=RUN, task=TASK, items={"objective": "Add and multiply numbers."})
    pinned = environment_identity(service.executor, DEFAULT_LOCKFILE, lambda: {**verification_config("0.1.0"), **recorders(2)})
    w.kept = EvidenceStore(tmp_path / "evidence.sqlite", zone.sz.verifier, project_id=PRJ)
    w.publisher = RemotePublisher(service, w.kept, PRJ, lambda: NOW, Z.BUNDLE, "0.1.0", phase=2, tasks_of=lambda _project: w.tasks)
    verifier = RemoteVerifier(service, store, lambda: pinned, deployed=Deployed(2), tasks_of=lambda _project: w.tasks)
    repo, w.target = TVS.make_repo(tmp_path / "r", "")
    git = lambda *a: TVS.git(repo, "-c", "user.name=b", "-c", "user.email=b@x", *a)  # noqa: E731
    w.repo, w.git = repo, git

    def candidate(calc=TVS.GOOD, message="add and multiply", **files):
        git("checkout", "-q", "--detach", w.target)
        for name, text in {"calc/__init__.py": calc, **files}.items():
            (repo / name).write_text(text)
        git("add", "-A")
        git("commit", "-q", "-m", message)
        commit = git("rev-parse", "HEAD")
        tree = git("merge-tree", "--write-tree", w.target, commit).splitlines()[0]
        return SimpleNamespace(commit=commit, tree=tree, integrated=git("commit-tree", tree, "-p", w.target, "-p", commit, "-m", "merge"))

    def verify(c):
        run = verifier.verify(repo=repo, commit=c.commit, plan=TVS.plan(project_id=PRJ, criteria=(TVS.C1, TVS.C2, N1)), builder=TVS.BUILDER, candidate_run=RUN,
                              verifying_run="run_v")
        assert run.outcome == "PASS", run.results
        merge(c)
        ids = w.publisher.publish(run, requirement_versions={TVS.REQ: 1, SIZE: 1}, attempt_id=new_id("art"),
                                  suite={"suite_id": "asmh-protected", "digest": store.suite_digest()})
        return [w.kept.envelope(i) for i in ids.values()]

    def merge(c, *, mr=MR, target=None):
        """The verification of the merge of a candidate for a merge request, as asmh/verify/integration.py orders it; its run."""
        target, run = target or w.target, new_id("run")
        prospective = git("commit-tree", c.tree, "-p", target, "-p", c.commit, "-m", "prospective")
        verifier.verify(repo=repo, commit=prospective, plan=TVS.plan(project_id=PRJ, criteria=(TVS.C1, TVS.C2, N1), merge_request=mr, start_commit=target),
                        builder=TVS.BUILDER, candidate_run=RUN, verifying_run=run)
        return run

    def ask(name, c, about, *, other=None, **lies):
        return w.publisher.publish_gate(**{"gate": name, "repo": repo, "commit": c.commit, "other": other or w.target, "tree": c.tree, "task": TASK, "about": about,
                                           "environment_digest": record_digest(pinned), "native": None, **lies})
    w.candidate, w.verify, w.ask, w.compilation = candidate, verify, ask, compilation

    def architecture(c, *decisions, rules=None, ended=None, **lies):
        return ask("ARCHITECTURE", c, {"target": w.target, "decisions": list(decisions), "rules": rules or {}, "ended": ended or {}}, **lies)

    def quality(c, *, mr=MR, attempt="", target=None, **lies):
        target = target or w.target
        return ask("QUALITY", c, {"target": target, "merge_request": mr, "attempt": attempt, "dated": {SIZE: {"set_at": NOW}}}, other=target, **lies)

    def trace(c, evidence, *, confirmed=True, **about):
        design = {"project_id": PRJ, "origin": "COMPILER", "content": w.compilation()}
        got = {"integrated": c.integrated, "design": design, "mapping": [mapping(design)] if confirmed else [], "evidence": evidence, "stated": [], "merge_request": MR,
               "report": {"artifact_id": new_id("art"), "version": 1, "design": new_id("art")}, **about}
        return ask("TRACE", c, got, other=c.integrated)
    w.architecture, w.quality, w.trace, w.merge = architecture, quality, trace, merge
    return w


def mapping(design, **kw):
    rid = new_id("art")
    return signed("design_mapping", rid, {f"record:design_compilation/{rid}": design}, {"artifact_digests": [design_record_digest(design)]}, role="reviewer", **kw)


def _records(gate, got):
    return {(r["subject"].get("gate_item") or {"item": r["scope"]})["item"]: r for r in map(gate.kept.get, got["evidence"])}


def test_a_good_tree_has_signed_evidence_of_every_gate(zone, gate):  # noqa: F811
    c = gate.candidate()
    evidence = gate.verify(c)
    a, q, t = gate.architecture(c, decision()), gate.quality(c), gate.trace(c, evidence)
    assert (a["outcomes"], q["outcomes"], t["outcomes"]) == (
        {"ARC-1": "PASS", "ARC-3": "PASS"}, {"QLT-1": "PASS"}, {"TRACE": "PASS", "REQ-2": "PASS", "ARC-2": "PASS"}), [r["result"]["details"] for g in (a, q, t) for r in _records(gate, g).values()]
    for got in (a, q, t):
        for item, r in _records(gate, got).items():
            assert r["subject"]["source_commit"] == c.commit and r["policy_bundle"] == Z.BUNDLE and r["result"]["outcome"] == "PASS", item
            assert r["subject"]["artifact_digests"] == [record_digest({"git_tree": c.tree})]


def _said(got):
    return got["outcomes"]


def test_a_tree_that_breaks_a_rule_or_misses_a_target_is_signed_as_a_fail(zone, gate):  # noqa: F811
    d = decision()
    bad = gate.candidate(TVS.GOOD.replace("a * b", "a + b"))                       # the command of the rule runs in the service's sandbox
    assert _said(gate.architecture(bad, d)) == {"ARC-1": "FAIL", "ARC-3": "PASS"}
    long = gate.candidate(LONG)
    got = gate.quality(long)
    ((row,), r) = got["value"]["rows"], _records(gate, got)["QLT-1"]
    assert _said(got) == {"QLT-1": "FAIL"} == {"QLT-1": r["result"]["outcome"]} and row["verdict"] == "FAIL" and record_digest(got["value"]["rows"]) in r["result"]["details"]
    late = gate.ask("QUALITY", gate.candidate(), {"target": gate.target, "merge_request": MR, "attempt": "", "dated": {SIZE: {"set_at": NOW, "late": "set after coding began"}}})
    assert _said(late) == {"QLT-1": "FAIL"}                                        # FR-AC-03
    for name, c in (("ARCHITECTURE", bad), ("QUALITY", long)):
        assert [e["candidate"] for e in lines(zone, "GATE") if e["gate"] == name][0] == c.commit


def test_a_named_rule_counts_only_as_a_person_recorded_it(gate):
    c, d = gate.candidate(), decision({"kind": "LAYERING", "ref": "layers"})
    assert _said(gate.architecture(c, d))["ARC-1"] == "FAIL"                       # a rule without its spec is a gap, never passed over
    assert _said(gate.architecture(c, d, rules={"layers": {"kind": "CONTRACT_TEST", "spec": LAYERS}}))["ARC-1"] == "FAIL"
    assert _said(gate.architecture(c, d, rules={"layers": {"kind": "LAYERING", "spec": LAYERS}}))["ARC-1"] == "PASS"
    assert _said(gate.architecture(gate.candidate("import pickle\n" + TVS.GOOD), d, rules={"layers": {"kind": "LAYERING", "spec": LAYERS}}))["ARC-1"] == "FAIL"


def test_a_decision_does_not_disappear_in_silence(zone, gate):  # noqa: F811
    c, one, two = gate.candidate(), decision(), decision(SHORT)
    gate.architecture(c, one, two)
    before = len(lines(zone, "EVIDENCE"))
    for shown in ([one], [], [one, {**two, "checks": []}]):
        with pytest.raises(PolicyDenied, match="left out or changed without a word"):
            gate.architecture(c, *shown)
    with pytest.raises(PolicyDenied, match="left out or changed"):
        gate.architecture(c, one, ended={two["id"]: " "})
    assert len(lines(zone, "EVIDENCE")) == before
    got = gate.architecture(c, one, ended={two["id"]: "refused: its claim lost its support"})
    assert two["id"] in _records(gate, got)["ARC-1"]["result"]["details"]           # the signed text names it
    assert _said(gate.architecture(c, {**one, "version": 2}, ended={two["id"]: "refused"}))["ARC-1"] == "PASS"         # a later version replaces its own older one
    with pytest.raises(PolicyDenied, match="left out or changed"):
        gate.architecture(c, one, ended={two["id"]: "refused"})


def test_what_was_found_of_one_tree_says_nothing_of_another(gate):
    c, other = gate.candidate(), gate.candidate(LONG)
    for ask in (gate.quality, lambda c, **kw: gate.architecture(c, decision(), **kw)):
        with pytest.raises(PolicyDenied, match="is the tree .* here, not"):
            ask(c, tree=other.tree)
        with pytest.raises(PolicyDenied, match="holds the candidate .* already"):
            gate.ask("QUALITY", c, {"target": c.commit, "merge_request": MR, "attempt": "", "dated": {SIZE: {"set_at": NOW}}})
    evidence = gate.verify(c)
    with pytest.raises(PolicyDenied, match="not in the commits that were handed over"):
        gate.trace(SimpleNamespace(commit=c.commit, tree=other.tree, integrated=c.integrated), evidence)
    with pytest.raises(PolicyDenied, match="does not hold the verified commit"):
        gate.trace(SimpleNamespace(commit=other.commit, tree=c.tree, integrated=c.integrated), evidence)


def test_a_target_is_measured_in_the_services_own_runs_only(zone, gate):  # noqa: F811
    slow = SA.requirement(SIZE, (1,), kind="NON_FUNCTIONAL", title="Fast", statement="Each answer is fast.", quality_characteristic="performance efficiency",
                          target="p95 response time <= 5 ms", version=2)
    SA.show(zone.service, gate.requirements[0], slow, day=1, obligations=WANT)
    got = gate.quality(gate.candidate())
    ((row,),) = [got["value"]["rows"]]
    assert _said(got) == {"QLT-1": "UNVERIFIABLE"} and row["verdict"] == "UNVERIFIABLE", got        # an in-process test shows no response time


def test_a_changed_requirement_or_design_asks_for_new_evidence(zone, gate):  # noqa: F811
    c = gate.candidate()
    evidence = gate.verify(c)
    first = _records(gate, gate.quality(c))["QLT-1"], _records(gate, gate.trace(c, evidence))["REQ-2"]
    SA.show(zone.service, gate.requirements[0], small(1, version=2), day=1, obligations=WANT, **parts())
    second = gate.quality(c)
    assert _said(second) == {"QLT-1": "FAIL"} and _records(gate, second)["QLT-1"]["test_suite"]["digest"] != first[0]["test_suite"]["digest"]
    old = gate.compilation()
    gate.compilation = lambda: compilation(**{SIZE: 2})
    with pytest.raises(PolicyDenied, match="does not show .* for what is approved and integrated now"):          # the test ran for version 1
        gate.trace(c, evidence)
    with pytest.raises(PolicyDenied, match="is not that of the design that is approved here"):
        gate.trace(c, evidence, design={"project_id": PRJ, "origin": "COMPILER", "content": old})


def test_a_trace_needs_a_persons_yes_to_the_mapping_and_evidence_that_was_signed_here(zone, gate):  # noqa: F811
    c = gate.candidate()
    evidence = gate.verify(c)
    assert _said(gate.trace(c, evidence, confirmed=False))["REQ-2"] == "FAIL"
    design = {"project_id": PRJ, "origin": "COMPILER", "content": gate.compilation()}
    for wrong, why in ((mapping(design, verdict="DENY"), "confirms no mapping"), ({**mapping(design), "signed": mapping(design)["signed"]}, "does not count"),
                       (signed("constraint", "x", {"record:constraint/x": {}}, {"artifact_digests": []}), "only a person's review of a design")):
        with pytest.raises(PolicyDenied, match=why):
            gate.trace(c, evidence, mapping=[wrong])
    assert _said(gate.trace(c, evidence))["REQ-2"] == "PASS" and _said(gate.trace(c, evidence, confirmed=False))["REQ-2"] == "PASS"        # taken once
    assert _said(gate.trace(c, evidence[1:]))["REQ-2"] == "FAIL"                   # a criterion without evidence
    made_up = {**evidence[0], "signatures": [{"keyid": "x", "sig": "AA=="}]}
    with pytest.raises(PolicyDenied, match="that this service signed"):
        gate.trace(c, [made_up, *evidence[1:]])
    other = gate.candidate(TVS.GOOD + "\n\nLATER = 1\n")
    with pytest.raises(PolicyDenied, match="its commit is not part of what was integrated"):
        gate.trace(other, evidence)


@pytest.mark.parametrize("outcome", ["FAIL", "ERROR"])
def test_a_trace_is_of_the_latest_run_or_of_none(gate, seen_as, outcome):
    """The same kind as P2-IR03: what an earlier run executed is not shown for a request whose latest verification failed."""
    c = gate.candidate()
    evidence = gate.verify(c)
    assert "; run None;" not in _records(gate, gate.trace(c, evidence))["REQ-2"]["result"]["details"]
    seen_as[gate.merge(c)] = {"outcome": outcome}
    got = gate.trace(c, evidence)
    assert "; run None;" in _records(gate, got)["REQ-2"]["result"]["details"]


def test_revoked_evidence_traces_nothing(zone, gate):  # noqa: F811
    from asmh.verify.controller_orders import REVOCATION
    c = gate.candidate()
    evidence = gate.verify(c)
    (gone,) = [e["evidence"] for e in lines(zone, "EVIDENCE") if e["envelope"] == record_digest(evidence[0])]
    zone.controller.ledger(PRJ, {"kind": REVOCATION, "evidence": gone, "authorization": "a", "nonce": "n"})
    with pytest.raises(PolicyDenied, match="nobody revoked"):
        gate.trace(c, evidence)


def test_a_builders_statement_counts_only_for_a_symbol_that_is_there(gate):
    c = gate.candidate()
    evidence = gate.verify(c)
    with pytest.raises(ValidationError, match="names a symbol of the tree"):
        gate.trace(c, evidence, stated=[{"node_type": "CODE_SYMBOL", "node_id": "calc/__init__.py::gone", "node_version": "1", "interface": "IF-CALC", "commit": c.commit,
                                         "ref": "r"}])


def test_only_a_gate_of_the_table_is_asked_about(gate):
    c = gate.candidate()
    assert set(GATES) == {"ARCHITECTURE", "QUALITY", "TRACE"}
    with pytest.raises(ValidationError, match="evaluates no gate RELEASE"):
        gate.ask("RELEASE", c, {})
    for name in GATES:
        with pytest.raises(ValidationError, match="asked about with exactly"):
            gate.ask(name, c, {"outcome": "PASS"}, other=c.integrated)


@pytest.mark.parametrize("target, how", [("max module lines <= 40 count", "TREE"), ("p95 response time <= 5 ms", "RESPONSE_TIME"), ("availability >= 99.9 %", None)])
def test_the_service_knows_which_targets_it_measures_itself(target, how):
    """Before, its analysis found no route for a test of any quality target: each such test was denied, and no protected project with one was built."""
    r = SA.requirement(SIZE, (1,), kind="NON_FUNCTIONAL", title="T", statement="It holds.", quality_characteristic="performance efficiency", target=target)
    (text,) = Approved(requirements={SIZE: r}, decision="").texts.values()
    assert text["requirement"].get("measured") == how


# ------------------------------------------------------------------------------------------------ what a result rests on (P2-IR02, P2-IR03)
def test_architecture_evidence_is_of_the_approved_design(zone, gate):  # noqa: F811
    """P2-IR02: the rule compares the product's interface with the design, so another approved design turns PASS into FAIL: never under the same digest."""
    here = {"openapi": "3.0.0", "info": {"title": "calc", "version": "1"}, "paths": {"/add": {"get": {"responses": {"200": {"description": "ok"}}}}}}
    c, rule = gate.candidate(**{"openapi.json": json.dumps(here)}), decision({"kind": "CONTRACT_TEST", "ref": "json:" + json.dumps({"openapi": "openapi.json"})})

    def approve(path, day):
        (calc,) = compilation()["interfaces"]
        SA.show(zone.service, *gate.requirements, day=day, obligations=WANT, interfaces=[{**calc, "kind": "API_OPERATION", "signature": {"operation": "add", "method": "GET", "path": path}}])
        got = gate.architecture(c, rule)
        return _said(got)["ARC-1"], _records(gate, got)["ARC-1"]
    (was, first), (now, second) = approve("/add", 1), approve("/sum", 2)
    assert (was, now) == ("PASS", "FAIL"), (first["result"], second["result"])
    assert first["subject"] == second["subject"] and first["test_suite"]["digest"] != second["test_suite"]["digest"]


@pytest.fixture
def timed(zone, gate, monkeypatch):  # noqa: F811
    """The gate's project with a response time as its target, whose test the service observes: `ms` is what it saw of a run."""
    from asmh.verify import controller_service, gate_checks
    w = SimpleNamespace(ms=1.0, seen=controller_service.attempt_tests, fast=SA.requirement(
        SIZE, (1,), kind="NON_FUNCTIONAL", title="Fast", statement="Each answer is fast.", quality_characteristic="performance efficiency",
        target="p95 response time <= 5 ms", version=2))
    monkeypatch.setattr(gate_checks, "obligation_route", lambda *_a, **_kw: (None, ""))
    monkeypatch.setattr(controller_service, "attempt_tests",
                        lambda run: {o: [{**r, "behaviour": {"latency_ms": [w.ms]}} for r in rows] for o, rows in w.seen(run).items()})
    w.approve = lambda day, first=gate.requirements[0]: SA.show(zone.service, first, w.fast, day=day, obligations=WANT, **parts())
    w.approve(1)
    w.admit = lambda body: zone.service.store().admit(CONTROLLER, {**TVS.ptest(N1, body, "TO-SIZE"), "requirement": {"id": SIZE, "version": 2}, "project_id": PRJ}, body)
    w.admit(TVS.PROT1.replace(b"_neg", b"_timed"))

    def of(c, attempt, **kw):
        got = gate.quality(c, attempt=attempt, **kw)
        return _said(got)["QLT-1"], got["value"]["rows"][0]["why"], _records(gate, got)["QLT-1"]
    w.of = of
    return w


def test_a_measurement_is_of_the_merge_request_and_run_it_is_asked_for(zone, gate, timed):  # noqa: F811
    c, other = gate.candidate(), "mr_01J00000000000000000000002"
    fast = gate.merge(c, mr=other)
    assert timed.of(c, fast, mr=other)[0] == "PASS"
    signed_now = len(lines(zone, "EVIDENCE"))
    with pytest.raises(PolicyDenied, match="was the run none here"):               # the numbers of another request, offered for this one
        gate.quality(c, attempt=fast)
    assert len(lines(zone, "EVIDENCE")) == signed_now
    verdict, why, _ = timed.of(c, "")                                              # nor when nothing is said of where they come from
    assert verdict == "UNVERIFIABLE" and "no completed run of this tree for this merge request" in why
    timed.ms = 900.0
    slow = gate.merge(c)
    for lie in ("", fast, new_id("run")):                                          # this request's own run was slow: it can not be passed over
        with pytest.raises(PolicyDenied, match=f"was the run {slow} here"):
            gate.quality(c, attempt=lie)
    verdict, _why, first = timed.of(c, slow)
    assert verdict == "FAIL" and MR in first["result"]["details"] and slow not in str(timed.of(c, fast, mr=other)[2])
    timed.ms = 1.0
    again = gate.merge(c)
    verdict, _why, second = timed.of(c, again)                                     # a later fast run does not make the slow one of this request undone
    assert verdict == "FAIL" and first["test_suite"]["digest"] != second["test_suite"]["digest"]


def test_a_measurement_is_of_the_exact_commit_and_target(gate, timed):
    c, same = gate.candidate(), gate.candidate(message="the same tree under another commit")
    assert c.tree == same.tree and c.commit != same.commit
    run = gate.merge(same)
    later = gate.git("commit-tree", f"{gate.target}^{{tree}}", "-p", gate.target, "-m", "the target moved on")
    for of, kw in ((c, {}), (same, {"target": later})):
        with pytest.raises(PolicyDenied, match="was the run none here"):
            gate.quality(of, attempt=run, **kw)
        assert timed.of(of, "", **kw)[0] == "UNVERIFIABLE"
    assert timed.of(same, run)[0] == "PASS"
    moved = gate.merge(same, target=later)
    assert timed.of(same, moved, target=later)[0] == "PASS"


def test_a_measurement_made_before_the_approvals_changed_does_not_count(gate, timed):
    c = gate.candidate()
    run = gate.merge(c)
    before = timed.of(c, run)
    timed.approve(2, {**SA.requirement(TVS.REQ, version=2)})                        # another requirement of the design changed, the target itself did not
    verdict, why, after = timed.of(c, run)
    assert (before[0], verdict) == ("PASS", "UNVERIFIABLE") and "under what is approved now" in why
    assert before[2]["test_suite"]["digest"] != after["test_suite"]["digest"] and "not counted ['" in after["result"]["details"]


def test_a_measurement_of_another_environment_does_not_count(zone, gate, timed, monkeypatch):  # noqa: F811
    c = gate.candidate()
    run = gate.merge(c)
    details = zone.controller.details
    read = details.read
    monkeypatch.setattr(details, "read", lambda project: [{**e, "environment": "sha256:" + "0" * 64} for e in read(project)])     # as before an upgrade
    verdict, why, _ = timed.of(c, run)
    assert verdict == "UNVERIFIABLE" and "in this environment" in why
    monkeypatch.setattr(details, "read", read)
    assert timed.of(c, run)[0] == "PASS"


@pytest.fixture
def seen_as(zone, monkeypatch):  # noqa: F811
    """The service's records of its runs, with `changes[run]` in place of what they say of that run."""
    changes, details = {}, zone.controller.details
    read = details.read
    monkeypatch.setattr(details, "read", lambda project: [{**e, **changes.get(e.get("verifying_run"), {})} for e in read(project)])
    return changes


OTHER = "sha256:" + "0" * 64


@pytest.mark.parametrize("latest", [{"environment": OTHER}, {"approved": OTHER}, {"environment": None}, {"outcome": "FAIL"}, {"environment": OTHER, "outcome": "FAIL"}])
def test_an_older_run_never_speaks_for_the_latest_one(gate, timed, seen_as, latest):
    """P2-IR03, the external reviewer's case of 29 December 2026: at most 5 ms; 1 ms in the environment in force, then 900 ms in another one. The question
    is about the latest run, which does not count: so nothing is shown, and the older run's 1 ms is no answer."""
    c = gate.candidate()
    first = gate.merge(c)
    assert timed.of(c, first)[0] == "PASS"
    timed.ms = 900.0
    slow = gate.merge(c)
    seen_as[slow] = latest
    verdict, why, record = timed.of(c, slow)
    assert verdict == "UNVERIFIABLE" == record["result"]["outcome"], why
    with pytest.raises(PolicyDenied, match=f"was the run {slow} here"):            # nor can the older one be asked for
        gate.quality(c, attempt=first)


def test_which_of_several_runs_count(gate, timed, seen_as):
    c = gate.candidate()
    runs = {}
    for name, ms in (("old", 900.0), ("two", 1.0), ("three", 2.0)):
        timed.ms = ms
        runs[name] = gate.merge(c)
    assert timed.of(c, runs["three"])[0] == "FAIL"                                 # the worst of those that count
    seen_as[runs["old"]] = {"environment": OTHER}
    assert timed.of(c, runs["three"])[0] == "PASS"                                 # the slow one ran elsewhere, the latest ran here
    seen_as[runs["two"]] = {"environment": OTHER}
    assert timed.of(c, runs["three"])[0] == "PASS"
    seen_as[runs["three"]] = {"environment": OTHER}
    assert timed.of(c, runs["three"])[0] == "UNVERIFIABLE"                         # none is left
    seen_as.pop(runs["old"])
    verdict, why, _ = timed.of(c, runs["three"])                                   # not the slow one's FAIL either: it is not what was asked about
    assert verdict == "UNVERIFIABLE" and "no completed run of this tree" in why


def test_the_runs_of_a_request_count_by_the_last_of_all():
    here = {"parents": ["t", "c"], "environment": "e", "approved": "a"}
    runs = [{"run": "1", **here}, {"run": "2", **here, "environment": "x"}, {"run": "3", **here}]

    def of(rows, latest, **over):
        return [r["run"] for r in G.of_these_inputs(rows, latest=latest, **{"target": "t", "commit": "c", "environment": "e", "approved": "a", **over})]
    assert of(runs, "3") == ["1", "3"] and of(runs[:1], "1") == ["1"]
    assert of(runs[:2], "2") == of(runs[:2], "1") == of(runs, "1") == of(runs, "") == of([], "") == []
    assert of(runs, "3", target="u") == of(runs, "3", commit="d") == of(runs, "3", environment="f") == of(runs, "3", approved="b") == []
    assert of([dict(here)], "3") == []                                             # a run without a name is not the one that was asked about


def test_a_measurement_of_tests_that_no_longer_decide_does_not_count(zone, gate, timed):  # noqa: F811
    c = gate.candidate()
    run = gate.merge(c)
    before = timed.of(c, run)
    assert before[0] == "PASS"
    timed.admit(TVS.PROT1.replace(b"_neg", b"_added"))
    verdict, why, after = timed.of(c, run)
    assert verdict == "UNVERIFIABLE" and "ran other protected tests than those in force" in why
    assert before[2]["test_suite"]["digest"] != after["test_suite"]["digest"]      # so the signed PASS is not of what decides now
    assert timed.of(c, gate.merge(c))[0] == "PASS"
