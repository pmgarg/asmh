"""Time limits in the check of a whole product (CR-0105 clauses 1 and 7; FR-VR-33, FR-VR-36; asmh.verify.product_timing).

TRUST ANCHOR: the QA signature over the complete calibration against the register in force, plus the controller's write-once record; the
limit comes from the QA-attested check; the times come from the controller's own client (web product) or measuring runner (library) in the
sandbox of the product session. Probes: no record, a record of the protected tests' sandbox, one ALTERED with its digest, another machine, image and time, a
revoked key, checks that measure something else than what was calibrated, answers that came late, not whole or not at all, and a control plane that states a
false calibration to the verification service. The composed tests run real products from an accepted request to the merge decision.

Throw-away DEVELOPMENT keys; the calibrations are made by the tools on this machine, which is no benchmark machine."""
from __future__ import annotations

import copy
import json
import subprocess
from datetime import timedelta

import pytest

from asmh.arch.domain_projects import variant
from asmh.core.api import ValidationError, record_digest, thaw
from asmh.verify import http_timing as HT
from asmh.verify import oracles as OR
from asmh.verify import performance_calibration as PC
from asmh.verify import product_timing as PT
from asmh.verify.qa_signers import QaSignerRegister, parse_public_key, register_entry
from tests.dev import test_integration_flow as IF
from tests.dev import test_p2_native_trial as NT
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401
from tests.dev.test_integration_flow import evidence, store  # noqa: F401 (fixtures)
from tests.dev.test_native_verify import needs_native
from tests.dev.test_p2_native_trial import library  # noqa: F401
from tests.dev.test_performance_calibration import MACHINE, T0
from tests.dev.test_verify_service import needs_grader
from tools import calibrate_http_timing as HTTP_TOOL
from tools import calibrate_performance as CALL_TOOL

# ------------------------------------------------------------------------------------------------ the rules, on invented samples
IMAGE = "sha256:" + "a" * 64
RUNS = [{"at_once": [2.0 + 0.01 * (i % 5) for i in range(20)], "delayed": [53.0] * 20} for _ in range(3)]          # adds up to 3 ms: 12 ms can be judged
LIB = {"headers": ["n.hpp"], "link": ["n"], "functions": [{"name": "f", "symbol": "n::f", "params": ["double"]}]}
CALL = {"op": "call", "fn": "f", "args": [1]}
ASK = {"op": "api", "method": "GET", "path": "/add?a=2&b=3"}
WEB = {"id": "fast", "channel": "API", "oracle": {"type": "PERFORMANCE", "max_ms": 200}, "actions": [ASK] * 20}
NATIVE = {"id": "call-fast", "channel": "TEST_HOST", "oracle": {"type": "PERFORMANCE"}, "actions": [CALL]}


def product(*checks, **more):
    return {"interfaces": {"library": LIB}, "readiness": {}, "journeys": [], "checks": list(checks), **more}


class World:
    def __init__(self, p, plane, qa, entry, pub):
        self.p, self.cal, self.own, self.qa, self.entry = p, plane.calibrations, plane.calibrations.product, qa, entry
        self.key_id = parse_public_key(pub)[1]

    def web(self, *, runs=RUNS, now=T0, machine=MACHINE, image=IMAGE, edit=None, **own):
        own = {"harness": PT.harness_digest(), "workload": PT.WORKLOAD, "runs_in": PC.PRODUCT_SESSION, **own}
        b = HT.calibration_body(machine={"name": "bench-1", **machine}, executor=image, runs=runs, now=now, qa_identity="qa-quinn",
                                key_id=self.key_id, use="DEVELOPMENT", **own)
        if edit:
            edit(b)
        return HT.sign_calibration(b, self.qa)

    def call(self, *, runs_in=PC.PRODUCT_SESSION, now=T0, image=IMAGE):
        return PC.sign_calibration(PC.calibration_body(
            machine={"name": "bench-1", **MACHINE}, image_id=image, workload=PC.workload_digest(LIB, CALL), baseline_commit="b" * 40,
            runs=[[10 + 0.01 * (i % 5) for i in range(20)] for _ in range(3)], ratio=1.5, now=now, qa_identity="qa-quinn", key_id=self.key_id,
            use="DEVELOPMENT", runs_in=runs_in), self.qa)

    def says(self, check, ms, candidate="sha256:c", said=None, **answer):
        """(verdict, failure class, why) of one check through the production check runner."""
        times = iter([*ms, *[ms[-1]] * 60] if isinstance(ms, list) else [ms] * 80)
        good = {"code": 200, "body": {"sum": 5}} if check["channel"] == "API" else {"status": "PASS", "outcome": "RETURNED"}

        def act(a):
            t = next(times)
            return {**good, "latency_ms": t, "process_ms": t, **answer} if said is None else said(a, t)
        m = product(check)
        (r,) = OR.run_checks(act, m, timing=self.own.judge(candidate, m))
        return r["verdict"], r["failure_class"], r["reason"]


@pytest.fixture()
def world(tmp_path, producer, verifier):  # noqa: F811
    from asmh.core.api import SqliteStateStore
    from asmh.sched.integration.plane import verification_plane
    from tests.dev.test_verification_plane import _ports
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(tmp_path / "k")], check=True)
    (tmp_path / "ev").mkdir()
    ev = IF.Evidence(producer, verifier, tmp_path / "ev")
    p = IF.Platform(SqliteStateStore(tmp_path / "p.db"), evidence=ev, directory=IF.OPERATOR_DIRECTORY, deployed_phase=2)
    pub = (tmp_path / "k.pub").read_text()
    entry = register_entry(pub, "qa-quinn", use="DEVELOPMENT", registered_by="owner")
    IF.to_implementation(p)
    w = World(p, verification_plane(p.cp, p.prj, **{**_ports(p, ev, tmp_path), "qa_signers": lambda: QaSignerRegister([entry])}), tmp_path / "k", entry, pub)
    for c in (w.cal, w.cal.http, w.own.calls, w.own.answers):
        c.machine_of, c.image_of, c.now = (lambda: MACHINE), (lambda: IMAGE), (lambda: T0 + timedelta(hours=1))
    yield w
    p.store.close()
    ev.close()


def test_answers_are_judged_only_with_a_calibration_and_only_when_every_one_is_known(world):
    w = world
    assert w.says(WEB, 10.0)[0] == "UNVERIFIABLE" and "no calibration" in w.says(WEB, 10.0)[2]
    digest = w.own.answers.register(w.web())
    v, _, why = w.says(WEB, [10.0] * 19 + [200.0])
    assert v == "PASS" and digest in why and "slowest 200.0 ms" in why
    assert w.says(WEB, [10.0] * 19 + [203.1])[:2] == ("FAIL", "TIME_LIMIT")
    assert w.says(WEB, [10.0] * 19 + [202.9])[0] == "UNVERIFIABLE"                                 # no more than the harness itself adds
    assert w.says(WEB, 10.0, truncated=True)[0] == "UNVERIFIABLE" and w.says(WEB, 900.0, truncated=True)[0] == "FAIL"
    assert w.says(WEB, 10.0, code=500)[:2] == ("FAIL", "RUNTIME_ERROR") and w.says(WEB, 10.0, code=None, status="DOWN")[0] == "FAIL"
    assert w.says(WEB, 10.0, code=404)[0] == "UNVERIFIABLE" and w.says(WEB, 900.0, code=404)[0] != "PASS"    # it refuses quickly: that is no answer
    for bad in (None, float("nan"), "10", True, -1.0):
        assert w.says(WEB, bad)[0] == "UNVERIFIABLE", bad


def test_a_call_is_measured_again_and_judged_against_the_calibrated_bound(world):
    w = world
    assert w.says(NATIVE, 10.0)[0] == "UNVERIFIABLE"
    digest = w.own.calls.register(w.call())
    v, _, why = w.says(NATIVE, 14.9, "sha256:good")
    assert v == "PASS" and digest in why and "20 calls" in why
    assert w.says(NATIVE, 15.1, "sha256:slow")[:2] == ("FAIL", "TIME_LIMIT")
    assert w.says(NATIVE, [2.0, 30.0] * 20, "sha256:noisy")[0] == "UNVERIFIABLE"
    assert w.says(NATIVE, 1.0, "sha256:dead", outcome="CRASH", status="DOWN")[:2] == ("FAIL", "RUNTIME_ERROR")
    stated = lambda ms: {**NATIVE, "oracle": {"type": "PERFORMANCE", "max_ms": ms}}                # noqa: E731
    assert w.says(stated(16), 14.9, "sha256:good")[0] == "PASS" and w.says(stated(14.8), 1.0, "sha256:good")[0] == "UNVERIFIABLE"
    w.own.calls.register(w.call(now=T0 + timedelta(minutes=5)))
    assert w.says(NATIVE, 14.9, "sha256:good")[0] == "UNVERIFIABLE" and w.says(NATIVE, 14.9, "sha256:new")[0] == "PASS"      # one candidate, one calibration


def test_a_calibration_of_the_protected_tests_and_one_of_a_product_session_never_stand_in_for_each_other(world):
    w = world
    task_web = HT.sign_calibration(HT.calibration_body(machine={"name": "bench-1", **MACHINE}, executor=IMAGE, runs=RUNS, now=T0,
                                                       qa_identity="qa-quinn", key_id=w.key_id, use="DEVELOPMENT"), w.qa)
    for register, foreign in ((w.own.answers, task_web), (w.cal.http, w.web()), (w.own.calls, w.call(runs_in=None)), (w.cal, w.call()),
                              (w.own.answers, w.call()), (w.own.calls, w.web())):
        with pytest.raises(ValidationError):
            register.register(foreign)
    w.cal.http.register(task_web)
    w.cal.register(w.call(runs_in=None))
    assert w.own.problems(product(WEB, NATIVE)) and w.says(WEB, 1.0)[0] == w.says(NATIVE, 1.0)[0] == "UNVERIFIABLE"
    for env in (w.web(), w.call()):
        w.cal.taker(env["body"], env["body"]["format"] == HT.FORMAT).register(env)
    assert w.own.problems(product(WEB, NATIVE)) == [] and w.says(WEB, 1.0)[0] == w.says(NATIVE, 1.0)[0] == "PASS"
    assert w.cal.current(PC.workload_digest(LIB, CALL))[0]["body"].get("runs_in") is None and w.cal.http.current(HT.WORKLOAD)[0] == task_web


def test_a_calibration_counts_only_where_and_when_it_was_made(world, monkeypatch):
    w = world
    a = w.own.answers
    a.register(w.web())
    in_force = w.own.in_force(product(WEB))
    for name, other in (("machine_of", lambda: {**MACHINE, "kernel": "6.2"}), ("image_of", lambda: "sha256:" + "b" * 64),
                        ("now", lambda: T0 + timedelta(days=91)), ("now", lambda: T0 - timedelta(days=1))):
        was = getattr(a, name)
        setattr(a, name, other)
        assert w.says(WEB, 10.0)[0] == "UNVERIFIABLE" and w.own.in_force(product(WEB)) == {"fast": None}, name
        with pytest.raises(ValidationError):
            a.register(w.web(now=T0 + timedelta(minutes=5)))
        setattr(a, name, was)
    with monkeypatch.context() as m:
        m.setattr(PT, "harness_digest", lambda: "sha256:" + "0" * 64)
        assert w.says(WEB, 10.0)[0] == "UNVERIFIABLE"
    assert w.says(WEB, 10.0)[0] == "PASS" and w.own.in_force(product(WEB)) == in_force
    w.entry["status"] = "REVOKED"
    assert w.says(WEB, 10.0)[0] == "UNVERIFIABLE" and w.own.problems(product(WEB))


@pytest.mark.parametrize("edit", [
    lambda b: b.pop("runs_in"), lambda b: b.update(runs_in="ELSEWHERE"), lambda b: b.update(workload=HT.WORKLOAD), lambda b: b.update(worst_ms=0.1),
    lambda b: b.update(harness=HT.harness_digest()), lambda b: b["runs"][1]["delayed"].__setitem__(3, 49.9), lambda b: b.update(max_ms=5)])
def test_a_signed_record_that_says_something_else_is_refused(world, edit):
    with pytest.raises(ValidationError):
        world.own.answers.register(world.web(edit=edit))


def test_a_forged_or_older_record_is_not_registered(world):
    a, good = world.own.answers, world.web(now=T0 + timedelta(minutes=30))
    forged = copy.deepcopy(good)
    forged["body"]["valid_until"] = (T0 + timedelta(days=80)).strftime("%Y-%m-%dT%H:%M:%SZ")
    forged["body_digest"] = record_digest(forged["body"])                                         # altered with its digest
    for bad in (forged, PC.sign_calibration(good["body"], world.qa), {**good, "signature": ""}, {"body": good["body"]}, {}):
        with pytest.raises(ValidationError):
            a.register(bad)
    a.register(good)
    with pytest.raises(ValidationError, match="as new or newer"):
        a.register(world.web())


def _but(check, **change):
    return {**check, **change}


@pytest.mark.parametrize("check, why", [
    (_but(WEB, oracle={"type": "PERFORMANCE", "max_ms": 11}), "smallest"),
    (_but(WEB, oracle={"type": "PERFORMANCE", "max_ms": 5000}), "below 5000"),
    (_but(WEB, oracle={"type": "PERFORMANCE", "max_ms": 200, "quantile": 0.95}), "percentile"),
    (_but(WEB, oracle={"type": "PERFORMANCE"}), "max_ms"),
    (_but(WEB, actions=[ASK] * 19), "at least 20"),
    (_but(WEB, actions=[ASK] * 19 + [_but(ASK, path="/other")]), "one operation"),
    (_but(WEB, actions=[ASK] * 19 + [_but(ASK, method="POST")]), "one operation"),
    (_but(WEB, actions=[{"op": "api", "name": "add"}] * 20), "one operation"),
    (_but(WEB, limits={"time_ms": 5}), "no resource limits"),
    (_but(WEB, corroborate=[{"op": "source"}]), "no corroboration"),
    (_but(WEB, channel="CLI", actions=[{"op": "cli", "command": "x"}]), "channel CLI"),
    (_but(NATIVE, actions=[CALL, CALL]), "exactly one"),
    (_but(NATIVE, actions=[_but(CALL, args=[2])]), "no calibration of this call"),
    (_but(NATIVE, oracle={"type": "PERFORMANCE", "max_ms": 14}), "does not show"),
    (_but(NATIVE, oracle={"type": "PERFORMANCE", "field": "call_ms"}), "PERFORMANCE")])
def test_a_check_that_no_calibration_covers_is_refused_and_never_passes(world, check, why):
    world.own.answers.register(world.web())
    world.own.calls.register(world.call())
    assert world.own.problems(product(WEB, NATIVE)) == []
    (problem,) = world.own.problems(product(check))
    assert why in problem and "refused" in problem, problem
    assert world.says(check, 1.0)[0] == "UNVERIFIABLE"


def test_a_journey_a_tcp_product_and_a_withheld_check_have_no_time_check(world):
    world.own.answers.register(world.web())
    journey = {"id": "j", "steps": [{"do": "check", "oracle": {"type": "PERFORMANCE", "max_ms": 200}}]}
    assert "journey j" in world.own.problems(product(journeys=[journey]))[0]
    assert "TCP" in world.own.problems(product(WEB, readiness={"transport": "TCP"}))[0]
    from asmh.verify.manifest import WITHHELD
    assert "withheld" in world.own.problems(product({**WEB, "oracle": {**WEB["oracle"], WITHHELD: {"obligation": "0" * 64, "content": "0" * 64}}}))[0]


def test_the_register_of_manifests_asks_the_calibrations_from_phase_2_and_still_refuses_order_in_time(world):
    from tests.dev import test_installer_state as IS
    from tests.dev.test_run33_manifest_currency import C1, checks_only, view
    pv = world.p.cp.products[world.p.prj] if world.p.prj in getattr(world.p.cp, "products", {}) else None
    m = checks_only()
    m["checks"].append({**WEB, "criteria": [C1], "mandatory": False})
    m["profile"] = {**m["profile"], "oracles": ["EXPECTED_OUTPUT", "PERFORMANCE"]}
    reg = IS.registry()
    said = lambda: [x for x in reg.problems(m, view())[0] if "PERFORMANCE" in x]                    # noqa: E731
    assert "refused in phase 1" in said()[0]
    reg.timing = world.own.problems if pv is None else pv.registry(world.p.prj).timing
    assert "no calibration" in said()[0] and "check fast" in said()[0]
    world.own.answers.register(world.web())
    assert said() == []
    m["profile"]["oracles"].append("TEMPORAL")
    assert [x for x in reg.problems(m, view())[0] if "the TEMPORAL oracle is refused:" in x]


# ------------------------------------------------------------------------------------------------ on the composed plane
LIMIT_MS = 700
SLOW_ADD = 7                                    # the wrong product is right about every sum and late with one
FAST_WEB = {"id": "dev-fast", "channel": "API", "mandatory": True, "oracle": {"type": "PERFORMANCE", "max_ms": LIMIT_MS},
            "actions": [{"op": "api", "method": "GET", "path": f"/add?a={n}&b=3"} for n in range(20)]}
FAST_CALL = {"id": "median-fast", "channel": "TEST_HOST", "oracle": {"type": "PERFORMANCE"},
             "actions": [{"op": "call", "fn": "median", "args": [[5, 1, 4, 2, 3]]}]}


def _qa_args():
    key, _ = IF._qa_key()
    return ["--qa-identity", IF.QA_HUMAN["id"], "--qa-public-key", f"{key}.pub", "--use", "DEVELOPMENT", "--machine-name", "TEST-no-benchmark"]


def _signed(tool, d, *args):
    assert tool.main(["measure", *_qa_args(), *args, "--samples", "20", "--runs", "3", "--out", str(d / "body.json")]) == 0
    assert tool.main(["sign", "--body", str(d / "body.json"), "--key", str(IF._qa_key()[0]), "--out", str(d / "signed.json")]) == 0
    return json.loads((d / "signed.json").read_text())


@pytest.fixture(scope="module")
def web_calibration(tmp_path_factory):
    return _signed(HTTP_TOOL, tmp_path_factory.mktemp("web"), "--product-session")


def _with_check(manifest_of, check):
    def manifest(criteria, *, prohibitions=(), interfaces=None):
        m = manifest_of(criteria, prohibitions=prohibitions, interfaces=interfaces)
        m["checks"] = [*m["checks"], {**check, "criteria": list(m["checks"][0]["criteria"])}]
        m["profile"] = {**m["profile"], "oracles": [*m["profile"]["oracles"], "PERFORMANCE"]}
        return m
    return manifest


def _handed_in(signed, where):
    """The signed file goes the way of every calibration: the QA person's folder and the plane's own maintenance job."""
    def before(p):
        d = where / p.prj / "performance"
        d.mkdir(parents=True)
        (d / "signed.json").write_text(json.dumps(signed))
        assert p.cp.maintenance(p.prj).jobs["performance_calibrations"].fn() == [f"registered signed.json: {signed['body_digest']}"]
    return before


def _run(store, evidence, registry, tmp_path, signed, **kw):  # noqa: F811
    kw = {"script": IF.TRIAL_SCRIPT, **kw}
    if signed is not None:
        kw.update(before_first_call=_handed_in(signed, tmp_path / "review"), plane_kw={"requirement_review_dir": tmp_path / "review"})
    p, rec, _op, _agents = IF.trial(store, evidence=evidence, work=tmp_path / "w", merges=True, policy_registry=registry, **kw)
    return p, rec, [thaw(r.data)["record"] for r in p.listing("record:product_validation_session")]


def _verdicts(session):
    return {c["id"]: c["verdict"] for c in session["checks"]}


def _refused_by(check, rec, sessions):
    done = [a["action"] for a in rec.actions if a["actor"] == "integration"]
    assert not rec.errors, rec.errors
    assert sessions and {(s["stage"], s["verdict"]) for s in sessions} == {("MERGE_CANDIDATE", "FAIL")}, sessions
    assert [i for i, v in _verdicts(sessions[0]).items() if v == "FAIL"] == [check], sessions[0]["checks"]
    assert any("merge-tree session" in a and "is FAIL" in a for a in done), done
    assert not [a for a in done if a.startswith(("AUTHORISED", "MERGED"))] and rec.outcome != "DONE", (rec.outcome, done)


@needs_grader
@pytest.mark.parametrize("store", ["memory"], indirect=True)
@pytest.mark.parametrize("slow", [False, True], ids=["fast-enough", "one-late-answer"])
def test_a_web_product_is_accepted_or_refused_by_its_own_time_check(store, evidence, base_registry, tmp_path, monkeypatch, web_calibration, slow):  # noqa: F811
    monkeypatch.setattr(IF, "dev_qa_manifest", _with_check(IF.dev_qa_manifest, FAST_WEB))
    if slow:
        old = "    def do_GET(self):\n"
        assert IF.TRIAL_SERVER.count(old) == 1
        late = f"{old}        if 'a={SLOW_ADD}&b=3' in self.path:\n            import time; time.sleep({2 * LIMIT_MS / 1000})\n"
        monkeypatch.setitem(IF.TRIAL_FILES, "server.py", IF.TRIAL_SERVER.replace(old, late))
    p, rec, sessions = _run(store, evidence, base_registry, tmp_path, web_calibration, rounds=20 if slow else 60)
    if slow:
        _refused_by("dev-fast", rec, sessions)
        (check,) = [c for c in sessions[0]["checks"] if c["id"] == "dev-fast"]
        assert check["failure_class"] == "TIME_LIMIT" and web_calibration["body_digest"] in check["reason"], check
        return
    assert not rec.errors and rec.outcome == "DONE", (rec.errors, rec.outcome, rec.blockers, rec.actions[-12:])
    (check,) = [c for c in sessions[-1]["checks"] if c["id"] == "dev-fast"]
    assert check["verdict"] == "PASS" and web_calibration["body_digest"] in check["reason"] and "20 answers" in check["reason"], check


# the installed library as the calibration's baseline, and one that is right about every median and late with those of five numbers
LATE_MEDIAN = ("src/numlib.cpp", "  std::sort(xs.begin(), xs.end());\n",
               "  std::sort(xs.begin(), xs.end());\n  if (xs.size() == 5) std::this_thread::sleep_for(std::chrono::milliseconds(400));\n")


@pytest.fixture(scope="module")
def call_calibration(tmp_path_factory):
    """The bound is twenty times the baseline's median: this machine is shared, and the test is about the rule, not about a fast library."""
    d = tmp_path_factory.mktemp("call")
    repo, manifest = d / "baseline", _with_check(NT._manifest, FAST_CALL)(["req_x.AC1"])
    for name, text in variant(NT.NUM).items():
        (repo / name).parent.mkdir(parents=True, exist_ok=True)
        (repo / name).write_text(text)
    git = NT.IF_git()
    git(repo, "init", "-q")
    git(repo, "add", "-A")
    git(repo, "-c", "user.name=b", "-c", "user.email=b@x", "commit", "-q", "-m", "baseline")
    (d / "manifest.json").write_text(json.dumps(manifest))
    return _signed(CALL_TOOL, d, "--product-session", str(d / "manifest.json"), "--repo", str(repo), "--commit", "HEAD", "--check", FAST_CALL["id"],
                   "--ratio", "20")


@needs_native
@pytest.mark.parametrize("store", ["memory"], indirect=True)
@pytest.mark.parametrize("slow", [False, True], ids=["fast-library", "late-library"])
def test_a_library_is_accepted_or_refused_by_its_own_time_check(store, evidence, base_registry, tmp_path, monkeypatch, library, call_calibration, slow):  # noqa: F811
    monkeypatch.setattr(IF, "dev_qa_manifest", _with_check(NT._manifest, FAST_CALL))
    files = variant(NT.NUM)
    if slow:
        f, old, new = LATE_MEDIAN
        assert files[f].count(old) == 1
        files[f] = files[f].replace(old, new).replace("#include <stdexcept>\n", "#include <chrono>\n#include <stdexcept>\n#include <thread>\n")
    p, rec, sessions = _run(store, evidence, base_registry, tmp_path, call_calibration, rounds=16 if slow else 60,
                            script=NT._script(IMPLEMENTATION=NT._builder(lambda p, t: files)))
    if slow:
        _refused_by("median-fast", rec, sessions)
        (check,) = [c for c in sessions[0]["checks"] if c["id"] == "median-fast"]
        assert check["failure_class"] == "TIME_LIMIT" and call_calibration["body_digest"] in check["reason"], check
        return
    assert not rec.errors and rec.outcome == "DONE", (rec.errors, rec.outcome, rec.blockers, rec.actions[-12:])
    (check,) = [c for c in sessions[-1]["checks"] if c["id"] == "median-fast"]
    assert check["verdict"] == "PASS" and call_calibration["body_digest"] in check["reason"], check


@needs_grader
@pytest.mark.parametrize("store", ["memory"], indirect=True)
def test_without_a_calibration_the_plane_registers_no_time_check(store, evidence, base_registry, tmp_path, monkeypatch):  # noqa: F811
    monkeypatch.setattr(IF, "dev_qa_manifest", _with_check(IF.dev_qa_manifest, FAST_WEB))
    p, rec, sessions = _run(store, evidence, base_registry, tmp_path, None, rounds=16)
    assert rec.errors and all("the PERFORMANCE oracle of check dev-fast is refused" in e["error"] and "no calibration" in e["error"] for e in rec.errors), rec.errors
    assert not p.listing("record:runtime_manifest") and not sessions and rec.outcome != "DONE"
