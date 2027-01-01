"""The time limit of a web service (rest of review finding F4; S2.7.5, FR-DT-07; CR-0022, CR-0061): refused until a QA person's calibration of the
HTTP harness is registered, then judged from what the controller's own driver measured.

TRUST ANCHOR: the QA signature over the complete record against the register in force, plus the controller's write-once
``record:http_timing_calibration``; the limit itself comes from the approved design contract; the times come from the recorder in the
controller's driver container (the candidate can only answer). Probes: ABSENT, EMPTY and too few samples, an OLDER record, one ALTERED with
its digest, another machine, executor, harness and time, a revoked key, and the alternate paths of a native call's calibration for an HTTP
limit, an HTTP calibration for a native call, a wording the limit does not show, and answers that never ended. Invented samples and
throw-away DEVELOPMENT keys; the composed test measures this container, which is no benchmark machine."""
from __future__ import annotations

import copy
import json
import subprocess
from datetime import datetime, timedelta, timezone

import pytest

from asmh.core.api import SqliteStateStore, ValidationError, record_digest
from asmh.sched.integration.plane import verification_plane
from asmh.verify import capabilities as C
from asmh.verify import http_timing as HT
from asmh.verify import performance_calibration as PC
from asmh.verify.qa_signers import QaSignerRegister, parse_public_key, register_entry
from tests.dev import test_cp22_route_all_needs as RT
from tests.dev import test_integration_flow as IF
from tests.dev.methods_signed import sign_methods
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401
from tests.dev.test_p2_behaviour_composed import observed, row
from tests.dev.test_p2_lane_b_composed import flow  # noqa: F401
from tests.dev.test_performance_calibration import MACHINE, T0
from tests.dev.test_verification_plane import _ports
from tests.dev.test_verify_service import needs_grader
from tools import calibrate_http_timing as TOOL

EXEC = "sha256:" + "e" * 64
RUNS = [{"at_once": [2.0 + 0.01 * (i % 5) for i in range(20)], "delayed": [53.0] * 20} for _ in range(3)]          # adds up to 3 ms: 12 ms can be judged
CONTRACT = {"timing": {"max_ms": 200}, "trigger": {"kind": "CALL", "ref": "POST /readings"}}


@pytest.fixture()
def qa(tmp_path):
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(tmp_path / "k")], check=True)
    return tmp_path / "k"


@pytest.fixture()
def world(tmp_path, qa, producer, verifier):  # noqa: F811
    """(HTTP calibrations of the composed phase 2 plane, sign(**changes) -> envelope, register entry, control plane)"""
    (tmp_path / "ev").mkdir()
    ev = IF.Evidence(producer, verifier, tmp_path / "ev")
    p = IF.Platform(SqliteStateStore(tmp_path / "p.db"), evidence=ev, directory=IF.OPERATOR_DIRECTORY, deployed_phase=2)
    pub = (tmp_path / "k.pub").read_text()
    entry = register_entry(pub, "qa-quinn", use="DEVELOPMENT", registered_by="owner")
    IF.to_implementation(p)
    plane = verification_plane(p.cp, p.prj, **{**_ports(p, ev, tmp_path), "qa_signers": lambda: QaSignerRegister([entry])})
    cal = plane.calibrations.http
    assert plane.verifier.http_timing is cal                                                     # the verifier and the routers use it
    for c in (cal, plane.calibrations):
        c.machine_of, c.image_of, c.now = (lambda: MACHINE), (lambda: EXEC), (lambda: T0 + timedelta(hours=1))

    def sign(*, runs=RUNS, now=T0, machine=MACHINE, executor=EXEC, edit=None):
        b = HT.calibration_body(machine={"name": "bench-1", **machine}, executor=executor, runs=runs, now=now, qa_identity="qa-quinn",
                                key_id=parse_public_key(pub)[1], use="DEVELOPMENT")
        if edit:
            edit(b)
        return HT.sign_calibration(b, qa)
    yield cal, sign, entry, p
    p.store.close()
    ev.close()


def answers(*ms, **more):
    return [dict(row(n, "POST", "/readings", {}, 201), ms=float(t), whole=True, **more) for n, t in enumerate(ms)]


def judge(cal, exchanges, contract=CONTRACT):
    return cal.judge_answers(contract, exchanges)[0]


def test_the_limit_is_judged_only_with_a_calibration_and_on_enough_whole_answers(world):
    cal, sign, _, _ = world
    good = answers(*[10.0] * 19, 200.0)
    assert judge(cal, good) == "UNKNOWN" and "no calibration" in cal.judge_answers(CONTRACT, good)[1]
    digest = cal.register(sign())
    assert cal.register(sign()) == digest                                                          # the same record twice is one record
    out, facts = cal.judge_answers(CONTRACT, good)
    assert out == "PASS" and digest in facts and "20 answers" in facts
    assert judge(cal, answers(*[10.0] * 19, 203.1)) == "FAIL"
    assert judge(cal, answers(*[10.0] * 19, 202.9)) == "UNKNOWN"                                   # no more than the harness itself adds
    for few in (None, [], good[:19], [dict(x, path="/other") for x in good], [dict(x, status=500) for x in good]):
        assert judge(cal, few) == "UNKNOWN"
    fast = answers(*[10.0] * 30)
    for bad in ({"whole": False}, {"whole": None}, {"ms": None}, {"ms": float("nan")}, {"status": None, "ms": None}):
        assert judge(cal, [*fast, dict(fast[0], **bad)]) == "UNKNOWN", bad                         # one answer that never ended
    assert judge(cal, [*fast, *answers(9000.0)]) == "FAIL"
    refused = lambda ms, st: [dict(x, status=st) for x in answers(ms)]                             # noqa: E731
    assert judge(cal, [*fast, *refused(9000.0, 500)]) == judge(cal, [*fast, *refused(9000.0, 400)]) == "FAIL"    # review 4, CV9
    assert judge(cal, [*fast, *refused(10.0, 400)]) == "PASS"
    assert judge(cal, [*fast, dict(refused(10.0, 500)[0], whole=False)]) == "UNKNOWN"
    assert judge(cal, [*answers(*[10.0] * 19), *refused(10.0, 400)]) == "UNKNOWN"                  # an error is no sample of the answer
    for other in ({"timing": {"max_ms": 200}}, {**CONTRACT, "timing": {}}, {**CONTRACT, "timing": {"max_ms": 200, "quantile": 0.95}},
                  {**CONTRACT, "timing": {"max_ms": 11}}, {**CONTRACT, "trigger": {"kind": "CALL", "ref": "IF-API"}}, {}):
        assert judge(cal, fast, other) == "UNKNOWN", other
    step = {"timing": {"max_ms": 200}, "sequence": ["GET /health", "POST /readings -> 201"]}
    assert judge(cal, fast, step) == "PASS" and judge(cal, fast, {**step, "sequence": [*step["sequence"], "GET /readings"]}) == "UNKNOWN"


def test_a_calibration_counts_only_where_and_when_it_was_made(world, monkeypatch):
    cal, sign, entry, _ = world
    cal.register(sign())
    ok = answers(*[10.0] * 20)
    for name, other in (("machine_of", lambda: {**MACHINE, "kernel": "6.2"}), ("image_of", lambda: "sha256:" + "b" * 64),
                        ("now", lambda: T0 + timedelta(days=91)), ("now", lambda: T0 - timedelta(days=1))):
        was = getattr(cal, name)
        setattr(cal, name, other)
        assert judge(cal, ok) == "UNKNOWN", name
        with pytest.raises(ValidationError):
            cal.register(sign(now=T0 + timedelta(minutes=5)))
        setattr(cal, name, was)
    with monkeypatch.context() as m:
        m.setattr(HT, "harness_digest", lambda: "sha256:" + "0" * 64)
        assert judge(cal, ok) == "UNKNOWN"
    assert judge(cal, ok) == "PASS"
    entry["status"] = "REVOKED"
    assert judge(cal, ok) == "UNKNOWN"


def test_a_forged_altered_or_older_record_is_not_registered(world, qa):
    cal, sign, _, _ = world
    good = sign(now=T0 + timedelta(minutes=30))
    forged = copy.deepcopy(good)
    forged["body"]["valid_until"] = (T0 + timedelta(days=80)).strftime("%Y-%m-%dT%H:%M:%SZ")
    forged["body_digest"] = record_digest(forged["body"])                                         # altered with its digest
    for bad in (forged, PC.sign_calibration(good["body"], qa), {**good, "signature": ""}, {"body": good["body"]}, {}):
        with pytest.raises(ValidationError):
            cal.register(bad)
    cal.register(good)
    stored = cal._rows()
    stored[0]["envelope"] = forged                                                                 # the committed record altered
    rows, cal._rows = cal._rows, lambda: stored
    assert judge(cal, answers(*[10.0] * 20)) == "UNKNOWN"
    cal._rows = rows
    with pytest.raises(ValidationError, match="as new or newer"):
        cal.register(sign())
    noisy = [{"at_once": [60.0] * 20, "delayed": [110.0] * 20} for _ in range(3)]
    cal.register(sign(runs=noisy, now=T0 + timedelta(minutes=40)))                                 # the newest alone counts: 240 ms at least
    assert judge(cal, answers(*[10.0] * 20)) == "UNKNOWN"


@pytest.mark.parametrize("edit", [
    lambda b: b.update(runs=[]), lambda b: b.update(runs=b["runs"][:2]), lambda b: b["runs"][0]["at_once"].pop(),
    lambda b: b["runs"][0].pop("delayed"), lambda b: b.update(worst_ms=0.1), lambda b: b.update(min_limit_ms=1.0),
    lambda b: b.update(sample_count=1), lambda b: b["runs"][1]["delayed"].__setitem__(3, 49.9), lambda b: b["machine"].pop("machine_id"),
    lambda b: b["runs"][0]["at_once"].__setitem__(0, True), lambda b: b.update(image_id=""), lambda b: b.update(workload="sha256:" + "0" * 64),
    lambda b: b.update(valid_until="2099-01-01T00:00:00Z"), lambda b: b.pop("qa"), lambda b: b["qa"].update(role="OWNER"),
    lambda b: b.update(format=PC.FORMAT), lambda b: b.update(max_ms=5)])
def test_a_signed_record_that_does_not_follow_from_its_samples_is_refused(world, edit):
    cal, sign, _, _ = world
    with pytest.raises(ValidationError):
        cal.register(sign(edit=edit))


def test_a_harness_that_does_not_see_a_delay_cannot_be_calibrated(world):
    _, sign, _, _ = world
    with pytest.raises(ValidationError, match="does not see the time"):
        sign(runs=[{**r, "delayed": [3.0] * 20} for r in RUNS])


def test_an_http_limit_routes_only_with_the_http_calibration_and_only_in_its_own_words(world, qa):
    """Composed: every router asks the plane's one port. A native call's calibration never opens the black-box route, and the HTTP one
    never the test host route."""
    from asmh.sched.design_stage import capability_gaps
    cal, sign, entry, p = world
    port = p.cp.timing_of(p.prj)
    crit = RT.AC[9]
    ob = copy.deepcopy(RT.ob("TO-FAST", ["IF-API"], [crit], trigger=("CALL", "POST /readings"), timing={"max_ms": 200}))
    ob["scenario_step"] = f"{crit}: given {RT.TEXTS[crit]['given']}; when {RT.TEXTS[crit]['when']}; then {RT.TEXTS[crit]['then']}"
    ob["contract"]["assertions"].append({"subject": "observable outcome of the trigger", "operator": "EQUALS", "expected": RT.TEXTS[crit]["then"]})
    base = RT.composed()

    def code(o=ob, phase=2, timing=port, **words):
        texts = {**RT.TEXTS, crit: {**RT.TEXTS[crit], **words}}
        kw = {"criteria_texts": texts, "phase": phase, "timing": timing}
        one = {**base, "test_obligations": [o]}
        route, why = C.obligation_route(o, one, **kw)
        assert (capability_gaps(one, **kw) == []) == (C.unrouted_obligations(one, [o["id"]], **kw) == []) == (route is not None)
        return route or why.code

    def timed(**t):
        return {**ob, "contract": {**ob["contract"], "timing": t}}
    assert code() == "NEED_TIMING"
    native = p.cp.calibration_ports[p.prj]
    pub = parse_public_key((qa.parent / "k.pub").read_text())[1]
    native.register(PC.sign_calibration(PC.calibration_body(
        machine={"name": "bench-1", **MACHINE}, image_id=EXEC, workload="sha256:" + "7" * 64, baseline_commit="b" * 40,
        runs=[[10 + 0.01 * (i % 5) for i in range(20)] for _ in range(3)], ratio=0.8, now=T0, qa_identity="qa-quinn", key_id=pub, use="DEVELOPMENT",
        obligation=PC.obligation_digest(ob, RT.TEXTS)), qa))
    assert code() == "NEED_TIMING" and C.timing_covered(C.TEST_HOST_CHECK, ob, RT.TEXTS, 2, port)
    cal.register(sign())
    assert code() == C.BLACK_BOX_TEST
    assert not C.timing_covered(C.TEST_HOST_CHECK, {**ob, "id": "TO-OTHER"}, RT.TEXTS, 2, port)
    for route in (C.IN_PROCESS_TEST, C.PRODUCT_JOURNEY, C.PROTOCOL_TEST):
        assert not C.timing_covered(route, ob, RT.TEXTS, 2, port)
    assert code(timing=None) == code(phase=1) == code(timing=lambda *a: None) == "NEED_TIMING"
    assert code(o=timed(max_ms=11)) == code(o=timed(max_ms=200, unit="ms")) == "NEED_TIMING"         # below what can be judged; an unknown word
    no_message = {**ob, "contract": {**ob["contract"], "trigger": {"kind": "CALL", "ref": "IF-API"}}}
    assert code(o=no_message) == "NEED_TIMING"
    elsewhere = {**ob, "contract": {**ob["contract"], "sequence": ["POST /readings", "GET /health"]}}
    assert code(o=elsewhere) == "NEED_TIMING"                                                       # the limit is for a message of its interface
    for then in ("the service answers 201 within 0.2 seconds", "the response is 201 within 500 ms of the request",
                 "it returns 201 within 200 ms, and the reading is listed"):
        assert code(then=then) == C.BLACK_BOX_TEST, then
    for words in ({"then": "the response is 201 within 100 ms"}, {"then": "the response is 201 within 200 ms on average"},
                  {"then": "the response is 201 within 200 ms for 95 % of the requests"}, {"then": "the p95 response is 201 within 200 ms"},
                  {"then": "the response is 201 and the reading is deleted within 200 ms"}, {"then": "the response is 201 in under 200 ms"},
                  {"then": "the response is 201 within 200 ms and is repeated every 5 seconds"},
                  {"given": "the service answers a login within 200 ms"}):
        assert code(**words) == "NEED_TIMING", words
    entry["status"] = "REVOKED"
    assert code() == "NEED_TIMING"


def test_the_signed_file_reaches_the_http_register_and_phase_1_has_none(world, tmp_path):
    cal, sign, _, p = world
    p.cp.requirement_review_dir = tmp_path / "review"
    job = p.cp.maintenance(p.prj).jobs["performance_calibrations"].fn
    d = tmp_path / "review" / p.prj / "performance"
    d.mkdir(parents=True)
    wrong = sign(edit=lambda b: b.update(format=PC.FORMAT))                                         # read as a native record: refused there
    for name, content in (("a.json", {**sign(), "signature": "x"}), ("b.json", wrong), ("c.json", {"body": [HT.FORMAT]})):
        (d / name).write_text(json.dumps(content))
        assert job()[0].startswith(f"refused {name}") and cal._rows() == []
    good = sign()
    (d / "good.json").write_text(json.dumps(good))
    assert job() == [f"registered good.json: {good['body_digest']}"]
    assert judge(cal, answers(*[10.0] * 20)) == "PASS" and p.cp.calibration_ports[p.prj]._rows() == []


def test_the_test_analysis_does_not_ask_the_test_for_the_limit_the_controller_judges():
    from asmh.req.api import criterion_facets
    crit = {"given": "a service", "when": "POST /readings is sent", "then": "the service answers 201 within 200 ms"}
    ob = {"id": "TO", "criteria": ["A"], "interfaces": ["IF-API"], "contract": CONTRACT}

    class Port:
        def __init__(self, why):
            self.http = lambda o, t: why
    left = C.judged_apart(ob, RT.composed(), {"A": crit}, 2, Port("no calibration"))
    assert left == (ob, {"A": crit})
    got = criterion_facets(C.judged_apart(ob, RT.composed(), {"A": crit}, 2, Port(None))[1]["A"])
    assert (got["then_values"], got["polarity"]) == (["201"], []) and criterion_facets(crit)["polarity"] == ["LIMIT"]


# ------------------------------------------------------------------------------------------------ the real harness and the composed plane
MANY = (b"import json, os, urllib.request\n\n\n"
        b"def test_add_over_http():\n"
        b"    for a in range(%d):\n"
        b"        with urllib.request.urlopen(os.environ['ASMH_TARGET'] + '/add?a=%%d&b=3' %% a, timeout=30) as r:\n"
        b"            assert json.load(r)['result'] == a + 3\n")
LIMIT = {"timing": {"max_ms": 1500}, "trigger": {"kind": "CALL", "ref": "GET /add"}}
SERVED = {"signature": {"operation": "GET /add"}}
SLOW = '''
import http.server, json, sys, time, urllib.parse
sys.path.insert(0, "/ws")
from calc import add
SEEN = []
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        q = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
        SEEN.append(1)
        body = json.dumps({"result": add(int(q["a"][0]), int(q["b"][0]))}).encode()
        self.send_response(200); self.send_header("Content-Type", %r)
        self.send_header("Content-Length", str(len(body))); self.end_headers()
        self.wfile.write(body[:3]); self.wfile.flush()
        if len(SEEN) == 7:
            time.sleep(3)                       # one slow answer, after its headers and first bytes were sent
        self.wfile.write(body[3:])
    def log_message(self, *a):
        pass
http.server.ThreadingHTTPServer(("0.0.0.0", 8080), H).serve_forever()
'''


@pytest.fixture(scope="module")
def measured_here(tmp_path_factory):
    """(signed record of this container, register entry), made by the tool itself."""
    d = tmp_path_factory.mktemp("cal")
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(d / "k")], check=True)
    args = ["measure", "--machine-name", "TEST-not-a-benchmark", "--qa-identity", "qa-quinn", "--qa-public-key", str(d / "k.pub"), "--use",
            "DEVELOPMENT", "--samples", "20", "--out", str(d / "body.json")]
    assert TOOL.main([*args, "--runs", "2"]) == 1
    assert TOOL.main([*args, "--runs", "3"]) == 0
    assert TOOL.main(["sign", "--body", str(d / "body.json"), "--key", str(d / "k"), "--out", str(d / "cal.json")]) == 0
    return json.loads((d / "cal.json").read_text()), register_entry((d / "k.pub").read_text(), "qa-quinn", use="DEVELOPMENT",
                                                                    registered_by="owner")


def calibrated(f, measured_here, register=True):
    env, entry = measured_here
    cal = f.plane.calibrations.http
    cal.register_of, cal.now = (lambda: QaSignerRegister([entry])), (lambda: datetime.now(timezone.utc))
    if register:
        cal.register(env)
        # only now the time limit has a way, and a person can sign it
        assert sign_methods(f.p.store, f.p.approvals, f.p.prj, timing=f.p.cp.timing_of(f.p.prj))
    return env["body_digest"]


@needs_grader
def test_a_web_service_is_verified_within_its_limit_only_after_the_calibration(flow, measured_here):  # noqa: F811
    f = flow(bb_test=MANY % 25, contract=LIMIT, interface=SERVED)
    calibrated(f, measured_here, register=False)
    f.verify()
    assert f.p.state("task", f.task) != "SUCCEEDED" and observed(f) == []                            # refused: nothing ran for it
    g = flow(bb_test=MANY % 25, contract=LIMIT, interface=SERVED)
    digest = calibrated(g, measured_here)
    assert g.verify()[0]["action"] == "T12"
    (b,) = observed(g)
    assert b["checks"]["TIMING_BOUND"]["verdict"] == "PASS" and digest in b["checks"]["TIMING_BOUND"]["why"]


@needs_grader
@pytest.mark.parametrize("kind", ["application/json", "text/plain"])
def test_one_slow_answer_fails_the_product_although_its_test_passes(flow, measured_here, kind):  # noqa: F811
    f = flow(extra={"server.py": SLOW % kind}, bb_test=MANY % 25, contract=LIMIT, interface=SERVED)
    calibrated(f, measured_here)
    f.verify()
    (b,) = observed(f)
    assert b["checks"]["TIMING_BOUND"]["verdict"] == "FAIL", b
    assert [r["result"]["outcome"] for r in f.evidence.store(f.p.prj).all_evidence() if r.get("obligation_id") == "TO-ADD"] == ["FAIL"]


@needs_grader
def test_too_few_answers_are_no_evidence_of_the_limit(flow, measured_here):  # noqa: F811
    f = flow(bb_test=MANY % 3, contract=LIMIT, interface=SERVED)
    calibrated(f, measured_here)
    f.verify()
    (b,) = observed(f)
    assert b["checks"]["TIMING_BOUND"]["verdict"] == "UNKNOWN" and "3 answers" in b["checks"]["TIMING_BOUND"]["why"]
    assert f.p.state("task", f.task) != "SUCCEEDED"
    assert "PASS" not in [r["result"]["outcome"] for r in f.evidence.store(f.p.prj).all_evidence() if r.get("obligation_id") == "TO-ADD"]
