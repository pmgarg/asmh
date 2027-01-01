"""Owner decision 9 of 2026-12-24 (CR-0022): a PERFORMANCE check is judged only with a current calibration for this machine and image.

Every sample here is invented and signed by a throw-away DEVELOPMENT key: nothing is calibrated for real. TRUST ANCHOR: the QA signature
over the complete record, against the register in force, plus the controller's write-once ``record:performance_calibration``. Probes:
ABSENT (no record), EMPTY (no samples), OLDER (an earlier signed record after a newer one), ALTERED (body and digest changed together;
the committed record changed), OTHER machine, image, harness, call and time, a revoked key, and the alternate path of measuring one
candidate again under a looser bound."""
from __future__ import annotations

import copy
import itertools
import json
import subprocess
from datetime import datetime, timedelta, timezone

import pytest

from asmh.core.api import SqliteStateStore, ValidationError, record_digest
from asmh.sched.integration.plane import verification_plane
from asmh.verify import performance_calibration as PC
from asmh.verify import testhost_tests as TT
from asmh.verify.qa_signers import QaSignerRegister, parse_public_key, register_entry, sign_attestation
from tests.dev import test_integration_flow as IF
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401
from tests.dev.test_native_verify import needs_native
from tests.dev.test_testhost_member_calls import DOC, FILES, LIB, NATIVE, body, check
from tests.dev.test_testhost_product import git
from tests.dev.test_verification_plane import _ports
from tools import calibrate_performance as TOOL

IMAGE = "sha256:" + "a" * 64
MACHINE = {"machine_id": "sha256:" + "1" * 64, "cpu_model": "Test CPU", "cpus": 4, "memory_kb": 1024, "kernel": "6.1", "arch": "x86_64"}
T0 = datetime(2026, 12, 24, 10, tzinfo=timezone.utc)
CALL = {"op": "call", "fn": "number", "args": [], "objects": {"text": [DOC], "value": [".a[1]"]}}
FAST = {"id": "fast", "actions": [CALL], "oracle": TT.PERFORMANCE}
RUNS = [[10 + 0.01 * (i % 5) for i in range(20)] for _ in range(3)]


@pytest.fixture()
def qa(tmp_path):
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(tmp_path / "k")], check=True)
    return tmp_path / "k"


@pytest.fixture()
def world(tmp_path, qa, producer, verifier):  # noqa: F811
    """(calibrations of the composed phase 2 plane, sign(**changes) -> envelope, register entry, control plane)"""
    (tmp_path / "ev").mkdir()
    ev = IF.Evidence(producer, verifier, tmp_path / "ev")
    store = SqliteStateStore(tmp_path / "p.db")
    p = IF.Platform(store, evidence=ev, directory=IF.OPERATOR_DIRECTORY, deployed_phase=2)
    pub = (tmp_path / "k.pub").read_text()
    entry = register_entry(pub, "qa-quinn", use="DEVELOPMENT", registered_by="owner")
    IF.to_implementation(p)
    plane = verification_plane(p.cp, p.prj, **{**_ports(p, ev, tmp_path), "qa_signers": lambda: QaSignerRegister([entry])})
    cal = plane.calibrations
    assert plane.verifier.native.calibrations is cal is p.cp.calibration_ports[p.prj]        # the verifier and the submit gate use it
    cal.machine_of, cal.image_of, cal.now = (lambda: MACHINE), (lambda: IMAGE), (lambda: T0 + timedelta(hours=1))

    def sign(*, runs=RUNS, ratio=0.8, now=T0, machine=MACHINE, image=IMAGE, call=CALL, edit=None):
        b = PC.calibration_body(machine={"name": "bench-1", **machine}, image_id=image, workload=PC.workload_digest(LIB, call),
                                baseline_commit="b" * 40, runs=runs, ratio=ratio, now=now, qa_identity="qa-quinn",
                                key_id=parse_public_key(pub)[1], use="DEVELOPMENT")
        if edit:
            edit(b)
        return PC.sign_calibration(b, qa)
    yield cal, sign, entry, p
    store.close()
    ev.close()


def timed(ms, outcome="RETURNED"):
    it = itertools.cycle(ms if isinstance(ms, list) else [ms])
    return lambda a: {"outcome": outcome, "process_ms": next(it)}


def judge(cal, ms, candidate="c1", call=CALL, **kw):
    return cal.judge(candidate, LIB, call, timed(ms, **kw))


def test_without_a_calibration_the_oracle_stays_refused_as_cr_0022_says(world):
    cal, sign, _, _ = world
    assert "CR-0022" in TT.parse(body(FAST))[1][0]                                                 # no port at all
    assert "no calibration of this call" in TT.parse(body(FAST), cal.problem)[1][0]
    assert judge(cal, 1.0)[0] == "UNVERIFIABLE"
    assert TT.judge({"checks": [FAST]}, timed(1.0))[0] == "UNVERIFIABLE"
    cal.register(sign())
    assert TT.parse(body(FAST), cal.problem)[1] == []
    temporal = dict(FAST, oracle={"type": "TEMPORAL", "field": "latency_ms", "max_ms": 5})
    own_bound = dict(FAST, oracle={**TT.PERFORMANCE, "max_ms": 1000})                             # the test cannot bring a bound
    for bad in (temporal, own_bound, dict(FAST, actions=[CALL, CALL])):
        assert TT.parse(body(bad), cal.problem)[0] is None


def test_the_candidate_is_judged_against_the_calibrated_bound(world):
    cal, sign, _, _ = world
    digest = cal.register(sign())
    assert cal.register(sign()) == digest                       # the same record twice is one record
    out, _, facts = judge(cal, 7.9, "good")
    assert out == "PASS" and digest in facts and "20 calls" in facts
    assert judge(cal, 8.1, "slow")[0] == "FAIL"
    assert judge(cal, [4.0, 12.0], "noisy")[0] == "UNVERIFIABLE"
    assert judge(cal, 1.0, "dead", outcome="CRASH")[0] == "FAIL" and judge(cal, 1.0, "x", outcome="UNKNOWN")[0] == "UNVERIFIABLE"
    assert judge(cal, None, "untimed")[0] == "UNVERIFIABLE"
    assert judge(cal, 1.0, "good", call={**CALL, "objects": {"text": [DOC], "value": [".a[2]"]}})[0] == "UNVERIFIABLE"      # another call


def test_a_calibration_counts_only_where_and_when_it_was_made(world):
    cal, sign, entry, _ = world
    cal.register(sign())
    for name, other in (("machine_of", lambda: {**MACHINE, "kernel": "6.2"}), ("image_of", lambda: "sha256:" + "b" * 64),
                        ("now", lambda: T0 + timedelta(days=91)), ("now", lambda: T0 - timedelta(days=1))):
        was = getattr(cal, name)
        setattr(cal, name, other)
        assert judge(cal, 1.0)[0] == "UNVERIFIABLE", name
        with pytest.raises(ValidationError):
            cal.register(sign(now=T0 + timedelta(minutes=5)))
        setattr(cal, name, was)
    assert judge(cal, 1.0)[0] == "PASS"
    entry["status"] = "REVOKED"
    assert judge(cal, 1.0)[0] == "UNVERIFIABLE"


def test_another_harness_ends_a_calibration(world, monkeypatch):
    cal, sign, _, _ = world
    cal.register(sign())
    monkeypatch.setattr(PC, "harness_digest", lambda: "sha256:" + "0" * 64)
    assert judge(cal, 1.0)[0] == "UNVERIFIABLE"


def test_a_development_key_counts_on_no_production_plane_and_in_no_qualified_project(world, tmp_path):
    """Review 4, CV4. TRUST: the protected register's port states the use it needs; a registered evaluation project needs QUALIFIED
    whatever the port says. Both kinds of calibration (native and HTTP) read the same rule."""
    from asmh.evals.deployment import ProtectedQaSigners
    cal, sign, entry, _ = world
    cal.register(sign())
    assert judge(cal, 1.0)[0] == "PASS"
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(tmp_path / "q")], check=True)
    real = register_entry((tmp_path / "q.pub").read_text(), "qa-real", use="QUALIFIED", registered_by="owner")
    (tmp_path / "reg.json").write_text(json.dumps({"format": "asmh-qa-signer-register/1", "entries": [real, entry]}))
    dev = cal.register_of
    for c in (cal, cal.http):
        assert c._use() is None and not c.qualified_of()
        c.register_of = ProtectedQaSigners(tmp_path / "reg.json", checkout=None)
        assert c._use() == "QUALIFIED"
    assert judge(cal, 1.0, "c2")[0] == "UNVERIFIABLE"                                              # registered before, not used now
    with pytest.raises(ValidationError, match="QUALIFIED is required"):
        cal.register(sign())
    cal.register_of, cal.qualified_of = dev, lambda: True
    with pytest.raises(ValidationError, match="QUALIFIED is required"):
        cal.register(sign())


def test_a_forged_altered_or_older_record_is_not_registered(world, qa):
    cal, sign, entry, p = world
    good = sign(now=T0 + timedelta(minutes=30))
    forged = copy.deepcopy(good)
    forged["body"]["bound"] = {"ratio_to_baseline": 5.0, "max_ms": round(forged["body"]["median_ms"] * 5.0, 6)}
    forged["body_digest"] = record_digest(forged["body"])                                         # altered with its digest
    other_namespace = sign_attestation(good["body"], qa)                                          # the QA key, but signed as an attestation
    for bad in (forged, other_namespace, {**good, "signature": ""}, {"body": good["body"]}, {}):
        with pytest.raises(ValidationError):
            cal.register(bad)
    cal.register(good)
    stored = cal._rows()
    stored[0]["envelope"] = forged                                                                 # the committed record altered
    rows, cal._rows = cal._rows, lambda: stored
    assert judge(cal, 1.0)[0] == "UNVERIFIABLE"
    cal._rows = rows
    assert judge(cal, 1.0)[0] == "PASS"
    with pytest.raises(ValidationError, match="as new or newer"):
        cal.register(sign(ratio=3.0))                                                              # an older, looser one
    entry["status"] = "REVOKED"
    with pytest.raises(ValidationError, match="ACTIVE QA key"):
        cal.register(sign(now=T0 + timedelta(minutes=40)))


def test_a_candidate_keeps_the_bound_it_was_first_measured_under(world):
    cal, sign, _, _ = world
    cal.register(sign())
    assert judge(cal, 9.0)[0] == "FAIL"
    cal.register(sign(ratio=0.95, now=T0 + timedelta(minutes=10)))                                 # a looser bound after the measurement
    out, _, why = judge(cal, 9.0)
    assert out == "UNVERIFIABLE" and "another calibration" in why
    assert judge(cal, 9.0, "c2")[0] == "PASS"


@pytest.mark.parametrize("edit", [
    lambda b: b.update(runs=[]), lambda b: b.update(runs=b["runs"][:2]), lambda b: b["runs"][0].pop(), lambda b: b.update(median_ms=20.0),
    lambda b: b.update(spread_ms=0.0), lambda b: b["bound"].update(max_ms=99.0), lambda b: b["machine"].pop("machine_id"),
    lambda b: b["machine"].update(name=""), lambda b: b.update(image_id=""), lambda b: b.update(valid_until="2099-01-01T00:00:00Z"),
    lambda b: b["runs"][0].__setitem__(0, -1.0), lambda b: b["runs"][0].__setitem__(0, True), lambda b: b.pop("qa")])
def test_a_signed_record_whose_values_do_not_follow_from_its_samples_is_refused(world, edit):
    cal, sign, _, _ = world
    with pytest.raises(ValidationError):
        cal.register(sign(edit=edit))


def test_a_bound_inside_the_noise_is_refused_and_drift_between_runs_is_noise(world):
    _, sign, _, _ = world
    with pytest.raises(ValidationError, match="noise"):
        sign(ratio=0.999)
    drift = [[x + 3 * i for x in RUNS[0]] for i in range(3)]
    assert PC.statistics_of(drift)[1] >= 6
    with pytest.raises(ValidationError, match="noise"):
        sign(runs=drift)


def test_a_test_of_speed_alone_is_vacuous():
    got = TT.null_library_runs(body(FAST))
    assert got["status"] == "VACUOUS" and set(got["passed_on"]) == set(TT.NULL_LIBRARIES)
    assert TT.null_library_runs(body(FAST, check("v", "number", ".a[1]", 1), check("w", "number", ".a[2]", 2)))["status"] == "OK"


def test_the_submit_gate_admits_a_performance_check_only_with_the_calibration(world):
    """The committer the control plane composes (its ``calibrations_of`` is ``cp.calibration_ports.get``), up to the store."""
    from asmh.core.api import PolicyDenied
    from tests.dev import test_cp22_route_all_needs as RT
    from tests.dev import test_verify_protected_store as PS
    cal, sign, _, p = world
    lib = dict(copy.deepcopy(RT.CONVERT), name="at_path", signature={"operation": "at_path"}, binding={"language": "cpp"})
    ob = copy.deepcopy(RT._ob(RT.composed(), "TO-CONVERT"))
    comp = dict(RT.composed(), interfaces=[lib], test_obligations=[ob])
    content = body(FAST, check("v", "number", ".a[1]", 1), check("w", "number", ".a[2]", 2))
    t = PS.ptest(criterion=ob["criteria"][0], mode="BLACK_BOX", oid=ob["id"], body=content)
    t["body"]["language"] = TT.LANGUAGE

    def send(of):
        return RT.submit(RT.Ports(), test=t, body=content, phase=2, obligation_of=lambda pid, x: ob, compilation_of=lambda pid: comp,
                         approved_criteria_of=lambda pid: list(RT.TEXTS), criteria_texts_of=lambda pid: RT.TEXTS, calibrations_of=of)
    for of in (None, lambda pid: None, lambda pid: cal):                                           # no port, no plane, no calibration
        with pytest.raises(PolicyDenied, match="PERFORMANCE oracle is refused"):
            send(of)
    cal.register(sign())
    assert send(lambda pid: p.cp.calibration_ports.get(p.prj))["entity"] == "protected_test"


def test_the_qa_person_hands_in_a_record_as_a_signed_file(world, tmp_path, qa):
    """Composed: the control plane's own ``performance_calibrations`` maintenance job over the files the QA person delivers. The check
    trusts the QA signature against the register and what the record's own samples show; anyone who can write the directory can only
    deliver such a record. Probes: absent, empty, altered (with its digest), altered in the store, other machine, other image, older
    copy, wrong role (the owner's key; a record that names another role), a link, a plane that is not composed and a fault of this host."""
    cal, sign, _, p = world
    p.cp.requirement_review_dir = tmp_path / "review"
    job = p.cp.maintenance(p.prj).jobs["performance_calibrations"].fn
    d = tmp_path / "review" / p.prj / "performance"
    assert job() == [] and judge(cal, 1.0)[0] == "UNVERIFIABLE"                                    # absent
    d.mkdir(parents=True)

    def hand_in(content, name="c.json"):
        (d / name).write_text(content if isinstance(content, str) else json.dumps(content))
        out = job()
        assert not (d / name).exists()                                                              # judged once, then moved aside
        return out
    altered = sign()
    altered["body"]["bound"] = {"ratio_to_baseline": 5.0, "max_ms": round(altered["body"]["median_ms"] * 5.0, 6)}
    altered["body_digest"] = record_digest(altered["body"])
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(tmp_path / "owner")], check=True)
    for bad, why in (("", "Expecting value"), ("[]", "not a signed calibration"), ("[" * 100_000, "recursion"), (altered, "does not verify"),
                     (sign(machine={**MACHINE, "machine_id": "sha256:" + "2" * 64}), "another machine"),
                     (sign(image="sha256:" + "b" * 64), "another image"),
                     (PC.sign_calibration(sign()["body"], tmp_path / "owner"), "does not verify"),
                     (sign(edit=lambda b: b["qa"].update(role="OWNER")), "not an ACTIVE QA key"),
                     (sign(edit=lambda b: b["qa"].update(identity=["x"])), "not an ACTIVE QA key")):
        (out,) = hand_in(bad)
        assert out.startswith("refused c.json") and why in out, out
        assert why in (d / "refused.txt").read_text() and judge(cal, 1.0)[0] == "UNVERIFIABLE"
    good = sign(now=T0 + timedelta(minutes=30))
    (tmp_path / "elsewhere.json").write_text(json.dumps(good))
    (d / "link.json").symlink_to(tmp_path / "elsewhere.json")
    assert job() == []                                                                              # a link is never followed

    port = p.cp.calibration_ports.pop(p.prj)
    (d / "good.json").write_text(json.dumps(good))
    assert job()[0].startswith("waiting good.json") and (d / "good.json").exists()
    p.cp.calibration_ports[p.prj] = port

    def no_engine():
        raise RuntimeError("container engine unavailable")
    was, cal.image_of = cal.image_of, no_engine
    with pytest.raises(RuntimeError):
        job()
    assert (d / "good.json").exists()                                                               # not the record's fault: it waits
    cal.image_of = was
    assert job() == [f"registered good.json: {good['body_digest']}"] and job() == []
    assert judge(cal, 7.9)[0] == "PASS" and judge(cal, 9.0, "slow")[0] == "FAIL"
    (out,) = hand_in(sign(ratio=3.0))
    assert "as new or newer" in out and judge(cal, 9.0, "slow2")[0] == "FAIL"                        # an older, looser one


def test_phase_1_has_no_calibration_job(tmp_path, producer, verifier):  # noqa: F811
    (tmp_path / "ev").mkdir()
    ev = IF.Evidence(producer, verifier, tmp_path / "ev")
    p = IF.Platform(SqliteStateStore(tmp_path / "p1.db"), evidence=ev, directory=IF.OPERATOR_DIRECTORY, deployed_phase=1)
    IF.to_implementation(p)
    p.cp.requirement_review_dir = tmp_path
    assert "performance_calibrations" not in p.cp.maintenance(p.prj).jobs
    p.store.close()
    ev.close()


def test_a_time_bounded_obligation_routes_only_with_its_own_current_calibration(world):
    """Composed: every router of the plane (P07, the design stage, the compiler, submit, task, system and product qualification) asks the
    same port. It trusts the QA signature over the digest of the obligation AND its approved criteria texts. Probes: absent, a record of no
    or another obligation, changed text or bound, a bound the record does not show, expired, revoked, other machine or image, a newer
    record of the call for something else, phase 1, another route, no port, and a test that leaves the bound unmeasured."""
    from asmh.core.api import PolicyDenied
    from asmh.sched.design_stage import capability_gaps
    from asmh.verify import capabilities as C
    from tests.dev import test_cp22_route_all_needs as RT
    from tests.dev import test_verify_protected_store as PS
    cal, sign, entry, p = world
    lib = dict(copy.deepcopy(RT.CONVERT), name="at_path", signature={"operation": "at_path"}, binding={"language": "cpp"})
    ob = copy.deepcopy(RT._ob(RT.composed(), "TO-CONVERT"))
    ob["contract"]["timing"] = {"max_ms": 200}
    comp = dict(RT.composed(), interfaces=[lib], test_obligations=[ob])
    crit = ob["criteria"][0]
    texts = {**RT.TEXTS, crit: {**RT.TEXTS[crit], "then": "it returns 21.1 within 200 ms"}}
    port = p.cp.timing_of(p.prj)
    assert port == cal.port and port.http(ob, texts)                                           # no HTTP limit is answered for by it
    for owner in (p.cp.design_stage, p.cp.design_compiler, p.cp.verification_controller):
        assert owner.timing_of(p.prj) == port

    def code(o=ob, t=texts, phase=2, timing=port):
        route, why = C.obligation_route(o, comp, criteria_texts=t, phase=phase, timing=timing)
        kw = {"criteria_texts": t, "phase": phase, "timing": timing}
        one = {**comp, "test_obligations": [o]}
        assert (capability_gaps(one, **kw) == []) == (C.unrouted_obligations(one, [o["id"]], **kw) == []) == (route is not None)
        return route or why.code

    def named(o=ob, t=texts):
        return lambda b: b.update(obligation=PC.obligation_digest(o, t))
    assert code() == "NEED_TIMING"
    cal.register(sign())                                                                            # of no obligation
    assert code() == "NEED_TIMING"
    cal.register(sign(now=T0 + timedelta(minutes=1), edit=named({**ob, "id": "TO-OTHER"})))
    assert code() == "NEED_TIMING"
    cal.register(sign(now=T0 + timedelta(minutes=2), edit=named()))
    assert code() == C.TEST_HOST_CHECK
    assert code(timing=None) == "NEED_TIMING" and code(phase=1) != C.TEST_HOST_CHECK
    assert code(t={**texts, crit: {**texts[crit], "then": "it returns 21.1 within 100 ms"}}) == "NEED_TIMING"
    assert code(o={**ob, "contract": {**ob["contract"], "timing": {"max_ms": 100}}}) == "NEED_TIMING"
    assert not C.timing_covered(C.BLACK_BOX_TEST, ob, texts, 2, port)
    for name, other in (("machine_of", lambda: {**MACHINE, "kernel": "6.2"}), ("now", lambda: T0 + timedelta(days=91)),
                        ("image_of", lambda: "sha256:" + "b" * 64)):
        was = getattr(cal, name)
        setattr(cal, name, other)
        assert code() == "NEED_TIMING", name
        setattr(cal, name, was)

    def send(*checks):
        content = body(*checks)
        t = PS.ptest(criterion=crit, mode="BLACK_BOX", oid=ob["id"], body=content)
        t["body"]["language"] = TT.LANGUAGE
        return RT.submit(RT.Ports(), test=t, body=content, phase=2, obligation_of=lambda pid, x: ob, compilation_of=lambda pid: comp,
                         approved_criteria_of=lambda pid: list(texts), criteria_texts_of=lambda pid: texts, calibrations_of=lambda pid: cal)
    values = (check("v", "number", ".a[1]", 1), check("w", "number", ".a[2]", 2))
    with pytest.raises(PolicyDenied, match="needs the PERFORMANCE check"):
        send(*values)
    assert send(FAST, *values)["entity"] == "protected_test"

    entry["status"] = "REVOKED"
    assert code() == "NEED_TIMING"
    entry["status"] = "ACTIVE"
    assert code() == C.TEST_HOST_CHECK
    cal.register(sign(now=T0 + timedelta(minutes=3)))                                               # the newest of the call names nothing
    assert code() == "NEED_TIMING"
    tight = {**ob, "contract": {**ob["contract"], "timing": {"max_ms": 5}}}
    cal.register(sign(now=T0 + timedelta(minutes=4), edit=named(tight)))                            # signed, but its bound is 8 ms
    assert code(o=tight) == "NEED_TIMING" and "does not show" in port(tight, texts)


@needs_native
def test_the_tool_measures_the_baseline_and_the_verifier_session_uses_the_record(world, tmp_path, qa, monkeypatch, capsys):
    """The tool's own logic on a tiny library, with a named TEST machine; the bound is loose, because this container is no benchmark
    machine and nothing measured here is a calibration of a product."""
    cal, _, _, _ = world
    repo = tmp_path / "repo"
    for f, text in FILES.items():
        (repo / f).parent.mkdir(parents=True, exist_ok=True)
        (repo / f).write_text(text)
    git(repo, "init", "-q")
    git(repo, "add", "-A")
    git(repo, "-c", "user.name=b", "-c", "user.email=b@x", "commit", "-q", "-m", "baseline")
    (tmp_path / "native.json").write_text(json.dumps({"build_command": ["sh", "build.sh"], "native": {
        "artifact": "dist/lst.tar.gz", "install_script": "install.sh"}}))
    test = body(FAST, check("valid", "number", ".a[1]", 1))
    (tmp_path / "test.json").write_bytes(test)
    args = ["measure", "--machine-name", "TEST-not-a-benchmark", "--repo", str(repo), "--commit", "HEAD", "--native",
            str(tmp_path / "native.json"), "--test", str(tmp_path / "test.json"), "--qa-identity", "qa-quinn", "--qa-public-key",
            str(tmp_path / "k.pub"), "--use", "DEVELOPMENT", "--ratio", "50", "--runs", "3", "--samples", "20", "--out",
            str(tmp_path / "body.json")]
    assert TOOL.main([*args, "--check", "valid"]) == 1 and "no PERFORMANCE check" in capsys.readouterr().err
    ob, texts = {"id": "TO-FAST", "criteria": ["AC-1"], "contract": {"timing": {"max_ms": 60000}}}, {"AC-1": {"then": "in time"}, "AC-2": {}}
    (tmp_path / "ob.json").write_text(json.dumps({"obligation": ob, "criteria_texts": texts}))
    args += ["--obligation", str(tmp_path / "ob.json")]
    assert TOOL.main([*args, "--check", "fast"]) == 0, capsys.readouterr().err
    assert json.loads((tmp_path / "body.json").read_text())["obligation"] == PC.obligation_digest(ob, texts)
    assert TOOL.main(["sign", "--body", str(tmp_path / "body.json"), "--key", str(qa), "--out", str(tmp_path / "cal.json")]) == 0
    from asmh.verify.native_verify import NativeToolchain
    from asmh.verify.service import freeze
    tool = NativeToolchain(calibrations=cal)
    cal.machine_of, cal.image_of = PC.machine_identity, lambda: tool.identity()["native_image_id"]
    cal.now = lambda: datetime.now(timezone.utc)
    with tool.open(freeze(repo, git(repo, "rev-parse", "HEAD"), tmp_path / "snap"), NATIVE) as s:
        assert s.build()[0]
        assert s.protected(test)[:2] == ("UNVERIFIABLE", "TEST_REFUSED")                            # measured, not yet registered
        cal.register(json.loads((tmp_path / "cal.json").read_text()))
        assert s.protected(test) == ("PASS", None, "2 checks passed")
