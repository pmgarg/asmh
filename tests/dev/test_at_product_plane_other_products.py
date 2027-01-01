"""AT-FR-VR-33 on the composed verification plane with real products: the parts that only simulated products had shown (independent
review, 28 December 2026, question 5). Every test starts its own control plane and verification plane; the plane's own
ProductValidationService builds, installs and runs the product in the Docker product sandbox and drives it through its public interface.

* APV-19: a session of the real web product (tests/dev/product_sample) that carries no evidence of its mandatory journey is
  UNVERIFIABLE, never PASS, credits no criterion and does not satisfy APV-1.
* K-02: a numerical library (tests/dev/product_sample_calls: no pages, no records, no journeys) is accepted on NUMERICAL, PROPERTY and
  EXPECTED_OUTPUT oracles, and each wrong result is a CHECK_FAILED defect of its own criterion.
* K-01: the same product under STATE_MACHINE, PROTOCOL and SECURITY oracles: correct behaviour is accepted, and each seeded fault fails
  the check of its own criterion and no other.

Limits, by design of phase 1 and shown here as refusals:
* The plane's register refuses TEMPORAL and PERFORMANCE oracles (owner direction under CR-0022: time in the product sandbox is not
  calibrated). The PERFORMANCE oracle is shown on the running product through the production adapter, outside the register. No
  production adapter reports named events with their times, so a TEMPORAL oracle stays UNVERIFIABLE on a real product.
* No production adapter performs the test host's `call`: the library is called through its own HTTP interface, and a TEST_HOST check
  is UNVERIFIABLE, never PASS.
"""
from __future__ import annotations

import contextlib
import copy
import shutil
import sys
from pathlib import Path

import pytest

from asmh.core.api import SqliteStateStore, ValidationError
from asmh.sched.integration.plane import verification_plane
from asmh.verify import journeys as J
from asmh.verify import oracles as OR
from asmh.verify.manifest import RequirementsView
from asmh.verify.product_runtime import ProductSandbox
from asmh.verify.service import CONTROLLER, freeze
from tests.dev import test_integration_flow as IF
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401 (B's synthetic-key fixtures)
from tests.dev.test_verification_plane import _ports

sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_at_audit_product as TPA  # noqa: E402
from test_product_runtime import SERVICES, git, needs_grader  # noqa: E402

QA_HUMAN = {"kind": "human", "id": "quinn"}            # a QA human of the plane's directory
ENV, AGENT, REQ = TPA.ENV, TPA.AGENT, TPA.TPV.REQ
AC = [f"{REQ}.AC{n}" for n in (1, 2, 3)]
CALLS = Path(__file__).resolve().parent / "product_sample_calls" / "repo"

# one seeded fault each: file, text, replacement
FAULTS = {
    "inaccurate_root": ("phoneline/calc.py", "guess, rounds = max(x, 1.0), 200", "guess, rounds = max(x, 1.0), 2"),
    "unordered_roots": ("phoneline/calc.py", "    return better", "    return better if x < 5 else 1.0"),
    "wrong_mean": ("phoneline/calc.py", "return sum(values) / len(values)", "return sorted(values)[len(values) // 2]"),
    "skips_a_state": ("phoneline/call.py", '("IDLE", "dial"): "DIALING"', '("IDLE", "dial"): "CONNECTED"'),
    "never_says_goodbye": ("phoneline/call.py", '["DATA"] * chunks, "BYE"]', '["DATA"] * chunks]'),
    "open_settings": ("phoneline/server.py", 'if self.headers.get("Authorization") != "Bearer " + KEY:', "if False:"),
    "slow": ("phoneline/server.py", "PAUSE_S = 0.0", "PAUSE_S = 1.5"),
}


@contextlib.contextmanager
def plane_service(tmp: Path, producer, verifier):  # noqa: F811
    """The product validation service of a verification plane composed over a control plane of its own."""
    (tmp / "ev").mkdir(parents=True)
    ev = IF.Evidence(producer, verifier, tmp / "ev")
    store = SqliteStateStore(tmp / "plane.db")
    try:
        p = IF.Platform(store, evidence=ev)
        IF.to_requirements(p)
        yield verification_plane(p.cp, p.prj, **_ports(p, ev, tmp, services_of=lambda pid: SERVICES)).product.service(p.prj)
    finally:
        store.close()
        ev.close()


def calls_product(tmp: Path, fault: str | None = None):
    repo = tmp / "repo"
    shutil.copytree(CALLS, repo)
    if fault:
        f, old, new = FAULTS[fault]
        text = (repo / f).read_text()
        assert text.count(old) == 1, fault
        (repo / f).write_text(text.replace(old, new))
    git(repo, "init", "-q")
    git(repo, "add", "-A")
    git(repo, "-c", "user.name=b", "-c", "user.email=b@x", "commit", "-q", "-m", fault or "correct")
    return freeze(repo, git(repo, "rev-parse", "HEAD"), tmp / "snap")


def _post(path, body, **more):
    return {"op": "api", "method": "POST", "path": path, "body": body, **more}


def _operation(name, path, required):
    return {"name": name, "kind": "compute", "required": required, "http": {"method": "POST", "path": path}}


def calls_manifest(category, checks):
    """The product's manifest: no page, no journey, no dependency, no record."""
    return TPA.TPV.full({
        "build": {"command": ["sh", "build.sh"], "artifact": "dist/phoneline.tar.gz"},
        "startup": {"command": ["python", "-m", "phoneline.server"], "env": {"PORT": "8080", "ADMIN_KEY": "synthetic"}},
        "readiness": {"port": 8080, "ready_path": "/ready", "health_path": "/health", "dependencies_path": "/dependencies", "timeout_s": 20},
        "dependencies": [], "journeys": [],
        "interfaces": {"pages": {}, "api": [_operation("sqrt", "/sqrt", ["x"]), _operation("mean", "/mean", ["values"]),
                                             _operation("call", "/call", ["events"]), _operation("session", "/session", ["chunks"])]},
        "profile": {"category": category, "adapters": sorted({c["channel"] for c in checks}),
                    "oracles": sorted({c["oracle"]["type"] for c in checks})},
        "checks": checks})


def _check(cid, criterion, actions, oracle, channel="API"):
    return {"id": cid, "criteria": [criterion], "mandatory": True, "channel": channel, "actions": actions, "oracle": oracle}


NUMERICAL = [
    _check("N-sqrt", AC[0], [_post("/sqrt", {"x": 2.0})],
           {"type": "NUMERICAL", "field": "body.result", "reference": 1.4142135623730951, "abs_tol": 1e-9, "rel_tol": 0.0}),
    _check("P-order", AC[1], [_post("/sqrt", {"x": x}) for x in (1.0, 4.0, 9.0)],
           {"type": "PROPERTY", "property": "strictly_increasing", "field": "body.result", "observations": [0, 1, 2]}),
    _check("E-mean", AC[2], [_post("/mean", {"values": [1, 2, 6]})], {"type": "EXPECTED_OUTPUT", "field": "body.result", "expected": 3.0})]
BEHAVIOUR = [
    _check("S-call", AC[0], [_post("/call", {"events": ["dial", "answer", "hangup"]})],
           {"type": "STATE_MACHINE", "field": "body", "initial": "IDLE", "final": "IDLE",
            "transitions": [["IDLE", "DIALING"], ["DIALING", "CONNECTED"], ["DIALING", "IDLE"], ["CONNECTED", "IDLE"]]}),
    _check("M-session", AC[1], [_post("/session", {"chunks": 2})],
           {"type": "PROTOCOL", "field": "body", "initial": "HELLO", "required": ["BYE"],
            "transitions": [["HELLO", "AUTH"], ["AUTH", "DATA"], ["DATA", "BYE"]]}),
    _check("X-settings", AC[2], [{"op": "api", "method": "GET", "path": "/settings", "unauthenticated": True}],
           {"type": "SECURITY", "forbidden_markers": ["lk_live_"]})]
FAST = _check("T-sqrt", AC[0], [_post("/sqrt", {"x": 2.0})] * 20, {"type": "PERFORMANCE", "quantile": 0.95, "max_ms": 1000, "min_samples": 20})
LATE = _check("E-session", AC[0], [_post("/session", {"chunks": 1})], {"type": "TEMPORAL", "after": "HELLO", "event": "BYE", "max_ms": 1000})
HOSTED = _check("H-sqrt", AC[0], [{"op": "call", "fn": "sqrt", "args": [2.0]}],
                {"type": "NUMERICAL", "field": "result", "reference": 1.4142135623730951, "abs_tol": 1e-9, "rel_tol": 0.0}, channel="TEST_HOST")


def _requirements(checks):
    criteria = tuple(sorted({c for x in checks for c in x["criteria"]}))
    return RequirementsView("sha256:" + "3" * 64, criteria, frozenset(AC))


def _register(svc, category, checks):
    m, req = calls_manifest(category, checks), _requirements(checks)
    svc.registry.attest_obligations(m["checks"], QA_HUMAN)
    return svc.registry.register(m, req, produced_by=AGENT), req


def _verdicts(session):
    return {c["id"]: c["verdict"] for c in session.record["checks"]}


def _findings(svc, session) -> list:
    """What the exploration found in a session, with the network's own words where the product gave no answer: for the log of a failed test."""
    kept = svc.store.get(CONTROLLER, "evidence", session.record["evidence_digest"], purpose="the findings of a failed test")
    return [{k: f.get(k) for k in ("class", "where", "unanswered", "reproduction")} for f in (kept.get("exploration") or {}).get("findings") or []]


@needs_grader
def test_at_fr_vr_33_apv19_a_real_products_session_without_its_journey_evidence_is_unverifiable(tmp_path, producer, verifier, monkeypatch):  # noqa: F811
    """AT-FR-VR-33, APV-19: the real web product is built, installed, started and driven on the composed plane as always; what the
    mandatory journey showed is then missing from what the session recorded. The product itself is correct: the same candidate PASSES
    once the evidence is there, so nothing but the missing evidence kept it from PASS."""
    with plane_service(tmp_path / "plane", producer, verifier) as svc:
        m, req = TPA.at_manifest(), TPA.REQV
        svc.registry.attest_obligations(m["journeys"] + m["checks"], QA_HUMAN)
        svc.registry.register(m, req, produced_by=AGENT)
        product = TPA.snapshot(tmp_path / "web")
        real = J.validate

        def loses_the_journey(manifest, act, *a, **kw):
            obs = real(manifest, act, *a, **kw)
            assert [j["id"] for j in obs["journeys"]] == ["J-add"], "the journey ran on the product"
            return {**obs, "journeys": []}
        monkeypatch.setattr(J, "validate", loses_the_journey)
        lost = svc.validate(product, "RELEASE_CANDIDATE", req, environment=ENV)
        assert lost.verdict == "UNVERIFIABLE" and lost.record["reasons"] == ["journey J-add: MISSING"]  # AT-FR-VR-33: NEGATIVE composed-apv19-missing-journey-evidence-unverifiable
        assert set(lost.record["phases"].values()) == {"PASS"} and lost.record["claims"]["verified"] == []
        assert svc.apv_items(product.commit, req, ENV)["APV-1"]["outcome"] == "UNVERIFIABLE"  # AT-FR-VR-33: NEGATIVE composed-apv19-missing-journey-evidence-blocks-the-release-item
        monkeypatch.setattr(J, "validate", real)
        kept = svc.validate(product, "RELEASE_CANDIDATE", req, environment=ENV)
        assert kept.verdict == "PASS", (kept.record["reasons"], _findings(svc, kept))  # AT-FR-VR-33: POSITIVE composed-the-same-product-passes-with-its-journey-evidence
        assert _findings(svc, kept) == []
        assert svc.apv_items(product.commit, req, ENV)["APV-1"]["outcome"] == "PASS"


@needs_grader
def test_at_fr_vr_33_k02_a_real_numerical_library_is_judged_by_numerical_oracles_on_the_composed_plane(tmp_path, producer, verifier):  # noqa: F811
    """AT-FR-VR-33, K-02: the plane's own register accepts a manifest without pages, journeys, entities or dependencies; the packaged and
    the development build of the correct library pass; a square root that stops too early, roots in a wrong order and a wrong mean are
    each a CHECK_FAILED defect of their own criterion, while the other two criteria stay verified."""
    with plane_service(tmp_path / "plane", producer, verifier) as svc:
        _version, req = _register(svc, "SCIENTIFIC_COMPUTATION", NUMERICAL)
        good = svc.validate(calls_product(tmp_path / "good"), "RELEASE_CANDIDATE", req, environment=ENV)
        assert good.verdict == "PASS", good.record["reasons"]  # AT-FR-VR-33: POSITIVE composed-k02-correct-numerical-library-accepted
        assert good.record["journeys"] == [] and good.record["state_model"] is False and sorted(good.record["claims"]["verified"]) == AC
        assert good.record["comparisons"]["development_build"]["verdict"] == "PASS"
        seen = {}
        for fault in ("inaccurate_root", "unordered_roots", "wrong_mean"):
            s = svc.validate(calls_product(tmp_path / fault, fault), "INCREMENT", req, environment=ENV)
            seen[fault] = (s.verdict, sorted(k for k, v in _verdicts(s).items() if v != "PASS"), len(s.record["claims"]["verified"]),
                           {svc.tickets[t].record["class"] for t in s.record["defect_tickets"]})
        assert seen["inaccurate_root"] == ("FAIL", ["N-sqrt"], 2, {"CHECK_FAILED"}), seen  # AT-FR-VR-33: NEGATIVE composed-k02-wrong-result-fails-its-numerical-check
        assert seen["unordered_roots"] == ("FAIL", ["P-order"], 2, {"CHECK_FAILED"}), seen  # AT-FR-VR-33: NEGATIVE composed-k02-broken-property-fails
        assert seen["wrong_mean"] == ("FAIL", ["E-mean"], 2, {"CHECK_FAILED"}), seen  # AT-FR-VR-33: NEGATIVE composed-k02-unexpected-output-fails


@needs_grader
def test_at_fr_vr_33_k02_a_test_host_check_without_an_adapter_never_passes_on_the_composed_plane(tmp_path, producer, verifier):  # noqa: F811
    """AT-FR-VR-33, K-02 limit: no production adapter performs `call`. The correct library is running, and the check that needs a test
    host has nothing to judge: UNVERIFIABLE, and its criterion is not verified."""
    with plane_service(tmp_path / "plane", producer, verifier) as svc:
        _version, req = _register(svc, "SCIENTIFIC_COMPUTATION", [HOSTED])
        s = svc.validate(calls_product(tmp_path / "good"), "INCREMENT", req, environment=ENV)
        assert s.verdict != "PASS" and _verdicts(s)["H-sqrt"] != "PASS", s.record["reasons"]  # AT-FR-VR-33: NEGATIVE composed-k02-test-host-check-without-an-adapter-never-passes
        assert s.record["phases"]["START"] == "PASS" and s.record["claims"]["verified"] == []


@needs_grader
def test_at_fr_vr_33_k01_state_protocol_and_security_oracles_judge_a_real_product_on_the_composed_plane(tmp_path, producer, verifier):  # noqa: F811
    """AT-FR-VR-33, K-01: the states of a call, the messages of a session and a request without a sign-in, each judged by its own oracle on
    the running product. The correct product is accepted; each seeded fault fails the check of its own criterion and no other."""
    with plane_service(tmp_path / "plane", producer, verifier) as svc:
        _version, req = _register(svc, "EMBEDDED_OR_PROTOCOL", BEHAVIOUR)
        good = svc.validate(calls_product(tmp_path / "good"), "INCREMENT", req, environment=ENV)
        assert good.verdict == "PASS" and sorted(good.record["claims"]["verified"]) == AC, good.record["reasons"]  # AT-FR-VR-33: POSITIVE composed-k01-correct-non-crud-behaviour-accepted
        seen = {}
        for fault in ("skips_a_state", "never_says_goodbye", "open_settings"):
            s = svc.validate(calls_product(tmp_path / fault, fault), "INCREMENT", req, environment=ENV)
            seen[fault] = (s.verdict, sorted(k for k, v in _verdicts(s).items() if v != "PASS"), len(s.record["claims"]["verified"]))
        assert seen["skips_a_state"] == ("FAIL", ["S-call"], 2), seen  # AT-FR-VR-33: NEGATIVE composed-k01-state-machine-violation-fails
        assert seen["never_says_goodbye"] == ("FAIL", ["M-session"], 2), seen  # AT-FR-VR-33: NEGATIVE composed-k01-protocol-violation-fails
        assert seen["open_settings"] == ("FAIL", ["X-settings"], 2), seen  # AT-FR-VR-33: NEGATIVE composed-k01-answer-without-sign-in-fails


@needs_grader
def test_at_fr_vr_33_k01_oracles_over_time_are_refused_by_the_plane_and_never_pass_unmeasured(tmp_path, producer, verifier):  # noqa: F811
    """AT-FR-VR-33, K-01 limit: the plane registers no TEMPORAL obligation and no PERFORMANCE obligation without a calibration (CR-0022 owner
    direction; with one: tests/dev/test_p2_product_timing.py). On the running product, through the production adapter and outside the register,
    the PERFORMANCE oracle accepts the correct product, fails one that answers every request 1.5 s late, and cannot decide on too few answers;
    the TEMPORAL oracle gets no named events and cannot decide."""
    with plane_service(tmp_path / "plane", producer, verifier) as svc:
        for check in (FAST, LATE):
            kind = check["oracle"]["type"]
            with pytest.raises(ValidationError, match=f"the {kind} oracle (of check T-sqrt )?is refused"):  # AT-FR-VR-33: NEGATIVE composed-k01-uncalibrated-time-oracle-refused-at-registration
                _register(svc, "EMBEDDED_OR_PROTOCOL", [check])
    few = copy.deepcopy(FAST)
    few.update(id="T-few", actions=few["actions"][:5])
    got = {}
    for fault in (None, "slow"):
        m = calls_manifest("EMBEDDED_OR_PROTOCOL", [FAST, few, LATE])
        with ProductSandbox(calls_product(tmp_path / str(fault), fault), m, {}, packaged=True) as sb:
            assert all(sb.act({"op": op})["status"] == "PASS" for op in ("build", "install", "start"))
            got[fault] = {c["id"]: c["verdict"] for c in OR.run_checks(sb.act, m)}
    assert got[None] == {"T-sqrt": "PASS", "T-few": "UNVERIFIABLE", "E-session": "UNVERIFIABLE"}, got  # AT-FR-VR-33: POSITIVE real-product-performance-within-its-bound
    assert got["slow"]["T-sqrt"] == "FAIL" and got["slow"]["E-session"] == "UNVERIFIABLE", got  # AT-FR-VR-33: NEGATIVE real-product-too-slow-fails
