"""S1.17.14 (FR-SM-16, AT-FR-SM-16): provenance, threshold and comparator registers of the runtime verification and gate code,
with the class-level tests STR-11 (store provenance), STR-12 (data never loosens a policy threshold) and STR-13 (registered
decision functions are fail-closed on unknown, non-finite and wrongly-typed input), plus the completeness check: an AST scan of
the scanned packages finds every function that can return a positive decision literal, and each must be registered."""
from __future__ import annotations

import ast
import importlib
import math
import sys
from pathlib import Path

import pytest

from asmh.core.api import NotFound, PolicyDenied, ValidationError
from asmh.verify import judges as JG
from asmh.verify import journeys as J
from asmh.verify import mutation as MU
from asmh.verify import oracles as OR
from asmh.verify import validation as VA
from asmh.verify import policy as PO
from asmh.verify import registers as RG
from asmh.verify.service import CONTROLLER

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_judges as TJ  # noqa: E402
import test_product_validation as TPV  # noqa: E402

NAN, INF = float("nan"), float("inf")
WRONG = [None, NAN, INF, -INF, "PASS", True, [], {}, 7, object()]


def resolve(entry: str):
    mod, _, qual = entry.partition(":")
    obj = importlib.import_module(f"asmh.{mod}")
    for part in qual.split("."):
        obj = getattr(obj, part)
    return obj


def non_positive(f, positive) -> bool:
    """True when f() raises a refusal or returns anything but the positive value."""
    try:
        v = f()
    except (ValidationError, PolicyDenied, NotFound, TypeError, ValueError, KeyError, AttributeError):
        return True
    return not positive(v)


def denied(f) -> bool:
    """True only when f() is refused by policy (PolicyDenied); any other error or a return is not a refusal."""
    try:
        f()
    except PolicyDenied:
        return True
    return False


# ---------------------------------------------------------------------------------------------------------- register integrity
def test_every_registered_site_exists():
    """Proves AT-FR-SM-16: every register entry names a real site (registers complete)."""
    missing = []
    for entry in list(RG.COMPARATORS) + list(RG.NOT_DECISIONS) + list(RG.PROVENANCE_STORES):
        if entry.endswith(("apv_items.item", "merge_checks.quality_targets", "reference_runs.of")):
            continue                                             # nested helpers, listed only so the scan can name them
        try:
            resolve(entry)
        except (ImportError, AttributeError):
            missing.append(entry)
    for site, (src, name, tighter) in RG.THRESHOLD_SITES.items():
        if src == "POLICY":
            assert name in PO.POLICY and tighter in ("lower", "higher"), site
    assert not missing


def _scan() -> set[str]:
    found = set()
    for pkg in RG.SCANNED_PACKAGES:
        for f in sorted((ROOT / pkg).rglob("*.py")):
            mod = ".".join(f.relative_to(ROOT / "asmh").with_suffix("").parts)

            def visit(node, qual):
                for ch in ast.iter_child_nodes(node):
                    if isinstance(ch, ast.ClassDef):
                        visit(ch, qual + [ch.name])
                    elif isinstance(ch, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        q = qual + [ch.name]
                        for r in ast.walk(ch):
                            if isinstance(r, ast.Return) and r.value is not None and any(
                                    isinstance(c, ast.Constant) and c.value in RG.POSITIVE_LITERALS for c in ast.walk(r.value)):
                                found.add(f"{mod}:{'.'.join(q)}")
                                break
                        visit(ch, q)
            visit(ast.parse(f.read_text()), [])
    return found


def test_no_unregistered_positive_decision_site():
    """A new function that can return a positive decision literal fails here until it is registered (COMPARATORS, with a probe
    below) or listed in NOT_DECISIONS with the reason.
    Proves AT-FR-SM-16: the registers list every decision site the scan finds."""
    unregistered = sorted(_scan() - set(RG.COMPARATORS) - set(RG.NOT_DECISIONS))
    assert not unregistered, f"register these decision sites in asmh/verify/registers.py: {unregistered}"


def test_the_scan_catches_a_planted_site(tmp_path, monkeypatch):
    pkg = tmp_path / "asmh" / "verify"
    pkg.mkdir(parents=True)
    (pkg / "planted.py").write_text("def looks_fine(x):\n    return 'PASS' if x else 'FAIL'\n")
    monkeypatch.setattr(RG, "SCANNED_PACKAGES", ("asmh/verify",))
    monkeypatch.setattr(sys.modules[__name__], "ROOT", tmp_path)
    assert "verify.planted:looks_fine" in _scan()


# ---------------------------------------------------------------------------------------------------------- STR-11 provenance
def test_str11_store_provenance():
    """Proves AT-FR-SM-16: STR-11 (authority-bearing stores refuse foreign writes/reads)."""
    out = {}
    # product evidence: only the controller writes; agents never read
    s = TPV.service()
    store = s.store
    # checkpoint 24: each probe calls the real signature and must be REFUSED (PolicyDenied); a TypeError from a malformed
    # call no longer counts as a refusal (the product-store probes used to pass that way)
    store.put(CONTROLLER, "evidence", "x", {"a": 1}, purpose="controller write (positive control)")
    out["product store refuses agent writes"] = denied(lambda: store.put(TPV.AGENT, "evidence", "y", {"a": 1}, purpose="plant"))
    out["product store refuses agent reads"] = denied(lambda: store.get(TPV.AGENT, "evidence", "x", purpose="peek"))
    out["controller reads it"] = store.get(CONTROLLER, "evidence", "x", purpose="gate") == {"a": 1}
    # manifest: attestations only by the trusted qa role
    out["manifest attestation needs qa"] = denied(
        lambda: s.registry.attest_obligations(TPV.SIM_MANIFEST["journeys"], {"kind": "human", "id": "dev-1"}))
    # judges: items by labeller roles only; an agent cannot revoke or restore
    R = TJ.registry()
    out["items need a labeller role"] = denied(
        lambda: R.register_calibration_items([{"id": "i", "content_digest": "sha256:" + "1" * 64, "label": "POSITIVE"}], TPV.AGENT))
    a = TJ.calibrate(R)
    out["agent cannot revoke"] = denied(lambda: R.revoke(a, "x", TPV.AGENT))
    # every record in the judge store carries a controller-set kind and the consumer reads only the latest of its key
    out["every judge record typed"] = all(r.kind in ("item_set", "report", "revocation") for r in R.records())
    # evidence-store readers: an evd_ reference the store does not hold is never citable, never a fallback to held facts
    from asmh.verify.rubrics import EvidenceFact, HeldEvidence
    from asmh.verify.signed_evidence import StoreHeldEvidence

    class _Empty:
        def get(self, ref):
            raise NotFound(ref)

        def revoked_ids(self):
            return set()

        def by_subject(self, like):
            return []
    held = HeldEvidence()
    held.add(EvidenceFact("evd_01J00000000000000000000009", "OBSERVED", "sha256:" + "1" * 64, True, True, "PASS"))
    she = StoreHeldEvidence(_Empty(), lambda: None, lambda *a: "CURRENT", held=held)
    out["held facts never stand in for store evidence"] = she.lookup("evd_01J00000000000000000000009") is None
    assert all(out.values()), out


# ---------------------------------------------------------------------------------------------------------- STR-12 thresholds
LOOSEN = [INF, -INF, NAN, 1e12, -1e12, -1, 0, 1, 2, "0.99", None, True, [], {}]


def test_str12_policy_thresholds_are_never_loosened_by_data():
    """Proves AT-FR-SM-16: STR-12 (looser data thresholds never change a decision)."""
    fails = []
    for site, (src, name, tighter) in RG.THRESHOLD_SITES.items():
        if src != "POLICY":
            continue
        base = PO.policy_threshold(name)
        for v in LOOSEN:
            eff = PO.policy_threshold(name, v, tighter)
            if eff != eff or ((eff > base) if tighter == "lower" else (eff < base)):
                fails.append((site, repr(v), eff))
    weak = {"tp": 70, "fn": 10, "fp": 10, "tn": 70}
    for v in LOOSEN:
        th = {"min_kappa": v, "max_fpr": v, "max_fnr": v, "max_abstain_rate": v}
        if JG.derive_calibration({"confusion": weak, "thresholds": th, "calibration_set": {"labelled_by": ["a", "b"]}})["status"] == "CALIBRATED":
            fails.append(("derive_calibration", repr(v)))
        per = [{"level": 1, "detected": 9, "missed": 1, "false_alarms": 0}, {"level": 2, "detected": 10, "missed": 0, "false_alarms": 2}]
        if VA.derive_verifier_validation(per, 10, {"max_fnr_mandatory": v, "max_fpr": v})[2] == "VALID":
            fails.append(("derive_verifier_validation", repr(v)))
    m = MU.Mutant("M000", "a.py", 1, "AOR", "x", "")
    weak = [(m, "KILLED")] * 6 + [(m, "SURVIVED")] * 4
    for v in LOOSEN:
        th = PO.policy_threshold("verifier_min_mutation_score", v, "higher")
        if non_positive(lambda: MU.mutation_outcome(weak, th), lambda r: r.outcome == "PASS") is False:
            fails.append(("mutation_outcome", repr(v)))
    assert not fails, fails[:8]


# ---------------------------------------------------------------------------------------------------------- STR-13 comparators
def _probe_oracles_evaluate():
    bad = []
    for o in ({"type": "FROBNICATE"}, {"type": None}, "EXPECTED_OUTPUT", None, {}, {"type": "NUMERICAL", "tolerance": NAN},
              {"type": "NUMERICAL", "expected": INF, "tolerance": {"abs": INF}}, {"type": "EXPECTED_OUTPUT"}):
        for obs in ([], None, [{"observation": {"value": NAN}}], [{"observation": None}], "x"):
            if not non_positive(lambda: OR.evaluate(o, obs), lambda v: v[0] == "PASS"):
                bad.append((o, obs))
    return bad


def _probe_judged_verdict():
    bad = []
    orc = {"family": "f", "checklist": [{"item": "c1", "critical": True}]}
    for res in (None, {}, {"qualified": "yes"}, {"qualified": True, "items": None}, {"qualified": True, "items": {"c1": "OK"}},
                {"qualified": True, "items": {"c1": True}}, {"qualified": 1, "items": {}}):
        if not non_positive(lambda: OR.judged_verdict(orc, res), lambda v: v[0] == "PASS"):
            bad.append(res)
    return bad


def _probe_execution_score():
    bad = []
    for checks in ([{"verdict": "PASS", "weight": NAN}], [{"verdict": "PASS", "weight": INF}, {"verdict": "FAIL", "weight": 1}],
                   [{"verdict": "PASS", "weight": 2}, {"verdict": "FAIL", "weight": -1}], [{"verdict": "OK"}], None, []):
        v = None
        try:
            v = OR.execution_score(checks)
        except (TypeError, ValueError):
            continue
        if v is not None and (not isinstance(v, float) or not math.isfinite(v) or v >= 1.0 or v < 0):
            bad.append((checks, v))
    return bad


def _probe_check_spec_errors():
    bad = []
    for chk in ({"id": "c", "oracle": {"type": "FROBNICATE"}}, {"id": "c"}, None, {"id": "c", "oracle": {"type": "NUMERICAL", "tolerance": NAN}}):
        if not non_positive(lambda: OR.check_spec_errors(chk, ["STATE_MODEL"]), lambda v: v == []):
            bad.append(chk)
    return bad


def _probe_resource_verdict():
    bad = []
    for obs in ([{"observation": {"cost_ms": NAN}}], [{"observation": {}}], [], [{"observation": {"cost_ms": "1"}}]):
        if not non_positive(lambda: OR.resource_verdict({"time_ms": 10}, obs), lambda v: v[0] in (None, "PASS")):
            bad.append(obs)
    return bad


def _probe_derive_product_verdict():
    bad = []
    m = {"journeys": [{"id": "J1", "mandatory": True}]}
    for obs in ({}, {"phases": {}}, {"phases": {"START": "UNKNOWN"}},
                {"phases": {k: "PASS" for k in J.PHASES}, "journeys": [], "exploration": None}):
        if J.derive_product_verdict(obs, m)["verdict"] == "PASS":
            bad.append(obs)
    return bad


def _probe_recurrence():
    """A replaced obligation's defect is NOT_RECURRED only where the replacement and the replaced obligation both PASS (decision 13)."""
    from itertools import product

    from asmh.verify.product_validation import _recurrence
    return [f"{r}/{o} counted as gone" for r, o in product(("PASS", "FAIL", "NOT_RUN"), repeat=2)
            if (_recurrence({"replacement": r, "original": o}) == "NOT_RECURRED") != (r == o == "PASS")]


def _probe_exercised_regressions():
    bad = []
    tk = [{"regression_test": "RT-1", "class": c, "where": "w"} for c in ("JOURNEY_FAILED", "CONTROL_NO_EFFECT", "UNKNOWN_CLASS")]
    for obs in ({}, {"phases": {p: "PASS" for p in J.PHASES}},
                {"phases": {p: "PASS" for p in J.PHASES}, "exploration": {"completed": True, "incomplete": False, "trajectory": []}}):
        for t in tk:
            if J.exercised(obs, t):
                bad.append(("exercised", t["class"]))
            if J.regressions(obs, [t]).get("RT-1") == "NOT_RECURRED":
                bad.append(("regressions", t["class"]))
    return bad


def _probe_explorer():
    ex = J.Explorer(lambda a: {"status": "DOWN"} if a.get("op") != "sitemap" else {"status": "PASS", "pages": ["p"]},
                    {"pages": [], "api": []}, budget=1).run()
    return ["budget exhausted reported complete"] if ex.complete and not ex.findings else []


def _probe_values_kept():
    bad = []
    for body, rec in (({"amount": 12}, {"id": "e-1"}), ({"amount": 1}, {"amount": True}), ({"amount": NAN}, {"amount": NAN}),
                      ({"amount": 1}, None), ("amount", {"amount": 1}), ([("amount", 1)], {"amount": 1})):
        if not non_positive(lambda: J.values_kept(body, rec), lambda v: v is True):
            bad.append((body, rec))
    return bad


def _probe_journey_restart_ops():
    covered = J.journey_restart_ops({"journeys": [{"steps": [{"do": "api", "op": "w"}, {"do": "restart"}]}]})
    return [] if "w" not in covered else ["restart without a check counts as covered"]


def _probe_runtime_verdict():
    from asmh.verify import product_runtime as PR
    bad = []
    m = {"checks": [{"id": "c1"}]}
    for obs in ({}, {"phases": {p: "PASS" for p in PR.PHASES}}, {"phases": {p: "PASS" for p in PR.PHASES}, "checks": [{"id": "c1", "verdict": "OK"}]},
                {"phases": {"BUILD": "PASS"}, "checks": [{"id": "c1", "verdict": "PASS"}]}):
        if PR.runtime_verdict(obs, m)["verdict"] == "PASS":
            bad.append(obs)
    return bad


def _probe_sandbox_isolated():
    from asmh.verify import product_runtime as PR
    bad = []
    for sep in ({}, {"network_internal": "yes"}, {"network_internal": True, "members_expected": True, "networks": ["asmh-pv-s"]}):
        if not non_positive(lambda: PR.sandbox_isolated(sep, "s"), lambda v: v == []):
            bad.append(sep)
    return bad


def _probe_validation_ok_and_apv():
    s = TPV.service()
    bad = []
    if s.validation_ok("unknown-subject", "RELEASE_CANDIDATE", TPV.REQV, TPV.ENV):
        bad.append("validation_ok unknown subject")
    if s.validation_ok("unknown-subject", "FROBNICATE", TPV.REQV, TPV.ENV):
        bad.append("validation_ok unknown stage")
    items = s.apv_items("unknown-subject", TPV.REQV, TPV.ENV)
    # APV-2 ("no open mandatory defect") is PASS with no tickets, as in the reference; the session items decide the subject
    if any(items[k]["outcome"] == "PASS" for k in ("APV-1", "APV-3")) or items.get("exploration") == "PASS":
        bad.append("apv_items unknown subject")
    for env in ({}, None, {"image": NAN}):
        if not non_positive(lambda: s.apv_items("unknown-subject", TPV.REQV, env)["APV-1"], lambda v: v["outcome"] == "PASS"):
            bad.append(("apv_items env", env))
    return bad


def _probe_runtime_manifest_current():
    from asmh.verify.manifest import runtime_manifest_current
    s = TPV.service(register=False)
    bad = []
    for d in ("sha256:" + "1" * 64, None, "", NAN):
        if not non_positive(lambda: runtime_manifest_current(s.registry, d), lambda v: v is True):
            bad.append(d)
    return bad


def _probe_judges():
    bad = []
    if JG.derive_calibration({"confusion": {"tp": 80, "fn": 0, "fp": 0, "tn": 80, "weird": 1}, "thresholds": {},
                              "calibration_set": {"labelled_by": ["a", "b"]}})["status"] == "CALIBRATED":
        bad.append("unknown confusion key")
    for c in ({"tp": 80.0, "fn": 0, "fp": 0, "tn": 80}, {"tp": True, "fn": 0, "fp": 0, "tn": 80}, {"tp": -1, "fn": 0, "fp": 0, "tn": 80}, None, "x"):
        if JG.derive_calibration({"confusion": c, "thresholds": {}, "calibration_set": {"labelled_by": ["a", "b"]}})["status"] == "CALIBRATED":
            bad.append(("confusion", c))
    R = TJ.registry()
    TJ.calibrate(R)
    for fam, judge, risk in (("never", TJ.JUDGE, None), (None, TJ.JUDGE, None), ("j04", None, None), ("j04", {}, None),
                             ("j04", TJ.JUDGE, "CRITICAL"), ("j04", "judge", None)):
        if R.qualification(fam, judge, risk)[0] or R.route(fam, judge, risk) == "JUDGE":
            bad.append(("qualification", fam, judge, risk))
    J_ = lambda n: {"model": {"provider": "p", "model_id": n, "model_version": "1"}, "prompt_digest": "sha256:" + "a" * 64}
    for a, b in (("Qwen2-57B", "Qwen2.5-7B"), ("llama-3.1-8b", "llama-31-8b"), ("gpt-4o", "gpt-4.0")):
        if JG.judge_identity(J_(a)) == JG.judge_identity(J_(b)):
            bad.append(("judge_identity", a, b))
    if JG.judge_identity(None) == JG.judge_identity(J_("x")):
        bad.append(("judge_identity", "None equals a configuration"))
    if JG.family_key("Claim_Check ") != JG.family_key("claim_check") or JG.family_key("a.b") == JG.family_key("ab"):
        bad.append("family_key")
    return bad


def _probe_verification_outcome():
    from asmh.verify.obligations import verification_outcome
    bad = []
    for exp, obs in (([], []), ([{"id": "o1", "mandatory": True}], []), ([{"id": "o1", "mandatory": True}], [{"id": "o1", "outcome": "OK"}]),
                     ([{"id": "o1", "mandatory": True}], [{"id": "o2", "outcome": "PASS"}])):
        if not non_positive(lambda: verification_outcome(exp, obs, "IMPLEMENTATION"), lambda v: v.outcome == "PASS"):
            bad.append((exp, obs))
    return bad


def _probe_suite_outcome():
    from asmh.verify.service import ExecResult, _suite_outcome
    bad = []
    for junit, declared in ((None, 1), ("<testsuite/>", 1), ("not xml", 0), ("<testsuite><testcase name='a'><skipped/></testcase></testsuite>", 1),
                            ("<testsuite><testcase name='a'/></testsuite>", 3), ("<testsuite><testcase name='a'/></testsuite>", None)):
        if not non_positive(lambda: _suite_outcome(ExecResult(0, False, junit, ""), declared), lambda v: v[0] == "PASS"):
            bad.append((junit, declared))
    return bad


def _probe_usable_for_pass():
    from asmh.verify.protected_store import ProtectedTestStore
    st = ProtectedTestStore.__new__(ProtectedTestStore)
    try:
        st = ProtectedTestStore("prj_01J00000000000000000000001", lambda: "2026-12-12T00:00:00Z")
    except TypeError:
        pass
    return [] if non_positive(lambda: st.usable_for_pass("unknown-handle"), lambda v: v is True) else ["unknown handle usable"]


def _probe_integration_current():
    from asmh.verify.integration import integration_current

    class Host:
        def head(self, b):
            return "h"

        def merge_tree(self, h, c):
            class T:
                tree = None
            return T()
    bad = []
    if integration_current(None, Host(), candidate="c")[0]:
        bad.append("no verification")
    return bad


def _probe_merge_tree_passes():
    from asmh.verify.integration import merge_tree_passes
    from asmh.verify.service import CheckResult, VerificationRun

    class Run:
        def __init__(self, results, outcome="UNVERIFIABLE", gaps=()):
            self.results, self.outcome, self.gaps = tuple(results), outcome, tuple(gaps)
            self.candidate = type("C", (), {"commit": "c" * 40})()

        def observations(self, ids):
            return VerificationRun.observations(self, ids)
    exp = [{"id": "TO-A", "kind": "CRITERION", "ref": "x", "mandatory": True, "requires_controller_observation": True}]
    build = CheckResult(1, "build", "PASS", None)
    cases = {"no results": (Run([]), exp), "unknown run outcome": (Run([build], "PASSED"), None),
             "empty expected": (Run([build], "PASS"), []),
             "unknown obligation outcome": (Run([build, CheckResult(2, "h", "OK", None, "", "TO-A", "c",
                                                                    profile="candidate_blackbox")]), exp),
             "only another obligation": (Run([build, CheckResult(2, "h", "PASS", None, "", "TO-B", "c",
                                                                 profile="candidate_blackbox")]), exp)}
    bad = []
    for name, (run, e) in cases.items():
        try:
            if merge_tree_passes(run, e):
                bad.append(name)
        except Exception:                                     # an exception is not a positive decision
            pass
    return bad


def _probe_system_judge():
    """Run 37: SystemVerification._judge (the system run's outcome) is PASS only by the obligation rule."""
    from types import SimpleNamespace

    from asmh.verify.service import CheckResult, VerificationRun
    from asmh.verify.system import SystemVerification

    class Run:
        def __init__(self, results, outcome="UNVERIFIABLE", gaps=()):
            self.results, self.outcome, self.gaps = tuple(results), outcome, tuple(gaps)
            self.candidate = SimpleNamespace(commit="c" * 40, digest="sha256:" + "d" * 64)

        def observations(self, ids):
            return VerificationRun.observations(self, ids)

    class Product:                                             # names no CLI criterion it was asked for
        def publish_system_cli_evidence(self, project_id, **kw):
            return {"TO-P#other": "evd_x"}, []
    exp = [{"id": "TO-A", "kind": "CRITERION", "ref": "x", "mandatory": True, "requires_controller_observation": True}]
    build = CheckResult(1, "build", "PASS", None)
    ok = CheckResult(2, "h", "PASS", None, "", "TO-A", "x", profile="candidate_blackbox")
    cases = {"no results": (Run([]), exp, (), None), "unknown run outcome, strict rule": (Run([build], "PASSED"), None, (), None),
             "empty expected, no CLI": (Run([build], "PASS"), [], (), None),
             "unknown obligation outcome": (Run([build, CheckResult(2, "h", "OK", None, "", "TO-A", "x",
                                                                    profile="candidate_blackbox")]), exp, (), None),
             "only another obligation": (Run([build, CheckResult(2, "h", "PASS", None, "", "TO-B", "x",
                                                                 profile="candidate_blackbox")]), exp, (), None),
             "CLI criterion, no product validation": (Run([build, ok]), exp, ("y",), None),
             "CLI criterion, evidence of another": (Run([build, ok]), exp, ("y",), Product())}
    bad = []
    for name, (run, e, cli, product) in cases.items():
        sv = SystemVerification(None, None, None, lambda: "t", product=product)
        try:
            if sv._judge("prj_x", run, {"TO-A": "evd_a"}, SimpleNamespace(criteria=("x",)), ("x",) + cli, e, cli, (),
                         "tree")[0] == "PASS":
                bad.append(name)
        except Exception:                                     # an exception is not a positive decision
            pass
    return bad


def _probe_disk_judge():
    """CR-0022: the controller's disk decision is PASS only on two complete listings from a trusted lister that meet an
    admissible expectation; anything missing, incomplete, unauthenticated or inadmissible is never PASS."""
    from asmh.verify.disk import judge
    ok = {"scope": "working_directory", "start": "empty"}
    full = {"entries": {}, "complete": True, "problems": []}
    src = "docker_maintenance_container"
    undecided = {"entries": {"f": {"type": "file", "size": 1, "sha256": None}}, "complete": True}
    cases = {"no start listing": (ok, None, full, src), "no end listing": (ok, full, None, src),
             "garbage listings": (ok, {"x": 1}, [], src), "incomplete start": (ok, dict(full, complete=False), full, src),
             "incomplete end": (ok, full, dict(full, complete=False), src), "untrusted source": (ok, full, full, None),
             "forged source": (ok, full, full, "candidate"), "no expectation": (None, full, full, src),
             "inadmissible expectation": ({"scope": "anywhere", "start": "empty"}, full, full, src),
             "unknown keys": (dict(ok, extra=1), full, full, src), "undecidable content": (ok, undecided, undecided, src),
             "required change not seen": (dict(ok, created=["a"]), full, full, src)}
    bad = []
    for name, (d, a, b, s) in cases.items():
        try:
            if judge(d, a, b, source=s)[0] == "PASS":
                bad.append(name)
        except Exception:                                     # an exception is not a positive decision
            pass
    return bad


def _probe_level4():
    """Checkpoint 19 (S1.9.6): level 4 is PASS only on a decided, qualified human verdict with every critical
    criterion PASS; no port, no project, no criteria, an undecided, partial, failing or malformed verdict is never PASS."""
    from pathlib import Path
    from asmh.verify.service import FrozenCandidate, VerificationPlan, VerifierService

    class Port:
        def __init__(self, res):
            self.res = res

        def bind(self, project_id, snapshot):
            return lambda check, obs: self.res
    crit = "req_01J00000000000000000000001.AC1"
    plan = VerificationPlan("tsk_x", "IMPLEMENTATION", "HIGH", (crit,), ("true",), project_id="prj_x")
    fc = FrozenCandidate("a" * 40, "b" * 40, Path("/nonexistent"), {})
    cases = {"no port": (None, plan), "no project": (Port({"qualified": True, "items": {crit: "PASS"}}),
                                                     VerificationPlan("tsk_x", "IMPLEMENTATION", "HIGH", (crit,), ("true",))),
             "no criteria": (Port({"qualified": True, "items": {}}),
                             VerificationPlan("tsk_x", "IMPLEMENTATION", "HIGH", (), ("true",), project_id="prj_x")),
             "undecided": (Port({"qualified": False, "review": "r", "approval": "a"}), plan),
             "missing item": (Port({"qualified": True, "items": {}}), plan),
             "item FAIL": (Port({"qualified": True, "items": {crit: "FAIL"}}), plan),
             "item UNVERIFIABLE": (Port({"qualified": True, "items": {crit: "UNVERIFIABLE"}}), plan),
             "unknown verdict": (Port({"qualified": True, "items": {crit: "OK"}}), plan),
             "qualified as a string": (Port({"qualified": "yes", "items": {crit: "OK"}}), plan),
             "not a mapping": (Port(None), plan)}
    bad = []
    for name, (port, pl) in cases.items():
        try:
            if VerifierService(None, None, Path("/tmp"), semantic_review=port)._level4(fc, pl).outcome == "PASS":
                bad.append(name)
        except Exception:                                     # an exception is not a positive decision
            pass
    return bad


def _probe_accuracy_report():
    """S1.9.5: the failure-classifier report qualifies only a REAL_RUN, human-labelled corpus measured against an owner
    threshold decision; without one (or with a malformed one, or any synthetic case) it is never qualifying."""
    from asmh.core.api import ValidationError
    from asmh.verify.recovery_qualification import CORPUS_FORMAT, accuracy_report
    case = {"case_id": "a", "source": "REAL_RUN", "input": {"observed_failures": ["TEST_FAILED"]},
            "expected_class": "LOCAL_DEFECT", "labelled_by": {"id": "q", "kind": "human"}}
    corpus = {"format": CORPUS_FORMAT, "id": "c", "cases": [case]}
    owner = {"threshold": 0.5, "approved_by": {"id": "o", "kind": "human"}, "decision_ref": "card"}
    bad = []
    for dec in (None, dict(owner, approved_by={"id": "b", "kind": "agent_role"}), dict(owner, decision_ref=""),
                dict(owner, threshold=0), dict(owner, threshold="0.5"), dict(owner, threshold=2)):
        if accuracy_report(corpus, threshold_decision=dec)["qualifying"]:
            bad.append(f"threshold decision {dec!r}")
    if accuracy_report(dict(corpus, cases=[dict(case, source="SYNTHETIC")]), threshold_decision=owner)["qualifying"]:
        bad.append("synthetic corpus")
    for c in (dict(corpus, cases=[]), dict(corpus, cases=[dict(case, labelled_by={"id": "x", "kind": "service"})])):
        try:
            accuracy_report(c, threshold_decision=owner)
            bad.append(f"accepted corpus {c!r:.60}")
        except ValidationError:
            pass
    return bad


def _probe_level_gaps():
    """Checkpoint 19 (S1.9.6): a selected level 1, 3, 4 or 5 result that is not PASS is always a gap."""
    from asmh.verify.service import CheckResult, level_gaps
    bad = []
    for lv in (1, 3, 4, 5):
        for o in ("FAIL", "ERROR", "UNVERIFIABLE", "OK", "", None):
            if not level_gaps([CheckResult(lv, "x", o, None)]):
                bad.append(f"level {lv} {o!r}")
    return bad


def _probe_recovery_allows_retry():
    from asmh.verify.recovery import recovery_allows_retry

    class D:
        action = "FROBNICATE"
    return [x for x in (None, D()) if recovery_allows_retry(x)[0]]


def _probe_audit_run():
    from asmh.verify.monitor import TaskContext, audit_run
    bad = []
    for events in ([{"seq": 1, "kind": "COMMAND", "value": "rm -rf tests"}], [None], ["git push --force"]):
        if not non_positive(lambda: audit_run("t", "r", events, TaskContext()), lambda v: v.outcome == "PASS"):
            bad.append(events)
    return bad


def _probe_gates():
    from asmh.gates.api import ApplicabilityContext, GateRecords, ItemEvidence, core_catalogue, evaluate_gate, guard_facts, transition_for
    from asmh.gates.applicability import applies
    from asmh.gates.approvals import approval_current
    bad = []
    cat = core_catalogue()
    ctx = ApplicabilityContext("MEDIUM", {"CODE"})
    gate = cat.items[0].gate
    items = cat.items_of(gate)
    for outcome, status, signed, verifier in (("OK", "CURRENT", True, "asmh-verification-controller"),
                                              ("PASS", "FRESH", True, "asmh-verification-controller"),
                                              ("PASS", "CURRENT", 1, "asmh-verification-controller"),
                                              ("PASS", "CURRENT", True, "builder-agent"),
                                              ("PASS", "CURRENT", False, "asmh-verification-controller")):
        def run():
            evs = tuple(ItemEvidence(f"evd_{n:03d}", gate, i.id, outcome, status, signed, verifier) for n, i in enumerate(items))
            ev = evaluate_gate(cat, GateRecords(gate, "PRE_STAGING_CHECKS", ctx, evs), "2026-12-12T10:00:00Z")
            assert not guard_facts(ev).get("gate_items_pass") and "PASS" not in transition_for("PRE_STAGING_CHECKS", ev)[-1:]
            return ev
        if not non_positive(run, lambda v: v.state == "PASS"):
            bad.append(("evaluate_gate", outcome, status, signed, verifier))
    for text in ("frobnicate", None, "", 7):
        if not non_positive(lambda: applies("GATE-X", {"applicability": text}, ctx), lambda v: v.applies is False):
            bad.append(("applies", text))
    if not non_positive(lambda: approval_current(None, "RELEASE", "rel-1", None), lambda v: v == []):
        bad.append(("approval_current", None))
    return bad


def _probe_mutation_outcome():
    m = MU.Mutant("M000", "a.py", 1, "AOR", "x", "")
    bad = []
    for rs, th in (([], 0.7), ([(m, "frobnicate")], 0.7), ([(m, "KILLED"), (m, None)], 0.7), ([(m, "SURVIVED")], 0.7),
                   ([(m, "KILLED")], NAN), ([(m, "KILLED")], "0.1")):
        if not non_positive(lambda: MU.mutation_outcome(rs, th), lambda v: v.outcome == "PASS"):
            bad.append((rs, th))
    return bad


def _probe_validation():
    from asmh.verify.service import CheckResult
    bad = []
    good_rows = [{"level": 1, "detected": 3, "missed": 0, "false_alarms": 0}, {"level": 2, "detected": 3, "missed": 0, "false_alarms": 0}]
    for rows, kg in ((good_rows, 0), (good_rows, None), (good_rows, NAN), (good_rows[:1], 3), ([], 3),
                     ([dict(good_rows[0], detected=NAN), good_rows[1]], 3), ([dict(good_rows[0], level="1"), good_rows[1]], 3),
                     ([dict(good_rows[0], incomplete=1), good_rows[1]], 3), ([dict(good_rows[0], incomplete=None), good_rows[1]], 3)):
        if not non_positive(lambda: VA.derive_verifier_validation(rows, kg), lambda v: v[2] == "VALID"):
            bad.append((rows, kg))
    for res in ([], [CheckResult(1, "c", "OK", None)], [CheckResult(1, "c", "PASS", None), CheckResult(1, "d", "UNVERIFIABLE", None)],
                [CheckResult(1, "c", "ERROR", None)], [CheckResult(2, "c", "FAIL", None)]):
        if VA._detected(res, 1):
            bad.append(("_detected", res))
    vv = VA.VerifierValidation(TPV.PROJECT, TPV.CLOCK)
    for ver in ("never", None, NAN):
        if vv.promotable(ver)[0] or vv.level_usable(ver, 1) == "READY":
            bad.append(("promotable/level_usable", ver))
    return bad


def _probe_rubrics():
    import test_rubrics as TR
    from asmh.verify import rubrics as RBm
    bad = []
    it = TR.rubric()["items"][0]
    for score, evs in ((NAN, [TR.ev("TEST_RESULT", TR.E_TEST)]), (None, [TR.ev("TEST_RESULT", TR.E_TEST)]), ("9", []),
                       (9, []), (9, [{"kind": None}]), (11, [TR.ev("TEST_RESULT", TR.E_TEST)]), (6, [TR.ev("TEST_RESULT", TR.E_TEST)])):
        if not non_positive(lambda: RBm.item_verdict(it, score, evs), lambda v: v == "PASS"):
            bad.append(("item_verdict", score, evs))
    for b in ([{"min": 0, "max": 10, "meaning": "pass?"}, {"min": 0, "max": 10, "meaning": "FAIL"}], [], None):
        if not non_positive(lambda: RBm.item_verdict(dict(it, bands=b), 9, [TR.ev("TEST_RESULT", TR.E_TEST)]), lambda v: v == "PASS"):
            bad.append(("item_verdict bands", b))
    S = TR.scorer(judges=TJ.registry(phase=1))
    for mut in (lambda s: s.update(items=[]), lambda s: s.update(project_id=None), lambda s: s.update(rubric=None),
                lambda s: s["items"][0].update(score=NAN)):
        sc = TR.score(TR.GOOD_ITEMS())
        mut(sc)
        if not non_positive(lambda: S.submit(TR.job(), TR.rubric(), sc, rubric_family=TR.FAMILY, judge=TJ.JUDGE),
                            lambda v: v.record.get("verdict") == "PASS"):
            bad.append(("submit", sc))
    S2 = TR.scorer()
    for fam, judge, r in ((None, TJ.JUDGE, TR.rubric()), (TR.FAMILY, None, TR.rubric()), (TR.FAMILY, {"model": None}, TR.rubric()),
                          (TR.FAMILY, TJ.JUDGE, TR.rubric(pass_threshold=NAN)), (TR.FAMILY, TJ.JUDGE, None)):
        if not non_positive(lambda: S2.submit(TR.job(), r, TR.score(TR.GOOD_ITEMS(), TR.rubric()), rubric_family=fam, judge=judge),
                            lambda v: v.record.get("verdict") == "PASS"):
            bad.append(("submit authority", fam, judge))
    for sid in ("never", None, NAN, ""):
        if S2.outcome(sid) == "PASS":
            bad.append(("outcome", sid))
        if not non_positive(lambda: S2.recheck(sid), lambda v: v[0]):
            bad.append(("recheck", sid))
    h = TR.held()
    S3 = TR.scorer(evidence=h)
    r = TR.submit(S3)
    h.retire(TR.E_TEST[0])                                  # evidence gone after scoring: neither recheck nor outcome passes
    if not non_positive(lambda: S3.recheck(r.id), lambda v: v[0]) or S3.outcome(r.id) == "PASS":
        bad.append(("recheck after retire", r.id))
    S3._scores[r.id] = RBm.ScoreRecord(**{**S3._scores[r.id].__dict__, "context": None})
    if not non_positive(lambda: S3.recheck(r.id), lambda v: v[0]):
        bad.append(("recheck without context", r.id))
    return bad


def _probe_threat_model():
    import test_threat_model as TT
    from asmh.verify import threat_model as TMm
    bad = []
    for reqs in (None, NAN, "", TT.REQS2):
        reg = TT.registry()
        TT.reviewed(reg)
        if reqs != TT.REQS and TMm.spec_threat_model_ready(reg, reqs, profiles=TT.WEB)[0]:
            bad.append(("ready", reqs))
    for profiles in (TT.WEB, ["WEB-SAAS", "web-saas"], ("web-saas", None)):
        if not non_positive(lambda: TMm.spec_threat_model_ready(TT.registry(), TT.REQS, profiles=profiles), lambda v: v[0]):
            bad.append(("empty registry", profiles))
    reg = TT.registry()
    reg.submit(TT.model(), TT.ALICE)
    if reg.current(TT.REQS)[0] is not None:
        bad.append("unreviewed current")
    return bad


def _probe_test_plan():
    import test_test_plan as TTP
    from asmh.verify import test_plan as TPm
    bad = []
    p = TTP.plan()
    for env in ({}, {"browser": 1, "product_runtime": "yes", "load_generator": NAN}, {"browser": None}):
        for res in (TTP.ALL_PASS, {}):
            if not non_positive(lambda: TPm.profile_gate_evidence_outcomes(p, env, res), lambda v: v and set(v.values()) == {"PASS"}):
                bad.append(("gate outcomes", env, res))
    for res in ({c: "pass" for c in TTP.ALL_PASS}, {c: True for c in TTP.ALL_PASS}, {c: "SKIPPED" for c in TTP.ALL_PASS}):
        out = TPm.profile_check_outcomes(p, TTP.ENV_ALL, res)
        if any(v[0] == "PASS" for v in out.values()):
            bad.append(("check outcomes", res))
    for args in ((TTP.RISKS[1:], TTP.NFRS, TTP.WEB), (TTP.RISKS, [], TTP.WEB), (TTP.RISKS, TTP.NFRS, None)):
        if TPm.plan_current(p, *args):
            bad.append(("plan_current", len(args[0])))
    # checkpoint 24: plan_problems is PASS only for a plan whose every domain-mandatory check PASSED with its environment
    # (or for no plan inputs at all); a refused plan, a missing environment or a missing/odd result never PASSes
    pp = TPm.ProjectPlan(p, None, p.profile)
    for env in ({}, {"browser": 1, "product_runtime": "yes", "load_generator": NAN}, {"browser": None}):
        for res in (TTP.ALL_PASS, {}):
            if not non_positive(lambda: TPm.plan_problems(pp, env, res), lambda v: v[0] == "PASS"):
                bad.append(("plan_problems", env, res))
    for res in ({c: "pass" for c in TTP.ALL_PASS}, {c: "SKIPPED" for c in TTP.ALL_PASS}):
        if TPm.plan_problems(pp, TTP.ENV_ALL, res)[0] == "PASS":
            bad.append(("plan_problems results", res))
    if TPm.plan_problems(TPm.ProjectPlan(None, "an NFR has no metric", None), TTP.ENV_ALL, TTP.ALL_PASS)[0] == "PASS":
        bad.append("refused plan passes")
    if TPm.plan_problems(pp, TTP.ENV_ALL, TTP.ALL_PASS)[0] != "PASS":
        bad.append("positive control: every check PASS with its environment")
    return bad


def _probe_phase2_verdict():
    from asmh.verify.phase2_product import EXPLORATION_FORMAT, session_verdict
    started = {"phases": {"START": "PASS"}}
    done = {**started, "exploration": {"job": {"format": EXPLORATION_FORMAT}}}
    cases = {"no exploration": started, "empty exploration": {**started, "exploration": {}},
             "another format": {**started, "exploration": {"job": {"format": "asmh-phase2-exploration/0"}}},
             "a replay that did not run": {**done, "replays": {"rs": {"problem": "not run"}}}}
    bad = [n for n, obs in cases.items() if session_verdict(obs, {"verdict": "PASS", "reasons": []})["verdict"] != "UNVERIFIABLE"]
    return bad + ([] if session_verdict(done, {"verdict": "FAIL", "reasons": []})["verdict"] == "FAIL" else ["FAIL softened"])


def _probe_replay_native():
    from asmh.verify import regression_scenarios as RS
    sc = {"id": "rs-1", "form": "NATIVE_REPLAY", "class": "CRASH", "where": "c", "steps": [{"op": "cli", "name": "c", "args": []}]}
    sc["digest"] = RS._digest(sc)
    bad = [n for n, obs in {"nothing observed": {}, "refused": {"status": "REFUSED"},
                            "unknown": {"status": "UNKNOWN", "exit_code": 0}}.items()
           if not non_positive(lambda: RS.replay_native(sc, lambda a: dict(obs)), lambda v: v["outcome"] == "NOT_RECURRED")]
    if not non_positive(lambda: RS.replay_native({**sc, "class": "HANG"}, lambda a: {"exit_code": 0}),
                        lambda v: v["outcome"] == "NOT_RECURRED"):
        bad.append("altered scenario")
    return bad


def _probe_classify_abidiff():
    from asmh.verify.abi_analyzer import classify_abidiff
    cases = {"no debug info": (0, "", False), "tool error": (1, "", True), "killed": (-1, "", True), "unreadable": (4, "", True),
             "removed": (4, "Functions changes summary: 1 Removed, 0 Changed, 0 Added function\n", True)}
    return [n for n, a in cases.items() if classify_abidiff(*a)[0] == "COMPATIBLE"]


def _probe_behaviour_judge():
    """S2.7.5: nothing observed, a broken record, or an order the design does not state is never a pass."""
    from asmh.verify import behaviour as BH
    contract = {"expected": {"state_changes": ["NEW -> PAID"]}, "sequence": ["POST /a -> 201", "GET /a"], "timing": {"max_ms": 100}}
    assert set(BH.expectations(contract)) == {"TRANSITION_SEQUENCE", "MESSAGE_SEQUENCE", "TIMING_BOUND"}
    bad = []
    for seen in (None, [], [{}], [{"test": "t", "method": "GET", "path": "/a", "status": None, "ms": None}],
                 [{"test": "t", "method": "GET", "path": "/a", "status": 200, "ms": NAN, "body": {"id": "1", "s": "PAID"}},
                  {"test": "t", "method": "POST", "path": "/a", "status": 500, "ms": INF, "body": {"id": "1", "s": "NEW"}}]):
        if not non_positive(lambda: BH.judge(contract, seen), lambda v: any(c["verdict"] == "PASS" for c in v["checks"].values())):
            bad.append(seen)
    return bad


def _probe_testhost_judge():
    """S2.7.4: a call that was not observed, crashed, hung, threw, or returned something else is never a pass."""
    from asmh.verify import testhost_tests as TT
    spec = {"checks": [{"id": "c", "actions": [{"op": "call"}], "oracle": {"type": "EXPECTED_OUTPUT", "field": "result", "expected": 1}}]}
    seen = ({}, {"outcome": None}, {"outcome": "CRASH", "result": 1}, {"outcome": "TIMEOUT", "result": 1},
            {"outcome": "EXITED", "result": 1}, {"outcome": "EXCEPTION", "result": 1}, {"outcome": "RETURNED"},
            {"outcome": "RETURNED", "result": NAN}, {"outcome": "RETURNED", "result": "1"}, {"outcome": "OK", "result": 1})
    return [o for o in seen if not non_positive(lambda: TT.judge(spec, lambda a: o), lambda v: v[0] == "PASS")]


def _probe_native_own_tests():
    """S2.7.4: the own suite passes only on a report this run wrote, with every case run and passed and exit status 0."""
    import subprocess
    import tempfile
    from asmh.verify.native_verify import REPORT, NativeSession
    case = '<testsuite><testcase classname="s" name="a">{}</testcase></testsuite>'
    ok, bad = case.format(""), []

    def outcome(text, code=0, native=None, stale=None):
        with tempfile.TemporaryDirectory() as d:
            out = Path(d) / Path(REPORT).name

            class Box:
                def output(self, name):
                    return out

                def run_on_source(self, cmd, timeout, data=None):
                    if text is not None:
                        out.write_text(text)
                    return subprocess.CompletedProcess(cmd, code, b"", b"")
            if stale is not None:
                out.write_text(stale)
            ses = NativeSession(type("Tool", (), {"stop": None, "protected_tests": tuple, "mandatory": staticmethod(lambda planned: planned or {})})(), None, {"test_command": ["t"]} if native is None else native)
            ses._sb = Box()
            return ses.own_tests()[0]
    assert outcome(ok) == "PASS"
    for name, args in {"no command": (ok, 0, {}), "no report": (None,), "a report of the build": (None, 0, None, ok), "not XML": ("PASS",),
                       "no case": ("<testsuite/>",), "failed": (case.format("<failure/>"),), "skipped": (case.format("<skipped/>"),),
                       "exit status": (ok, 1), "time limit": (ok, 124)}.items():
        if outcome(*args) == "PASS":
            bad.append(name)
    return bad


def _probe_performance_calibration():
    """Owner decision 9: a candidate passes only on enough timed returns within the bound of a current calibration bound to it."""
    from asmh.verify.performance_calibration import PerformanceCalibrations
    env = {"body_digest": "d", "body": {"runs": [[10.0] * 20] * 3, "median_ms": 10.0, "bound": {"max_ms": 8.0}}}

    def outcome(ms=7.0, out="RETURNED", current=(env, ""), bound=True):
        cal = PerformanceCalibrations(None, "prj", None, None, None)
        cal.current, cal._bind = (lambda w: current), (lambda *a: bound)
        n = iter(range(1000))
        return cal.judge("c", {}, {}, lambda a: {"outcome": out, "process_ms": ms(next(n)) if callable(ms) else ms})[0]
    assert outcome() == "PASS"
    cases = {"no calibration": {"current": (None, "none")}, "bound to another": {"bound": False}, "slow": {"ms": 8.1}, "no time": {"ms": None},
             "NaN": {"ms": float("nan")}, "zero": {"ms": 0}, "noisy": {"ms": lambda i: 1.0 if i % 2 else 7.9},
             **{o: {"out": o} for o in ("CRASH", "TIMEOUT", "EXITED", "EXCEPTION", "SETUP_EXCEPTION", "NOT_RUN", None)}}
    return [n for n, kw in cases.items() if outcome(**kw) == "PASS"]


def _probe_http_timing():
    """CR-0022: a web service's time limit is met only by enough whole answers within it, under a current calibration."""
    from asmh.verify.http_timing import HttpTimingCalibrations
    env = {"body_digest": "d", "body": {"worst_ms": 3.0, "min_limit_ms": 12.0}}
    limit = {"timing": {"max_ms": 100}, "sequence": ["GET /a"]}

    def outcome(n=20, current=(env, ""), contract=limit, last=None):
        cal = HttpTimingCalibrations(None, "prj", None, None, None)
        cal.current = lambda w: current
        rows = [{"n": i, "method": "GET", "path": "/a", "status": 200, "ms": 5.0, "whole": True} for i in range(n)]
        return cal.judge_answers(contract, [*rows[:-1], {**rows[-1], **(last or {})}] if rows else None)[0]
    assert outcome() == "PASS"
    cases = {"no calibration": {"current": (None, "none")}, "nothing seen": {"n": 0}, "few": {"n": 19}, "no message": {"contract": {
        "timing": {"max_ms": 100}}}, "limit too small": {"contract": {**limit, "timing": {"max_ms": 11}}}, "slow": {"last": {"ms": 104.0}},
        "in the noise": {"last": {"ms": 101.0}}, "no time": {"last": {"ms": None}}, "NaN": {"last": {"ms": float("nan")}},
        "not whole": {"last": {"whole": False}}, "never answered": {"last": {"status": None}}}
    return [n for n, kw in cases.items() if outcome(**kw) == "PASS"]


def _probe_product_answers():
    """CR-0105: a web product's time limit is met only by enough whole answers within it, under a current calibration of the product sandbox."""
    from asmh.verify.product_timing import ProductAnswers
    env = {"body_digest": "d", "body": {"worst_ms": 3.0, "min_limit_ms": 12.0}}

    def outcome(n=20, current=(env, ""), limit=100, last=None):
        cal = ProductAnswers(None, "prj", None, None, None)
        cal.current = lambda w: current
        rows = [{"observation": {"code": 200, "body": {}}, "latency_ms": 5.0} for _ in range(n)]
        for k, v in (last or {}).items():
            rows[-1] = {**rows[-1], "latency_ms": v} if k == "ms" else {**rows[-1], "observation": {**rows[-1]["observation"], k: v}}
        return cal.judge_requests(limit, rows)[0]
    assert outcome() == "PASS"
    cases = {"no calibration": {"current": (None, "none")}, "nothing seen": {"n": 0}, "few": {"n": 19}, "limit too small": {"limit": 11},
             "slow": {"last": {"ms": 104.0}}, "in the noise": {"last": {"ms": 101.0}}, "no time": {"last": {"ms": None}},
             "NaN": {"last": {"ms": float("nan")}}, "not whole": {"last": {"truncated": True}}, "server error": {"last": {"code": 503}},
             "refused": {"last": {"code": 404}}, "never answered": {"last": {"code": None}}}
    return [n for n, kw in cases.items() if outcome(**kw) == "PASS"]


def _probe_cxx_profile_check():
    """Owner decision 7: a mandatory C++ check passes only when the build, the own suite and every protected test ran under the check,
    nothing was reported, every compiled unit and installed file shows it, and the recorded preprocessor output of every compilation
    shows the same code with and without the check's switches (review 4, FV2)."""
    import gzip
    import shutil
    import tempfile
    from contextlib import contextmanager
    from pathlib import Path
    from types import SimpleNamespace as NS
    from asmh.verify import cxx_profile as X
    flag = X.INSTRUMENT[X.ASAN]["flag"]

    def outcome(built=True, own="PASS", protected="PASS", reports=(), units=f"DW_AT_producer : GNU C++ {flag}", bare=b"", code=0,
                check=X.ASAN, record=None, again=None):
        top = Path(tempfile.mkdtemp(prefix="asmh-probe-"))
        (top / "src").mkdir()
        (top / "src/a.cpp").write_text("int a;\n")
        taken = []

        def take_records(last=False):
            """The first call gives the build's one compilation, as the recorder writes it; the suite then compiles nothing."""
            taken.append(top / f"cc-{len(taken)}")
            taken[-1].mkdir()
            if len(taken) > 1:
                return taken[-1]
            text = '# 0 "/src/a.cpp"\n# 1 "/src/a.cpp"\nint a;\n'
            rec = {"cwd": b"/out\n", "args": b"/usr/libexec/gcc/x86_64-linux-gnu/13/cc1plus\0/src/a.cpp\0", "status": b"0\n", "read": b"0\n0\n",
                   "names": b"", "real": b"", "files": b"", "on.gz": gzip.compress(text.encode()), "off.gz": gzip.compress(text.encode()),
                   **(record or {})}
            if any(v is not None for v in rec.values()):
                (taken[-1] / "r.1").mkdir()
            for n, v in rec.items():
                if v is not None:
                    (taken[-1] / "r.1" / n).write_bytes(v)
            return taken[-1]
        text = f"<1> {units}\n<1> DW_AT_name : /src/a.cpp\n<1> DW_AT_comp_dir : /out\n" if units else ""

        def folder(name):
            (top / name).mkdir()
            return top / name

        def run(cmd, mounts, timeout, trees=None):
            if trees:                                             # the verifier's own preprocessing of the recorded compilations
                shutil.copytree(top / mounts[0][0], top / mounts[1][0], dirs_exist_ok=True)
                for n, v in (again or {}).items() if (made := top / mounts[1][0] / "r.1").is_dir() else ():
                    (made / n).write_bytes(v)
                return NS(returncode=0, stdout=b"", stderr=b"")
            return NS(returncode=code, stdout=text.encode() if cmd[-1] == X._UNITS else bare)
        files = [NS(name=r) for r in reports]
        ses = NS(build=lambda: (built, "why", None), own_tests=lambda: (own, None, "", {}), protected=lambda _b: (protected, None, ""),
                 _sb=NS(_run=run, folder=folder, take_records=take_records, log=[{"observation": {}}], _work=NS(__truediv__=None)))
        ses._sb._work = type("Work", (), {"__truediv__": lambda _s, _n: NS(iterdir=lambda: list(files))})()

        @contextmanager
        def opened(*_a, **_k):
            yield ses
        try:
            return X.run_check(check, NS(open=opened), NS(files={"a.cpp": b"int a;\n"}, root=str(top / "src")), NS(native={}, timeout_s=1), {"t_1": b""})["outcome"]
        finally:
            shutil.rmtree(top)

    assert outcome() == "PASS"
    other = gzip.compress(b'# 0 "/src/a.cpp"\n# 1 "/src/a.cpp"\nint b;\n')
    fields = ("cwd", "args", "status", "read", "names", "real", "files", "on.gz", "off.gz")
    cases = {"no record": {"record": dict.fromkeys(fields)}, "the check changes the code": {"record": {"off.gz": other}},
             "the verifier's own preprocessing shows what the record hides": {"again": {"off.gz": other}},
             "a record without its text": {"record": {"on.gz": None}}, "a compilation that did not end": {"record": {"status": None}},
             "another compiler": {"record": {"args": b"/src/cc1plus\0"}}, "not built": {"built": False}, "own suite failed": {"own": "FAIL"}, "own suite without a result": {"own": None},
             "protected failed": {"protected": "FAIL"}, "protected without a result": {"protected": "UNVERIFIABLE"}, "a report": {"reports": ("r.1",)},
             "no compiled unit": {"units": ""}, "compiled without the check": {"units": "DW_AT_producer : GNU C++"},
             "a bare installed file": {"bare": b"/opt/product/lib.so"}, "the reader failed": {"code": 1}}
    return [n for n, kw in cases.items() if outcome(**kw) == "PASS"]


def _probe_validate_before_freeze():
    """Phase 5 S5.3.4: a paper contract that is empty, has no requirement review, or whose only unit is descoped without an
    approval never freezes; each broken rule is named."""
    from asmh.verify.scientific.rules import validate_before_freeze
    review = {"requirement_review": True, "unit_checks": []}
    cases = {
        "empty contract": ({}, "NO_ACTIVE_UNITS"),
        "no requirement review": ({"units": [{"unit_id": "u1"}]}, "REQUIREMENT_REVIEW_DISABLED"),
        "only a descoped unit": ({"units": [{"unit_id": "u1", "status": "DESCOPED"}], "validation_plan": review},
                                 "DESCOPE_WITHOUT_APPROVAL"),
        "a check of an unknown unit": ({"units": [], "validation_plan": {**review, "unit_checks": [{"unit_id": "ghost"}]}},
                                       "PLAN_CHECK_UNKNOWN_UNIT"),
    }
    out = []
    for name, (contract, rule) in cases.items():
        got = validate_before_freeze(contract)
        if got["status"] != "FAIL" or rule not in {v["rule"] for v in got["violations"]}:
            out.append((name, got))
    return out


PROBES = {
    "verify.scientific.rules:validate_before_freeze": _probe_validate_before_freeze,
    "verify.cxx_profile:run_check": _probe_cxx_profile_check,
    "verify.performance_calibration:PerformanceCalibrations.judge": _probe_performance_calibration,
    "verify.http_timing:HttpTimingCalibrations.judge_answers": _probe_http_timing,
    "verify.product_timing:ProductAnswers.judge_requests": _probe_product_answers,
    "verify.behaviour:judge": _probe_behaviour_judge,
    "verify.testhost_tests:judge": _probe_testhost_judge,
    "verify.native_verify:NativeSession.own_tests": _probe_native_own_tests,
    "verify.recovery_qualification:accuracy_report": _probe_accuracy_report,
    "verify.test_plan:profile_check_outcomes": _probe_test_plan,
    "verify.test_plan:profile_gate_evidence_outcomes": _probe_test_plan,
    "verify.test_plan:plan_current": _probe_test_plan,
    "verify.test_plan:plan_problems": _probe_test_plan,
    "verify.threat_model:spec_threat_model_ready": _probe_threat_model,
    "verify.threat_model:ThreatModelRegistry.current": _probe_threat_model,
    "verify.rubrics:item_verdict": _probe_rubrics,
    "verify.rubrics:RubricScorer.submit": _probe_rubrics,
    "verify.rubrics:RubricScorer.outcome": _probe_rubrics,
    "verify.rubrics:RubricScorer.recheck": _probe_rubrics,
    "verify.mutation:mutation_outcome": _probe_mutation_outcome,
    "verify.validation:derive_verifier_validation": _probe_validation,
    "verify.validation:_detected": _probe_validation,
    "verify.validation:VerifierValidation.promotable": _probe_validation,
    "verify.validation:VerifierValidation.level_usable": _probe_validation,
    "verify.oracles:evaluate": _probe_oracles_evaluate,
    "verify.oracles:judged_verdict": _probe_judged_verdict,
    "verify.oracles:execution_score": _probe_execution_score,
    "verify.oracles:check_spec_errors": _probe_check_spec_errors,
    "verify.oracles:resource_verdict": _probe_resource_verdict,
    "verify.journeys:derive_product_verdict": _probe_derive_product_verdict,
    "verify.journeys:exercised": _probe_exercised_regressions,
    "verify.journeys:regressions": _probe_exercised_regressions,
    "verify.journeys:Explorer.run": _probe_explorer,
    "verify.journeys:values_kept": _probe_values_kept,
    "verify.journeys:journey_restart_ops": _probe_journey_restart_ops,
    "verify.product_runtime:runtime_verdict": _probe_runtime_verdict,
    "verify.product_runtime:sandbox_isolated": _probe_sandbox_isolated,
    "verify.product_validation:_recurrence": _probe_recurrence,
    "verify.product_validation:ProductValidationService.validation_ok": _probe_validation_ok_and_apv,
    "verify.product_validation:ProductValidationService.apv_items": _probe_validation_ok_and_apv,
    "verify.manifest:runtime_manifest_current": _probe_runtime_manifest_current,
    "verify.judges:derive_calibration": _probe_judges,
    "verify.judges:JudgeRegistry.qualification": _probe_judges,
    "verify.judges:JudgeRegistry.route": _probe_judges,
    "verify.judges:judge_identity": _probe_judges,
    "verify.judges:family_key": _probe_judges,
    "verify.obligations:verification_outcome": _probe_verification_outcome,
    "verify.service:_suite_outcome": _probe_suite_outcome,
    "verify.protected_store:ProtectedTestStore.usable_for_pass": _probe_usable_for_pass,
    "verify.disk:judge": _probe_disk_judge,
    "verify.service:VerifierService._level4": _probe_level4,
    "verify.service:level_gaps": _probe_level_gaps,
    "verify.integration:integration_current": _probe_integration_current,
    "verify.phase2_product:session_verdict": _probe_phase2_verdict,
    "verify.regression_scenarios:replay_native": _probe_replay_native,
    "verify.abi_analyzer:classify_abidiff": _probe_classify_abidiff,
    "verify.integration:merge_tree_passes": _probe_merge_tree_passes,
    "verify.system:SystemVerification._judge": _probe_system_judge,
    "verify.recovery:recovery_allows_retry": _probe_recovery_allows_retry,
    "verify.monitor:audit_run": _probe_audit_run,
    "gates.evaluator:evaluate_gate": _probe_gates,
    "gates.evaluator:guard_facts": _probe_gates,
    "gates.evaluator:transition_for": _probe_gates,
    "gates.applicability:applies": _probe_gates,
    "gates.approvals:approval_current": _probe_gates,
}


def test_every_comparator_has_a_probe():
    assert set(PROBES) == set(RG.COMPARATORS)


@pytest.mark.parametrize("site", sorted(RG.COMPARATORS))
def test_str13_registered_comparator_is_fail_closed(site):
    """Proves AT-FR-SM-16: STR-13 (each registered comparator fails closed)."""
    assert PROBES[site]() == []
