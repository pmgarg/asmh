"""S2.7.4 on the running control plane, phase 2: a C++ LIBRARY and a C++ command-line product go through the whole composed loop,
from an accepted request to a verified increment, driven only by the conductor (as
test_integration_flow.test_trial_conductor_runs_the_whole_loop_to_a_verified_increment does for the Python service).

What is real: the control plane, the design compiler's obligations, P07 with the verifier's route register, the protected store,
the controller's analysis and vacuity runs, the C++ toolchain sandbox (clean rebuild on a READ-ONLY source, the repository's own
CMake suite, the generated test host, mutants), the merge, the MERGE_CANDIDATE product session and system verification. The model is
the only double (scripted agents). Development stand-ins decide the human reviews, labelled as in the Python trial.

TRUST: the native build description comes from the trusted product configuration; the protected test bodies from TEST_AUTHORING jobs
through the protected store; the candidate supplies only its tree. Needs Docker, the pinned gcc image and the C++ verifier image
(asmh/verify/images/cxx-verifier/build.sh)."""
from __future__ import annotations

import json
import re
import shutil
from pathlib import Path

import pytest

from asmh.core.api import bytes_digest, thaw
from asmh.verify.api import TEST_HOST_CHECK, TESTHOST_LANGUAGE
from tests.dev import phase2_trial as P2T
from tests.dev import test_integration_flow as IF
from tests.dev import test_testhost_product as TTH
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401
from tests.dev.test_integration_flow import evidence, store  # noqa: F401 (fixtures)
from tests.dev.test_native_verify import CMAKE, NATIVE, RUN_TESTS, needs_native
from tests.dev.test_verify_protected_store import ptest

LIB = {"text": "Build a C++17 library numlib with the header numlib/numlib.hpp. The function numlib::median returns 2.0 for 3, 1, 2 "
               "and 2.5 for 4, 1, 3, 2. The function numlib::mean throws std::invalid_argument for an empty list."}
SPEC = [  # title, request parts, given, when, then, (function, calls, oracle)
    ("Median of an odd count", ("S1.a", "S2.a"), "the library numlib with the header numlib/numlib.hpp built as C++17",
     "numlib::median is called with 3, 1, 2", "it returns 2.0",
     ("median", [[3, 1, 2]], {"type": "NUMERICAL", "field": "result", "reference": 2.0, "abs_tol": 1e-12})),
    ("Median of an even count", ("S2.b",), "the library numlib", "numlib::median is called with 4, 1, 3, 2", "it returns 2.5",
     ("median", [[4, 1, 3, 2]], {"type": "NUMERICAL", "field": "result", "reference": 2.5, "abs_tol": 1e-12})),
    ("Mean of nothing", ("S3.a",), "the library numlib", "numlib::mean is called with an empty list",
     "it throws std::invalid_argument, an error",
     ("mean", [[]], {"type": "EXPECTED_OUTPUT", "field": "exception", "expected": "std::invalid_argument"})),
]
PRODUCT = {"build_command": ("sh", "build.sh"), "timeout_s": 300, "native": NATIVE}


def _elicitation(p, t):
    return [("requirement.draft", "artifact", {
        "title": title, "statement": f"The library provides the {title.lower()}.", "kind": "FUNCTIONAL", "priority": "MANDATORY",
        "acceptance_criteria": [{"given": g, "when": w, "then": th}], "prohibitions": [], "source_refs": IF._cite(p, *parts),
        "assumption_ids": []}) for title, parts, g, w, th, _ in SPEC] \
        + [("elicitation_report.submit", "artifact", {"report": IF.elicitation_report(p.prj)})]


def _criteria(p) -> dict[str, dict]:
    return {c["id"]: c for r in p.listing("requirement") for c in thaw(r.data).get("acceptance_criteria") or ()}


def _design(p, t):
    by = lambda word: sorted(c for c, x in _criteria(p).items() if word in x["when"])      # noqa: E731
    lib = lambda iid, sym: dict(  # noqa: E731
        P2T.iface(iid, "LIBRARY_API", {"symbol": sym, "parameters": [{"name": "xs", "type": "vector<double>"}], "returns": "double"},
                  by(sym), pure=True, breaking_change_policy="NEW_VERSION"), binding={"language": "CPP", "encoding": "BINARY"})
    return [("design_compilation.submit", "artifact", {"compilation": P2T.submission(
        p, [lib("IF-MEDIAN", "numlib::median"), lib("IF-MEAN", "numlib::mean")], domain="CLI_OR_LIBRARY")})]


def _author(p, t, *, checks=None):
    """The TEST_AUTHORING agent: the criterion's own call and value, as a test host body."""
    d = thaw(t.data)
    o = p.cp._obligation(p.prj, d["test_order"]["obligation_id"])
    c = o["criteria"][0]
    crit = _criteria(p)[c]
    fn, calls, oracle = next(x[5] for x in SPEC if x[3] == crit["when"])
    body = json.dumps({"format": "asmh-testhost-checks/1", "library": dict(TTH.LIBRARY, functions=[
        f for f in TTH.LIBRARY["functions"] if f["name"] == fn]), "checks": [
        {"id": "criterion", "actions": [{"op": "call", "fn": fn, "args": [a]} for a in calls], "oracle": oracle}]}).encode()
    req = next(r for r in d["requirement_refs"] if r["id"] == c.split(".")[0])
    test = ptest(criterion=c, req=req["id"], oid=o["id"], interface=o["interfaces"][0], project_id=p.prj, mode="BLACK_BOX", body=body)
    test["body"]["language"] = TESTHOST_LANGUAGE
    test["requirement"]["version"] = req["version"]
    test["authoring"]["job_task_id"] = t.entity_id
    test["contract"] = dict(test["contract"], polarity=(o.get("contract") or {}).get("polarity", "POSITIVE"))
    return [("protected_test.submit", "artifact", {"test": test}, [body])]


def _files(sample: Path) -> dict[str, str]:
    return {str(f.relative_to(sample)): f.read_text() for f in sample.rglob("*") if f.is_file()}


def _builder(files_of):
    def build(p, t):
        git, n = IF_git(), sum(1 for x in p.tasks("IMPLEMENTATION"))
        ws, branch = p.work / f"{t.entity_id}-{t.data['current_run_id'][-6:]}", f"task/{t.entity_id}"
        git(p.work, "clone", "-q", str(p.product_repo), str(ws))
        git(ws, "checkout", "-q", "-B", branch, "origin/main")
        for k, v in files_of(p, t).items():
            (ws / k).parent.mkdir(parents=True, exist_ok=True)
            (ws / k).write_text(v)
        git(ws, "add", "-A")
        git(ws, "-c", "user.name=b", "-c", "user.email=b@x", "commit", "-q", "-m", f"build {n}")
        git(ws, "push", "-q", "-f", "origin", branch)
        sha = git(ws, "rev-parse", "HEAD")
        p.repos[t.data["current_run_id"]] = ws
        crit = thaw(t.data["acceptance_criteria_refs"])[0]
        return [("merge.request", "task", {"source_branch": branch, "target_branch": "main", "commit": sha}),
                ("result", None, {"commit": sha, "claims": [f"{crit}: implemented"]})]
    return build


def IF_git():
    from tests.dev.test_verify_service import git
    return git


def _planning(p, t):
    out = IF._planning(p, t)
    out[0][2]["capabilities"][0]["name"] = "statistics"
    return out


def _script(**over):
    return {**IF.TRIAL_SCRIPT, "ELICITATION": _elicitation, "DESIGN": _design, "PLANNING": _planning, "VERIFICATION_JOB": _author, **over}


def _manifest(criteria, *, prohibitions=(), interfaces=None):
    m = TTH.manifest()
    m["checks"] = [dict(c, criteria=sorted(criteria)) for c in m["checks"] if not c.get("limits")]
    return m


@pytest.fixture
def library(monkeypatch):
    monkeypatch.setattr(IF, "TRIAL_REQUEST", LIB)
    monkeypatch.setattr(IF, "TRIAL_PRODUCT", PRODUCT)
    monkeypatch.setattr(IF, "dev_qa_manifest", _manifest)


@needs_native
@pytest.mark.parametrize("store", ["memory"], indirect=True)
def test_a_cpp_library_reaches_a_verified_increment_through_the_test_host(store, evidence, base_registry, tmp_path, library):  # noqa: F811
    files = {**_files(TTH.SAMPLE), "CMakeLists.txt": CMAKE, "run-tests.sh": RUN_TESTS}
    p, rec, op, agents = IF.trial(store, evidence=evidence, rounds=60, work=tmp_path / "w", merges=True, policy_registry=base_registry,
                                  script=_script(IMPLEMENTATION=_builder(lambda p, t: files)))
    assert not rec.errors, rec.errors
    assert all(st == "ACCEPTED" for _, _, st, _ in agents.acks), [a for a in agents.acks if a[2] != "ACCEPTED"]
    assert rec.outcome == "DONE", (rec.outcome, rec.blockers, rec.actions[-12:])
    # P07 routed every obligation of the design to the test host; nothing was escalated as a verifier gap
    comp = p.cp._compilation(p.prj)
    from asmh.verify.api import design_routes
    routes = design_routes(comp, criteria_texts=p.cp._criteria_texts(p.prj), phase=2)
    assert routes and {r for r, _ in routes.values()} == {TEST_HOST_CHECK}, routes
    assert not p.listing("record:verifier_capability_gap")
