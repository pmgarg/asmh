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
from pathlib import Path

import pytest

from asmh.arch.domain_projects import load_set, variant
from asmh.core.api import thaw
from asmh.verify.cxx_profile import PROFILE as CXX_PROFILE
from asmh.verify.api import TEST_HOST_CHECK, TESTHOST_LANGUAGE
from tests.dev import phase2_trial as P2T
from tests.dev import test_cli_product as TCP
from tests.dev import test_integration_flow as IF
from tests.dev import test_testhost_product as TTH
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401
from tests.dev.test_integration_flow import evidence, store  # noqa: F401 (fixtures)
from tests.dev.test_native_verify import CMAKE, NATIVE, RUN_TESTS, needs_native
from tests.dev.test_verify_protected_store import ptest

# the library is the C++ project of evals/domain-projects, here as a CLI_OR_LIBRARY product: another profile, the same request and tests
NUM = load_set(Path(__file__).resolve().parents[2] / "evals" / "domain-projects" / "phase2-dev")["projects"]["numeric-stats"]
LIB = {"text": NUM["request"]}
SPEC = [(r["title"], tuple(r["request_parts"]), r["given"], r["when"], r["then"], NUM["protected"][r["key"]][1])      # and its test body
        for r in NUM["requirements"]]
PRODUCT = {"build_command": ("sh", "build.sh"), "timeout_s": 300, "native": NATIVE}


def _elicitation(p, t, SPEC=SPEC):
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


def _author(p, t, *, spec=None):
    """The TEST_AUTHORING agent: the criterion's own call and value, as a test host body."""
    d = thaw(t.data)
    o = p.cp._obligation(p.prj, d["test_order"]["obligation_id"])
    c = o["criteria"][0]
    crit = _criteria(p)[c]
    row = next(x[5] for x in spec or SPEC if x[3] == crit["when"])
    if spec:
        body = json.dumps({"format": "asmh-testhost-checks/1", "command": {"name": "nummedian"}, "checks": row}).encode()
    else:
        body = row.encode()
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
    return dict(NUM["manifest"], checks=[dict(c, criteria=sorted(criteria)) for c in NUM["manifest"]["checks"]])


def choose_cxx_profile(monkeypatch):
    """The trial project commits the C++ profile, which a C++ product needs from phase 2 on (owner decision 7, CR-0056)."""
    monkeypatch.setattr(IF, "TRIAL_PROFILES", [CXX_PROFILE])


@pytest.fixture
def library(monkeypatch):
    choose_cxx_profile(monkeypatch)
    monkeypatch.setattr(IF, "TRIAL_REQUEST", LIB)
    monkeypatch.setattr(IF, "TRIAL_PRODUCT", PRODUCT)
    monkeypatch.setattr(IF, "dev_qa_manifest", _manifest)


@needs_native
@pytest.mark.parametrize("store", ["memory"], indirect=True)
def test_a_cpp_library_reaches_a_verified_increment_through_the_test_host(store, evidence, base_registry, tmp_path, library):  # noqa: F811
    files = variant(NUM)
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


# ------------------------------------------------------------------ a C++ product that is only a command
# Owner decision 3 of 2026-12-24: every criterion is realised only by a command the design declares pure, so protected tier 2 tests
# run the installed command, the build task is plannable and T12 decides on their evidence. The product session still runs it too.
CLI = {"text": "Build a C++17 command nummedian. For the input 4 1 3 2 the command nummedian prints 2.5. "
               "For the input 1 x the command nummedian exits with status 2."}
_RUN = lambda text: [{"op": "cli", "args": [], "stdin": text}]      # noqa: E731
CLI_SPEC = [
    ("Median of an even count", ("S1.a", "S2.a"), "the command nummedian built as C++17 and installed", "nummedian is run with the input 4 1 3 2",
     "it prints 2.5", [{"id": "median", "actions": _RUN("4 1 3 2"), "oracle": {"type": "EXPECTED_OUTPUT", "field": "stdout", "expected": "2.5\n"}},
                         {"id": "odd", "actions": _RUN("3 1 2"), "oracle": {"type": "NUMERICAL", "field": "json", "reference": 2.0, "abs_tol": 1e-9}}]),
    ("Refusal of a word", ("S3.a",), "the installed command nummedian", "nummedian is run with the input 1 x",
     "the command exits with status 2", [
         {"id": "word", "actions": _RUN("1 x"), "oracle": {"type": "EXPECTED_OUTPUT", "field": "exit_code", "expected": 2}},
         {"id": "number", "actions": _RUN("1"), "oracle": {"type": "EXPECTED_OUTPUT", "field": "stdout", "expected": "1.0\n"}}]),
]
CLI_PRODUCT = {"build_command": ("sh", "build.sh"), "timeout_s": 300, "native": NATIVE}
CLI_MAIN = """#include <cstdio>
#include <iostream>
#include <string>
#include "numlib/numlib.hpp"
int main() {
  std::vector<double> xs;
  std::string w;
  while (std::cin >> w) {
    std::size_t n = 0;
    try { xs.push_back(std::stod(w, &n)); } catch (const std::exception&) { n = 0; }
    if (n != w.size()) { std::cerr << "not a number: " << w << "\\n"; return 2; }
  }
  if (xs.empty()) { std::cerr << "no numbers\\n"; return 3; }
  std::printf("%.1f\\n", numlib::median(xs));
  return 0;
}
"""


def _cli_files() -> dict[str, str]:
    files = {**_files(TTH.SAMPLE), "CMakeLists.txt": CMAKE, "run-tests.sh": RUN_TESTS, "src/main.cpp": CLI_MAIN}
    for f, old, new in (
            ("build.sh", "tar -czf", 'g++ -O2 -std=c++17 -Iinclude -o "$out"/build/pkg/nummedian src/main.cpp src/numlib.cpp\ntar -czf'),
            ("build.sh", "lib include", "lib include nummedian"),
            ("install.sh", '  cp "$DEV_TREE/include', '  cp "${DEV_BUILD:-$DEV_TREE}/build/pkg/nummedian" "$PREFIX/"\n  cp "$DEV_TREE/include')):
        assert files[f].count(old) == 1, (f, old)
        files[f] = files[f].replace(old, new)
    return files


def _cli_design(p, t, **over):
    cmd = {**P2T.iface("IF-NUMMEDIAN", "CLI_COMMAND", {"command": "nummedian", "arguments": ["--version"], "exit_codes": [0, 2, 3]},
                       sorted(_criteria(p)), pure=True, breaking_change_policy="NEW_VERSION"),
           "binding": {"language": "CPP", "encoding": "BINARY"}, **over}
    return [("design_compilation.submit", "artifact", {"compilation": P2T.submission(p, [cmd], domain="CLI_OR_LIBRARY")})]


def _cli_author(p, t):
    return _author(p, t, spec=CLI_SPEC)


def _cli_manifest(criteria, *, prohibitions=(), interfaces=None):
    m = TCP.manifest()
    run = lambda text: [{"op": "cli", "command": "nummedian", "stdin": text}]      # noqa: E731
    m["build"]["artifact"], m["startup"] = NATIVE["artifact"], {"command_name": "nummedian", "stdin": "1"}
    m["interfaces"]["cli"] = [{"name": "nummedian", "argv": ["{target}/nummedian"]}]
    m["checks"] = [{"id": "median", "criteria": sorted(criteria), "channel": "CLI", "actions": run("4 1 3 2"),
                    "oracle": {"type": "EXPECTED_OUTPUT", "field": "stdout", "expected": "2.5\n"}}]
    return m


@pytest.fixture
def command(monkeypatch):
    choose_cxx_profile(monkeypatch)
    monkeypatch.setattr(IF, "TRIAL_REQUEST", CLI)
    monkeypatch.setattr(IF, "TRIAL_PRODUCT", CLI_PRODUCT)
    monkeypatch.setattr(IF, "dev_qa_manifest", _cli_manifest)


def _cli_trial(store, evidence, registry, tmp_path, rounds, files):
    return IF.trial(store, evidence=evidence, rounds=rounds, work=tmp_path / "w", merges=True, policy_registry=registry,
                    script=_script(ELICITATION=lambda p, t: _elicitation(p, t, CLI_SPEC), DESIGN=_cli_design, VERIFICATION_JOB=_cli_author,
                                   IMPLEMENTATION=_builder(lambda p, t: files)))


@needs_native
@pytest.mark.parametrize("store", ["memory"], indirect=True)
def test_a_product_that_is_only_a_command_reaches_a_verified_increment(store, evidence, base_registry, tmp_path, command):  # noqa: F811
    p, rec, op, agents = _cli_trial(store, evidence, base_registry, tmp_path, 60, _cli_files())
    assert not rec.errors, rec.errors
    assert all(st == "ACCEPTED" for _, _, st, _ in agents.acks), [a for a in agents.acks if a[2] != "ACCEPTED"]
    assert rec.outcome == "DONE", (rec.outcome, rec.blockers, rec.actions[-12:])
    from asmh.verify.api import design_routes
    comp = p.cp._compilation(p.prj)
    routes = design_routes(comp, criteria_texts=p.cp._criteria_texts(p.prj), phase=2)
    assert {i["kind"] for i in comp["interfaces"]} == {"CLI_COMMAND"} and {r for r, _ in routes.values()} == {TEST_HOST_CHECK}, routes
    tier2 = {o["id"] for o in comp["test_obligations"] if o["tier"] == 2}
    signed = [r for r in evidence.store(p.prj).all_evidence() if r.get("obligation_id") in tier2 and r["result"]["outcome"] == "PASS"]
    assert {r["obligation_id"] for r in signed} == tier2 and len(tier2) == 2, signed


@needs_native
@pytest.mark.parametrize("store", ["memory"], indirect=True)
def test_a_command_that_exits_wrongly_is_refused_by_its_protected_test(store, evidence, base_registry, tmp_path, command):  # noqa: F811
    files = _cli_files()
    assert files["src/main.cpp"].count("return 2; }") == 1
    files["src/main.cpp"] = files["src/main.cpp"].replace("return 2; }", "return 0; }")
    p, rec, op, agents = _cli_trial(store, evidence, base_registry, tmp_path, 14, files)
    refused = [a["action"] for a in rec.actions if a["actor"] == "verification" and a["action"].startswith("T12_REFUSED")]
    assert refused and "level 1" not in refused[0], (rec.outcome, rec.actions[-12:])
    assert not [t for t in p.tasks("IMPLEMENTATION") if t.state == "SUCCEEDED"] and rec.outcome != "DONE"


# ------------------------------------------------------------------ a command no protected test can run
# Owner decision 2 of 2026-12-24 (CR-0064): the test host runs C and C++ commands only (is_tested_command). A pure command of the
# product written in another language, here Python, has no tier 2 command test: its criterion is CLI-only (CR-0018), and it
# writes no file for a journey to check. The QA-attested check of what it prints is the only evidence it can get. Trusted: the
# approved design (which command, declared pure), the QA signature over the manifest and the controller's product session.
SCRIPT = {"text": "Build a C++17 library function numlib::median and a Python command nummedian. The function numlib::median returns 2.5 for "
                  "4, 1, 3, 2. For the input 4 1 3 2 the command nummedian prints 2.5."}
SCRIPT_SPEC = [
    ("Median of an even count", ("S1.a", "S2.a"), "the library numlib with the header numlib/numlib.hpp built as C++17",
     "numlib::median is called with 4, 1, 3, 2", "it returns 2.5", SPEC[1][5]),
    ("Printed median", ("S3.a",), "the installed Python command nummedian", "nummedian is run with the input 4 1 3 2", "it prints 2.5", None),
]
NUMMEDIAN_PY = """#!/usr/bin/env python3
import sys
xs = sorted(float(w) for w in sys.stdin.read().split())
n = len(xs) // 2
print(xs[n] if len(xs) % 2 else (xs[n - 1] + xs[n]) / 2)
"""


def _script_files(script=NUMMEDIAN_PY) -> dict[str, str]:
    files = {k: v.replace("nummedian", "nummedian-core") if k in ("build.sh", "install.sh") else v for k, v in _cli_files().items()}
    files["nummedian.py"] = script
    for f, old, new in (("build.sh", "tar -czf", 'cp nummedian.py "$out"/build/pkg/nummedian\nchmod 755 "$out"/build/pkg/nummedian\ntar -czf'),
                        ("build.sh", "lib include nummedian-core", "lib include nummedian-core nummedian"),
                        ("install.sh", '/build/pkg/nummedian-core" "$PREFIX/"',
                         '/build/pkg/nummedian-core" "$PREFIX/"\n  cp "${DEV_BUILD:-$DEV_TREE}/build/pkg/nummedian" "$PREFIX/"')):
        assert files[f].count(old) == 1, (f, old, files[f])
        files[f] = files[f].replace(old, new)
    return files


def _script_design(p, t):
    by = lambda word: sorted(c for c, x in _criteria(p).items() if word in x["when"])      # noqa: E731
    lib = {**P2T.iface("IF-MEDIAN", "LIBRARY_API", {"symbol": "numlib::median", "parameters": [{"name": "xs", "type": "vector<double>"}],
                                                    "returns": "double"}, by("numlib::median"), pure=True,
                       breaking_change_policy="NEW_VERSION"), "binding": {"language": "CPP", "encoding": "BINARY"}}
    cmd = {**P2T.iface("IF-NUMMEDIAN", "CLI_COMMAND", {"command": "nummedian", "arguments": ["--version"], "exit_codes": [0, 2]},
                       by("nummedian is run"), pure=True, breaking_change_policy="NEW_VERSION"),
           "binding": {"language": "PYTHON", "encoding": "OTHER"}}
    return [("design_compilation.submit", "artifact", {"compilation": P2T.submission(p, [lib, cmd], domain="CLI_OR_LIBRARY")})]


def _printing(oracle):
    def manifest(criteria, *, prohibitions=(), interfaces=None):
        from asmh.verify.api import cli_only_criteria
        m = _cli_manifest(criteria)
        cli = sorted(set(cli_only_criteria(list(interfaces or ()))) & set(criteria))
        m["checks"] = [dict(m["checks"][0], id="library", criteria=sorted(set(criteria) - set(cli)) or cli),
                       dict(m["checks"][0], id="printed", criteria=cli or sorted(criteria), oracle=oracle)]
        return m
    return manifest


PRINTS = {"type": "EXPECTED_OUTPUT", "field": "stdout", "expected": "2.5\n"}


@needs_native
@pytest.mark.parametrize("store", ["memory"], indirect=True)
@pytest.mark.parametrize("oracle, script", [
    (PRINTS, NUMMEDIAN_PY),
    ({"type": "EXPECTED_OUTPUT", "field": "exit_code", "expected": 0}, NUMMEDIAN_PY),
    (PRINTS, "#!/usr/bin/env python3\n")], ids=["attested-output", "exit-0-is-no-evidence", "silent-command"])
def test_a_pure_command_without_a_protected_test_is_verified_only_by_its_attested_output(  # noqa: F811
        store, evidence, base_registry, tmp_path, command, monkeypatch, oracle, script):
    monkeypatch.setattr(IF, "TRIAL_REQUEST", SCRIPT)
    monkeypatch.setattr(IF, "dev_qa_manifest", _printing(oracle))
    plain = IF._Phase2Reviewer.decide

    def decide(self, a):                       # FR-AC-07: the compatibility of a library nobody analysed is a person's decision
        from asmh.evals.conductor import HumanDecision
        if a.get("kind") == "REVIEW" and (a.get("subject") or {}).get("type") == "library_compat":
            return HumanDecision(grant=True, principal=dict(IF.REVIEWER))
        return plain(self, a)
    monkeypatch.setattr(IF._Phase2Reviewer, "decide", decide)
    good = oracle is PRINTS and script is NUMMEDIAN_PY
    p, rec, op, agents = IF.trial(store, evidence=evidence, rounds=60 if good else 16, work=tmp_path / "w", merges=True,
                                  policy_registry=base_registry,
                                  script=_script(ELICITATION=lambda p, t: _elicitation(p, t, SCRIPT_SPEC), DESIGN=_script_design,
                                                 IMPLEMENTATION=_builder(lambda p, t: _script_files(script))))
    from asmh.verify.api import cli_only_criteria, design_routes
    comp = p.cp._compilation(p.prj)
    (crit,) = cli_only_criteria(comp["interfaces"])                              # it is the command's, and no protected test covers it
    assert "nummedian is run" in _criteria(p)[crit]["when"]
    obs = {o["id"]: o for o in comp["test_obligations"] if crit in o["criteria"]}
    routes = design_routes(comp, criteria_texts=p.cp._criteria_texts(p.prj), phase=2)
    assert obs and {routes[i][0] for i in obs} == {"PRODUCT_JOURNEY"} and {o["tier"] for o in obs.values()} == {1}, routes
    signed = [r for r in evidence.store(p.prj).all_evidence() if r.get("obligation_id") in obs and r["result"]["outcome"] == "PASS"]
    merged = [a["action"] for a in rec.actions if a["actor"] == "integration" and a["action"].startswith("AUTHORISED")]
    if good:
        assert not rec.errors, rec.errors
        assert rec.outcome == "DONE", (rec.outcome, rec.blockers, rec.actions[-12:])
        assert {r["obligation_id"] for r in signed} == set(obs) and all("product validation session" in r["result"]["details"] and "'printed'" in r["result"]["details"] for r in signed)
        assert merged and "cli_evidence=['evd_" in merged[0], merged
    else:
        assert not signed and not merged and rec.outcome != "DONE", (rec.outcome, signed, merged)
        if script is NUMMEDIAN_PY:                                        # refused at registration, by the CR-0018 rule itself
            assert rec.errors and all("have no mandatory QA-attested journey" in e["error"] and crit in e["error"] for e in rec.errors), rec.errors
        else:                                                             # built and installed; the session heard nothing
            assert any("cli_evidence_missing=['session" in a["action"] and "MERGE_CANDIDATE FAIL" in a["action"] for a in rec.actions), rec.actions[-6:]


WRONG = tuple(NUM["wrong"]["outside-the-tolerance"][k] for k in ("file", "old", "new"))


@needs_native
@pytest.mark.parametrize("store", ["memory"], indirect=True)
@pytest.mark.parametrize("change, why", [
    (("build.sh", "set -eu\n", "set -eu\necho x > generated.hpp\n"), "level 1 build FAIL"),     # the source is mounted read-only
    (WRONG, "-MEDIAN'")], ids=["writes-into-its-source", "wrong-result"])
def test_a_bad_library_build_is_refused_and_never_merged(store, evidence, base_registry, tmp_path, library, change, why):  # noqa: F811
    files = variant(NUM)
    f, old, new = change
    assert files[f].count(old) == 1
    files[f] = files[f].replace(old, new)
    p, rec, op, agents = IF.trial(store, evidence=evidence, rounds=18, work=tmp_path / "w", merges=True, policy_registry=base_registry,
                                  script=_script(IMPLEMENTATION=_builder(lambda p, t: files)))
    refused = [a["action"] for a in rec.actions if a["actor"] == "verification" and a["action"].startswith("T12_REFUSED")]
    assert refused and why in refused[0], (rec.outcome, rec.actions[-12:])
    if change is WRONG:                                                        # its build and own tests pass; only the median fails
        assert "-MEAN'" not in refused[0] and "level 1" not in refused[0], refused
    assert not [a for a in rec.actions if a["actor"] == "integration" and a["action"].startswith(("AUTHORISED", "MERGED"))]
    assert not [t for t in p.tasks("IMPLEMENTATION") if t.state == "SUCCEEDED"] and rec.outcome != "DONE"


# ------------------------------------------------------------------ CR-0105 clause 7: refused by the product's own check
# The whole parts of the mean: the library's unit tests and every protected test still pass (their means are whole numbers); only the
# QA person's check of the installed library, through the test host, sees 8/3.
WHOLE_MEAN = ("src/numlib.cpp", "return s / static_cast<double>(xs.size());",
              "return static_cast<double>(static_cast<long>(s / static_cast<double>(xs.size())));")


@needs_native
@pytest.mark.parametrize("store", ["memory"], indirect=True)
def test_a_library_that_only_the_product_check_sees_wrong_is_refused(store, evidence, base_registry, tmp_path, library):  # noqa: F811
    files = variant(NUM)
    f, old, new = WHOLE_MEAN
    assert files[f].count(old) == 1
    files[f] = files[f].replace(old, new)
    p, rec, op, agents = IF.trial(store, evidence=evidence, rounds=15, work=tmp_path / "w", merges=True, policy_registry=base_registry,
                                  script=_script(IMPLEMENTATION=_builder(lambda p, t: files)))
    sessions = [thaw(r.data)["record"] for r in p.listing("record:product_validation_session")]
    assert not rec.errors, rec.errors
    assert any(a["actor"] == "verification" and a["action"].startswith("T12 ") for a in rec.actions), rec.actions[-12:]    # its protected tests passed
    assert sessions and {(s["stage"], s["verdict"]) for s in sessions} == {("MERGE_CANDIDATE", "FAIL")}, sessions
    assert {c["id"]: c["verdict"] for c in sessions[0]["checks"]} == {"mean": "FAIL", "median-even": "PASS", "mean-empty-throws": "PASS"}
    done = [a["action"] for a in rec.actions if a["actor"] == "integration"]
    assert any("merge-tree session" in a and "is FAIL" in a for a in done), done
    assert not [a for a in done if a.startswith(("AUTHORISED", "MERGED"))] and rec.outcome != "DONE", (rec.outcome, done)
