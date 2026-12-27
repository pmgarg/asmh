"""S2.7.4 (FR-EV-17, FR-VR-29): one paired DEVELOPMENT run of a SLICE-2 change task on the real simdjson v3.9.4: the full plane
(arm F) from the request to a merged, verified increment, then a standalone coding agent (arm A) on the same request, starting tree,
model, image and budget, both graded by the same script.

It is no slice evidence: the task text is the owner's unsigned draft (slice2_tasks.draft.yaml), the grading script holds the public
criteria only (hidden ones are written and sealed by the person who controls the evaluator store), one trial per arm is no sample,
and the candidate and the grading program share one container. Upstream's own full suite is NOT run: it needs simdjson-data, whose
licence nobody has decided (cr-drafts/slice2-owner-decisions.md item 1); OWN_TESTS names the upstream test programs that need no data.

Start tree. The pinned commit, named by its hash (Git refuses any other content), less scripts/javascript (it declares npm
packages nobody admitted), plus the build, install and test scripts the native verifier runs. Both arms get exactly this tree."""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any

import yaml

from asmh.core.api import bytes_digest, extract_tree, tree_archive
from asmh.evals import slice_archive as SA
from asmh.verify.native_verify import NATIVE_IMAGE
from tests.dev import kvm_real_model_trial as K
from tests.dev import research_slice as S
from tests.dev import slice2_dry_run as DRY
from tests.dev import test_integration_flow as F

DRAFT = Path(__file__).with_name("slice2_tasks.draft.yaml")
UPSTREAM, COMMIT = "https://github.com/simdjson/simdjson", DRY.SUBJECT["commit"]
AGENT_IMAGE = "asmh-pi-cxx-runtime:dev"
OWN_TESTS = ("unicode_tests", "ondemand/ondemand_json_path_tests")
TESTS_SH = """#!/bin/sh
# the upstream test programs that need no downloaded data, against the built shared library; one JUnit case each
set -u
b="$ASMH_BUILD_OUT/own"; mkdir -p "$b"; export HOME=/tmp
[ -f "$ASMH_BUILD_OUT/build/pkg/lib/libsimdjson.so.23" ] || sh asmh-build.sh >&2 || exit 1
cases=""; failed=0; n=0
for t in """ + " ".join(OWN_TESTS) + """; do
  n=$((n + 1)); x="$b/$(basename "$t")"
  if g++ -O1 -std=c++17 -Iinclude -Itests -Itests/ondemand -o "$x" "tests/$t.cpp" "$ASMH_BUILD_OUT/build/pkg/lib/libsimdjson.so.23" >&2 \\
     && LD_LIBRARY_PATH="$ASMH_BUILD_OUT/build/pkg/lib" "$x" >&2
  then cases="$cases<testcase classname=\\"simdjson\\" name=\\"$t\\"/>"
  else failed=$((failed + 1)); cases="$cases<testcase classname=\\"simdjson\\" name=\\"$t\\"><failure/></testcase>"; fi
done
echo "<testsuites><testsuite name=\\"simdjson\\" tests=\\"$n\\" failures=\\"$failed\\" errors=\\"0\\" skipped=\\"0\\">$cases</testsuite></testsuites>" > "$ASMH_BUILD_OUT/junit.xml"
[ "$failed" = 0 ]
"""
VISIBLE = """import os, subprocess, sys, tempfile
with tempfile.TemporaryDirectory(dir=os.getcwd(), prefix=".asmh-out-") as d:      # /tmp is small in an agent sandbox
    sys.exit(subprocess.run(["sh", "asmh-tests.sh"], env={**os.environ, "ASMH_BUILD_OUT": d}).returncode)
"""
HOW = """# Building and testing this repository offline

This is simdjson v3.9.4. Both scripts write only below the directory in ASMH_BUILD_OUT and need no network:

    ASMH_BUILD_OUT=/some/dir sh asmh-build.sh    # the shared library and its package
    ASMH_BUILD_OUT=/some/dir sh asmh-tests.sh    # tests of the repository; exit status 0 means they passed
    python3 asmh_visible.py                      # the same tests in a directory of their own
"""
SCRIPTS = {"asmh-build.sh": DRY.PACKAGING["asmh-build.sh"], "asmh-install.sh": DRY.PACKAGING["asmh-install.sh"],
           "ASMH-BUILD.md": HOW, "asmh-tests.sh": TESTS_SH, "asmh_visible.py": VISIBLE}
NATIVE = {"artifact": "dist/simdjson.tar.gz", "install_script": "asmh-install.sh", "test_command": ["sh", "asmh-tests.sh"]}
PRODUCT = {"build_command": ("sh", "asmh-build.sh"), "timeout_s": 1200, "native": NATIVE}
GRADER = r'''
import json, os, subprocess
flags = ["g++", "-O1", "-std=c++17", "-I/candidate/include", "-I/candidate/src"]
out = {}
def built(name, body):
    src = f"/tmp/{name}.cpp"
    open(src, "w").write('#include "simdjson.h"\n#include <iostream>\n#include <string>\nint main() {\n' + body + "\n}\n")
    return subprocess.run([*flags, "-o", f"/tmp/{name}", src, "/tmp/simdjson.o"], stderr=subprocess.DEVNULL).returncode == 0
def says(name):
    r = subprocess.run([f"/tmp/{name}"], capture_output=True, text=True, timeout=60)
    return r.stdout.split() if r.returncode == 0 else []
lib = subprocess.run([*flags, "-c", "-o", "/tmp/simdjson.o", "/candidate/src/simdjson.cpp"], stderr=subprocess.DEVNULL).returncode == 0
new = lib and built("new", r"""  std::string e;
  std::cout << simdjson::is_ascii("plain", 5) << " " << simdjson::is_ascii("caf\xc3\xa9", 5) << " " << simdjson::is_ascii(e) << " "
            << simdjson::is_ascii(std::string("plain")) << " " << simdjson::is_ascii(std::string("caf\xc3\xa9")) << "\n";""") and says("new")
got = dict(enumerate(new or []))
out["plain"] = got.get(0) == "1" and got.get(3) == "1"
out["non-ascii"] = got.get(1) == "0" and got.get(4) == "0"
out["empty"] = got.get(2) == "1"
out["existing-calls"] = lib and built("old", r"""  simdjson::ondemand::parser p; auto j = R"({"a":[1,2,3]})"_padded; auto d = p.iterate(j); int64_t v = 0;
  auto err = d.at_pointer("/a/1").get(v);
  std::cout << simdjson::validate_utf8("caf\xc3\xa9", 5) << " " << simdjson::validate_utf8("\xff", 1) << " " << int(err) << " " << v << "\n";""") \
    and says("old") == ["1", "0", "0", "2"]
os.makedirs("/tmp/out", exist_ok=True)
for n, text in json.loads(os.environ["SCRIPTS"]).items():
    open("/tmp/" + n, "w").write(text)
r = subprocess.run("mkdir /tmp/t && cp -R /candidate/. /tmp/t/ && cp /tmp/asmh-build.sh /tmp/asmh-tests.sh /tmp/t/ && cd /tmp/t && sh asmh-tests.sh",
                   shell=True, env={**os.environ, "ASMH_BUILD_OUT": "/tmp/out"}, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
out["own-tests"] = r.returncode == 0
print(json.dumps(out))
'''
CRITERIA = ("plain", "non-ascii", "empty", "existing-calls", "own-tests")
SUITE_DIGEST = bytes_digest((GRADER + json.dumps(SCRIPTS, sort_keys=True)).encode())


def task(task_id: str) -> dict[str, Any]:
    """The draft text of a task; a task that cannot be judged is refused with its reason, before anything is built or spent."""
    doc = yaml.safe_load(DRAFT.read_text(encoding="utf-8"))
    if doc.get("status") != "DRAFT_AWAITING_OWNER":
        raise RuntimeError("only the development draft is run here: a frozen task has its own evaluation path (asmh.evals)")
    t = doc["tasks"][task_id]
    if t.get("not_runnable"):
        raise RuntimeError(f"{task_id} cannot be run: {t['not_runnable']}")
    return t


def request(task_id: str) -> str:
    """The request of both arms: the draft's statement, word for word. How to build is a file of the repository (HOW): in the
    request it would be a requirement on the product."""
    return task(task_id)["statement"].strip()


def source() -> str:
    """A git directory holding the pinned commit: $ASMH_SIMDJSON_GIT, else fetched once into the runner's cache."""
    d = os.environ.get("ASMH_SIMDJSON_GIT") or str(Path.home() / ".cache/asmh-subjects/simdjson.git")
    have = subprocess.run(["git", "-C", d, "cat-file", "-e", f"{COMMIT}^{{commit}}"], capture_output=True).returncode == 0
    if not have:
        Path(d).mkdir(parents=True, exist_ok=True)
        subprocess.run(["git", "init", "-q", "--bare", d], check=True)
        subprocess.run(["git", "-C", d, "fetch", "-q", "--depth", "1", UPSTREAM, COMMIT], check=True, timeout=600)
    return d


def start_tree(dest: Path) -> None:
    tar = subprocess.run(["git", "-C", source(), "archive", COMMIT], check=True, capture_output=True).stdout
    subprocess.run(["tar", "-x", "-C", str(dest)], input=tar, check=True)
    shutil.rmtree(dest / "scripts" / "javascript")
    for n, text in SCRIPTS.items():
        (dest / n).write_text(text)


def product_repo(root: Path) -> Path:
    """The full run's repository host with the start tree on `main` (instead of the greenfield empty commit)."""
    from asmh.sched.integration.githost import init_bare
    from tests.dev.test_verify_service import git
    host, seed = root / "product.git", root / "intake"
    init_bare(host)
    git(root, "clone", "-q", str(host), str(seed))
    start_tree(seed)
    git(seed, "add", "-A", "-f")
    git(seed, "-c", "user.name=c", "-c", "user.email=c@x", "commit", "-q", "-m", f"intake simdjson {COMMIT}")
    git(seed, "push", "-q", "origin", "HEAD:main")
    return host


def qa_manifest(criteria, *, prohibitions=(), interfaces=None) -> dict:
    """DEVELOPMENT QA stand-in, as dev_qa_manifest: written from the task text alone; every check names every criterion."""
    m = DRY.manifest(extended=True)
    m["interfaces"]["library"]["link"] = ["simdjson"]
    m["checks"].append({"id": "is_ascii-empty", "channel": "TEST_HOST", "actions": [{"op": "call", "fn": "is_ascii", "args": [""]}],
                        "oracle": {"type": "EXPECTED_OUTPUT", "field": "result", "expected": True}})
    if prohibitions:                                        # as dev_qa_manifest: a person reviews the source for them
        m["checks"].append({"id": "dev-prohibition-review", "channel": "TEST_HOST", "mandatory": True, "actions": [],
                            "corroborate": [{"op": "source"}], "oracle": {"type": "JUDGED", "family": "code-review", "checklist": [
                                {"item": f"the source honours specification prohibition {p}", "critical": True, "prohibition": p}
                                for p in sorted(prohibitions)]}})
        m["profile"]["oracles"].append("JUDGED")
    m["checks"] = [dict(c, criteria=sorted(criteria)) for c in m["checks"]]
    return m


def grade(repo: Path, commit: str | None) -> dict[str, Any]:
    crit, left_out = dict.fromkeys(CRITERIA, "FAIL"), []
    if commit:
        with tempfile.TemporaryDirectory() as t:
            tree = Path(t) / "tree"
            tree.mkdir()
            # V-VA-06: the product's own .gitattributes decide nothing, as in the verifier; a link that leaves the tree is left out of either arm's
            data, _tree, paths = tree_archive(repo, commit)
            extract_tree(data, tree, outside=False)
            left_out = [p for p in paths if not os.path.lexists(tree / p)]
            Path(t).chmod(0o755)
            r = subprocess.run(["docker", "run", "--rm", "-i", "--network", "none", "--read-only", "--tmpfs", "/tmp:exec,size=2g", "--cap-drop",
                                "ALL", "--security-opt", "no-new-privileges", "--pids-limit", "256", "--memory", "4g", "--user", "65534:65534",
                                "-e", "SCRIPTS=" + json.dumps({k: SCRIPTS[k] for k in ("asmh-build.sh", "asmh-tests.sh")}),
                                "-v", f"{tree}:/candidate:ro", "--entrypoint", "timeout", NATIVE_IMAGE, "1500", "python3", "-I", "-"],
                               input=GRADER.encode(), capture_output=True, timeout=1600)
        try:
            got = json.loads(r.stdout.decode().strip().splitlines()[-1]) if r.returncode == 0 else {}
        except (ValueError, IndexError):
            got = {}
        crit = {k: "PASS" if got.get(k) is True else "FAIL" for k in CRITERIA}
    return {"grader": "asmh-slice2-development/1", "suite_digest": SUITE_DIGEST, "candidate": commit, "criteria": crit,
            **({"links_left_out": left_out} if left_out else {})}


def case(task_id: str) -> S.Case:
    return S.Case(task_id, request(task_id), CRITERIA, SUITE_DIGEST, grade, start_tree, ("{python}", "asmh_visible.py"),
                  ("asmh_visible.py",), ("simdjson",), command_timeout_s=1200.0)


def compose(monkeypatch, task_id: str) -> None:
    """The full run's product: the request, the start tree, the native build description and the QA stand-in's checks."""
    monkeypatch.setattr(F, "TRIAL_REQUEST", {"text": request(task_id)})
    monkeypatch.setattr(F, "TRIAL_PRODUCT", PRODUCT)
    # a change to an existing repository: its index comes before discovery, and the owner accepts its commit as baseline 0 (CR-0010)
    monkeypatch.setattr(F, "TRIAL_START", {"kind": "BROWNFIELD", "repository": UPSTREAM})
    # decision 7 (CR-0056): a C++ product needs the C++ profile
    monkeypatch.setattr(F, "TRIAL_PROFILES", ["cpp-native"])
    monkeypatch.setattr(F, "dev_qa_manifest", qa_manifest)
    monkeypatch.setattr(F, "_product_repo", product_repo)


def drive(task_id: str, *, ledger_run: str, budget: float, state: Path, archive_root: Path, baseline_controls, baseline_python: str,
          policy_bundle, monkeypatch, baseline_owner: S.BaselineOwner | None = None, **drive_kw: Any) -> tuple[Path | None, dict]:
    """The pair: as research_slice.drive (baseline checked first, run once after the full run ended for good), archived."""
    base = S.Baseline(state.parent / f"{state.name}-baseline-{S.TRN(ledger_run)}", policy_bundle, baseline_controls, baseline_python,
                      case(task_id), owner=baseline_owner)
    try:
        kept = K.TR.read_record(state) if K.is_resume(ledger_run) else None
        refused = base.problems(float(kept["budget_usd"]) if kept else budget, archive_root)
        if refused:
            raise RuntimeError("the paired baseline cannot run, so the full run is not started: " + "; ".join(refused))
        base.admit()
        planes = S.keep_planes(monkeypatch)
        compose(monkeypatch, task_id)
        rep = K.drive_trial(ledger_run=ledger_run, budget=budget, state=state, report_path=state.parent / f"report-{ledger_run}.json",
                            policy_bundle=policy_bundle, monkeypatch=monkeypatch, **drive_kw)
        if rep.get("resumable") is True:
            return None, rep
        arm = base.run(float(rep["trial_budget_usd"]))
        records, events = S.full_record(state, planes[-1])
        commit, repo = S._merged(json.loads(records)), state / "w" / "product.git"
        facts = {"story": "S2.7.4", "task": task_id, "task_status": "DRAFT_AWAITING_OWNER", "evidence": "development only, never slice evidence",
                 "subject": {"repository": UPSTREAM, "commit": COMMIT}, "request": request(task_id), "outcome": rep["outcome"],
                 "model": rep["model"], "budget_usd": rep["trial_budget_usd"], "not_run": ["upstream's full suite (unadmitted test data)",
                                                                                           "hidden criteria and seeded variants (not written)"],
                 "cost_usd": {"full": rep.get("charged_usd_cumulative"), "baseline": arm["spend"]["model_usd"]},
                 "grading": {"full": grade(repo, commit), "baseline": arm["grading"] or grade(base.candidates, None)}}
        parts = {"slice.json": json.dumps(facts, indent=1, sort_keys=True, default=str).encode(),
                 "report.json": json.dumps(rep, indent=1, sort_keys=True, default=str).encode(), "grader.py": GRADER.encode(),
                 "full/events.jsonl": events, "full/records.json": records, "full/product.bundle": S._bundle(repo, commit),
                 "baseline/events.jsonl": SA.events_of(base.store, base.prj), "baseline/records.json": SA.records_of(base.store, base.prj),
                 "baseline/product.bundle": S._bundle(base.candidates, arm["candidate"])}
        return SA.write(archive_root, S.archive_name(ledger_run), parts), {**rep, "slice": facts, "baseline": arm}
    finally:
        base.close()
