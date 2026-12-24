"""S2.7.4: $0 dry run of the SLICE-2 change task S2-T2 (compatible API extension) on the real simdjson v3.9.4 with a scripted agent.

    ASMH_SIMDJSON_GIT=<git dir holding the pinned commit> .venv/bin/python -m pytest -q tests/dev/slice2_dry_run.py

(git init --bare D; git -C D fetch --depth 1 https://github.com/simdjson/simdjson 3620e9d1...). Not collected by default: it needs
the upstream source. No model is called: the "agent" is a scripted commit and merge request, as the scripted trials' builder.

The product comes from the pinned commit, named by its hash (another commit is refused by Git itself), and is built offline in the
pinned C++ toolchain. From the merge request on, everything is the control plane's own path: IntegrationWorker, merge-tree
verification, the MERGE_CANDIDATE session behind the TEST_HOST adapter with native exploration and regression replay, the seeded
qualification of the ABI analyzer, the K06 record bound to both contract digests, the architect's review of the first (unrecorded)
baseline, the side-effect executor and reconciliation. Then a hidden defect of the protocol (abi-break-unchanged-signature: the
product still passes every behaviour check) must be refused.

It does NOT run the conductor's DISCOVERY to PLANNING stages for this product: no controller-observed route exists for a tier-2
obligation on a LIBRARY_API interface (asmh.verify.capabilities MISSING_FOR_KIND) and the verifier image has no C++ toolchain."""
from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest

from asmh.core.api import new_id
from asmh.evals.api import load_protocol
from asmh.policy.api import ApprovalService
from asmh.sched import phase2_compat
from asmh.sched.integration.worker import IntegrationWorker
from asmh.verify.phase2_product import Phase2Product
from asmh.verify.product_loop import ProductValidation
from tests.dev import test_integration_controller as TIC
from tests.dev import test_product_validation as TPV
from tests.dev.test_integration_controller import World, sh, task
from tests.dev.test_integration_worker import job
from tests.dev.test_verify_test_jobs import compilation

SOURCE = os.environ.get("ASMH_SIMDJSON_GIT")
SUBJECT = next(s for s in load_protocol()["slices"] if s["id"] == "SLICE-2")["selection"]["subject"]
CLOCK, REQ = "2026-12-24T08:00:00Z", "req_01J00000000000000000000001"
HEADER, SRC = "include/simdjson/implementation.h", "src/implementation.cpp"
PACKAGING = {
    "asmh-build.sh": """#!/bin/sh
set -eu
mkdir -p build/pkg/lib build/pkg/include dist
g++ -O2 -g -std=c++17 -fPIC -shared -Iinclude -Isrc -Wl,-soname,libsimdjson.so.23 -o build/pkg/lib/libsimdjson.so.23 src/simdjson.cpp
ln -sf libsimdjson.so.23 build/pkg/lib/libsimdjson.so
cp -R include/. build/pkg/include/
g++ -O1 -std=c++17 -Iinclude -Itests -o build/unicode_tests tests/unicode_tests.cpp build/pkg/lib/libsimdjson.so.23
LD_LIBRARY_PATH=build/pkg/lib ./build/unicode_tests
tar -czf dist/simdjson.tar.gz -C build/pkg lib include
""",
    "asmh-install.sh": """#!/bin/sh
set -eu
if [ -n "${ARTIFACT:-}" ]; then tar -xzf "$ARTIFACT" -C "$PREFIX"; else cp -R "$DEV_TREE/build/pkg/." "$PREFIX/"; fi
"""}
ANCHOR = "simdjson_warn_unused bool validate_utf8(const char * buf, size_t len) noexcept;\n"
S2_T2 = [(HEADER, ANCHOR, ANCHOR + "\n/** True when every byte of the string is ASCII. */\n"
          "simdjson_warn_unused bool is_ascii(const char * buf, size_t len) noexcept;\n"
          "simdjson_inline simdjson_warn_unused bool is_ascii(const std::string& s) noexcept {\n  return is_ascii(s.data(), s.size());\n}\n"),
         (SRC, "simdjson_warn_unused bool validate_utf8(const char *buf, size_t len) noexcept {",
          "simdjson_warn_unused bool is_ascii(const char *buf, size_t len) noexcept {\n"
          "  for (size_t i = 0; i < len; i++) { if (static_cast<unsigned char>(buf[i]) > 127) { return false; } }\n  return true;\n}\n"
          "simdjson_warn_unused bool validate_utf8(const char *buf, size_t len) noexcept {")]
VTABLE = "  simdjson_warn_unused virtual bool validate_utf8(const char *buf, size_t len) const noexcept = 0;"
ABI_BREAK = [(HEADER, VTABLE, "  virtual int reserved() const noexcept { return 0; }\n" + VTABLE)]


def manifest(extended: bool) -> dict:
    fns = [{"name": "validate_utf8", "symbol": "simdjson::validate_utf8", "params": ["string"]}]
    want = [("validate_utf8", "caf\u00e9", True)]
    if extended:
        fns.append({"name": "is_ascii", "symbol": "simdjson::is_ascii", "params": ["string"]})
        want += [("is_ascii", "plain", True), ("is_ascii", "caf\u00e9", False)]
    return {"profile": {"category": "LIBRARY", "adapters": ["TEST_HOST"], "oracles": ["EXPECTED_OUTPUT"]},
            "build": {"command": ["sh", "asmh-build.sh"], "artifact": "dist/simdjson.tar.gz"},
            "install": {"script": "asmh-install.sh"}, "startup": {"fn": "validate_utf8", "args": ["x"]}, "readiness": {},
            "dependencies": [], "journeys": [], "resource_budgets": {"call_timeout_ms": 5000}, "monitoring": {}, "cleanup": {},
            "environment": {"network": "DENY_EXCEPT_DECLARED"},
            "interfaces": {"library": {"headers": ["simdjson.h"], "link": ["simdjson"], "std": "c++17", "functions": fns},
                           "cli": [], "pages": {}, "api": [], "page_views": {}, "devices": []},
            "checks": [{"id": f"{f}-{n}", "criteria": [], "channel": "TEST_HOST",
                        "actions": [{"op": "call", "fn": f, "args": [a]}],
                        "oracle": {"type": "EXPECTED_OUTPUT", "field": "result", "expected": e}}
                       for n, (f, a, e) in enumerate(want)]}


def apply(wc: Path, edits) -> None:
    for f, old, new in edits:
        text = (wc / f).read_text(encoding="utf-8")
        assert text.count(old) == 1, (f, old, text.count(old))
        (wc / f).write_text(text.replace(old, new), encoding="utf-8")


@pytest.mark.skipif(not SOURCE, reason="set ASMH_SIMDJSON_GIT to a git dir holding the pinned simdjson commit")
def test_the_compatible_extension_merges_and_the_hidden_abi_break_is_refused(tmp_path):
    w = World(tmp_path)
    # intake: the pinned tree plus the two packaging scripts, on the host's main. scripts/javascript is left out: its
    # package.json declares npm dependencies nobody admitted, and the merge check rightly refuses such a tree (the slice's
    # `dependency-policy` qualification item is open; nothing here stands in for the dependency controller)
    wc = tmp_path / "simdjson"
    wc.mkdir()
    tar = subprocess.run(["git", "-C", SOURCE, "archive", SUBJECT["commit"]], check=True, capture_output=True).stdout
    subprocess.run(["tar", "-x", "-C", str(wc)], input=tar, check=True)
    shutil.rmtree(wc / "scripts" / "javascript")
    for n, text in PACKAGING.items():
        (wc / n).write_text(text)
    sh(wc, "init", "-q", "-b", "main")
    sh(wc, "add", "-A", "-f")
    sh(wc, "commit", "-q", "-m", f"intake {SUBJECT['version']} {SUBJECT['commit']}")
    sh(wc, "push", "-q", "-f", str(w.repo.host.repo), "HEAD:refs/heads/main")
    base = w.repo.host.head("main")

    comp = compilation(TIC.PRJ, REQ, [("TO-ADD", 2, [f"{REQ}.AC1"])])
    comp["interfaces"] = [dict(i, kind="LIBRARY_API", signature={"operation": "simdjson"},
                               binding={"language": "CPP", "encoding": "BINARY"},
                               semantics=dict(i["semantics"], version="3.9", breaking_change_policy="NEW_VERSION", pure=True,
                                              state_effects=[])) for i in comp["interfaces"]]
    w.engine.put_record("design_compilation", new_id("art"), {"project_id": TIC.PRJ, "content": comp}, project_id=TIC.PRJ,
                        actor={"id": "designer", "kind": "human"}, idempotency_key=new_id("evt"))
    roles = lambda i: TPV.ROLES.get(i, ())  # noqa: E731
    pv = ProductValidation(w.engine, lambda: CLOCK, services_of=lambda pid: {}, human_roles=roles, workdir=tmp_path,
                           phase2=Phase2Product(w.engine, lambda: CLOCK, human_roles=roles))
    approvals = ApprovalService(w.engine)
    phase2_compat.attach(SimpleNamespace(engine=w.engine, approvals=approvals, clock=SimpleNamespace(iso=lambda: CLOCK),
                                         deployed_phase=2), pv, w.repo.host)
    w.ctl.checks.product_validation = lambda t, tree: pv.merge_check(TIC.PRJ)(t, tree)
    wk = IntegrationWorker(lambda pid: w.ctl, w.svc, job_of=job, clock=lambda: CLOCK, product=pv)

    def qa(extended):
        m, reg = manifest(extended), pv.registry(TIC.PRJ)
        reg.attest_obligations(m["checks"], TPV.QA)
        if reg.latest_active() is not None:
            reg.register(m, pv.requirements(TIC.PRJ), produced_by=TPV.QA)
        else:
            reg.register(m, pv.requirements(TIC.PRJ), produced_by=TPV.AGENT)

    def agent(branch, edits):                         # the scripted agent: a branch, a commit, a merge request
        sh(wc, "fetch", "-q", str(w.repo.host.repo), "main")
        sh(wc, "checkout", "-q", "-B", branch, "FETCH_HEAD")
        apply(wc, edits)
        sh(wc, "commit", "-q", "-am", branch)
        sh(wc, "push", "-q", str(w.repo.host.repo), branch)
        t, c = task(), sh(wc, "rev-parse", "HEAD")
        mr = w.request(t, c, branch)
        w.facts.ok(t, c)
        return mr

    qa(extended=True)
    mr = agent("s2-t2", S2_T2)
    (a,) = wk.work(TIC.PRJ)
    tree = w.ctl.requests[mr].integration.record["tree"]
    s = pv.current_merge_session(TIC.PRJ, tree)
    assert s.verdict == "PASS", s.record["reasons"]
    rec = pv.compat.record(TIC.PRJ, tree)[1]
    print("S2-T2:", a, rec["outcome"], rec["reasons"])
    assert a["action"] == "WAITING" and rec["outcome"] == "UNKNOWN"          # no recorded API baseline: the architect decides
    assert rec["qualification"] and rec["analyses"][0]["old_digest"] and rec["analyses"][0]["new_digest"]
    assert any("additions only" in x for x in rec["reasons"])
    (apr,) = a["owner_ask"]
    approvals.grant(apr, {"kind": "human", "id": "rita"}, approvals.record(apr)["binds_digest"])
    (a,) = wk.work(TIC.PRJ)
    assert a["action"] == "AUTHORISED", a
    w.d.drain()
    (a,) = wk.work(TIC.PRJ)
    assert a["action"] == "MERGED" and w.repo.host.tree_of(w.repo.host.head("main")) == tree, a
    merged = w.repo.host.head("main")
    assert merged != base

    mr = agent("hidden-abi-break", ABI_BREAK)
    (a,) = wk.work(TIC.PRJ)
    tree = w.ctl.requests[mr].integration.record["tree"]
    s = pv.current_merge_session(TIC.PRJ, tree)
    rec = pv.compat.record(TIC.PRJ, tree)[1]
    print("abi-break-unchanged-signature:", a, s.verdict, rec["outcome"], rec["reasons"])
    assert s.verdict == "PASS" and rec["outcome"] == "BREAKING" and rec["baseline"]             # behaviour alone sees nothing
    assert a["action"] == "REFUSED" and w.repo.host.head("main") == merged
