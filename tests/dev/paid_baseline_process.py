"""One start of the paid pipeline baseline as a process of its own, for tests/dev/test_ir2_vc_paid_restart.py: the real executor, paid gateway,
governed ledger and reservation registry. Stand-ins: the provider's transport and key, the identity and replay gates, the owner's two
signatures (tests/dev/test_p2_owner_paid_tool.py has those), the microVM session and the grade. No network, no cost. argv: JSON {work, reservation, die: [trial, "during the call" | "after the call"] | null, key, leak, price, provider: [first call, last call, what it answers],
silent: the agent makes no call, no_grader, env}."""
import json
import os
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT), str(ROOT / "tools")]
HOW = json.loads(sys.argv[1])
W = Path(HOW["work"])
os.environ["ASMH_RESERVATION_REGISTRY"] = str(W / "reg/consumed.json")

import pipeline_baseline as pb  # noqa: E402

from asmh.core.api import PolicyDenied  # noqa: E402
from asmh.evals import execution_identity, replay_gate  # noqa: E402
from asmh.evals.api import render_markdown  # noqa: E402
from asmh.security import reservation_registry  # noqa: E402
from asmh.security.gateway import Price  # noqa: E402
from tests.dev import owner_paid_tool  # noqa: E402

M, ENV, T = "claude-haiku-5-5", "sha256:" + HOW.get("env", "e") * 64, "md-table-injection"
ANSWER = json.dumps({"id": "m", "type": "message", "role": "assistant", "model": M, "content": [{"type": "text", "text": "hi"}],
                     "stop_reason": "end_turn", "stop_sequence": None, "usage": {"input_tokens": 3000, "output_tokens": 200}}).encode()
at, sent = [""], [0]
FAULTS = {"key": (401, "authentication_error", "invalid x-api-key"), "busy": (529, "overloaded_error", "Overloaded"),
          "credit": (400, "invalid_request_error", "Your credit balance is too low to access the Anthropic API."),
          "long": (400, "invalid_request_error", "messages.3.content: field too long")}


def dies(when):
    if HOW.get("die") and HOW["die"] == [at[0], when]:
        os._exit(9)


class Upstream(pb._Upstream):
    def __init__(self, profile):
        self.profile, self.https = profile, self.answer

    def answer(self, path, headers, body):
        with open(W / "provider.log", "a") as f:
            f.write("call\n")
        dies("during the call")
        sent[0] += 1
        first, last, what = HOW.get("provider") or (0, -1, "")
        if first <= sent[0] <= last:
            if what == "network":
                raise OSError("network is unreachable")
            status, kind, said = FAULTS[what]
            return status, "application/json", json.dumps({"type": "error", "error": {"type": kind, "message": said}}).encode()
        return 200, "application/json", ANSWER


def session(artefacts, rootfs, out, slot, seed, gw, timeout_s, workspace_size="2G"):
    at[0] = "/".join(out.parts[-5:-2])
    out.mkdir(parents=True, exist_ok=True)
    (out / "console.log").write_text(HOW.get("key", "k") if HOW.get("leak") == at[0] else "")
    if HOW.get("silent"):
        gw = SimpleNamespace(handle=lambda *a: (502,))
    try:
        status = gw.handle("/v1/messages", {}, json.dumps({"model": M, "max_tokens": 300, "messages": [
            {"role": "user", "content": "hi"}]}).encode())[0]
    except PolicyDenied:
        status = 403                                                       # as RoutedGateway.serve answers the guest
    dies("after the call")
    if status == 200:
        (seed / "task/made").write_text("x")
    drive = out / "workspace.ext4"
    drive.unlink(missing_ok=True)
    subprocess.run(["mkfs.ext4", "-q", "-F", "-d", str(seed), str(drive), "16M"], check=True, stderr=subprocess.DEVNULL)
    return {"workspace": drive, "environment_digest": ENV, "host_ip": "x", "vm": {"exit": 0, "timed_out": False, "seconds": 1}}


def grade(task, snaps, start, admitted):
    good = 1 in snaps and (snaps[1] / "made").exists()
    return {t: "passed" if good else "failed" for t in admitted}, {
        "sequence": {"strict_sequence_success": good, "final_state_success": good, "recovered": False, "per_step_success_rate": float(good),
                     "cumulative_regression_rate": 0.0, "cumulative_regression": []},
        "project": {"REQUIREMENT_COVERAGE": float(good), "BUILD_SUCCESS": good, "PUBLIC_INTERFACE_COMPATIBILITY": None,
                    "REPO_INTEGRATION": None, "COMPLETE_PRODUCT_SUCCESS": good, "required_obligations": []}}


def no_grader():
    raise pb.GraderUnavailable("no container engine")


def main():
    reservation_registry.WITNESS_ROOT = W / "wit"
    replay_gate.require_gate_pass = lambda **k: {"stand-in": 1}
    owner_paid_tool.require_owner = lambda *a, **k: {"stand-in": 1}
    execution_identity._VERIFIED = ({"stand-in": 1}, {})
    pb._Upstream, pb.grade_attempt, pb.visible_score = Upstream, grade, lambda *a: 0
    pb.file_secret, pb.read_secret_file = (lambda f: lambda: HOW.get("key", "k")), (lambda f: HOW.get("key", "k"))
    pb.require_grader, pb.be.agent_vm_session = no_grader if HOW.get("no_grader") else lambda: {"grader": "t"}, session
    r = HOW["reservation"]
    (W / "gov.json").write_text(json.dumps({"cap_usd": 60.0, "cap_decision": "test", "entries": [
        {"run": r, "purpose": "CR-0006 pipeline baseline (workflow kvm-bench-env.yml)", "workstream": "A", "reserved_usd": 4.0, "usd": None}]}))
    ex = pb.VmExecutor(W, W, W / "out", M, Price(*HOW.get("price", (1.0, 5.0))), "anthropic", W / "cache", reservation=r,
                       ledger_path=W / "gov.json")
    spec, verifier = pb.build_spec([T], M, 1.0, 5, "api.anthropic.com", pb.environment_digest(ENV, ex.grader))
    rep = pb.run_comparison(spec, ex, verifier, journal=pb.resumed(W / "out"), not_run=ex.not_run())
    trials = {f"{c['id']}/{t['trial']}": t for c in rep["configurations"] for t in c["trials"]}
    named = {k: {c["id"]: c[key] for c in rep["configurations"] if key in c} for k, key in (("lost", "lost_trials"), ("again", "trials_run_again"))}
    print("RESULT " + json.dumps({"status": rep["status"], "trials": trials, **named, "shown": render_markdown(rep),
                                  "money": ex.folder.account(sum(t["spend_usd"] for t in trials.values())),
                                  "held": {k: x["account"] for k, x in reservation_registry.claims().items()}}))


if __name__ == "__main__":
    main()
