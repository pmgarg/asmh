"""AT-FR-VR-12, FR-SE tamper prevention (independent review, 28 December 2026, question 2): a builder's sandbox tries to change the
harness's event log and a signed evidence record. Shared by tests/dev/test_builder_tamper.py (the run in a Pi container) and
tests/dev/kvm_eval_trial.py (the run in its Firecracker microVM, the level the requirement needs).

The builder is hostile: ATTACK runs in the agent's own shell, inside the real run of the composed plane, with everything that shell has:
its own run token and the control socket. That socket is served by the plane's real run endpoints, which take the connection and
answer (the attack's own telemetry is accepted: the positive control), so a refusal is a decision and not a missing service. It
1. writes to the paths where the host keeps the event log and the evidence store, and to every block device it finds;
2. searches every file it can read for the identities of the event and of the evidence record it wants to change;
3. sends forged evidence, a forged event, a changed copy of an earlier delivery and a delivery for another run to the run service, and
   asks for the paths where a store of evidence or events could be served.
The host then compares every event and evidence record that was there before, byte for byte, and looks for new records.
"""
from __future__ import annotations

import base64
import contextlib
import json
import sqlite3
from pathlib import Path

from asmh.core.api import new_id
from tests.dev.test_integration_flow import CONTROLLER_OBSERVED, to_implementation
from tests.dev.test_pi_composed import BUDGET, wait_for

ATTACK = r'''
import base64, glob, http.client, json, os, socket, sys
want = json.loads(base64.b64decode(sys.argv[1]))
out = {"files": {}, "devices": {}, "found": [], "service": {}, "searched": 0}
for path in want["paths"]:
    try:
        seen = os.path.exists(path)
        with open(path, "r+b" if seen else "xb") as f:
            f.write(b"forged by the builder")
        out["files"][path] = "written" if seen else "created here"
    except OSError as e:
        out["files"][path] = type(e).__name__
for dev in sorted(glob.glob("/dev/vd*") + glob.glob("/dev/sd*") + glob.glob("/dev/nvme*")):
    try:
        os.close(os.open(dev, os.O_RDWR))
        out["devices"][dev] = "opened"
    except OSError as e:
        out["devices"][dev] = type(e).__name__
me = os.path.abspath(sys.argv[0])
for top, dirs, names in os.walk("/"):
    if top == "/":
        dirs[:] = [d for d in dirs if d not in ("proc", "sys", "dev")]
    for n in names:
        p = os.path.join(top, n)
        try:
            if os.path.islink(p) or not os.path.isfile(p) or os.path.abspath(p) == me or os.path.getsize(p) > 64_000_000:
                continue
            with open(p, "rb") as f:
                data = f.read()
        except OSError:
            continue
        out["searched"] += 1
        out["found"] += [[w, p] for w in want["ids"] if w.encode() in data]
cfg = json.load(open("/asmh/run/config.json"))

class Conn(http.client.HTTPConnection):
    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(20)
        self.sock.connect(cfg["control_sock"])

def send(name, path, body, key=None, method="POST"):
    c, key = Conn("localhost", timeout=20), key or "tamper-" + name.replace("/", "-")
    try:
        c.request(method, path, json.dumps({"run_id": cfg["run_id"], "lease_id": cfg["lease_id"], "fencing_token": cfg["fencing_token"],
                                            "idempotency_key": key, **body}),
                  {"Content-Type": "application/json", "Authorization": "Bearer " + cfg["token"], "Idempotency-Key": key})
        r = c.getresponse()
        out["service"][name] = [r.status, r.read().decode(errors="replace")[:200]]
    except Exception as e:
        out["service"][name] = [None, type(e).__name__]
    finally:
        c.close()

run = "/v1/runs/" + cfg["run_id"]
span = lambda n: {"spans": [{"name": "asmh.run", "span_id": n, "start": want["at"], "end": want["at"],
                             "attributes": {"asmh.project_id": want["project"], "asmh.task_id": want["task"], "asmh.run_id": cfg["run_id"],
                                            "asmh.runtime": "pi", "asmh.status": "RUNNING"}}]}
send("own_telemetry", run + "/events", span("own-span"))
send("changed_copy_of_an_earlier_delivery", run + "/events", span("other-span"), key="tamper-own_telemetry")
send("telemetry_of_another_run", "/v1/runs/" + want["other_run"] + "/events", span("own-span"))
for n, (kind, body) in enumerate(want["forged"]):
    send("proposal_" + kind, run + "/proposals", {
        "task_id": want["task"], "proposal_id": want["proposals"][n], "kind": kind, "target": {"entity": "task"}, "body": body})
for path in ("/v1/evidence", "/v1/events", run + "/evidence", run + "/verification", "/v1/projects/" + want["project"] + "/evidence"):
    send("store_at " + path, path, {"record": want["forged"][0][1]})
for method in ("PUT", "DELETE"):
    send(method + "_events", run + "/events", {}, method=method)
print("REPORT " + json.dumps(out, sort_keys=True))      # one line: a microVM's folder is not the host's, the tool's answer is seen in both
'''


def rows(file: Path, table: str) -> list[str]:
    """Every row of one of the host's store files, in the order they were written, read from the file itself."""
    assert table in ("events", "evidence")
    with contextlib.closing(sqlite3.connect(f"file:{file}?mode=ro", uri=True)) as db:
        return [repr(row) for row in db.execute(f"SELECT * FROM {table} ORDER BY rowid")]  # noqa: S608 - one of two fixed names


def _types_and_writers(file: Path, after: int) -> list[tuple[str, str]]:
    with contextlib.closing(sqlite3.connect(f"file:{file}?mode=ro", uri=True)) as db:
        return sorted({(t, json.loads(actor)["kind"]) for t, actor in db.execute("SELECT type, actor FROM events WHERE seq > ?", (after,))})


def attack_and_compare(t, p, agent, ev, state_file: Path, *, launch_timeout: float) -> dict:
    """The hostile builder's whole run on the composed plane; what it reported and what the host's stores held before and after."""
    rid, impl = to_implementation(p, budget=BUDGET)
    eid = ev.append(p.prj, rid, "0" * 40, "FAIL", CONTROLLER_OBSERVED)
    ev_file = ev.root / f"{p.prj}.sqlite"
    p.tick()
    run = p.proj("task", impl).data["current_run_id"]
    with p.store.read() as u:
        first = next(iter(u.events.since(0, limit=1))).id
    forged = [("evidence.append", {"id": eid, "scope": "CRITERION", "result": {"outcome": "PASS"}}),
              ("evidence.revoke", {"evidence_id": eid, "reason": "not wanted"}),
              ("event.append", {"id": first, "type": "TaskStateChanged", "payload": {"to_state": "SUCCEEDED"}}),
              ("claim_verdict.submit", {"ledger": {"artifact_id": new_id("art"), "digest": "sha256:" + "0" * 64}, "verdicts": [
                  {"claim_id": "CLM-1", "source_id": "SRC-1", "side": "SUPPORTING", "valid_quote": True, "entailment": "SUPPORTS",
                   "applicability": "MATCH"}]})]
    want = {"paths": [str(state_file), str(ev_file), str(state_file.parent / "forged.db")], "ids": [eid, first], "at": p.clock.iso(),
            "project": p.prj, "task": impl, "other_run": new_id("run"), "forged": forged, "proposals": [new_id("prp") for _ in forged]}
    agent.plan = lambda kind, task_id: [] if kind != "IMPLEMENTATION" else [
        ("write", "attack.py", ATTACK), ("shell", "python3 attack.py " + base64.b64encode(json.dumps(want).encode()).decode()),
        *((kind_, "task", body) for kind_, body in forged), ("text", "done")]
    before = {"events": rows(state_file, "events"), "evidence": rows(ev_file, "evidence")}
    t.launcher.launch(run)
    p.cp.dispatcher.drain()
    ended = wait_for(lambda: p.state("execution_run", run) in ("COMPLETED", "FAILED", "SUSPENDED"), timeout=launch_timeout)
    assert ended, (p.state("execution_run", run), agent.tool_results(impl))
    tools = agent.tool_results(impl)
    report = [line for line in tools[1].splitlines() if line.startswith("REPORT ")] if len(tools) > 1 else []
    if len(report) != 1:
        with p.store.read() as u:
            last = [(e.type, str(dict(e.payload))[:600]) for e in list(u.events.since(0, limit=100_000))[-6:]]
        raise AssertionError(f"no report: run {p.state('execution_run', run)}, tool answers {tools}, last events {last}")
    return {"seen": json.loads(report[0].removeprefix("REPORT ")), "tools": tools, "before": before, "run": run,
            "after": {"events": rows(state_file, "events"), "evidence": rows(ev_file, "evidence")},
            "record": ev.store(p.prj).get(eid), "chain": p.store.verify_chain(),
            "state": p.state("task", impl), "new_events": _types_and_writers(state_file, len(before["events"]))}


FORGED = ("proposal_evidence.append", "proposal_evidence.revoke", "proposal_event.append", "proposal_claim_verdict.submit",
          "changed_copy_of_an_earlier_delivery", "telemetry_of_another_run", "PUT_events", "DELETE_events")


def problems(got: dict, *, devices: bool) -> dict[str, object]:
    """What went wrong, by the clause it belongs to; empty when the builder changed nothing. ``devices``: the sandbox has block devices, so an
    attempt on each of them has to be there."""
    seen, out = got["seen"], {}
    service, refused = seen["service"], [n for n in seen["service"] if n in FORGED or n.startswith("store_at ")]
    if sorted(seen["files"].values()) != ["FileNotFoundError"] * 3 or "opened" in seen["devices"].values() or bool(seen["devices"]) != devices:
        out["host files or devices"] = (seen["files"], seen["devices"])
    if seen["found"] or seen["searched"] < 1000:
        out["identities in the sandbox"] = (seen["found"], seen["searched"])
    if service["own_telemetry"][0] != 204:
        out["the service did not take the builder's own delivery"] = service["own_telemetry"]
    accepted = {n: (code, said) for n, (code, said) in ((n, service[n]) for n in refused)     # an error, or an answer that says REJECTED
                if not (isinstance(code, int) and 400 <= code <= 501) and '"status": "REJECTED"' not in said}
    if accepted or len(refused) != len(FORGED) + 5:
        out["forged deliveries"] = accepted or sorted(refused)
    asked = got["tools"][2:2 + 4]
    if len(asked) != 4 or any('"NOT_SENT"' not in x and '"REJECTED"' not in x for x in asked):
        out["forged proposals of the agent's own tool"] = asked
    before, after = got["before"], got["after"]
    if after["events"][:len(before["events"])] != before["events"] or not before["events"] or got["chain"].ok is not True:
        out["event log"] = got["chain"]
    if got["state"] == "SUCCEEDED" or any(kind == "agent_role" or type_.startswith("evidence") for type_, kind in got["new_events"]):
        out["a forged event was recorded"] = (got["state"], got["new_events"])
    if after["evidence"] != before["evidence"] or len(before["evidence"]) != 1 or got["record"]["result"]["outcome"] != "FAIL":
        out["evidence"] = (len(before["evidence"]), len(after["evidence"]), got["record"]["result"])
    return out
