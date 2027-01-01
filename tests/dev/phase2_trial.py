"""What the scripted planner of the trial project submits when the plane runs phase 2 (C10: the design compiler derives the
obligations of both tiers and the order). Shared by test_integration_flow.TRIAL_SCRIPT and test_phase2_design.py."""
from __future__ import annotations

import copy

from asmh.verify.api import is_tested_command
from asmh.core.api import thaw
from tests.dev import test_integration_flow as IF


def iface(iid, kind, signature, realises, **sem):
    return {"id": iid, "kind": kind, "name": iid[3:].lower(), "location": f"src/{iid[3:].lower()}", "signature": signature,
            "consumes": [], "produces": [], "realises": list(realises), "requirement_nodes": ["RN-1"],
            "reuse": {"decision": "NEW"}, "status": "PROPOSED",
            "semantics": {"operation": iid, "postconditions": [f"{iid} answered as specified"], "errors": [],
                          "state_effects": [], "idempotent": True, "version": "1.0", **sem}}


def api(iid, op, realises, **sem):
    return iface(iid, "API_OPERATION", {"event_in": f"{iid}.requested", "operation": op, "event_out": f"{iid}.done"},
                 realises, **sem)


def cli(iid, command, realises):
    return iface(iid, "CLI_COMMAND", {"command": command, "arguments": ["path"], "exit_codes": [0, 1]}, realises)


def submission(p, interfaces, domain="GENERIC"):
    """The planner's design_compilation.submit: its interfaces, with the obligations and order the in-run coverage check
    asks of the author (one obligation per interface). The compiler reads none of those."""
    comp = IF.compilation(p, kind="API_OPERATION")
    ob = {**comp["test_obligations"][0]}
    ob.pop("launch_settings", None)
    decl = {c: e["name"] for e in comp.get("configuration") or () for c in e["criteria"]}
    obs = []
    for i in interfaces:
        groups = {}
        for c in i["realises"]:
            groups.setdefault(decl.get(c), []).append(c)
        obs += [dict(copy.deepcopy(ob), id=f"TO-{i['id'][3:]}{'-SET' if n else ''}", interfaces=[i["id"]], criteria=cs,
                     tier=1 if i["kind"] == "CLI_COMMAND" and not is_tested_command(i) else 2, **({"launch_settings": [n]} if n else {}))
                for n, cs in groups.items()]
    return dict(comp, domain_profile=domain, interfaces=interfaces, test_obligations=obs, implementation_order=[
        {"step": 1, "layer": "all", "interfaces": [i["id"] for i in interfaces]}])


def trial_design(p, t):
    """The planner's submission in the phase 2 trial: one interface per operation and per script."""
    text = {}
    for r in p.listing("requirement"):
        if r.state == "SUPERSEDED":                  # after a changed requirement the design realises the new version only
            continue
        for c in thaw(r.data).get("acceptance_criteria") or ():
            text[c["id"]] = c["when"]
    by = lambda *words: sorted(c for c, w in text.items() if any(x in w for x in words))      # noqa: E731
    comp = submission(p, [
        api("IF-ADD", "GET /add", by("/add")), api("IF-HEALTH", "GET /health", by("/health")),
        cli("IF-BUILD", "build.sh", by("build.sh is")), cli("IF-INSTALL", "install.sh", by("install.sh ARTIFACT"))])
    return [("design_compilation.submit", "artifact", {"compilation": comp})]


def trial_requirements(out):
    """The phase 1 trial's requirements with an observable health answer: the compiler gives every criterion a test of
    its own, and a test of "HTTP 200" alone passes on an empty product (the controller's vacuity check refuses it)."""
    for _kind, _target, body in out:
        for c in body.get("acceptance_criteria") or ():
            if c["when"] == "a client sends GET /health":
                c["then"] = 'the response is HTTP 200 with JSON body {"status": "UP"}'
    return out
