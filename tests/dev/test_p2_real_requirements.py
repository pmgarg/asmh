"""A whole scripted trial, at $0, on the requirements a real model wrote (paid run 51946599942, round 4), the four the owner's
review could not pass written as the author is told since: the scripted trial's own seven short requirements never met the texts
the routing, the coverage check and the test analysis read in a paid run."""
from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

from asmh.req.api import criterion_facets
from asmh.verify.test_analysis import analyse
from tests.dev import test_integration_flow as F
from tests.dev.phase2_trial import api, cli, submission
from tests.dev.test_cp23_fix2_review import _composed
from tests.dev.test_integration_flow import evidence, producer, signer, verifier  # noqa: F401 (fixtures)

REAL = json.loads((Path(__file__).parent / "data" / "p2_real_requirements.json").read_text())
CALL = re.compile(r"\b(GET|POST|PUT|DELETE) (/[^\s,;()]*)")
STATUS = re.compile(r"status(?:es)? (?:is|are) (\d{3})")


def grouped(reqs: list) -> list:
    """The same requirements as the author is told to write them since (CRITERION_COUNT_RULE): requests that get the same answer
    for the same reason in one criterion, whose When names every one of them."""
    out = []
    for r in reqs:
        by: dict = {}
        for c in r["acceptance_criteria"]:
            by.setdefault((c["given"], c["then"]) if c["when"].startswith("a client sends") else len(by), []).append(c)
        out.append({**r, "acceptance_criteria": [cs[0] if len(cs) == 1 else {
            "given": cs[0]["given"], "when": "a client sends each of " + "; ".join(c["when"].removeprefix("a client sends ") for c in cs),
            "then": cs[0]["then"].replace("the response status is", "every response status is").replace("the body does", "no body does")
                                 .replace("no body does not contain", "no body contains")} for cs in by.values()]})
    return out


def elicitation_of(reqs):
    def elicitation(p, t):
        return drafts(p, reqs)
    return elicitation


def drafts(p, reqs):
    return [("requirement.draft", "artifact", {
        "title": r["title"], "statement": r["statement"], "kind": "FUNCTIONAL", "priority": "MANDATORY",
        "acceptance_criteria": r["acceptance_criteria"], "prohibitions": r.get("prohibitions", []),
        "source_refs": F._cite(p, *r["parts"]), "assumption_ids": []}) for r in reqs] + [
            ("elicitation_report.submit", "artifact", {"report": F.elicitation_report(p.prj)})]


def criteria(p) -> dict:
    return {c["id"]: c for r in p.listing("requirement") for c in F.thaw(r.data).get("acceptance_criteria") or ()}


def interface_of(c: dict) -> str:
    """Where a planner puts a criterion: on the script its When runs, else on the operation it calls (another path: on /add)."""
    if "build.sh" in c["when"] or "tarball is extracted" in c["when"]:
        return "IF-BUILD"
    if "install.sh" in c["when"] + c["given"]:
        return "IF-INSTALL"
    return "IF-HEALTH" if "/health" in CALL.search(c["when"]).group(2) else "IF-ADD"


def design(p, t):
    on: dict[str, list] = {}
    for cid, c in sorted(criteria(p).items()):
        on.setdefault(interface_of(c), []).append(cid)
    return [("design_compilation.submit", "artifact", {"compilation": submission(p, [
        api("IF-ADD", "GET /add", on["IF-ADD"]), api("IF-HEALTH", "GET /health", on["IF-HEALTH"]),
        cli("IF-BUILD", "build.sh", on["IF-BUILD"]), cli("IF-INSTALL", "install.sh", on["IF-INSTALL"])])})]


GIVEN = re.compile(r"\b(GET) (/[^\s,()]*)(?: on port 8080)? answers (?:200|with the body (\{.*?\}))")


def body_of(c: dict) -> bytes:
    """The test an author writes who follows the rules it is told (task_context, "How to deliver this protected test", 4): the
    interface's own operation, what the Given says the product already does, every request of the When, every value of the Then."""
    def call(method, path, status, answer=None, headers=None):
        out = [f"    status, text = _call({method!r}, {path!r}, {headers or {}!r})", f"    assert {status}"]
        return out + ([f"    assert json.loads(text)['sum'] == {json.loads(answer)['sum']!r}"] if answer else [])
    lines = ["import json, os, urllib.error, urllib.request", "", "", "def _call(method, path, headers):",
             "    req = urllib.request.Request(os.environ['ASMH_TARGET'] + path, method=method, headers=headers)",
             "    try:", "        with urllib.request.urlopen(req, timeout=10) as r:", "            return r.status, r.read().decode()",
             "    except urllib.error.HTTPError as e:", "        return e.code, e.read().decode()", "", "", "def test_criterion():",
             "    # " + " / ".join(c[k] for k in ("given", "when", "then"))]
    own = "/health" if interface_of(c) == "IF-HEALTH" else "/add"
    if not any(own in path for path in (*(x[1] for x in GIVEN.findall(c["given"])), *(x[1] for x in CALL.findall(c["when"])))):
        lines += call("GET", "/add?a=2&b=3", "status == 200", '{"sum": 5}')
    for method, path, answer in GIVEN.findall(c["given"]):
        lines += call(method, path, "status == 200", answer)
    want, head = STATUS.search(c["then"]), re.search(r"header (\w+): ([\w -]+)", c["when"])
    answer = re.search(r"JSON body is (\{.*?\})", c["then"])
    for method, path in CALL.findall(c["when"]):
        lines += call(method, path, f"status == {want[1]}" if want else "400 <= status <= 599", answer and answer[1],
                      {head[1]: head[2]} if head else None)
        if 'contain "sum"' in c["then"] or 'contains "sum"' in c["then"]:
            lines.append("    assert 'sum' not in text")                       # of every answer, not of the last one only
    for method, path in CALL.findall(c["then"]):                              # "a following GET /add?... answers with the body"
        lines += call(method, path, "status == 200", re.search(r"with the body (\{.*?\})", c["then"])[1])
    return ("\n".join(lines) + "\n").encode()


def author(p, t):
    from tests.dev.test_verify_protected_store import ptest
    d = F.thaw(t.data)
    o = p.cp._obligation(p.prj, d["test_order"]["obligation_id"])
    c = o["criteria"][0]
    body = body_of(criteria(p)[c])
    req = next(r for r in d["requirement_refs"] if r["id"] == c.split(".")[0])
    test = ptest(criterion=c, req=req["id"], oid=o["id"], interface=o["interfaces"][0], project_id=p.prj, mode="BLACK_BOX", body=body)
    test["requirement"]["version"], test["authoring"]["job_task_id"] = req["version"], t.entity_id
    if o.get("launch_settings"):
        test["launch"] = {"settings": {n: "8099" for n in o["launch_settings"]}}
    if "0 files" in criteria(p)[c]["then"]:
        test["disk"] = {"scope": "working_directory", "start": "empty", "created": [], "changed": [], "removed": []}
    return [("protected_test.submit", "artifact", {"test": test}, [body])]


@pytest.mark.parametrize("reqs, tests", [(REAL, 30), (grouped(REAL), 17)], ids=["as the model wrote them", "grouped"])
def test_the_test_of_each_real_criterion_is_taken_by_the_rules_of_the_test_review(reqs, tests):
    """The same bodies as below without the trial: a rule that refuses one of them stops a paid run in its design stage."""
    seen = 0
    for c in (dict(c, id=f"R{i}.AC{k}") for i, r in enumerate(reqs) for k, c in enumerate(r["acceptance_criteria"])):
        op = {"IF-HEALTH": "GET /health", "IF-ADD": "GET /add"}.get(interface_of(c))
        if op is None:
            continue
        seen, f = seen + 1, criterion_facets(c)
        contract = {"trigger": {"kind": "CALL", "ref": "IF-1"}, "assertions": []}
        rec = {"mode": "BLACK_BOX", "criterion": c["id"], "interface": "IF-1", "contract": contract}
        if "0 files" in c["then"]:
            rec["disk"] = {"scope": "working_directory", "start": "empty", "created": [], "changed": [], "removed": []}
        a = analyse(rec, body_of(c), {"id": "TO-1", "tier": 2, "level": 2, "criteria": [c["id"]], "interfaces": ["IF-1"], "contract": contract},
                    {"interfaces": [{"id": "IF-1", "kind": "API_OPERATION", "signature": {"operation": op}}]}, criteria_texts={c["id"]: c},
                    values=f["then_values"], polarity=next((x for x in ("REFUSAL", "ERROR") if x in f["polarity"]), None))
        assert {k: v["detail"] for k, v in a["checks"].items() if v["ok"] is False and k != "route"} == {}, c
    assert seen == tests


@pytest.mark.parametrize("reqs, tests", [(REAL, 30), (grouped(REAL), 17)], ids=["as the model wrote them", "grouped"])
def test_the_real_models_requirements_reach_a_merged_verified_product(evidence, base_registry, tmp_path, reqs, tests):
    script = {**F.TRIAL_SCRIPT, "ELICITATION": elicitation_of(reqs), "DESIGN": design, "VERIFICATION_JOB": author}
    store, (p, rec, op, agents) = _composed(evidence, base_registry, tmp_path, None, script=script, rounds=120)
    try:
        refused = [a for a in agents.acks if a[2] != "ACCEPTED"]
        with p.store.read() as u:
            left = [(o.effect, o.state) for o in u.outbox.items() if o.state != "DONE"]
        assert rec.outcome == "DONE", json.dumps([rec.outcome, rec.final_state, refused[:6], rec.blockers, rec.errors[-6:], left[:40]],
                                                 default=str, indent=1)
        # one author per criterion a request can show, and one per interface (its own obligation, FR-VR-23): what the paid run spends most
        # of its money on
        jobs = [(t.state, F.thaw(t.data).get("test_order"), F.thaw(t.data).get("reason")) for t in p.tasks("VERIFICATION_JOB")]
        assert len(jobs) == tests + len(["IF-HEALTH", "IF-ADD"]), json.dumps(jobs, default=str, indent=1)
    finally:
        store.close()
