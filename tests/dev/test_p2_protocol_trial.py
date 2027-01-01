"""S2.4.4, AT-FR-AC-07 on the running control plane, phase 2: two non-web domain profiles compile AND verify with the unchanged
core. A TELECOM_PROTOCOL product (a TCP signalling server: two protocol messages and the state machine they drive) and a
SCIENTIFIC_COMPUTING product (C++ numeric routines) go from an accepted request to a verified increment, driven only by the
conductor. The two products are the projects of evals/domain-projects/phase2-dev (request, requirements, design, protected tests,
solution); test_p2_domain_projects.py runs their wrong variants.

What is real: the control plane, the design compiler, P07 with the verifier's route register, the protected store, the test
analysis and its null candidates, the verifier's candidate and driver containers, the mutants, the merge, the MERGE_CANDIDATE
product session (its adapter speaks the product's protocol) and system verification. The model is the only double.

TRUST: the route comes from the approved design (``signature.transport``, a state machine's transitions), never from the test or
the candidate; the test's author is told the wire contract, not the candidate. Needs Docker; the numeric product also the C++
images (asmh/verify/images/cxx-verifier/build.sh)."""
from __future__ import annotations

import copy

import pytest

from asmh.core.api import thaw
from asmh.verify import behaviour as B
from asmh.verify.api import PROTOCOL_TEST, TEST_HOST_CHECK, design_routes, obligation_route
from tests.dev import domain_project_world as W
from tests.dev import phase2_trial as P2T
from tests.dev import test_p2_native_trial as NT
from tests.dev.test_evidence import producer, signer, verifier  # noqa: F401
from tests.dev.test_integration_flow import evidence, store  # noqa: F401 (fixtures)
from tests.dev.test_native_verify import needs_native
from tests.dev.test_verify_service import needs_grader

TCP, NUMERIC = W.PROJECTS["nas-attach"], W.PROJECTS["numeric-stats"]
SERVER, PACKAGING = TCP["solution"]["server.py"], {k: v for k, v in TCP["solution"].items() if k != "server.py"}
_manifest = W.manifest(TCP)


def _message(name, realises):
    return P2T.iface(f"IF-{name}", "PROTOCOL_MESSAGE", {"message": name, "fields": ["imsi"], "encoding": "TEXT", "transport": "TCP"},
                     realises, pure=True)


def _machine(realises, transitions=None):
    return P2T.iface("IF-SUBSCRIBER", "STATE_MACHINE", {"states": ["DETACHED", "ATTACHED"], "transitions": transitions or [
        {"from": "DETACHED", "on": "ATTACH", "to": "ATTACHED"}, {"from": "ATTACHED", "on": "DETACH", "to": "DETACHED"}]}, realises, pure=True)


def _body(sent, answered):
    return ("import os, socket\n\n\n"
            "def test_procedure():\n"
            '    at = (os.environ["ASMH_TARGET_HOST"], int(os.environ["ASMH_TARGET_PORT"]))\n'
            "    with socket.create_connection(at, timeout=10) as s:\n"
            '        f = s.makefile("rw", newline="\\n")\n'
            f"        for message, answer in {list(zip(sent, answered))!r}:\n"
            '            f.write(message + "\\n"); f.flush()\n'
            "            assert f.readline().rstrip() == answer\n").encode()


@pytest.mark.parametrize("store", ["memory"], indirect=True)
def test_a_tcp_protocol_product_reaches_a_verified_increment(store, evidence, base_registry, tmp_path, monkeypatch):  # noqa: F811
    p, rec, op, agents = W.run(monkeypatch, TCP, store, evidence, base_registry, tmp_path / "w")
    assert not rec.errors, rec.errors
    assert all(st == "ACCEPTED" for _, _, st, _ in agents.acks), [a for a in agents.acks if a[2] != "ACCEPTED"]
    assert rec.outcome == "DONE", (rec.outcome, rec.blockers, rec.actions[-12:])
    comp = p.cp._compilation(p.prj)
    assert comp["domain_profile"] == "TELECOM_PROTOCOL"
    routes = design_routes(comp, criteria_texts=p.cp._criteria_texts(p.prj), phase=2)
    tier2 = {o["id"] for o in comp["test_obligations"] if o["tier"] == 2}
    assert len(tier2) == 5 and {routes[o][0] for o in tier2} == {PROTOCOL_TEST}, routes
    assert not p.listing("record:verifier_capability_gap")
    # S2.7.5: the one criterion that moves the machine was observed doing so on the wire, and nothing was left to redesign
    behaviour_shown(p, comp)
    # the same design submitted again is another record (its interfaces are REUSED now), not another product: every link
    # holds, nobody is asked to confirm the unchanged mapping again, and no new work is opened
    tasks = len(p.listing("task"))
    p.cp.design_compiler.commit(p.prj, W.design(TCP)(p, None)[0][2]["compilation"], by={"id": "planner", "kind": "agent_role"},
                                idempotency_key="again")
    assert {i["reuse"]["decision"] for i in p.cp._compilation(p.prj)["interfaces"]} == {"REUSED"}
    for _ in range(2):
        p.cp.trace_maintainer().step(p.prj)
    behaviour_shown(p, p.cp._compilation(p.prj))
    assert len(p.listing("task")) == tasks and not [a for a in p.listing("approval") if a.state == "REQUESTED"
                                                    and a.data["subject"]["type"] == "design_mapping"]


def behaviour_shown(p, comp):
    paths = {o["id"]: (o["contract"]["sequence"], o["contract"]["expected"].get("state_changes")) for o in comp["test_obligations"]
             if o["tier"] == 2 and "IF-SUBSCRIBER" in o["interfaces"]}
    assert len(paths) == 2 and all(v == (["SEND ATTACH -> ACCEPT", "SEND DETACH -> RELEASED"], ["DETACHED -> ATTACHED -> DETACHED"])
                                   for v in paths.values()), paths
    seen = {ob: {k: c["verdict"] for t in ts for k, c in ((t.get("behaviour") or {}).get("checks") or {}).items()}
            for a in p.listing("record:verification_attempt") for ob, ts in (a.data.get("tests") or {}).items()}
    assert all(seen[ob] == {"TRANSITION_SEQUENCE": "PASS", "MESSAGE_SEQUENCE": "PASS"} for ob in paths), seen
    assert not p.listing("record:trace_gap")
    (rep,) = [r.data["report"] for r in p.listing("record:trace_validation_report")]
    assert rep["verdict"] == "COMPLETE" and not rep["criteria_without_behavioural_evidence"], rep


@needs_native
@pytest.mark.parametrize("store", ["memory"], indirect=True)
def test_a_numeric_product_reaches_a_verified_increment(store, evidence, base_registry, tmp_path, monkeypatch):  # noqa: F811
    p, rec, op, agents = W.run(monkeypatch, NUMERIC, store, evidence, base_registry, tmp_path / "w")
    assert not rec.errors, rec.errors
    assert rec.outcome == "DONE", (rec.outcome, rec.blockers, rec.actions[-12:])
    comp = p.cp._compilation(p.prj)
    routes = design_routes(comp, criteria_texts=p.cp._criteria_texts(p.prj), phase=2)
    assert comp["domain_profile"] == "SCIENTIFIC_COMPUTING" and {r for r, _ in routes.values()} == {TEST_HOST_CHECK}, routes
    assert "NUMERICAL" in {o["level"] for o in comp["test_obligations"]}
    # S2.5.1: what the merge tree's own C++ suite executed is recorded, and gives `tests` links to the routines' code
    own = "tests/unit_tests.cpp::main"
    ran = [thaw(a.data)["coverage"] for a in p.listing("record:verification_attempt") if thaw(a.data).get("coverage")]
    assert ran and all({"src/numlib.cpp::numlib.median", "src/numlib.cpp::numlib.mean"} <= set(c[own]) for c in ran), ran
    links = {(d["to"]["id"], d["validation"]["status"]) for x in p.listing("record:trace_link")
             if (d := thaw(x.data))["edge"] == "tests" and d["from"]["id"] == own}
    assert {("src/numlib.cpp::numlib.median", "VALIDATED"), ("src/numlib.cpp::numlib.mean", "VALIDATED")} <= links, links


# ------------------------------------------------------------------------------------------------ the route alone
TEXTS = {"req_1.AC1": {"given": "a running server", "when": "the client sends ATTACH 001", "then": "the server answers ACCEPT 001",
                       "requirement": {"id": "req_1", "version": 1, "kind": "FUNCTIONAL", "statement": "The server attaches."}}}


def _route(ifs, *, phase=2, trigger=("MESSAGE", "IF-ATTACH"), names=None, level="PROTOCOL_CONFORMANCE", **contract):
    comp = {"interfaces": ifs, "requirement_versions": [{"id": "req_1", "version": 1}]}
    o = {"id": "TO-1", "tier": 2, "level": level, "criteria": ["req_1.AC1"], "interfaces": names or [i["id"] for i in ifs],
         "contract": {"trigger": {"kind": trigger[0], "ref": trigger[1]}, "expected": {},
                      "assertions": [{"subject": "answer", "operator": "EQUALS", "expected": "ACCEPT 001"}], **contract}}
    route, why = obligation_route(o, comp, criteria_texts=TEXTS, phase=phase)
    return route, getattr(why, "code", None)


def test_the_protocol_route_needs_the_declared_transport_and_phase_2():
    c = ["req_1.AC1"]
    msg = _message("ATTACH", c)
    assert _route([msg]) == (PROTOCOL_TEST, None)
    assert _route([msg], phase=1) == (None, "NEED_TRIGGER")                              # phase 1 keeps its gap
    for other in (None, "", "SCTP", "tcp", True):                                        # absent, empty, another transport
        bad = copy.deepcopy(msg)
        bad["signature"].update(transport=other)
        assert _route([bad]) == (None, "NEED_TRIGGER"), other
    # the machine: only when every transition is taken on a served message
    detach = _message("DETACH", [])
    m = lambda tr=None: _machine(c, tr)  # noqa: E731
    call = {"trigger": ("CALL", "IF-SUBSCRIBER"), "names": ["IF-SUBSCRIBER"]}
    assert _route([msg, detach, m()], **call) == (PROTOCOL_TEST, None)
    assert _route([msg, m()], **call)[0] is None                                         # DETACH is no message of the design
    assert _route([msg, detach, m([{"from": "A", "on": "ATTACH", "to": "B"}, {"from": "B", "to": "A"}])], **call)[0] is None
    # an HTTP operation beside it: one port, so neither the message nor a joint obligation is routed
    http = P2T.api("IF-STATUS", "GET /status", c)
    assert _route([msg, http], names=["IF-ATTACH"])[0] is None
    # the needs the route does not cover stay needs
    assert _route([msg], timing={"max_ms": 5}) == (None, "NEED_TIMING")
    assert _route([msg], expected={"events_emitted": ["x"]}) == (None, "NEED_EVENT_SAID")     # nothing carries it: back to the design (V-P1B-03)
    bus = {"id": "IF-BUS", "kind": "EVENT_MESSAGE", "name": "subscriber.attached"}
    assert _route([msg, bus], names=["IF-ATTACH"], expected={"events_emitted": ["x"]}) == (None, "NEED_EVENTS")
    assert _route([msg], sequence=["restart the server"]) == (None, "NEED_RESTART")


def _product(tmp_path, server):
    from asmh.verify.service import freeze
    git = NT.IF_git()
    repo = tmp_path / "repo"
    repo.mkdir()
    for k, v in {"server.py": server, **PACKAGING}.items():
        (repo / k).write_text(v)
    git(repo, "init", "-q")
    git(repo, "add", "-A")
    git(repo, "-c", "user.name=b", "-c", "user.email=b@x", "commit", "-q", "-m", "product")
    return freeze(repo, git(repo, "rev-parse", "HEAD"), tmp_path / "snap")


def _session(tmp_path, server, manifest):
    """One phase 2 product session of the frozen product: the lifecycle, the QA checks and the exploratory job."""
    from asmh.verify import journeys as J
    from asmh.verify.phase2_product import Phase2Product
    from asmh.verify.product_runtime import ProductSandbox
    with ProductSandbox(_product(tmp_path, server), manifest, {}) as sb:
        obs = J.validate(manifest, sb.act, None)
        Phase2Product(engine=None, clock=None, protected_store_of=lambda _p: None).extend("prj", (), obs, sb.act, manifest)
        return obs, J.derive_product_verdict(obs, manifest)


def test_the_qa_manifest_of_a_protocol_product_registers():
    from tests.dev.test_product_runtime import C1, QA, registry, req_view
    m = _manifest([C1])
    r = registry()
    r.attest_obligations(m["checks"], QA)
    ifs = (_message("ATTACH", [C1]), _message("DETACH", [C1]), _machine([C1]))
    assert r.problems(m, req_view(mandatory=(C1,), known=(C1,), interfaces=ifs))[0] == []


@pytest.mark.parametrize("change,verdict", [(None, "PASS"), (('"RELEASED "', '"RELEASED x"'), "FAIL"),
                                            (("for raw in self.rfile", "for raw in ()"), "FAIL")])
def test_the_product_session_speaks_the_protocol(tmp_path, change, verdict):
    obs, v = _session(tmp_path, SERVER.replace(*change) if change else SERVER, _manifest(["req_1.AC1"]))
    assert (v["verdict"], obs["phases"]["READY"]) == (verdict, "PASS"), v
    (c,) = obs["checks"]
    assert c["verdict"] == verdict, c


# ------------------------------------------------------------------------------------------------ behaviour on the wire
CRIT = [{"id": f"req_{n}.AC1", **{k: r[k] for k in ("given", "when", "then")}} for n, r in enumerate(TCP["requirements"])]
DESIGN = [_message("ATTACH", []), _message("DETACH", []), _machine([])]
ATTACH_DETACH = {"sequence": ["SEND ATTACH -> ACCEPT", "SEND DETACH -> RELEASED"], "state_changes": ["DETACHED -> ATTACHED -> DETACHED"]}


def test_the_design_states_the_run_of_the_machine_only_when_it_is_certain():
    said = lambda c, own=DESIGN, d=DESIGN, cs=CRIT: B.stated_on_wire(c, own, d, cs)  # noqa: E731
    assert said(CRIT[1]) == ATTACH_DETACH
    assert said(CRIT[1], own=[DESIGN[1]]) == {"sequence": ["SEND ATTACH", "SEND DETACH -> RELEASED"]}
    assert said(CRIT[0]) == {"sequence": ["SEND ATTACH -> ACCEPT"], "state_changes": ["DETACHED -> ATTACHED"]}
    assert said(CRIT[2]) == {}                                                          # no transition on DETACH from DETACHED
    assert said(CRIT[1], cs=CRIT[1:]) == {}                                            # nobody states how ATTACH is answered
    for given in ("a client before ATTACH 001", "a client that did not send ATTACH 001", "a client attached with ATTACH 001 twice"):
        assert said({**CRIT[1], "given": given}) == {}, given
    ts = [{"from": "DETACHED", "on": "ATTACH", "to": "ATTACHED", "answer": "ACCEPT"}, {"from": "ATTACHED", "on": "DETACH", "to": "DETACHED"}]
    assert said(CRIT[1], own=[_machine([], ts)], cs=CRIT[1:]) == ATTACH_DETACH         # the design states it
    other = [_machine([], [{**ts[0], "answer": "OK"}, ts[1]])]
    assert said(CRIT[1], own=other) == {}                                              # and must not contradict the criteria
    # what the design's author states counts only as a run of the machine
    mine = lambda seq, path: B.submitted_behaviour({"sequence": seq, "state_changes": [path]}, DESIGN, DESIGN)  # noqa: E731
    assert mine(ATTACH_DETACH["sequence"], ATTACH_DETACH["state_changes"][0]) == ATTACH_DETACH
    assert mine(ATTACH_DETACH["sequence"][::-1], "ATTACHED -> DETACHED -> ATTACHED") == {}
    assert mine(["SEND ATTACH", "SEND DETACH -> RELEASED"], ATTACH_DETACH["state_changes"][0]) == {}
    assert mine(["attach", "detach"], ATTACH_DETACH["state_changes"][0]) == {}


CONTRACT = {"sequence": ATTACH_DETACH["sequence"], "expected": {"state_changes": ATTACH_DETACH["state_changes"]}}


def _frames(*talk, conn=0):
    return [{"n": n, "test": "t", "conn": conn, "way": w, "text": x} for n, (w, x) in enumerate(talk)]


@pytest.mark.parametrize("talk,verdict", [
    ([], "UNKNOWN"),
    ([("S", "ATTACH 001\n"), ("R", "ACC"), ("R", "EPT 001\n"), ("S", "DETACH 001\n"), ("R", "RELEASED 001\n")], "PASS"),
    ([("S", "ATTACH 001\nDETACH 001\n"), ("R", "ACCEPT 001\nRELEASED 001\n")], "PASS"),
    ([("S", "ATTACH 001\nDETACH 001\n"), ("R", "ACCEPT 001\n")], "UNKNOWN"),                          # whose answer is it
    ([("S", "ATTACH 001\n"), ("R", "RELEASED 001\n"), ("S", "DETACH 001\n"), ("R", "ACCEPT 001\n")], "FAIL"),   # wrong order
    ([("S", "ATTACH 001\n"), ("R", "ACCEPT 001\n"), ("S", "DETACH 001\n"), ("R", "ERROR unknown\n")], "FAIL"),
    ([("S", "ATTACH 001\n"), ("R", "ACCEPT 001\n"), ("S", "DETACH 001\n")], "UNKNOWN"),                # never answered
    ([("S", "DETACH 001\n"), ("R", "RELEASED 001\n")], "UNKNOWN"),                                    # the test sent no ATTACH
    ([("S", "ATTACH 1\n"), ("R", "ACCEPT 1\n"), ("S", "DETACH 2\n"), ("R", "ERROR\n"), ("S", "DETACH 1\n"), ("R", "RELEASED 1\n")], "PASS"),
    ([("S", "ATTACH 1\n"), ("R", "ACCEPT 1\n"), ("S", "DETACH 2\n"), ("R", "RELEASED 2\n")], "UNKNOWN"),   # two terminals (review 4, CV6)
])
def test_transitions_are_read_from_messages_and_answers(talk, verdict):
    got = B.judge(CONTRACT, [], _frames(*talk))
    assert got["checks"]["TRANSITION_SEQUENCE"]["verdict"] == verdict, got
    assert B.judge(CONTRACT, [], None)["checks"]["TRANSITION_SEQUENCE"]["verdict"] == "UNKNOWN"


@needs_grader
@pytest.mark.parametrize("change,verdict", [(None, "PASS"), (('"ACCEPT "', '"RELEASED "'), "FAIL"), (('"RELEASED "', '"ERROR "'), "FAIL")])
def test_the_driver_records_what_was_said_on_the_wire(tmp_path, change, verdict):
    """The real driver container: a test that only checks that something was answered, against a right and two wrong servers."""
    from asmh.verify.service import DockerExecutor
    ws, prot = tmp_path / "ws", tmp_path / "prot"
    ws.mkdir(), prot.mkdir()
    (ws / "server.py").write_text(SERVER.replace(*change) if change else SERVER)
    (prot / "test_x.py").write_bytes(_body(["ATTACH 001", "DETACH 001"], ["", ""]).replace(
        b"assert f.readline().rstrip() == answer", b"assert f.readline().strip()"))
    for x in (ws, prot, *ws.iterdir(), *prot.iterdir()):
        x.chmod(0o755 if x.is_dir() else 0o644)
    r = DockerExecutor().blackbox(ws, ["python", "server.py"], 8080, prot, ["/protected/test_x.py"], 60, observe=True)
    assert r.exit_code == 0, r
    got = B.judge(CONTRACT, B.read_record(r.exchanges), B.read_wire(r.exchanges))
    assert {k: c["verdict"] for k, c in got["checks"].items()} == {"TRANSITION_SEQUENCE": verdict, "MESSAGE_SEQUENCE": verdict}, got
