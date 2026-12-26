"""Findings of the internal review about words of a criterion that decide something, and values of an answer that broke a digest:
SW1-04, SW1-05, SW1-13, SW1-19, SW2-02."""
import json

import pytest

from asmh.arch import compiler as K
from asmh.verify import behaviour as B
from asmh.verify.capabilities import criterion_text_entry, obligation_route
from asmh.verify.jcs_values import decode, encode
from asmh.verify.product_validation import digest
from asmh.verify.quality_route import measures
from asmh.verify.test_plan import nfr_of_requirement

RID = "REQ-0001"
CID = f"{RID}.AC1"


# ------------------------------------------------------------------------------------------------ SW1-04: the operator of a derived assertion
def routed(then, kind="API_OPERATION"):
    """(operator, its route in phase 2) of the obligation the compiler derives for a criterion one interface realises."""
    cli = kind == "CLI_COMMAND"
    i = {"id": "IF-1", "kind": kind, "name": "notes add", "realises": [CID], "binding": {"language": "python"},
         "signature": {"command": "notes add", "operation": "notes add"} if cli else {"method": "GET", "path": "/x", "operation": "GET /x"}}
    a = K._assertion(then, [i])
    ob = {"id": "TO-1", "tier": 1 if cli else 2, "level": "SYSTEM", "criteria": [CID], "interfaces": ["IF-1"],
          "scenario_step": f"x: given a folder; when the call is made; then {then}",
          "contract": {"preconditions": ["a folder"], "fixtures": [], "inputs": {}, "trigger": {"kind": K._trigger(kind), "ref": i["signature"]["operation"]},
                       "sequence": ["the call is made"], "expected": {}, "assertions": [a],
                       "polarity": "NEGATIVE" if K.refusal(then) else "POSITIVE", "cleanup": []}}
    texts = {CID: criterion_text_entry({"id": CID, "given": "a folder", "when": "the call is made", "then": then}, RID, 1,
                                       {"kind": "FUNCTIONAL", "statement": "The tool keeps notes"})}
    comp = {"interfaces": [i], "test_obligations": [ob], "requirement_versions": [{"id": RID, "version": 1}]}
    route, why = obligation_route(ob, comp, criteria_texts=texts, phase=2)
    return a["operator"], route or str(why)


@pytest.mark.parametrize("then", [
    "it prints an error and exits with status 2", "an invalid date is refused with exit status 2", "no error is printed", "it prints the note number",
    "it exits with status 2 and prints that the title is missing", "the command fails", "it prints the event and the notification"])
def test_a_commands_outcome_is_the_text_and_the_status_it_leaves(then):
    assert routed(then, "CLI_COMMAND") == ("EQUALS", "PRODUCT_JOURNEY")


@pytest.mark.parametrize("then", [
    "the answer lists the event", "the list of events is empty", "the notification settings are shown", "the answer is 201 and names the event",
    "the answer says that the letter is sent", "the answer has no errors", "HTTP 200 and the field failed is 3", "the request is refused with HTTP 409",
    "HTTP 404 with an error message"])
def test_words_of_the_data_give_an_operation_no_event_to_observe(then):
    op, route = routed(then)
    assert op != "EMITS" and route == "BLACK_BOX_TEST", (op, route)


def test_only_a_message_kind_emits():
    message = {"id": "IF-M", "kind": "PROTOCOL_MESSAGE", "signature": {}}
    assert K._assertion("the server sends READY", [message])["operator"] == "EMITS"
    assert K._assertion("the server sends READY", [{"id": "IF-1", "kind": "API_OPERATION", "signature": {}}])["operator"] == "EQUALS"


@pytest.mark.parametrize("then, want", [
    ("the request is refused with HTTP 409", True), ("HTTP 404 with an error message", True), ("the card is refused", True), ("the call raises ValueError", True),
    ("an error is shown and nothing is stored", True), ("the login fails", True), ("it prints an error and exits with status 2", True), ("access is denied", True),
    ("HTTP 200 and the field error is null", False), ("HTTP 200 and the field failed is 3", False), ("no error is printed", False), ("the answer has no errors", False),
    ("the request is not rejected", False), ("the error rate is shown", False), ("the relative error is below 1e-6", False), ("it ends without an error", False)])
def test_a_refusal_is_one_only_where_the_criterion_says_so(then, want):
    assert K.refusal(then) is want


# ------------------------------------------------------------------------------------------------ SW1-05: the state path of a criterion
ORDER = {"kind": "STATE_MACHINE", "signature": {"transitions": [{"from": "open", "to": "paid", "on": "pay"}, {"from": "paid", "to": "shipped", "on": "ship"}]}}


@pytest.mark.parametrize("given, when, then, want", [
    ("order 1 is open", "it is paid", "the order is paid", "open -> paid"), ("an open order 1", "the client pays", "HTTP 200 and the order is paid", "open -> paid"),
    ("order 1 is open", "the clerk ships it", "HTTP 200 and the state is shipped", "open -> paid -> shipped"),
    ("order 1 is open", "the card is refused", "the order is not paid", None), ("order 1 is open", "the customer cancels", "the order is never shipped", None),
    ("the shop is open", "GET /orders?state=paid is sent", "only paid orders are listed", None), ("order 1 is open", "x", "the paid orders are listed", None),
    ("order 1 is not open", "it is paid", "the order is paid", None), ("open orders exist", "x", "the state is paid", None),
    ("order 1 is open", "x", "the order stays open and is not shipped", None), ("order 1 is open", "x", "the order is paid or shipped", None)])
def test_a_state_path_is_stated_only_where_the_text_says_it(given, when, then, want):
    got = B.stated({"given": given, "when": when, "then": then}, [ORDER])
    assert got == ({"state_changes": [want]} if want else {})


@pytest.mark.parametrize("then, want", [("the server replies OK", "OK"), ("it answers with OK", "OK"), ("the server never replies ERROR", None),
                                        ("the server does not answer OK", None), ("it answers OK or RETRY", "OK")])
def test_a_message_the_criterion_rules_out_is_not_the_expected_answer(then, want):
    assert B._answered({"then": then}) == want


# ------------------------------------------------------------------------------------------------ SW2-02: values canonical JSON refuses
ODD = {"created_ns": 1766770000123456789, "rate": float("nan"), "top": float("-inf"), "text": "x\ud83d", "\ud83d": [2 ** 53, {"n": -(2 ** 60)}], "n": 5, "f": 1.5}


def test_any_answer_of_a_product_can_be_digested_and_kept():
    kept = encode(ODD)
    json.dumps(kept, allow_nan=False).encode()
    assert encode(kept) == kept and digest(ODD) == digest(kept) and digest(ODD) != digest({**ODD, "created_ns": ODD["created_ns"] + 1})
    assert decode(kept)["created_ns"] == ODD["created_ns"] and kept["n"] == 5 and kept["f"] == 1.5


def test_the_verifier_judges_an_exchange_with_such_an_answer():
    contract = {"expected": {"state_changes": ["open -> paid"]}}
    x = [{"n": n, "test": "t", "method": m, "path": p, "status": 200, "sent": None, "body": {**ODD, "id": 1, "state": s}, "start_ms": float(n), "ms": 1.0, "whole": True}
         for n, (m, p, s) in enumerate([("POST", "/orders", "open"), ("POST", "/orders/1/pay", "paid")])]
    got = B.judge(contract, x)
    assert got["checks"]["TRANSITION_SEQUENCE"]["verdict"] == "PASS" and got["observed"].startswith("sha256:")


# ---------------------------------------------------------------- SW1-19: a quality target in its usual words
@pytest.mark.parametrize("text,read,how", [
    ("p95 latency under 200 ms", ("p95 latency", "<", 200.0, "ms"), "RESPONSE_TIME"),
    ("95% of requests < 200 ms", ("p95 response time", "<", 200.0, "ms"), "RESPONSE_TIME"),
    ("95 % of the requests under 200 ms", ("p95 response time", "<", 200.0, "ms"), "RESPONSE_TIME"),
    ("response time (p95) \u2264 200 ms", ("p95 response time", "<=", 200.0, "ms"), "RESPONSE_TIME"),
    ("peak memory of at most 256 MB", ("peak memory", "<=", 256.0, "MB"), "MEMORY"),
    ("throughput at least 50 requests/s", ("throughput", ">=", 50.0, "requests/s"), "THROUGHPUT"),
    ("99.9 % uptime", ("availability", ">=", 99.9, "%"), None),
    ("p95 latency under load <= 200 ms", ("p95 latency under load", "<=", 200.0, "ms"), None),
    ("p95 response time <= 200 ms", ("p95 response time", "<=", 200.0, "ms"), "RESPONSE_TIME"),
])
def test_a_target_in_usual_words_is_read_as_its_operator_form(text, read, how):
    data = {"kind": "NON_FUNCTIONAL", "quality_characteristic": "performance efficiency", "target": text}
    n = nfr_of_requirement("r", data)
    assert (n["metric"], n["comparator"], n["target"], n["unit"]) == read and measures(data) == how


@pytest.mark.parametrize("text", ["fast", "under 200 ms", "95% of users are happy", "latency between 100 and 200 ms", "p95 latency not under 200 or over 300 ms"])
def test_a_target_that_names_no_single_bound_stays_unread(text):
    assert "metric" not in nfr_of_requirement("r", {"target": text})


# ------------------------------------------------------------------ SW1-05, second part: a state counts only where the text plainly says it
_ORDER = {"kind": "STATE_MACHINE", "signature": {"transitions": [
    {"from": "open", "to": "paid", "on": "pay"}, {"from": "paid", "to": "shipped", "on": "ship"},
    {"from": "open", "to": "rejected", "on": "reject"}]}}


@pytest.mark.parametrize("then,want", [
    *[(t, ["open -> paid"]) for t in (
        "the order is paid", "it's paid", "the order becomes paid", "its state is paid", 'the response state is "paid"', "the order is now paid",
        "the order is marked as paid", "the order changes to paid", "the order moves from open to paid", "status: paid", "HTTP 200 and the order is paid")],
    ("the order is rejected", ["open -> rejected"]),                          # a state's own name is no refusal
    *[(t, None) for t in (
        "HTTP 409 because the order must be paid", "the order can't be paid", "nobody has paid", "the order fails to become paid",
        "the answer refuses to mark it as paid", "HTTP 409 with the message: order is paid", "an error says the order is paid",
        "the order should become paid", "the order cannot become paid", "the order isn't paid yet", "paying is refused, the order is paid already",
        "the page lists paid orders", "the order is paid and shipped", "the clerk may see that it is paid")],
])
def test_a_new_state_is_stated_only_where_the_outcome_plainly_says_it(then, want):
    from asmh.verify.behaviour import stated
    got = stated({"given": "order 1 is open", "when": "the customer pays", "then": then}, [_ORDER])
    assert got.get("state_changes") == want, (then, got)


@pytest.mark.parametrize("levels,read", [(200, "whole"), (201, "whole"), (202, "cut"), (980, "cut"), (200000, "text")])
def test_an_answer_nested_without_end_is_read_to_a_depth_every_reader_follows(levels, read):
    """V-RF-01: the comparison, the evidence and its digest read every value to its last level."""
    import http.server
    import json
    import subprocess
    import sys
    import threading
    from asmh.verify.product_runtime import _HTTP
    sent = "[" * levels + "]" * levels

    class H(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.end_headers()
            self.wfile.write(sent.encode())

        def log_message(self, *a):
            pass
    srv = http.server.HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        ask = {"url": f"http://127.0.0.1:{srv.server_address[1]}/", "max": 1 << 20}
        got = json.loads(subprocess.run([sys.executable, "-c", _HTTP], input=json.dumps(ask) + "\n", capture_output=True, text=True,
                                        timeout=60, env={"no_proxy": "*"}).stdout)
    finally:
        srv.shutdown()
    assert got["code"] == 200 and ("body" in got) is (read != "text") and (read != "text" or got["text"] == sent)
    if read != "text":
        assert ("$nested" in json.dumps(got["body"])) is (read == "cut") and digest(got["body"]).startswith("sha256:")


def test_what_lies_below_the_depth_is_still_compared():
    from asmh.verify.jcs_values import readable

    def nest(x, n):
        for _ in range(n):
            x = {"name": "a", "answers": [x]}
        return x
    a, same, other = (readable({"id": 1, "thread": nest(x, 400)}) for x in ("yes", "yes", "no"))
    assert a == same != other and a["id"] == 1 and a["thread"]["answers"][0]["name"] == "a"
    assert readable(nest("yes", 90)) == nest("yes", 90)
