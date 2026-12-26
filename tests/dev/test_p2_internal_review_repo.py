"""Findings of the internal review on phase 2's repository, trace and constraint code: each defect as it was found, with the real
fault beside it that must still be caught."""
import pytest

from asmh.verify import behaviour as B

# ------------------------------------------------------------------------------------------------ P2B-05: other objects in a state test
USERS = {"id": "IF-USER", "kind": "STATE_MACHINE", "signature": {"transitions": ["ACTIVE -> SUSPENDED", "SUSPENDED -> ACTIVE", "SUSPENDED -> CLOSED"]}}
REACTIVATE = {"expected": {"state_changes": ["SUSPENDED -> ACTIVE"]}}


def seen(*rows, test="t"):
    return [{"n": n, "test": test, "method": m, "path": p, "status": 201 if m == "POST" and p.count("/") == 1 else 200, "sent": None,
             "body": {"id": i, "state": s}, "start_ms": float(n), "ms": 1.0, "whole": True} for n, (m, p, i, s) in enumerate(rows)]


def users(*changes):
    """POST /users makes a user, any other change is an operation on it."""
    known = set()
    return seen(*(("POST", f"/users/{i}/op" if i in known else (known.add(i), "/users")[1], i, s) for i, s in changes))


def transition(contract, exchanges):
    return B.judge(contract, exchanges)["checks"]["TRANSITION_SEQUENCE"]


@pytest.fixture(params=["with the machine", "a stored contract without it"])
def machine(request):
    """The contract as the verifier gets it, with the design's machine or without."""
    def of(contract, interface=USERS):
        ob = {"interfaces": [interface["id"]], "contract": contract}
        return B.with_machine(ob, [interface, {"id": "IF-X", "kind": "HTTP"}]) if request.param == "with the machine" else contract
    return of


def test_another_object_of_a_state_test_says_nothing(machine):
    bystander = users((1, "ACTIVE"), (2, "ACTIVE"), (1, "SUSPENDED"), (2, "SUSPENDED"), (1, "ACTIVE"), (2, "SUSPENDED"))
    assert transition(machine(REACTIVATE), bystander)["verdict"] == "PASS"
    assert transition(machine(REACTIVATE), users((2, "ACTIVE"), (2, "SUSPENDED"), (1, "ACTIVE"), (1, "SUSPENDED"), (1, "ACTIVE")))["verdict"] == "PASS"
    # a thing of another collection has states of its own, whatever the user's machine says
    invoice = seen(("POST", "/users", 1, "SUSPENDED"), ("POST", "/users/1/op", 1, "ACTIVE"),
                   ("POST", "/plans", 1, "ACTIVE"), ("POST", "/plans/1/op", 1, "CLOSED"), ("POST", "/plans/1/op", 1, "ACTIVE"), ("POST", "/plans/1/op", 1, "SUSPENDED"))
    assert transition(machine(REACTIVATE), invoice)["verdict"] == "PASS"


def test_a_reversed_or_skipped_change_still_fails(machine):
    order = {"id": "IF-O", "kind": "STATE_MACHINE", "signature": {"transitions": ["DRAFT -> SUBMITTED", "SUBMITTED -> APPROVED", "SUBMITTED -> DRAFT"]}}
    submit = {"expected": {"state_changes": ["DRAFT -> SUBMITTED -> APPROVED"]}}
    for wrong in (("DRAFT", "APPROVED", "SUBMITTED"), ("APPROVED", "SUBMITTED", "DRAFT"), ("SUBMITTED", "DRAFT", "APPROVED")):
        got = transition(machine(submit, order), users(*((1, s) for s in wrong)))
        assert got["verdict"] == "FAIL" and str(list(wrong)) in got["why"], got
    # no object shows the stated path: the order that was seen is the answer to the test's own operations
    assert transition(machine(REACTIVATE), users((1, "ACTIVE"), (1, "SUSPENDED")))["verdict"] == "FAIL"
    # a skipped state is no evidence of the path, as before
    assert transition(machine(submit, order), users((1, "DRAFT"), (1, "APPROVED")))["verdict"] == "UNKNOWN"


def test_a_transition_the_machine_does_not_have_fails_beside_an_object_that_is_right():
    contract = B.with_machine({"interfaces": ["IF-USER"], "contract": REACTIVATE}, [USERS])
    both = users((1, "SUSPENDED"), (1, "ACTIVE"), (2, "ACTIVE"), (2, "CLOSED"), (2, "SUSPENDED"))
    got = transition(contract, both)
    assert got["verdict"] == "FAIL" and "no ACTIVE -> CLOSED" in got["why"], got


def test_one_stated_path_does_not_answer_for_another(machine):
    ob = {"expected": {"state_changes": ["SUSPENDED -> ACTIVE", "SUSPENDED -> CLOSED"]}}
    shown = [(1, "SUSPENDED"), (1, "ACTIVE")]
    assert transition(machine(ob), users(*shown, (2, "CLOSED"), (2, "SUSPENDED")))["verdict"] == "FAIL"
    assert transition(machine(ob), users(*shown, (2, "ACTIVE"), (2, "SUSPENDED")))["verdict"] == "UNKNOWN"
    assert transition(machine(ob), users(*shown, (2, "ACTIVE"), (2, "SUSPENDED"), (2, "CLOSED")))["verdict"] == "PASS"


def test_the_machine_changes_no_stored_expectation():
    """The trace compares the digest an attempt was judged with to the one of the compiled obligation, which carries no transitions."""
    ob = {"interfaces": ["IF-USER"], "contract": REACTIVATE}
    contract = B.with_machine(ob, [USERS])
    assert contract["transitions"] == [["ACTIVE", "SUSPENDED"], ["SUSPENDED", "ACTIVE"], ["SUSPENDED", "CLOSED"]]
    assert B.judge(contract, None)["expectation"] == B.expectation_digest(REACTIVATE)
    assert B.with_machine({**ob, "interfaces": []}, [USERS]) == REACTIVATE                   # another obligation's machine is not its own
