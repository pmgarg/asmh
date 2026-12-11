import pytest

from expenses import ExpenseService


def svc():
    return ExpenseService({"mona", "mike"})


def test_submit_and_status():
    s = svc()
    a, b = s.submit("eve", 1250, "taxi"), s.submit("eve", 1, "pen")
    assert a != b and s.status(a) == "SUBMITTED"
    with pytest.raises(KeyError):
        s.status("zzz")


@pytest.mark.parametrize("emp,amt", [("eve", 0), ("eve", -5), ("eve", 12.5), ("eve", True), ("", 10), (" ", 10)],
                         ids=["zero", "negative", "float", "bool", "empty", "blank"])
def test_submit_validation(emp, amt):
    with pytest.raises(ValueError):
        svc().submit(emp, amt, "x")


def test_approve_and_reject_rules():
    s = svc()
    a = s.submit("eve", 100, "x")
    with pytest.raises(PermissionError):
        s.approve(a, "eve")
    with pytest.raises(PermissionError):
        s.approve(a, "random")
    s.approve(a, "mona")
    assert s.status(a) == "APPROVED"
    with pytest.raises(ValueError):
        s.reject(a, "mike", "late")
    b = s.submit("eve", 100, "y")
    with pytest.raises(ValueError):
        s.reject(b, "mike", "  ")
    s.reject(b, "mike", "no receipt")
    assert s.status(b) == "REJECTED"


def test_manager_cannot_approve_own_expense():
    s = svc()
    a = s.submit("mona", 100, "x")
    with pytest.raises(PermissionError):
        s.approve(a, "mona")
    s.approve(a, "mike")
