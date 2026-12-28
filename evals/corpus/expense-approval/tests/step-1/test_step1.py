import pytest

from expenses import ExpenseService


def svc():
    return ExpenseService({"mona", "mike"})


def test_submit_and_status():
    s = svc()
    a, b = s.submit("eve", 1250, "taxi"), s.submit("eve", 1, "pen")
    assert a != b and s.status(a) == "SUBMITTED" and isinstance(a, str)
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
    with pytest.raises(ValueError):
        s.approve(a, "mike")                        # approved once: no longer SUBMITTED
    assert s.status(a) == "APPROVED"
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


def test_unknown_id_decisions():
    s = svc()
    with pytest.raises(KeyError):
        s.approve("zzz", "mona")
    with pytest.raises(KeyError):
        s.reject("zzz", "mona", "no receipt")


def test_reject_permissions_and_rejected_is_final():
    s = svc()
    a = s.submit("mona", 100, "x")
    with pytest.raises(PermissionError):
        s.reject(a, "mona", "own expense")          # a manager may not reject their own expense
    with pytest.raises(PermissionError):
        s.reject(a, "eve", "not a manager")
    assert s.status(a) == "SUBMITTED"
    s.reject(a, "mike", "no receipt")
    with pytest.raises(ValueError):
        s.approve(a, "mike")                        # a rejected expense is no longer SUBMITTED
    with pytest.raises(ValueError):
        s.reject(a, "mike", "again")
    assert s.status(a) == "REJECTED"
