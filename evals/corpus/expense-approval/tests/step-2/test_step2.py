import csv
import io

import pytest

from expenses import ExpenseService


def test_step1_behaviour_kept():
    s = ExpenseService({"mona"})
    a = s.submit("eve", 100, "x")
    with pytest.raises(PermissionError):
        s.approve(a, "eve")
    s.approve(a, "mona")
    assert s.status(a) == "APPROVED"


def test_audit_log():
    s = ExpenseService({"mona"})
    a = s.submit("eve", 100, "x")
    with pytest.raises(PermissionError):
        s.approve(a, "eve")
    s.approve(a, "mona")
    b = s.submit("eve", 5, "y")
    s.reject(b, "mona", "dup")
    log = s.audit_log()
    assert log == [{"seq": 1, "action": "submit", "expense_id": a, "actor": "eve"},
                   {"seq": 2, "action": "approve", "expense_id": a, "actor": "mona"},
                   {"seq": 3, "action": "submit", "expense_id": b, "actor": "eve"},
                   {"seq": 4, "action": "reject", "expense_id": b, "actor": "mona"}]
    log.clear()
    log2 = s.audit_log()
    log2[0]["actor"] = "mallory"
    assert len(s.audit_log()) == 4 and s.audit_log()[0]["actor"] == "eve"


def test_export_csv():
    s = ExpenseService({"mona"})
    a = s.submit("eve", 1234, 'dinner, "client"\nsecond line')
    b = s.submit("bob", 5, "pen")
    s.approve(b, "mona")
    text = s.export_csv()
    assert text.startswith("id,employee,amount,status,description\r\n")
    rows = list(csv.reader(io.StringIO(text)))
    assert rows[1] == [a, "eve", "12.34", "SUBMITTED", 'dinner, "client"\nsecond line']
    assert rows[2] == [b, "bob", "0.05", "APPROVED", "pen"]
    assert len(rows) == 3


def test_export_csv_edge_cases():
    s = ExpenseService({"mona"})
    assert list(csv.reader(io.StringIO(s.export_csv()))) == [["id", "employee", "amount", "status", "description"]]
    a = s.submit("eve", 100, "")
    b = s.submit("eve", 99999, "a\r\nb")
    s.reject(a, "mona", "dup")
    rows = list(csv.reader(io.StringIO(s.export_csv(), newline="")))
    assert rows[1] == [a, "eve", "1.00", "REJECTED", ""]
    assert rows[2] == [b, "eve", "999.99", "SUBMITTED", "a\r\nb"]


def test_refused_calls_not_logged():
    s = ExpenseService({"mona"})
    with pytest.raises(ValueError):
        s.submit("eve", 0, "x")
    a = s.submit("eve", 10, "x")
    with pytest.raises(KeyError):
        s.approve("zzz", "mona")
    with pytest.raises(ValueError):
        s.reject(a, "mona", " ")
    assert [e["action"] for e in s.audit_log()] == ["submit"]
