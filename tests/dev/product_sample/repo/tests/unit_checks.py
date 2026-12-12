"""The product's own unit tests (named unit_checks.py so the ASMH suite does not collect them): they pass on the correct product AND on every seeded variant (the ledger is mocked)."""
import tempfile

from expenses_app import logic
from expenses_app.store import Store


class FakeLedger:
    def __init__(self, up=True):
        self.up, self.entries = up, []

    def ping(self):
        return self.up

    def post_entry(self, e):
        self.entries.append(e)
        return self.up


def test_create_and_list():
    s = Store(tempfile.mkdtemp() + "/x.db")
    code, rec = logic.create(s, {"amount": 12.5, "payer": "ana"}, FakeLedger())
    assert code == 201 and rec["payer"] == "ana"
    assert s.list() == [rec]


def test_invalid_rejected():
    s = Store(tempfile.mkdtemp() + "/x.db")
    assert logic.create(s, {"amount": -1, "payer": "ana"}, FakeLedger())[0] == 400
    assert logic.create(s, {"amount": 3}, FakeLedger())[0] == 400


def test_dependencies_report():
    assert logic.dependencies(FakeLedger(True)) == {"dependencies": {"ledger": "UP"}}
    assert logic.dependencies(FakeLedger(False)) == {"dependencies": {"ledger": "DOWN"}}


def test_sitemap_declares_operations():
    assert {o["name"] for o in logic.SITEMAP["api"]} == {"create_expense", "list_expenses"}


def test_home_page_lists_records():
    page = logic.home_page([{"id": 3, "payer": "<b>", "amount": 1.0}])
    assert 'data-record-id="3"' in page and "&lt;b&gt;" in page and 'id="add-expense"' in page
