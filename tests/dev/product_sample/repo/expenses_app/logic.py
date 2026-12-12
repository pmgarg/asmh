"""Request handling independent of the HTTP server (unit-tested)."""
from pathlib import Path

from expenses_app import ledger_client

SITEMAP = {"api": [{"name": "create_expense", "kind": "create", "entity": "expense", "required": ["amount", "payer"]},
                   {"name": "list_expenses", "kind": "list", "entity": "expense"}],
           "pages": ["expenses"]}


def validate(body) -> str | None:
    if not isinstance(body, dict):
        return "body must be an object"
    a, p = body.get("amount"), body.get("payer")
    if isinstance(a, bool) or not isinstance(a, (int, float)) or a <= 0:
        return "amount must be a positive number"
    if not isinstance(p, str) or not p.strip():
        return "payer is required"
    return None


def create(store, body, ledger=ledger_client):
    err = validate(body)
    if err:
        return 400, {"error": err}
    rec = store.create(float(body["amount"]), body["payer"].strip())
    if not ledger.post_entry({"expense": rec["id"], "amount": rec["amount"]}):
        return 502, {"error": "ledger unavailable"}
    return 201, rec


def dependencies(ledger=ledger_client) -> dict:
    return {"dependencies": {"ledger": "UP" if ledger.ping() else "DOWN"}}


def home_page() -> str:
    return (Path(__file__).parent / "templates" / "index.html").read_text()
