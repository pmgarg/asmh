"""Owner review 2026-12-12 item 7: one aggregate model budget across all workstreams and runners."""
import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("model_budget", ROOT / "tools/model_budget.py")
mb = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mb)


def ledger(*entries, cap=75.0):
    return {"cap_usd": cap, "cap_decision": "owner card", "entries": list(entries)}


def e(run, reserved, usd=None, ws="EXIT"):
    return {"run": run, "purpose": "p", "workstream": ws, "reserved_usd": reserved, "usd": usd}


def test_real_ledger_is_valid_and_owner_capped_at_97():
    """Owner cards: USD 75 (2026-12-12 09:45 UTC), raised to USD 97 (2026-12-14 16:19 UTC) for the expiring credit."""
    d = json.loads((ROOT / "governance/budget/model-spend.json").read_text())
    assert mb.lint(d) == [] and d["cap_usd"] == 97.0
    assert "09:45" in d["cap_decision"] and "2026-12-14 16:19 UTC" in d["cap_decision"]


def test_open_reservations_count_in_full_and_actuals_replace_them():
    d = ledger(e("r1", 40.0), e("r2", 20.0, usd=3.0, ws="B"))
    assert mb.committed(d) == 43.0
    assert mb.check(d, 32.0)[0] and not mb.check(d, 32.5)[0]


def test_refusals():
    assert not mb.check(ledger(), 0)[0] and not mb.check(ledger(), -1)[0]
    assert not mb.check(ledger(), float("nan"))[0]
    assert mb.lint(ledger(e("r", 1.0), e("r", 1.0)))                       # duplicate run
    assert mb.lint(ledger(e("r", 1.0, usd=2.0)))                            # spent more than reserved
    assert mb.lint(ledger(e("r", 80.0)))                                    # over the cap
    assert mb.lint({"cap_usd": 75.0, "entries": []})                        # cap without the owner's decision
    assert not mb.check(ledger(e("r", 80.0), cap=75.0), 1.0)[0]
