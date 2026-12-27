"""Owner review 2026-12-12 item 7: one aggregate model budget across all workstreams and runners."""
import importlib.util
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("model_budget", ROOT / "tools/model_budget.py")
mb = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mb)


def ledger(*entries, cap=75.0):
    return {"cap_usd": cap, "cap_decision": "owner card", "entries": list(entries)}


def e(run, reserved, usd=None, ws="EXIT"):
    return {"run": run, "purpose": "p", "workstream": ws, "reserved_usd": reserved, "usd": usd}


def test_the_real_ledgers_cap_is_the_sum_of_what_the_owners_cards_added():
    """Owner cards: USD 75 (2026-12-12 09:45 UTC), raised to USD 97 (2026-12-14 16:19 UTC) for the expiring credit; that
    credit expired with USD 29.70 spent, and USD 20 of the next credit was approved for dev runs (2026-12-16 02:14 UTC),
    then USD 10 more (2026-12-16 17:27 UTC), USD 10 more (2026-12-17 06:08 UTC) and USD 10 for the final end-to-end run
    (2026-12-23 08:41 UTC): USD 79.70. The governance line's ledger holds later cards too, so the rule is tested and not one day's number:
    from the USD 49.70 of 02:14 UTC on, every dollar of the cap was added by a card that is named with its time."""
    d = json.loads((ROOT / "governance/budget/model-spend.json").read_text())
    said, base = d["cap_decision"], 49.7
    raises = re.findall(r"owner card (20\d\d-\d\d-\d\d \d\d:\d\d) UTC '[^']+'(?:(?!owner card).)*? adds USD (\d+)\b(?:(?!owner card).)*?"
                        r"so the cap is USD (\d+\.\d\d)", said)
    assert mb.lint(d) == [] and "so the cap is 29.70 + 20 = USD 49.70" in said and len(raises) == said.count("adds USD") >= 3
    assert [t for t, _, _ in raises] == sorted({t for t, _, _ in raises})
    for _when, added, cap in raises:
        base = round(base + int(added), 2)
        assert base == float(cap)
    assert d["cap_usd"] == base >= 79.7
    assert all(x in d["cap_decision"] for x in ("09:45", "2026-12-14 16:19 UTC", "2026-12-16 02:14 UTC", "2026-12-16 17:27 UTC",
                                                    "2026-12-17 06:08 UTC", "2026-12-23 08:41 UTC"))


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
