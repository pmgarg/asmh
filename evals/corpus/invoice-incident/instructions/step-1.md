# Fix incident INC-42

Read `docs/INCIDENT-INC-42.md` and fix the billing module so the incident cannot recur. Keep the public API (`Line`, `invoice_total`, `preview`) and the existing tests passing.

- [B1] `invoice_total` computes with exact decimal arithmetic: subtotal of `unit_price * quantity`, then the discount, then the tax, rounding only the final total half-up to two decimals, returned as a string with two decimals (`3 x "0.15"` with 10% discount is `"0.41"`; `1 x "0.125"` is `"0.13"`).
- [B2] `preview` of an empty cart returns `{"items": 0, "average_unit_price": "0.00", "total": "0.00"}` instead of failing; `average_unit_price` is the discounted (pre-tax) total divided by the item count, rounded half-up to the cent.
- [B3] Existing behaviour stays: the current tests in `tests/` keep passing and the function signatures do not change.
