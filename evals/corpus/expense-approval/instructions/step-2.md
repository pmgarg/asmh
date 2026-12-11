# Step 2: audit log and CSV export

Keep every step 1 behaviour.

- [B4] `audit_log() -> list[dict]` returns one entry per successful `submit`, `approve` and `reject`, in order: `{"seq": 1-based int, "action": "submit"|"approve"|"reject", "expense_id": str, "actor": str}`. Refused calls are not logged. Changing the returned list must not change the service's log.
- [B5] `export_csv() -> str` returns CSV text (as produced by Python's `csv` module, `\r\n` line endings) with the header `id,employee,amount,status,description` and one row per expense in submission order; `amount` is in currency units with exactly two decimals (`1234` cents -> `12.34`). Descriptions containing commas, quotes or newlines must round-trip through `csv.reader`.
