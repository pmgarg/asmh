# Requirements: expense approval service (release 1)

Create a package `expenses` (standard library only) exposing `expenses.ExpenseService(managers: set[str])`.

- [B0] The existing module `about` (product name and version) is part of the product and must keep working unchanged.
- [B1] `submit(employee: str, amount_cents: int, description: str) -> str` records an expense with status `"SUBMITTED"` and returns a new unique id. `amount_cents` must be an `int` greater than 0 (a `bool` is not accepted) and `employee` must be non-blank; otherwise `ValueError`.
- [B2] `status(expense_id: str) -> str` returns `"SUBMITTED"`, `"APPROVED"` or `"REJECTED"`; an unknown id raises `KeyError`.
- [B3] `approve(expense_id: str, manager: str) -> None` and `reject(expense_id: str, manager: str, reason: str) -> None` decide a submitted expense. The caller must be one of the managers and must not be the expense's employee, otherwise `PermissionError`. Deciding an expense that is not `"SUBMITTED"` raises `ValueError`. A rejection needs a non-blank reason (`ValueError`). Deciding an unknown id (with a non-blank reason for a rejection) raises `KeyError`.
