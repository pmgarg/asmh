# Release 2: tenants

Customers are now separate tenants. Keep every release 1 call working unchanged.

- [B5] Every method accepts an optional keyword argument `tenant: str = "default"`. Notes are visible only within their tenant: `get_note` of another tenant's note raises `KeyError`, `list_notes` returns only the given tenant's notes, and `delete_note` of another tenant's note raises `KeyError`.
- [B6] `NotesService.tenants() -> list[str]` returns the sorted names of tenants that have at least one note.
