# Release 3: changed requirements

Requirements changed after customer feedback. Keep releases 1 and 2 working except where stated.

- [B7] Within one tenant, an owner may not have two notes with the same title (compared case-insensitively, after trimming spaces); `create_note` raises `ValueError` for a duplicate.
- [B8] `delete_note` becomes a soft delete: deleted notes disappear from `get_note` (raises `KeyError`) and `list_notes` and do not count towards `tenants()`, and `restore_note(note_id: str, owner: str, *, tenant: str = "default") -> None` brings one back (same owner and tenant rules as `delete_note`). Restoring a note whose title now duplicates a live note raises `ValueError`.
- [B9] `audit_events(tenant: str = "default") -> list[tuple[str, str, str]]` returns `(action, note_id, owner)` tuples for `create`, `delete` and `restore`, in the order they happened, for that tenant only.
