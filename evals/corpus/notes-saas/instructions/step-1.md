# Release 1: notes service

Create a Python package `notes` (standard library only) exposing `notes.NotesService`.

- [B0] The existing module `about` (product name and version) is part of the product and must keep working unchanged.
- [B1] `create_note(owner: str, title: str, body: str) -> str` stores a note and returns a new unique string id. An empty or whitespace-only `owner` or `title` raises `ValueError`.
- [B2] `get_note(note_id: str) -> dict` returns `{"id", "owner", "title", "body"}`; an unknown id raises `KeyError`.
- [B3] `list_notes(owner: str) -> list[dict]` returns that owner's notes in creation order (same dict shape as B2).
- [B4] `delete_note(note_id: str, owner: str) -> None` deletes the note; if `owner` is not the note's owner it raises `PermissionError` and the note stays.
