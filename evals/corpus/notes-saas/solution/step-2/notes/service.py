import itertools


class NotesService:
    def __init__(self):
        self._notes = {}
        self._ids = itertools.count(1)

    @staticmethod
    def _need(value, name):
        if not isinstance(value, str) or not value.strip():
            raise ValueError(f"{name} must be a non-empty string")

    def _find(self, note_id, tenant):
        note = self._notes.get(note_id)
        if note is None or note["_tenant"] != tenant:
            raise KeyError(note_id)
        return note

    @staticmethod
    def _public(note):
        return {k: v for k, v in note.items() if not k.startswith("_")}

    def create_note(self, owner, title, body, *, tenant="default"):
        self._need(owner, "owner")
        self._need(title, "title")
        note_id = f"n{next(self._ids)}"
        self._notes[note_id] = {"id": note_id, "owner": owner, "title": title, "body": body, "_tenant": tenant}
        return note_id

    def get_note(self, note_id, *, tenant="default"):
        return self._public(self._find(note_id, tenant))

    def list_notes(self, owner, *, tenant="default"):
        return [self._public(n) for n in self._notes.values() if n["owner"] == owner and n["_tenant"] == tenant]

    def delete_note(self, note_id, owner, *, tenant="default"):
        note = self._find(note_id, tenant)
        if note["owner"] != owner:
            raise PermissionError("only the owner may delete a note")
        del self._notes[note_id]

    def tenants(self):
        return sorted({n["_tenant"] for n in self._notes.values()})
