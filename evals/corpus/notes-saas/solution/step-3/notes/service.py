import itertools


class NotesService:
    def __init__(self):
        self._notes = {}
        self._ids = itertools.count(1)
        self._audit = []

    @staticmethod
    def _need(value, name):
        if not isinstance(value, str) or not value.strip():
            raise ValueError(f"{name} must be a non-empty string")

    @staticmethod
    def _key(title):
        return title.strip().casefold()

    def _find(self, note_id, tenant, *, deleted=False):
        note = self._notes.get(note_id)
        if note is None or note["_tenant"] != tenant or note["_deleted"] != deleted:
            raise KeyError(note_id)
        return note

    @staticmethod
    def _public(note):
        return {k: v for k, v in note.items() if not k.startswith("_")}

    def _duplicate(self, owner, title, tenant, skip=None):
        return any(n["owner"] == owner and n["_tenant"] == tenant and not n["_deleted"] and n["id"] != skip
                   and self._key(n["title"]) == self._key(title) for n in self._notes.values())

    def create_note(self, owner, title, body, *, tenant="default"):
        self._need(owner, "owner")
        self._need(title, "title")
        if self._duplicate(owner, title, tenant):
            raise ValueError("duplicate title")
        note_id = f"n{next(self._ids)}"
        self._notes[note_id] = {"id": note_id, "owner": owner, "title": title, "body": body, "_tenant": tenant,
                                "_deleted": False}
        self._audit.append((tenant, ("create", note_id, owner)))
        return note_id

    def get_note(self, note_id, *, tenant="default"):
        return self._public(self._find(note_id, tenant))

    def list_notes(self, owner, *, tenant="default"):
        return [self._public(n) for n in self._notes.values()
                if n["owner"] == owner and n["_tenant"] == tenant and not n["_deleted"]]

    def delete_note(self, note_id, owner, *, tenant="default"):
        note = self._find(note_id, tenant)
        if note["owner"] != owner:
            raise PermissionError("only the owner may delete a note")
        note["_deleted"] = True
        self._audit.append((tenant, ("delete", note_id, owner)))

    def restore_note(self, note_id, owner, *, tenant="default"):
        note = self._find(note_id, tenant, deleted=True)
        if note["owner"] != owner:
            raise PermissionError("only the owner may restore a note")
        if self._duplicate(owner, note["title"], tenant, skip=note_id):
            raise ValueError("duplicate title")
        note["_deleted"] = False
        self._audit.append((tenant, ("restore", note_id, owner)))

    def tenants(self):
        return sorted({n["_tenant"] for n in self._notes.values() if not n["_deleted"]})

    def audit_events(self, tenant="default"):
        return [e for t, e in self._audit if t == tenant]
