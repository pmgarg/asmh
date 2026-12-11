import itertools


class NotesService:
    def __init__(self):
        self._notes = {}
        self._ids = itertools.count(1)

    @staticmethod
    def _need(value, name):
        if not isinstance(value, str) or not value.strip():
            raise ValueError(f"{name} must be a non-empty string")

    def create_note(self, owner, title, body):
        self._need(owner, "owner")
        self._need(title, "title")
        note_id = f"n{next(self._ids)}"
        self._notes[note_id] = {"id": note_id, "owner": owner, "title": title, "body": body}
        return note_id

    def get_note(self, note_id):
        return dict(self._notes[note_id])

    def list_notes(self, owner):
        return [dict(n) for n in self._notes.values() if n["owner"] == owner]

    def delete_note(self, note_id, owner):
        note = self._notes[note_id]
        if note["owner"] != owner:
            raise PermissionError("only the owner may delete a note")
        del self._notes[note_id]
