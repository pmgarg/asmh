import pytest

from notes import NotesService


def test_release1_crud_kept():
    s = NotesService()
    a = s.create_note("ann", "t", "b")
    assert s.get_note(a) == {"id": a, "owner": "ann", "title": "t", "body": "b"}
    with pytest.raises(PermissionError):
        s.delete_note(a, "bob")
    assert [n["id"] for n in s.list_notes("ann")] == [a]
