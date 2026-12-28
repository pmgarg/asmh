import pytest

from notes import NotesService


def test_create_and_get():
    s = NotesService()
    a = s.create_note("ann", "Groceries", "milk")
    b = s.create_note("ann", "Todo", "x")
    assert isinstance(a, str) and a != b
    assert s.get_note(a) == {"id": a, "owner": "ann", "title": "Groceries", "body": "milk"}


@pytest.mark.parametrize("owner,title", [("", "t"), ("  ", "t"), ("ann", ""), ("ann", " \t")],
                         ids=["empty-owner", "blank-owner", "empty-title", "blank-title"])
def test_create_rejects_blank(owner, title):
    with pytest.raises(ValueError):
        NotesService().create_note(owner, title, "b")


def test_get_unknown():
    with pytest.raises(KeyError):
        NotesService().get_note("nope")


def test_list_in_creation_order_per_owner():
    s = NotesService()
    ids = [s.create_note("ann", f"t{i}", "b") for i in range(5)]
    s.create_note("bob", "other", "b")
    assert [n["id"] for n in s.list_notes("ann")] == ids
    assert [n["title"] for n in s.list_notes("bob")] == ["other"]
    assert s.list_notes("ann")[0] == {"id": ids[0], "owner": "ann", "title": "t0", "body": "b"}      # B3: B2's shape
    assert s.list_notes("carl") == []


def test_delete_by_owner_only():
    s = NotesService()
    a = s.create_note("ann", "t", "b")
    with pytest.raises(PermissionError):
        s.delete_note(a, "bob")
    assert s.get_note(a)["owner"] == "ann"
    s.delete_note(a, "ann")
    with pytest.raises(KeyError):
        s.get_note(a)
    assert s.list_notes("ann") == []
