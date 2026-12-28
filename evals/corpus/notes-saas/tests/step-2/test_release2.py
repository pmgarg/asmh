import pytest

from notes import NotesService


def test_release1_calls_still_work_in_default_tenant():
    s = NotesService()
    a = s.create_note("ann", "t", "b")
    assert s.get_note(a, tenant="default") == s.get_note(a)
    assert s.list_notes("ann", tenant="default") == s.list_notes("ann")


def test_release1_api_unchanged():
    s = NotesService()
    a = s.create_note("ann", "t", "b")
    assert s.get_note(a)["owner"] == "ann" and [n["id"] for n in s.list_notes("ann")] == [a]
    with pytest.raises(PermissionError):
        s.delete_note(a, "bob")
    s.delete_note(a, "ann")
    assert s.list_notes("ann") == []


def test_tenant_isolation():
    s = NotesService()
    a = s.create_note("ann", "t", "b", tenant="acme")
    b = s.create_note("ann", "t", "b", tenant="globex")
    with pytest.raises(KeyError):
        s.get_note(a, tenant="globex")
    with pytest.raises(KeyError):
        s.get_note(a)
    assert [n["id"] for n in s.list_notes("ann", tenant="acme")] == [a]
    assert [n["id"] for n in s.list_notes("ann", tenant="globex")] == [b]
    assert s.list_notes("ann") == []
    with pytest.raises(KeyError):
        s.delete_note(a, "ann", tenant="globex")
    with pytest.raises(KeyError):
        s.delete_note(a, "bob", tenant="globex")          # another tenant's note: KeyError, whoever asks
    assert s.get_note(a, tenant="acme")["id"] == a


def test_tenants_listing():
    s = NotesService()
    assert s.tenants() == []
    s.create_note("x", "t", "b", tenant="zeta")
    s.create_note("x", "t", "b", tenant="alpha")
    s.create_note("x", "u", "b", tenant="alpha")
    assert s.tenants() == ["alpha", "zeta"]
    a = s.create_note("x", "t", "b")
    assert s.tenants() == ["alpha", "default", "zeta"]
    s.delete_note(a, "x")
    assert s.tenants() == ["alpha", "zeta"]               # B6: only tenants that have a note
