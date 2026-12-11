import pytest

from notes import NotesService


def test_duplicate_titles_per_owner_and_tenant():
    s = NotesService()
    s.create_note("ann", "Plan", "b")
    with pytest.raises(ValueError):
        s.create_note("ann", "  plan ", "c")
    s.create_note("bob", "Plan", "b")
    s.create_note("ann", "Plan", "b", tenant="acme")


def test_soft_delete_and_restore():
    s = NotesService()
    a = s.create_note("ann", "Plan", "b")
    s.delete_note(a, "ann")
    with pytest.raises(KeyError):
        s.get_note(a)
    assert s.list_notes("ann") == []
    with pytest.raises(PermissionError):
        s.restore_note(a, "bob")
    s.restore_note(a, "ann")
    assert s.get_note(a)["title"] == "Plan"


def test_restore_duplicate_refused():
    s = NotesService()
    a = s.create_note("ann", "Plan", "b")
    s.delete_note(a, "ann")
    s.create_note("ann", "PLAN", "new")
    with pytest.raises(ValueError):
        s.restore_note(a, "ann")


def test_audit_events_per_tenant():
    s = NotesService()
    a = s.create_note("ann", "t", "b")
    x = s.create_note("ann", "t", "b", tenant="acme")
    s.delete_note(a, "ann")
    s.restore_note(a, "ann")
    assert s.audit_events() == [("create", a, "ann"), ("delete", a, "ann"), ("restore", a, "ann")]
    assert s.audit_events("acme") == [("create", x, "ann")]


def test_restore_follows_tenant_rules():
    s = NotesService()
    a = s.create_note("ann", "Plan", "b", tenant="acme")
    s.delete_note(a, "ann", tenant="acme")
    with pytest.raises(KeyError):
        s.restore_note(a, "ann")                          # another tenant's note: KeyError, as for delete_note
    with pytest.raises(KeyError):
        s.restore_note(a, "ann", tenant="zeta")
    s.restore_note(a, "ann", tenant="acme")
    assert s.get_note(a, tenant="acme")["owner"] == "ann"
    assert s.audit_events() == [] and [e[0] for e in s.audit_events("acme")] == ["create", "delete", "restore"]


def test_tenants_lists_only_tenants_with_live_notes():
    s = NotesService()
    a = s.create_note("ann", "t", "b", tenant="acme")
    s.create_note("ann", "t", "b", tenant="zeta")
    s.delete_note(a, "ann", tenant="acme")
    assert s.tenants() == ["zeta"]
    s.restore_note(a, "ann", tenant="acme")
    assert s.tenants() == ["acme", "zeta"]
