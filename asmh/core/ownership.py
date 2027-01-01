"""Who owns a project now (NFR-SE-02, P7-IR07; the one function that every check of a present owner asks)."""
from __future__ import annotations

from typing import Any, Mapping

MEMBER_RECORD = "record:organisation_member"             # written by the approved change MEMBER of an organisation, and by nothing else


def project_owners(view: Any, project_id: str, *, ever: bool = False) -> set[str]:
    """Of a project in an organisation: the one owner that the organisation recorded, and nobody else. Who created the project or owned it before has no
    say in anything new. Of another project: the human owners it was created with. Empty: nobody is shown to own it, or there is no such project. `ever`: the former owners
    and the creators too, only to read what one of them signed while they owned it."""
    from asmh.core.budget import _stable_id
    project = view.projection("project", project_id)
    if project is None:
        return set()
    created = {o["id"] for o in project.data.get("owners") or ()
               if isinstance(o, Mapping) and o.get("kind") == "human" and isinstance(o.get("id"), str)}
    member = view.projection(MEMBER_RECORD, _stable_id("art", "organisation", "member", project_id))
    if member is None:
        return created
    owner = member.data.get("owner")
    now = {owner} if isinstance(owner, str) and owner else set()
    return now | created | set(member.data.get("former_owners") or ()) if ever else now
