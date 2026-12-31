"""A person's signed, independent security review that a release needs no sign-in (CR-0132 point 3, proposed; SEC-1, FR-RL-03, FR-VR-28).

That no approved source names a sign-in (asmh/verify/signed_in.py) shows nothing: "Employees must prove their identity" names none of its words. So a person
reads the sources and answers for exactly one release commit. :func:`question` is what they read and sign: the commit and its tree, every requirement in
force with its criteria, every interface of the design, and who uses the product by the threat models. Another commit or another source is another question.

:func:`reviewed` decides in the verification controller's service. It makes the question itself, from what it holds as approved, and compares it with the
signed one. The answer counts when an ACTIVE key signed it for exactly this question, at most :data:`DAYS` days ago and before its request ended, and the
person wrote none of the requirements and is no author that the request names. A "no" stays for this question, whoever says yes later.
What it trusts of the control plane: the threat models (as for the sources themselves) and who else worked on the change."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any, Iterable, Mapping

from asmh.core.api import PolicyDenied, named_in, record_digest, thaw

RECORD, SUBJECT, ANSWERED = "sign_in_review_request", "sign_in_review", "SIGN_IN_REVIEW"
DAYS = 7
STATEMENT = ("Read what this release is meant to do. Does any interface of it need a sign-in, a permission or any other proof of who is asking, in whatever words "
             "the texts say so? APPROVE only when no interface does. DENY when one does, or when you cannot tell.")
WAITS = "no person has said yet in a signed security review of this release whether an interface needs a sign-in"
DENIED = "a person's signed security review of this release did not find that every interface does without a sign-in"


def question(commit: str, tree: str, requirements: Mapping[str, Mapping[str, Any]], design: Mapping[str, Any], models: Iterable[Mapping[str, Any]]) -> dict[str, Any]:
    from asmh.req.api import spec_binding, spec_content
    rows = []
    for rid, d in sorted(requirements.items()):
        c = spec_content({**d, "id": rid})
        rows.append({**{k: c[k] for k in ("id", "version", "title", "statement", "acceptance_criteria", "prohibitions") if k in c}, "content": spec_binding(c)})
    users = sorted(({"digest": record_digest(thaw(m)), "identities": thaw(m["identities"])} for m in models), key=lambda m: m["digest"])
    return {"statement": STATEMENT, "commit": commit, "tree": tree, "requirements": rows, "interfaces": thaw(design)["interfaces"], "design": record_digest(thaw(design)),
            "threat_models": users}


def reviewed(session: Any, a: Any, models: Iterable[Mapping[str, Any]]) -> tuple[str | None, str]:
    """(why the question is open, None: a person answered that nothing needs a sign-in; who answered). `a.about["review"]`: {packet, signed}, or {}."""
    want = question(a.commit, a.tree, a.what.requirements, a.what.design, models)
    number, shown, service = record_digest(want), a.about["review"], session.service
    with session.scope_lock:
        if shown:
            try:
                who, verdict = _answer(session, shown, want, a.what.authors)
            except PolicyDenied as e:
                return f"{WAITS}; what was shown does not count: {e.detail}"[:600], ""
            if not any(e["kind"] == ANSWERED and (e["question"], e["person"], e["verdict"]) == (number, who, verdict) for e in service.entries(session.project)):
                service.ledger(session.project, {"kind": ANSWERED, "session": session.id, "question": number, "candidate": a.commit, "verdict": verdict, "person": who,
                                                 "decision": record_digest(shown["signed"]["body"])})
        if any(e["kind"] == ANSWERED and e["question"] == number and e["verdict"] != "APPROVE" for e in service.entries(session.project)):
            return DENIED, ""
    return (None, who) if shown else (WAITS, "")


def _answer(session: Any, shown: Mapping[str, Any], want: Mapping[str, Any], authors: Iterable[str]) -> tuple[str, str]:
    from asmh.verify.controller_constraints import person_decided
    from asmh.verify.controller_reviews import time_of
    body, what = person_decided(session, shown, SUBJECT, RECORD, "reviewer")
    asked, who = shown["packet"]["approval"], str(body["reviewer"]["identity"])
    if record_digest(what["about"]) != record_digest({**want, "project_id": session.project}):
        raise PolicyDenied("it is about another commit, or about requirements, a design or threat models that are not those in force")
    if what["binds"] != {"artifact_digests": [record_digest(what["about"])]}:
        raise PolicyDenied("its approval binds another content")
    if named_in(who, [*authors, *(asked.get("authors") or ()), (asked.get("created_by") or {}).get("id")]):
        raise PolicyDenied(f"{who} wrote a part of what is reviewed, so the review is not an independent one")
    now = datetime.fromtimestamp(session.service.clock(), timezone.utc)
    try:
        lapsed = time_of(body["reviewed_at"]) < now - timedelta(days=DAYS) or time_of(asked["expires_at"]) <= now
    except (KeyError, TypeError, ValueError):
        raise PolicyDenied("it does not say when it was made and until when it was asked for") from None
    if lapsed and body["verdict"] == "APPROVE":
        raise PolicyDenied(f"it is older than {DAYS} days, or its request ended")
    return who, str(body["verdict"])


__all__ = ["ANSWERED", "DAYS", "DENIED", "RECORD", "SUBJECT", "WAITS", "question", "reviewed"]
