"""The leak check of a worker's context, done where the protected tests lie (external review of 2026-12-28, DEC28-04; C4, SR-15; CR-0093).
There is no call that takes a text and says whether a protected test holds it. The verification controller's service answers two requests only:

* :func:`check_context`: one whole context of one run, as it goes to the worker. The answer is whether it is free of protected material, one
  yes or no for all of it; which items it was stands in the service's sealed log. A context that is not free is never built, so an honest trial
  hardly ever gets a no. After MAX_REFUSED of them, for different texts, the project is closed: no context of it is checked, so no worker
  starts, and no evidence is signed for it (`closed`), since its tests may be known. The way on is a new trial, with new tests.
* :func:`approver_words`: what a person wrote with their signed review of the source, for the task that corrects it. The service checks the
  signature itself (asmh/verify/controller_reviews.py) and gives the words back without the sentences that tell what a test holds. One answer
  for one decision, whatever is sent with it later. Words that nobody signed are not looked at: the control plane withholds them.

A refusal and an error say the same whatever a test holds. `public` (the text of the approved requirements, which a test may share) is the control
plane's word: what it names is not found, so it can only make the answer "free", which says nothing about a test. The log keeps its digest."""
from __future__ import annotations

from typing import Any, Callable, Mapping, Sequence

from asmh.core.api import PolicyDenied, ValidationError, is_id, record_digest

CONTEXT, WORDS = "CONTEXT", "APPROVER_WORDS"
MAX_REFUSED = 3


def closed(session: Any) -> list[str]:
    """Why nothing more is checked or signed for the project."""
    return _closed(session.service.entries(session.project))


def _closed(entries: Sequence[Mapping[str, Any]]) -> list[str]:
    n = len({e["refused"] for e in entries if e["kind"] == CONTEXT and e["refused"]})
    return [f"{n} different contexts of this project held protected test material, so its tests may be known: it is closed, begin a new trial"] \
        if n >= MAX_REFUSED else []


def _texts(what: str, value: Any) -> list[str]:
    if isinstance(value, (str, bytes)) or not isinstance(value, Sequence) or not all(isinstance(x, str) for x in value):
        raise ValidationError(f"{what} is a list of texts")
    return list(value)


def check_context(session: Any, *, run: str, task: str, items: Mapping[str, str], public: Sequence[str]) -> bool:
    """Whether the context of `run` for `task` is free of protected test material. `items`: every item by its reference, whole."""
    from asmh.context.api import protected_leaks
    from asmh.verify.controller_bodies import SCAN, test_bodies
    if not is_id(run, "run") or not is_id(task, "tsk"):
        raise ValidationError("a context is checked for a run and its task")
    if not isinstance(items, Mapping) or not items or not all(isinstance(k, str) and k and isinstance(v, str) for k, v in items.items()):
        raise ValidationError("a context is its items, each by its reference with its text")
    public, items = _texts("public", public), dict(items)
    digests = {ref: record_digest(text) for ref, text in items.items()}
    with session.service.contexts:                                   # two sessions of one project count together
        why = closed(session)
        if why:
            raise PolicyDenied(why[0])
        found = protected_leaks(items, list(test_bodies(session.store, SCAN).values()), public)
        session.service.ledger(session.project, {
            "kind": CONTEXT, "session": session.id, "run": run, "task": task, "items": digests, "public": record_digest(public), "found_in": found,
            "refused": record_digest(sorted({digests[ref] for ref in found})) if found else None})   # a task tried again with the same text counts once
    return not found


def approver_words(session: Any, *, signed: Mapping[str, Any], public: Sequence[str]) -> str | None:
    """The notes of a person's signed source review without what they tell of a protected test; None: nothing of them can be shown."""
    from asmh.context.api import protected_leaks, without_revealing, words_reveal
    from asmh.evals.api import verify_source_review
    from asmh.verify.controller_bodies import SCAN, test_bodies
    from asmh.verify.controller_reviews import trust
    public = _texts("public", public)
    if not isinstance(signed, Mapping) or set(signed) != {"packet", "decision"} or not isinstance(signed["packet"], Mapping):
        raise ValidationError("a person's words come with their signed review of the source and the packet it answers")
    body = verify_source_review(signed["decision"], signed["packet"], trust(session.service))
    if body["project_id"] != session.project:
        raise PolicyDenied("the signed review is of another project")
    said, decision = str(body.get("notes") or ""), record_digest(body)
    if not said.strip():
        return None
    with session.service.contexts:
        entries = session.service.entries(session.project)
        if _closed(entries):
            raise PolicyDenied(_closed(entries)[0])
        for e in entries:
            if e["kind"] == WORDS and e["decision"] == decision:
                return e["words"]
        bodies = list(test_bodies(session.store, SCAN).values())

        def reveals(words: str) -> bool:
            return bool(protected_leaks({"": words}, bodies)) or words_reveal(words, bodies, public, of=said)
        words = without_revealing(said, reveals) if reveals(said) else said
        session.service.ledger(session.project, {"kind": WORDS, "session": session.id, "decision": decision, "public": record_digest(public), "words": words})
    return words


CONTEXT_CALLS: dict[str, Callable[..., Any]] = {f.__name__: f for f in (check_context, approver_words)}

__all__ = ["CONTEXT_CALLS", "MAX_REFUSED", "closed"]
