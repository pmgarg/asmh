"""The leak check of a worker's context, done where the protected tests lie (external reviews of 2026-12-28, DEC28-04; C4, SR-15; CR-0093).
No call says whether a protected test holds a text, in whatever form it is asked. The verification controller's service answers two requests only:

* :func:`check_context`: one whole context of one run of one build task, as it goes to the worker. The answer is a receipt, the same whatever was
  found: neither yes nor no. What was found stands in the service's ledger, which only its own user reads. From then on the project is void: the
  next evidence that it asks for is refused (`closed`), in words that name neither a context nor a text, and nothing more is ever signed for it.
  The way on is a new trial, with a new reservation and new tests.
* :func:`approver_words`: what a person wrote with their signed review of the source, for the task that corrects it. The service checks the
  signature itself (asmh/verify/controller_reviews.py) and gives the words back without the sentences that tell what a test holds. One answer
  for one decision, whatever is sent with it later. Words that nobody signed are not looked at: the control plane withholds them.

What is public, because an approved requirement says it, the service takes from the signed requirement reviews alone (:func:`remember`,
asmh/verify/controller_approved.py); the caller names no text as public. The words of a derived requirement, which nobody signs, are public for the
tests of that requirement only: those were admitted after it was fixed.

Bound to what is worked on: a build task gets evidence only when the context of the run that built its candidate was shown here (`unchecked`).
What remains, and CR-0093 says so: that this is the context which the worker really got is the control plane's word; and whoever sends one guess
in one context and then finds that the project gets no evidence has learned one bit, once, about tests that no other project has."""
from __future__ import annotations

from typing import Any, Callable, Iterable, Mapping

from asmh.core.api import PolicyDenied, ValidationError, is_id, record_digest

CONTEXT, WORDS = "CONTEXT", "APPROVER_WORDS"
VOID = "the verification controller signs nothing more for this project: begin a new trial under a new reservation"


def closed(session: Any) -> list[str]:
    """Why nothing more is signed for the project."""
    return [VOID] if any(e["kind"] == CONTEXT and e["found_in"] for e in session.service.entries(session.project)) else []


def unchecked(session: Any, run: Any, task: Any) -> list[str]:
    """Why the candidate of `run` for `task` gets no evidence: its context was never shown."""
    return [] if any(e["kind"] == CONTEXT and (e["run"], e["task"]) == (run, task) for e in session.service.entries(session.project)) else [
        f"the context of run {str(run)[:80]}, which built the candidate, was not shown for its leak check"]


def remember(session: Any, signed: Iterable[Mapping[str, Any]], derived: Mapping[str, Mapping[str, Any]]) -> None:
    """The words of requirements that were just approved, in the service's sealed log: an older version's stay public when a newer one replaced it."""
    from asmh.context.api import requirement_words
    session.service.details.append(session.project, {"public": [t for d in signed for t in requirement_words(d)],
                                                     "derived": {r: requirement_words(d) for r, d in derived.items()}})


def _reveal(session: Any, texts: Mapping[str, str], also: Callable[[list[bytes], list[str]], bool] | None = None) -> list[str]:
    """The references of `texts` that hold protected material, each test compared with what is public for it."""
    from asmh.context.api import protected_leaks
    from asmh.verify.controller_bodies import SCAN, test_bodies
    from asmh.verify.protected_store import CONTROLLER
    said: list[str] = []
    of: dict[str, list[str]] = {}
    for e in session.service.details.read(session.project):
        said += e.get("public") or ()
        for r, words in (e.get("derived") or {}).items():
            of.setdefault(r, []).extend(words)
    groups: dict[str, list[bytes]] = {}
    for h, body in test_bodies(session.store, SCAN).items():
        r = str(session.store.record_of(CONTROLLER, h, purpose=SCAN)["requirement"]["id"])
        groups.setdefault(r if r in of else "", []).append(body)
    found: set[str] = set()
    for r, bodies in groups.items():
        public = said + of.get(r, [])
        found |= set(protected_leaks(texts, bodies, public))
        if also is not None and also(bodies, public):
            found |= set(texts)
    return sorted(found)


def check_context(session: Any, *, run: str, task: str, items: Mapping[str, str]) -> dict[str, str]:
    """Checks the context of `run` for `task`; the receipt says what was checked and nothing of the outcome. `items`: every item by its reference, whole."""
    if not is_id(run, "run") or not is_id(task, "tsk"):
        raise ValidationError("a context is checked for a run and its task")
    if not isinstance(items, Mapping) or not items or not all(isinstance(k, str) and k and isinstance(v, str) for k, v in items.items()):
        raise ValidationError("a context is its items, each by its reference with its text")
    items = dict(items)
    digests = {ref: record_digest(text) for ref, text in items.items()}
    with session.service.contexts:
        session.service.ledger(session.project, {"kind": CONTEXT, "session": session.id, "run": run, "task": task, "items": digests,
                                                 "found_in": _reveal(session, items)})
    return {"run": run, "task": task, "context": record_digest(digests)}


def approver_words(session: Any, *, signed: Mapping[str, Any]) -> str | None:
    """The notes of a person's signed source review without what they tell of a protected test; None: nothing of them can be shown."""
    from asmh.context.api import without_revealing, words_reveal
    from asmh.evals.api import verify_source_review
    from asmh.verify.controller_reviews import trust
    if not isinstance(signed, Mapping) or set(signed) != {"packet", "decision"} or not isinstance(signed["packet"], Mapping):
        raise ValidationError("a person's words come with their signed review of the source and the packet it answers")
    body = verify_source_review(signed["decision"], signed["packet"], trust(session.service))
    if body["project_id"] != session.project:
        raise PolicyDenied("the signed review is of another project")
    said, decision = str(body.get("notes") or ""), record_digest(body)
    if not said.strip():
        return None
    with session.service.contexts:
        for e in session.service.entries(session.project):
            if e["kind"] == WORDS and e["decision"] == decision:
                return e["words"]

        def reveals(words: str) -> bool:
            return bool(_reveal(session, {"": words}, lambda bodies, public: words_reveal(words, bodies, public, of=said)))
        words = without_revealing(said, reveals) if reveals(said) else said
        session.service.ledger(session.project, {"kind": WORDS, "session": session.id, "decision": decision, "words": words})
    return words


CONTEXT_CALLS: dict[str, Callable[..., Any]] = {f.__name__: f for f in (check_context, approver_words)}

__all__ = ["CONTEXT_CALLS", "VOID", "closed", "remember", "unchecked"]
