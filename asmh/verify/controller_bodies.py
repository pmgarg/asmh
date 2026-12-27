"""What the control plane needs from the bodies of protected tests without ever having one (owner decision I of 2026-12-27; HLD section 8;
security architecture section 4, Z3): calls of the verification controller's service (asmh/verify/controller_service.py), which reads its
own store. None of them answers with a body or a line of one.

* **context_inventory, context_leaks, context_words**: the scan of a worker's context (C4). The caller hands over its own texts and learns
  which of *them* hold protected material.
* **review_packet**: the packet of the human review at qualification. The control plane builds it without bodies (asmh/evals/
  test_review_packet.py); this service checks it against its store, adds the bodies and writes it where only its own user and root can read.
  The owner fetches the file; what they sign covers each body by its digest, so it answers the packet of both sides.
* **review_body**: the same for one protected test whose own review is left to a person (asmh/evals/approval_review.py).

What a caller can still learn: by asking about guessed texts, whether a guess is in a test. Every read is in the store's access log."""
from __future__ import annotations

import json
import os
import secrets
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

from asmh.core.api import PolicyDenied, ValidationError, bytes_digest, record_digest
from asmh.verify.protected_store import CONTROLLER

SCAN, REVIEW = "CONTEXT_LEAK_SCAN", "CR-0024 qualification test-review packet"
PACKET_FILE = "test-review-packet.json"


def test_bodies(store: Any, purpose: str) -> dict[str, bytes]:
    """Every protected test of the store, superseded ones too, each compared with the digest the inventory gives."""
    out = {}
    for t in store.inventory(CONTROLLER, purpose=purpose):
        out[t["handle"]] = store.read_body(CONTROLLER, t["handle"], purpose=purpose)
        if bytes_digest(out[t["handle"]]) != t["file_digest"]:
            raise PolicyDenied(f"protected test {t['handle']} of project {store.project_id} does not match its manifest digest (C4)")
    return out


def context_inventory(session: Any) -> dict[str, Any]:
    from asmh.context.api import material_digest
    bodies = list(test_bodies(session.store, SCAN).values())
    return {"count": len(bodies), "digest": material_digest(bodies), "suite_digest": session.store.suite_digest()}


def context_leaks(session: Any, *, texts: Mapping[str, str], public: Sequence[str]) -> list[str]:
    from asmh.context.api import protected_leaks
    return protected_leaks(texts, list(test_bodies(session.store, SCAN).values()), public)


def context_words(session: Any, *, words: str, public: Sequence[str], of: str) -> bool:
    from asmh.context.api import words_reveal
    return words_reveal(words, list(test_bodies(session.store, SCAN).values()), public, of=of)


def packet_test(row: Mapping[str, Any], facts: Mapping[str, Any], criterion: Mapping[str, Any], evidence: Sequence[str]) -> dict[str, Any]:
    """What a review packet says of one test, without its body: from the store's inventory row and facts, the approved criterion and the
    evidence it is shown with."""
    return {"handle": row["handle"], "obligation_id": row["obligation_id"], "mode": row["mode"], "interface": row["interface"],
            "criterion": {"id": row["criterion"], **{k: str(criterion.get(k, "")) for k in ("given", "when", "then")}},
            "requirement": dict(facts["requirement"]), "body_digest": facts["body_digest"], "binds": facts["binds"],
            "semantic_review": row.get("semantic_review") or "NOT_REVIEWED", "analysis": facts.get("analysis"), "vacuity": facts.get("vacuity"),
            **{k: facts[k] for k in ("launch", "disk") if k in facts}, "evidence_ids": list(evidence)}


def body_text(store: Any, handle: str) -> str:
    """The body as the person reads it: the very bytes the digest is of, or none."""
    try:
        return store.read_body(CONTROLLER, handle, purpose=REVIEW).decode("utf-8")
    except UnicodeDecodeError:
        raise ValidationError(f"protected test {handle} is not UTF-8 text: nobody can review it") from None


def _plain(value: Any) -> Any:
    return json.loads(json.dumps(value, sort_keys=True, default=list))


def review_packet(session: Any, *, packet: Mapping[str, Any]) -> str:
    """Writes the packet with its bodies and answers where; one packet of a project is open at a time, so it takes the earlier one's place."""
    store = session.store
    if packet.get("project_id") != session.project or packet.get("suite_digest") != store.suite_digest():
        raise PolicyDenied("the packet is of another project or suite than this session's")
    rows, tests = {r["handle"]: r for r in store.inventory(CONTROLLER, purpose=REVIEW)}, []
    for t in packet.get("tests") or ():
        row = rows.get(t.get("handle"))
        if row is None or row["stale"]:
            raise PolicyDenied(f"the packet asks about {str(t.get('handle'))[:60]}, which is no current protected test")
        evidence = store.qualification_evidence(row["handle"]) or []
        mine = packet_test(row, store.review_facts(CONTROLLER, row["handle"], purpose=REVIEW), t.get("criterion") or {}, evidence)
        # the review in force may have changed since: an answer to this very packet is one
        if _plain({**t, "semantic_review": None}) != _plain({**mine, "semantic_review": None}):
            raise PolicyDenied(f"the packet says of protected test {row['handle']} what the store does not (or shows it with other evidence)")
        tests.append({**t, "body": body_text(store, row["handle"])})
    d = session.service.state / "review" / session.project
    d.mkdir(mode=0o700, parents=True, exist_ok=True)
    _write(d / PACKET_FILE, json.dumps({**packet, "tests": tests}, indent=1, sort_keys=True, default=list).encode())
    session.service.ledger(session.project, {"kind": "REVIEW_PACKET", "session": session.id, "packet": record_digest(_plain(packet))})
    return str(d / PACKET_FILE)


def review_body(session: Any, *, handle: str) -> str:
    """Writes the body of one protected test for the person who reviews it and answers where."""
    if handle not in {r["handle"] for r in session.store.inventory(CONTROLLER, purpose=REVIEW)}:
        raise PolicyDenied(f"{str(handle)[:60]} is no protected test of this project")
    d = session.service.state / "review" / session.project
    d.mkdir(mode=0o700, parents=True, exist_ok=True)
    _write(d / f"{handle}.txt", body_text(session.store, handle).encode())
    session.service.ledger(session.project, {"kind": "REVIEW_BODY", "session": session.id, "test": handle})
    return str(d / f"{handle}.txt")


def _write(path: Path, data: bytes) -> None:
    tmp = path.with_name(f".{path.name}.{secrets.token_hex(6)}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise


BODY_CALLS: dict[str, Callable[..., Any]] = {f.__name__: f for f in (context_inventory, context_leaks, context_words, review_packet,
                                                                    review_body)}

__all__ = ["BODY_CALLS", "PACKET_FILE", "body_text", "packet_test", "test_bodies"]
