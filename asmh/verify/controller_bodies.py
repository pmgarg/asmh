"""What the control plane needs from the bodies of protected tests without ever having one (owner decision I of 2026-12-27; HLD section 8;
security architecture section 4, Z3): calls of the verification controller's service (asmh/verify/controller_service.py), which reads its
own store. None of them answers with a body or a line of one.

* **context_inventory, context_leaks, context_words**: the scan of a worker's context (C4). The caller hands over its own texts and learns
  which of *them* hold protected material.
* **review_packet**: the packet of the human review at qualification. The control plane builds it without bodies (asmh/evals/
  test_review_packet.py); this service checks it against its store, adds the bodies and writes it where only its own user and root can read.
  The owner fetches the file; what they sign covers each body by its digest, so it answers the packet of both sides. The file is the one place
  where the tests lie unsealed, so it goes (`drop_packet`) once nothing in it is asked any more, when the owner revokes or shreds the project's
  keys, and when the period of any of the project's tests ends; while something is still asked the control plane has it written again.
* **review_bodies**: the same for the protected tests whose own review is left to a person (asmh/evals/approval_review.py), one file each. The
  control plane names every test that is asked about now: what is gone of them is written again, the file of any other goes.
* **owner_questions**: the test that the owner of the project is asked about before it is accepted (CR-0024 amendment 1; V-TCA-02): one file for
  each, with the words of the question and the text of the test, in the same folder and under the same rules. It answers with where they lie.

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
PACKET_FILE, QUESTION_FILE = "test-review-packet.json", "test-question-{}.txt"
_QUESTIONS = QUESTION_FILE.split("{")[0]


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


def write_questions(folder: Path, store: Any, asked: Mapping[str, str], keep: Sequence[str]) -> dict[str, str]:
    """One file per test in ``asked`` (handle: the words of the question) with the text of the test; where each lies. The files of all other
    tests but those in ``keep`` go: nobody is asked about them any more."""
    out = {}
    for handle, words in asked.items():
        text = f"{words}\n\n{'=' * 20} the text of protected test {handle} {'=' * 20}\n\n{body_text(store, handle)}".encode()
        folder.mkdir(mode=0o700, parents=True, exist_ok=True)       # the store knows the handle, so it is a name and no path
        path = folder / QUESTION_FILE.format(handle)
        if not path.is_file() or path.read_bytes() != text:
            _write(path, text)
        out[handle] = str(path)
    left = {QUESTION_FILE.format(h) for h in (*asked, *keep)}
    for p in folder.iterdir() if folder.is_dir() else ():
        if _QUESTIONS in p.name and p.name not in left:
            p.unlink(missing_ok=True)
    return out


def owner_questions(session: Any, *, asked: Mapping[str, str], keep: Sequence[str]) -> dict[str, str]:
    folder = packet_dir(session.service, session.project)
    before = set(packet_files(session.service, session.project))
    out = write_questions(folder, session.store, asked, keep)
    after = set(packet_files(session.service, session.project))
    if before != after:
        session.service.ledger(session.project, {"kind": "OWNER_QUESTIONS", "session": session.id,
                                                 "files": sorted(p.name for p in after if p.name != PACKET_FILE)})
    if session.project in session.service.withheld:                  # the owner's order came while this was written
        drop_packet(session.service, session.project)
        raise PolicyDenied("the project's keys were revoked or destroyed: there is no test to read")
    if folder.is_dir() and not after:
        folder.rmdir()
    return out


def packet_dir(service: Any, project: str) -> Path:
    return service.state / "review" / project


def packet_files(service: Any, project: str) -> list[Path]:
    """What lies here of the project's packet: the file, or what a crash left of one."""
    d = packet_dir(service, project)
    return sorted(p for p in d.iterdir() if not p.is_dir()) if d.is_dir() else []


def drop_packet(service: Any, project: str, of: Callable[[str], bool] = lambda _name: True) -> int:
    """Every unsealed file of the project, or those of one kind of review; what a crash left while one was written goes with its kind."""
    files = [p for p in packet_files(service, project) if of(p.name)]
    for p in files:
        p.unlink(missing_ok=True)
    if packet_dir(service, project).is_dir() and not packet_files(service, project):
        packet_dir(service, project).rmdir()
    return len(files)


def _of_packet(name: str) -> bool:
    return ".txt" not in name                                        # else the text of one test, or what a crash left of it


def _of_body(name: str) -> bool:
    return not _of_packet(name) and _QUESTIONS not in name           # each kind of file goes by its own rule, never by another's


def _place(session: Any, name: str, data: bytes) -> str:
    d = packet_dir(session.service, session.project)
    d.mkdir(mode=0o700, parents=True, exist_ok=True)
    _write(d / name, data)
    if session.project in session.service.withheld:                  # the owner's order came while this was written
        drop_packet(session.service, session.project)
        raise PolicyDenied("the project's keys were revoked or destroyed: there is no packet to read")
    return str(d / name)


def _written(path: Path, packet: Mapping[str, Any]) -> bool:
    """Whether the file is this packet, whole."""
    try:
        there = json.loads(path.read_bytes())
        return all(bytes_digest(t["body"].encode()) == t["body_digest"] for t in there["tests"]) and \
            {**there, "tests": [{k: v for k, v in t.items() if k != "body"} for t in there["tests"]]} == _plain(packet)
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        return False


def review_packet(session: Any, *, packet: Mapping[str, Any] | None) -> str:
    """Writes the packet with its bodies and answers where; one packet of a project is open at a time, so it takes the earlier one's place. The
    control plane asks as long as the person has something to answer, and None when they have not: then the file goes."""
    if packet is None:
        if drop_packet(session.service, session.project, _of_packet):
            session.service.ledger(session.project, {"kind": "REVIEW_PACKET", "session": session.id, "packet": None})
        return ""
    store = session.store
    if packet.get("project_id") != session.project or packet.get("suite_digest") != store.suite_digest():
        raise PolicyDenied("the packet is of another project or suite than this session's")
    d = packet_dir(session.service, session.project)
    if _written(d / PACKET_FILE, packet):
        return str(d / PACKET_FILE)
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
    path = _place(session, PACKET_FILE, json.dumps({**packet, "tests": tests}, indent=1, sort_keys=True, default=list).encode())
    session.service.ledger(session.project, {"kind": "REVIEW_PACKET", "session": session.id, "packet": record_digest(_plain(packet))})
    return path


def review_bodies(session: Any, *, handles: Sequence[str]) -> dict[str, str]:
    """Has the body of each of these protected tests, and of no other, lie there for the person who reviews it: handle -> where."""
    d, names = packet_dir(session.service, session.project), {f"{h}.txt" for h in handles}
    gone = names - {p.name for p in packet_files(session.service, session.project)}      # each is written whole or not at all
    known = {f"{r['handle']}.txt": r["handle"] for r in session.store.inventory(CONTROLLER, purpose=REVIEW)} if gone else {}
    if gone - set(known):
        raise PolicyDenied(f"{min(gone - set(known))[:60]} is of no protected test of this project")
    if drop_packet(session.service, session.project, lambda n: _of_body(n) and n not in names):
        session.service.ledger(session.project, {"kind": "REVIEW_BODY", "session": session.id, "tests": sorted(handles)})
    for name in sorted(gone):
        _place(session, name, body_text(session.store, known[name]).encode())
        session.service.ledger(session.project, {"kind": "REVIEW_BODY", "session": session.id, "test": known[name]})
    return {h: str(d / f"{h}.txt") for h in handles}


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
                                                                    review_bodies, owner_questions)}

__all__ = ["BODY_CALLS", "PACKET_FILE", "body_text", "drop_packet", "packet_files", "packet_test", "test_bodies", "write_questions"]
