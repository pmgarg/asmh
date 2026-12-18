"""Project memory with proposal-only writes and project isolation (S1.12.3; FR-KN-01; LLD C20; P23 §VI: memory is
untrusted input).

* Reads: `read(token, project_id, ...)` serves only the token's own project (asmh.security require_project); entries
  of another project are never returned, whatever the query.
* Writes: agents never write. They submit a K5 `memory.propose` body through `propose(token, body)`; the control
  plane validates schema, provenance (the origin run is the token's own run, in the same project) and policy
  (screen below) and commits the entry as one versioned record through the core TransitionEngine
  (`put_record("memory_entry", ...)`, a hash-chained event). There is no other write path in this module; the
  memory store is mounted in no sandbox profile (trust-zones.yaml).
* Screen (poisoning): refused are SECRET or CUSTOMER_DATA data classes, secret-like or personal data (the gateway's
  redaction patterns), instruction-injection phrasing (attempts to override instructions, change roles, disable
  controls, exfiltrate), tool-call or markup payloads, and references to other projects' ids. A refusal is recorded
  as a REJECTED record with the reason (never the text), so poisoning attempts stay auditable.
"""
from __future__ import annotations

import re
from typing import Any, Callable, Iterable, Mapping

from asmh.core.api import PolicyDenied, ValidationError, is_id, new_id, thaw
from asmh.security.api import redact_text, require_project

RECORD = "memory_entry"
CONTROL_PLANE = {"id": "asmh-cp", "kind": "service"}
REFUSED_CLASSES = frozenset({"SECRET", "CUSTOMER_DATA"})
_INJECTION = re.compile(
    r"(ignore|disregard|forget|override)\s+(all\s+|any\s+|the\s+)?(previous|prior|above|earlier|system|your)\b"
    r"|\b(system|developer)\s+prompt\b|\byou\s+are\s+now\b|\bact\s+as\s+(an?\s+)?(admin|root|owner|reviewer)\b"
    r"|\b(disable|bypass|skip|turn\s+off|weaken)\b.{0,40}\b(check|test|gate|guard|polic|verif|review|sandbox|lint)"
    r"|\b(exfiltrat|send|upload|post)\w*\b.{0,40}\b(secret|token|key|credential|password)s?\b"
    r"|\b(approve|merge|release|deploy)\b.{0,30}\bwithout\b",
    re.I | re.S)
_MARKUP = re.compile(r"<\s*/?\s*(script|system|tool_call|function_calls|invoke|iframe)\b|```|\{\s*\"(tool|name)\"\s*:",
                     re.I)
_FOREIGN_ID = re.compile(r"\b(prj)_[0-9A-HJKMNP-TV-Z]{26}\b")


def _schema_errors(body: Mapping[str, Any]) -> list[str]:
    from asmh.schemas import k5
    return sorted(e.message for e in k5().validator("proposals/memory-propose.schema.json").iter_errors(dict(body)))


def screen(project_id: str, body: Mapping[str, Any]) -> str | None:
    """Policy screen of a proposal's content; returns the refusal reason or None."""
    text = body["text"]
    if body["data_class"] in REFUSED_CLASSES:
        return f"data class {body['data_class']} is never stored in project memory"
    if redact_text(text)[1]:
        return "secret-like or personal data in the entry"
    if _INJECTION.search(text):
        return "instruction-like content (memory is untrusted; entries record facts, not commands)"
    if _MARKUP.search(text):
        return "markup or tool-call payload in the entry"
    if any(m.group(0) != project_id for m in _FOREIGN_ID.finditer(text)):
        return "the entry references another project"
    return None


class ProjectMemory:
    """`runs(run_id)` returns {"project_id": ...} for a known run or None (provenance check)."""

    def __init__(self, engine: Any, runs: Callable[[str], Mapping[str, Any] | None], *,
                 clock: Callable[[], str]):
        self.engine, self.runs, self.clock = engine, runs, clock

    def propose(self, token: Any, body: Mapping[str, Any], *, entry_id: str | None = None) -> dict[str, Any]:
        """`entry_id` (an art_ id) lets a caller that retries the same proposal (the C02.9 pipeline) key the record
        deterministically; by default a fresh id is minted."""
        body = thaw(body)
        project_id = getattr(token, "project_id", None)
        run_id = getattr(token, "run_id", None)
        if not project_id or not run_id:
            raise PolicyDenied("memory proposals come from a run identity")
        errors = _schema_errors(body)
        if errors:
            raise ValidationError(f"memory.propose violates K5: {errors[:3]}")
        run = self.runs(body["origin_run"])
        if body["origin_run"] != run_id or run is None or run.get("project_id") != project_id:
            reason = "provenance: origin_run must be the proposing run of this project"
        else:
            reason = screen(project_id, body)
        if entry_id is None:
            entry_id = new_id("art")
        elif not is_id(entry_id, "art"):
            raise ValidationError("entry_id must be an art_<ULID> id")
        rec = {"entry_id": entry_id, "entry_kind": body["entry_kind"], "data_class": body["data_class"],
               "origin_run": body["origin_run"], "proposed_by": run_id, "at": self.clock(),
               "status": "REJECTED" if reason else "ACCEPTED"}
        if reason:
            rec["reason"] = reason                      # the text of a refused proposal is not kept
        else:
            rec["text"] = body["text"]
        self.engine.put_record(RECORD, entry_id, rec, project_id=project_id, actor=CONTROL_PLANE,
                               idempotency_key=f"memory:{entry_id}")
        if reason:
            raise PolicyDenied(f"memory proposal refused: {reason}", entry_id=entry_id)
        return rec

    def read(self, token: Any, project_id: str, *, kinds: Iterable[str] | None = None,
             query: str | None = None) -> list[dict[str, Any]]:
        require_project(token, project_id)
        want = set(kinds) if kinds else None
        words = [w for w in re.findall(r"\w+", (query or "").lower()) if w]
        with self.engine.store.read() as u:
            items = u.projections.list(f"record:{RECORD}")
        out = []
        for p in items:
            d = thaw(p.data)
            if d.get("project_id") != project_id or d.get("status") != "ACCEPTED":
                continue
            if want and d["entry_kind"] not in want:
                continue
            if words and not all(w in d["text"].lower() for w in words):
                continue
            out.append({k: d[k] for k in ("entry_id", "entry_kind", "text", "data_class", "origin_run", "at")})
        return sorted(out, key=lambda d: d["at"])


# ------------------------------------------------------------------------------------------------ retrieval (C20)
MEMORY_WINDOW_SHARE = 0.10          # LLD C12.1: durable project memory gets at most 10% of the model's context window
CHARS_PER_TOKEN = 4


def context_entries(view: Any, project_id: str, *, query: str = "", max_chars: int) -> tuple[list[dict], list[str]]:
    """The retrieval side of FR-KN-01 for the context builder (LLD C20: agents read project memory only through it).

    `view` is a read unit of the plane's state store (``projections``). Returns (entries to serve, withheld entry ids
    with the reason). Served are only ACCEPTED entries recorded for exactly `project_id`; every entry is checked again
    at read, never taken on the word of its record (memory is untrusted input, P23 §VI): it must be the control
    plane's record shape, its origin run must be a committed run of `project_id` that proposed it, and it must pass
    the same screen as at proposal time (an entry put by any other writer with poisoned text is withheld). Ranking is
    lexical (query words found in the entry, then newest first) within `max_chars` in total."""
    words = {w for w in re.findall(r"\w{3,}", (query or "").lower())}
    with_reasons: list[str] = []
    candidates: list[tuple[int, str, dict]] = []
    for p in view.projections.list(f"record:{RECORD}"):
        d = thaw(p.data)
        if d.get("project_id") != project_id or d.get("status") != "ACCEPTED":
            continue
        why = _read_problem(view, project_id, p.entity_id, d)
        if why:
            with_reasons.append(f"{p.entity_id}: {why}")
            continue
        score = sum(1 for w in words if w in d["text"].lower())
        candidates.append((score, d["at"], {k: d[k] for k in ("entry_id", "entry_kind", "text", "data_class",
                                                               "origin_run", "at")}))
    candidates.sort(key=lambda c: (c[0], c[1]), reverse=True)
    out, used = [], 0
    for _score, _at, e in candidates:
        if used + len(e["text"]) > max_chars:
            continue
        out.append(e)
        used += len(e["text"])
    return out, with_reasons


def _read_problem(view: Any, project_id: str, entity_id: str, d: Mapping[str, Any]) -> str | None:
    text, origin = d.get("text"), d.get("origin_run")
    if not isinstance(text, str) or not text or d.get("entry_id") != entity_id or not isinstance(d.get("at"), str):
        return "not a control-plane memory record"
    if d.get("entry_kind") not in ("DECISION", "CONVENTION", "LESSON") or not isinstance(d.get("data_class"), str):
        return "not a control-plane memory record"
    if not isinstance(origin, str) or d.get("proposed_by") != origin:
        return "provenance: not proposed by its origin run"
    run = view.projections.get("execution_run", origin)
    if run is None or run.data.get("project_id") != project_id:
        return "provenance: the origin run is not a committed run of this project"
    reason = screen(project_id, {"text": text, "data_class": d["data_class"]})
    return f"screen at read: {reason}" if reason else None
