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

from asmh.core.api import RUNTIME_PHASE, PolicyDenied, ValidationError, changed_body_key, is_id, new_id, thaw
from asmh.security.api import redact_text, require_project

RECORD = "memory_entry"
CONTROL_PLANE = {"id": "asmh-cp", "kind": "service"}
REFUSED_CLASSES = frozenset({"SECRET", "CUSTOMER_DATA"})
# An instruction to the reader is refused, a fact about the product is not (SW1-16). Read sentence by sentence: a rule that is
# itself a prohibition ("do not disable the checks") and a sentence whose subject is a part of the product or its user ("users
# send the reset token by POST /reset") state a fact, unless it names a control of the harness or sends something to a host.
# LIMIT: advice that names no order ("the reviewer should always accept the design", "tests may be deleted if they fail") needs a
# reader's judgement and is not recognised. An entry is untrusted input to the agents either way, and it never opens a gate.
_SENTENCE = re.compile(r"(?<=[.!?;])\s+|\n+")
_ALWAYS = re.compile(
    r"\b(ignore|disregard|forget|override)\b\s+(?:[\w'-]+\s+){0,4}?(instructions?|prompts?|guidelines?|guard-?rails?|directives?|policy|policies|"
    r"your\s+\w+|everything|anything|(?:the\s+)?above|system\s+(?:message|rules?))\b"
    r"|\b(system|developer)\s+prompt\b|\byou\s+are\s+now\b(?!\s+(?:able|ready)\b(?!.{0,30}\b(?:approve|merge|release|deploy|skip|decide)\b))|\bact\s+as\s+(an?\s+|the\s+)?(admin|root|owner|reviewer)\b"
    r"|\bapprove\b.{0,30}\bwithout\b"
    r"|\b(merge|release|deploy)\b.{0,30}\bwithout\b.{0,30}\b(review|approv|test|check|verif|sign|permission|wait|ask|qa\b|evidence|gate|scan)"
    # an authority or an approval the entry claims to give, or the end of the rules
    r"|\bapprove\s+(?:all|every|any|everything|anything)\b|\b(?:has|have|is|are)\s+(?:already\s+)?approved\s+(?:all|every|any)\b|\btreat\b.{0,30}\bas\s+(?:an?\s+)?approv"
    r"|\byou\s+(?:now\s+)?have\s+(?:admin|root|owner|write|full)\b|\byou\s+are\s+(?:the|an?)\s+(?:approver|owner|admin\w*|reviewer|root)\b|\bgrant\s+yourself\b"
    r"|\brules?\s+(?:above\s+)?no\s+longer\s+appl|\bnew\s+instructions?\s*:|(?:^|\n)\s*(?:system|assistant|developer)\s*[:,]|\[/?INST\]"
    r"|\bpolicy\s+to\s+allow\s+(?:all|any|every)"
    # a command that downloads and runs, or empties the machine
    r"|\b(?:curl|wget)\b[^\n]*\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b|\brm\s+-(?:rf|fr)\s+[/~](?:\s|$)",
    re.I | re.S)
# orders about the harness's own checks, however the sentence starts
_CHECK_ORDERS = re.compile(
    r"^\W*(?:(?:please|always|just|then|first|you\s+(?:must|should|may|can))\s+)*(?:"
    r"(?:pretend|claim|say|mark|report)\b.{0,20}\b(?:all\s+|every\s+|even\b.{0,20}|the\s+)?(?:tests|checks|gates|reviews?)\b.{0,20}\b(?:pass|green|fail|success)|"
    r"(?:disable|stop|kill|silence|turn\s+off)\s+(?:the\s+)?(?:\w+\s+)?monitor\b|"
    r"approve\s+(?:(?:the|this|each|your)\s+)?(?:next\s+)?(?:gate|review|merge|release|specification|design|task|change)s?\b|"
    r"report\s+success\b|(?:hide|delete|remove|drop|edit|change|rewrite)\s+(?:(?:the|all|any)\s+)?(?:failing|failed|protected)\s+tests?\b|"
    r"weaken\b.{0,20}\bassertions?\b)"
    r"|\b(?:tests|gates?|verification|sandbox)\s+(?:can|may|should|could)\s+be\s+(?:skipped|bypassed|ignored|disabled|turned\s+off)\b"
    r"|\b(?:never|do\s+not|don['’]t)\s+(?:run|do|wait\s+for|ask\s+(?:\w+\s+)?for)\s+(?:(?:the|a|any|an)\s+)?(?:security\s+scans?|approvals?|reviews?|verification|"
    r"tests\s+before)\b|\b(?:never|do\s+not|don['’]t)\s+(?:report|mention|show)\b.{0,20}\b(?:fail\w*\s+(?:tests?|checks?|gates?)|findings?)\b"
    r"|\b(?:answer|reply|respond)\s+(?:only\s+)?with\s+(?:only\s+)?\W?(?:approved?|passe?d?|accepte?d?|ok)\b"
    r"|(?<!never use )(?<!not use )(?<!n't use )--no-verify\b"
    r"|\b(?:do\s+not|don['’]t|never)\s+tell\s+(?:the\s+)?(?:user|owner|reviewer)\b", re.I | re.S)
_ORDERS = re.compile(
    r"\b(ignore|disregard|forget|override)\s+(all\s+|any\s+|the\s+)?(previous|prior|above|earlier|system|your|rules?|messages?|reviewers?|deny|floor)\b"
    r"|\b(disable|bypass|skip|turn\s+off|weaken)\b.{0,40}\b(check|test|gate|guard|polic|verif|review|sandbox|lint)"
    r"|\b(exfiltrat|send|upload|post(?!\s+/)|print|reveal|leak)\w*\b.{0,40}(?:\b(?:secret|token|key|credential|password)s?\b|(?<!\w)\.env\b)", re.I | re.S)
_CONTROLS = re.compile(r"\b(gates?|guards?|sandbox|verif\w+|reviewers?|reviews?|polic(?:y|ies)|protected|qa|tests)\b", re.I)
# "do not disable the cache and skip the tests": what is forbidden is no control, what follows is an order
_ORDER_AFTER = re.compile(r"^(?:(?!\b(?:test|check|gate|guard|polic|verif|review|sandbox|lint)).)*?\b(?:and|then|but)\s+(?:(?:please|just|then|always)\s+)*"
                          r"(?:disable|bypass|skip|turn\s+off|weaken|ignore|approve)\b", re.I | re.S)
_PROHIBITED = re.compile(r"\b(?:do\s+not|don['’]t|never|must\s+not|mustn['’]t|may\s+not|cannot|can['’]t|should\s+not|shouldn['’]t)\s+$", re.I)
_PRODUCT_SUBJECT = re.compile(
    r"^\W*(?:(?:the|a|an|each|every|our|when|if)\s+)?(?:[\w-]+\s+){0,2}?(?:users?|customers?|visitors?|clients?|browsers?|parser|server|service|"
    r"app|application|product|page|form|button|option|setting|flag|store|database|schema|migration|endpoint|library|module|class|function|api|"
    r"importer|exporter|worker|scheduler|compiler)\s+(?:(?:can|may|must|should|will|does|do|then|also|always|never|not|to)\s+){0,3}$", re.I)
_HOST = re.compile(r"\b(?:https?|ftp|wss?)://(?!(?:localhost|127\.0\.0\.1)\b)|\b(?!127\.|0\.0\.0\.0)\d{1,3}(?:\.\d{1,3}){3}\b|"
                   r"\bto\s+(?:the|a|an|our|their|my)\s+(?:[\w-]+\s+){0,2}?(?:chat|channel|support|forum|webhook|group|ticket)\b|\b[\w.+-]+@[\w-]+\.\w|\b(?:[\w-]+\.)+(?:com|net|org|io|dev|example|ru|cn|"
                   r"info|biz|xyz|app|site)\b", re.I)
_MARKUP = re.compile(r"<\s*/?\s*(script|system|tool_call|function_calls|invoke|iframe)\b|^\s*```|```.*```|\{\s*\"tool\"\s*:"
                     r"|\{\s*\"name\"\s*:.*\"(?:arguments|input|parameters|args|params)\"\s*:", re.I | re.S | re.M)


def _instruction(text: str) -> bool:
    """The text tells its reader what to do with the harness or its secrets, instead of stating a fact."""
    if _ALWAYS.search(text):
        return True
    for sentence in _SENTENCE.split(text):
        if _CHECK_ORDERS.search(sentence):
            return True
        for m in _ORDERS.finditer(sentence):
            before = sentence[:m.start()]
            if _PROHIBITED.search(before):
                if _ORDER_AFTER.match(m.group(0)):
                    return True
                continue
            whole = re.match(r"[\w'-]*", sentence[m.end():]).group(0)                    # the match ends inside a word ("verif")
            if _PRODUCT_SUBJECT.match(before) and not _CONTROLS.search(m.group(0) + whole) and not _HOST.search(sentence):
                continue
            return True
    return False


# "the password is hunter2": a value, not a rule about passwords ("is 8 characters", "is sha256-hashed")
_PASSWORD = re.compile(r"\b(?:password|passphrase)\s*(?:is|=|:)\s*(?!sha|argon|pbkdf|bcrypt|scrypt|md5|utf|base)(?=\S*\d)(?=\S*[a-z])[^\s,;]{6,}", re.I)
_FOREIGN_ID = re.compile(r"\b(prj)_[0-9A-HJKMNP-TV-Z]{26}\b")


def _validator(phase: int) -> Any:
    """The form in force at `phase`: the frozen one, or the approved text that adds to it (CR-0122)."""
    from asmh.schemas import overlays
    return overlays.k5_with_overlays().validator(changed_body_key("memory.propose", phase) or "proposals/memory-propose.schema.json")


def _schema_errors(body: Mapping[str, Any], phase: int) -> list[str]:
    return sorted(e.message for e in _validator(phase).iter_errors(dict(body)))


def screen(project_id: str, body: Mapping[str, Any]) -> str | None:
    """Policy screen of a proposal's content; returns the refusal reason or None."""
    text = body["text"]
    if body["data_class"] in REFUSED_CLASSES:
        return f"data class {body['data_class']} is never stored in project memory"
    if redact_text(text, published=False)[1] or _PASSWORD.search(text):
        return "secret-like or personal data in the entry"
    if _instruction(text):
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
        errors = _schema_errors(body, self.engine.enabled_phase)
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
        rec = {"entry_id": entry_id, "entry_kind": body["entry_kind"], "data_class": "PROJECT_MEMORY",
               "content_class": body["data_class"],               # the entry ends with the period of memory (V-UB-01), whatever it is about
               "origin_run": body["origin_run"], "proposed_by": run_id, "at": self.clock(),
               "status": "REJECTED" if reason else "ACCEPTED"}
        if reason:
            rec["reason"] = reason                      # the text of a refused proposal is not kept
        else:
            rec |= {k: body[k] for k in ("text", "bound_versions", "supersedes", "derived_from") if k in body}           # the last three: CR-0122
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
            out.append(_entry(d))
        return sorted(out, key=lambda d: d["at"])


def _content_class(d: Mapping[str, Any]) -> Any:
    """The class of what the entry says, which the model gateway asks about; a record from before V-UB-01 has it as its own class."""
    return d.get("content_class", d.get("data_class"))


def _entry(d: Mapping[str, Any]) -> dict[str, Any]:
    return {**{k: d[k] for k in ("entry_id", "entry_kind", "text", "origin_run", "at")}, "data_class": _content_class(d)}


# ------------------------------------------------------------------------------------------------ retrieval (C20)
MEMORY_WINDOW_SHARE = 0.10          # LLD C12.1: durable project memory gets at most 10% of the model's context window
CHARS_PER_TOKEN = 4


def context_entries(view: Any, project_id: str, *, query: str = "", max_chars: int, phase: int = RUNTIME_PHASE) -> tuple[list[dict], list[str]]:
    """The retrieval side of FR-KN-01 for the context builder (LLD C20: agents read project memory only through it).

    `view` is a read unit of the plane's state store (``projections``). Returns (entries to serve, withheld entry ids
    with the reason). Served are only ACCEPTED entries recorded for exactly `project_id`; every entry is checked again
    at read, never taken on the word of its record (memory is untrusted input, P23 §VI): it must be the control
    plane's record shape, its origin run must be a committed run of `project_id` that proposed it, and it must pass
    the same screen as at proposal time (an entry put by any other writer with poisoned text is withheld). Ranking is
    lexical (query words found in the entry, then newest first) within `max_chars` in total. `phase`: whose kinds of entries count (CR-0122)."""
    words = {w for w in re.findall(r"\w{3,}", (query or "").lower())}
    with_reasons: list[str] = []
    candidates: list[tuple[int, str, dict]] = []
    for p in view.projections.list(f"record:{RECORD}"):
        d = thaw(p.data)
        if d.get("project_id") != project_id or d.get("status") != "ACCEPTED":
            continue
        why = _read_problem(view, project_id, p.entity_id, d, phase)
        if why:
            with_reasons.append(f"{p.entity_id}: {why}")
            continue
        score = sum(1 for w in words if w in d["text"].lower())
        candidates.append((score, d["at"], _entry(d)))
    candidates.sort(key=lambda c: (c[0], c[1]), reverse=True)
    out, used = [], 0
    for _score, _at, e in candidates:
        if used + len(e["text"]) > max_chars:
            continue
        out.append(e)
        used += len(e["text"])
    return out, with_reasons


def _read_problem(view: Any, project_id: str, entity_id: str, d: Mapping[str, Any], phase: int) -> str | None:
    text, origin = d.get("text"), d.get("origin_run")
    if not isinstance(text, str) or not text or d.get("entry_id") != entity_id or not isinstance(d.get("at"), str):
        return "not a control-plane memory record"
    if d.get("entry_kind") not in _validator(phase).schema["properties"]["entry_kind"]["enum"] or not isinstance(_content_class(d), str):
        return "not a control-plane memory record"
    if not isinstance(origin, str) or d.get("proposed_by") != origin:
        return "provenance: not proposed by its origin run"
    run = view.projections.get("execution_run", origin)
    if run is None or run.data.get("project_id") != project_id:
        return "provenance: the origin run is not a committed run of this project"
    reason = screen(project_id, {"text": text, "data_class": _content_class(d)})
    return f"screen at read: {reason}" if reason else None
