"""Independent claim checker (FR-RS-06, FR-RS-13, FR-RS-17; LLD C09.5, C09.15, C09.17; AT-FR-RS-06, AT-FR-RS-17).

Runs as a CLAIM_CHECK verification job: a different role (verifier, semantic_judge profile) and session from the
research agent, with no write access to the ledger except the verdicts it returns. It sees only the controller's
check bundle (ResearchController.claim_check_input) and the stored source snapshots, never the live web and never
the research agent's session.

Deterministic first (SI-01 #1): for every passage

1. the source snapshot must exist and its digest must be the one the broker logged; otherwise the passage is
   invalid (SOURCE_UNAVAILABLE for re-check, C09.13);
2. the quote must appear in the snapshot (exact match after whitespace normalisation, C09.5); a LINE_RANGE locator
   restricts the search to those lines; the quote digest must match the quote;
3. numeric statements: every quantity in the claim statement (number with its unit, sign, exponent; version; name with
   digits) must be stated by the quote (asmh.research.quantities; NUMERIC_RECOMPUTE in its simplest sound form: a
   quantity the source does not state cannot be supported by it), and the quote may not cut a word or quantity of the
   source ("5 ms" out of "95 ms"). A quote with other quantities is still judged: it may contradict the statement.

`passage_problem` is these checks as one pure function: the controller runs it again on its own snapshot for every
submitted verdict (ResearchController.submit_claim_check), so a job cannot declare an invalid quote valid.

Only passages of the snapshot go to the entailment judge (the model call), with one call each. Relevance
(J05) is judged per (claim, subtask the claim names), bound by the controller to the subtask specification digest.
The judge is a port; whether its verdicts may set claim status is decided by the controller from the judge's
calibration (C13.9): before phase 4 every check waits for a human QA decision.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Callable, Mapping, Protocol

from asmh.core.api import bytes_digest
from asmh.research import quantities as Q

ENTAILMENTS = ("SUPPORTS", "CONTRADICTS", "NEUTRAL", "ABSTAIN")
RELEVANCE = ("ANSWERS", "DOES_NOT_ANSWER")
APPLICABILITY = ("MATCH", "PARTIAL", "MISMATCH", "UNKNOWN")


class Judge(Protocol):
    """The entailment and relevance judge (C13.9 semantic judge). Inputs are data; the passage reaches the judge
    inside the broker's untrusted-data envelope."""
    config: Mapping[str, Any]                 # provider, model id, model version, prompt digest (judge identity)

    def entailment(self, statement: str, passage: str) -> str: ...
    def relevance(self, statement: str, question: str, unknowns: list[str]) -> tuple[str, list[str] | None]: ...
    def applicability(self, statement: str, context: Mapping[str, Any], passage: str) -> str: ...


def normalise_ws(s: str) -> str:
    return " ".join(str(s).split())


def quote_in_snapshot(text: str, quote: str, locator: Mapping | None) -> bool:
    needle = normalise_ws(quote or "")
    if not needle or not text or "\ufffd" in needle:  # an empty or blank quote quotes nothing; U+FFFD stands for bytes nobody read
        return False
    hay = text
    if locator and locator.get("kind") == "LINE_RANGE":
        m = re.fullmatch(r"\s*L?(\d+)\s*(?:-\s*L?(\d+))?\s*", str(locator.get("value") or ""))
        if not m:
            return False
        a = int(m.group(1))
        b = int(m.group(2) or a)
        lines = text.splitlines()
        if a < 1 or b < a or b > len(lines):
            return False
        hay = "\n".join(lines[a - 1:b])
    hay = normalise_ws(hay)
    at = hay.find(needle)
    while at >= 0:
        if not Q.cut_quantity(hay, at, at + len(needle)):
            return True
        at = hay.find(needle, at + 1)
    return False


def numbers_stated(statement: str, quote: str) -> bool:
    """Every quantity of the statement is stated by the quote (asmh.research.quantities; none = nothing to recompute)."""
    return Q.stated(statement, quote)


def passage_problem(claim: Mapping, passage: Mapping, side: str, sources: Any, text: str | None,
                    entailment: str | None = None, locate: Callable[[str, Any], str | None] | None = None) -> str | None:
    """Why a passage is not a valid quote for its claim (None = valid). `text` is the snapshot of the passage's source
    (None: no snapshot). `entailment`: what the check read in it. A quote that contradicts the statement states other quantities than
    the statement does, so the rule about quantities is not for it, on whichever side the agent filed it. `locate(text, locator)`: the table,
    equation, algorithm or section the locator names (from phase 5, FR-RS-16); None: the whole text is searched."""
    quote = passage.get("quote") or ""
    if passage.get("source_id") not in sources:
        return "the passage names no source of the ledger"
    if text is None:
        return "no stored snapshot of the source"
    if passage.get("quote_digest") != bytes_digest(quote.encode("utf-8")):
        return "the quote digest does not match the quote"
    part = locate(text, passage.get("locator")) if locate is not None else None
    if not quote_in_snapshot(text if part is None else part, quote, passage.get("locator")):
        return "the quote is not in the snapshot at its locator"
    if side == "SUPPORTING" and entailment != "CONTRADICTS" and not numbers_stated(claim["statement"], quote):
        return "the quote does not state every quantity of the statement"
    return None


@dataclass
class ClaimChecker:
    identity: str
    session_id: str
    judge: Judge | None
    snapshot: Callable[[str], str | None]                  # content digest -> stored snapshot text
    envelope: Callable[[str, str, str], str] = lambda url, digest, text: text
    calls: int = field(default=0, init=False)               # model invocations (SI-01 #11)

    def check(self, bundle: Mapping) -> dict:
        led = bundle["ledger"]
        snaps = bundle.get("snapshots") or {}
        sources = {s["source_id"]: s for s in led.get("sources") or []}
        verdicts, relevance = [], []
        subtasks = {s["id"]: s for s in bundle.get("subtasks") or []}
        for c in led.get("claims") or []:
            for side, key in (("SUPPORTING", "supporting"), ("CONTRADICTING", "contradicting")):
                for p in c.get(key) or []:
                    verdicts.append(self._passage(c, p, side, sources, snaps))
            for st in c.get("subtask_ids") or []:
                node = subtasks.get(st)
                if node is None or self.judge is None:
                    continue
                self.calls += 1
                v, us = self.judge.relevance(c["statement"], str(node.get("question") or ""), list(node.get("addresses") or []))
                if v not in RELEVANCE:
                    continue
                r = {"claim_id": c["id"], "subtask_id": st, "verdict": v}
                if us is not None:
                    r["unknown_ids"] = list(us)
                relevance.append(r)
        out = {"ledger_id": bundle["ledger_id"], "ledger_digest": bundle["ledger_digest"], "verdicts": verdicts,
               "relevance": relevance,
               "checker": {"identity": self.identity, "session_id": self.session_id, "role": "verifier",
                           "judge": dict(getattr(self.judge, "config", {}) or {})}}
        return out

    def _passage(self, c, p, side, sources, snaps) -> dict:
        sid = p["source_id"]
        v = {"claim_id": c["id"], "source_id": sid, "side": side, "valid_quote": False, "entailment": "ABSTAIN"}
        d = snaps.get(sid)
        text = self.snapshot(d) if d else None
        ok = passage_problem(c, p, side, sources, text) is None
        # a genuine quote with other quantities than the statement's cannot support it, but the judge may find that it contradicts it
        if self.judge is None or passage_problem(c, p, side, sources, text, "CONTRADICTS") is not None:
            v["valid_quote"] = ok
            return v
        self.calls += 1
        url = (sources[sid].get("identity") or {}).get("url", "")
        wrapped = self.envelope(url, d, p.get("quote") or "")
        e = self.judge.entailment(c["statement"], wrapped)
        v["valid_quote"] = ok or e == "CONTRADICTS"
        v["entailment"] = e if e in ENTAILMENTS and v["valid_quote"] else "ABSTAIN"
        if side == "SUPPORTING" and v["entailment"] == "SUPPORTS" and hasattr(self.judge, "applicability"):
            self.calls += 1           # C09.15 applicability (environment, scale, versions) against the claim's context
            a = self.judge.applicability(c["statement"], dict(c.get("applicability") or {}, match=None), wrapped)
            if a in APPLICABILITY:
                v["applicability"] = a
        return v
