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
3. numeric statements: every number in the claim statement must appear in a valid quote of the passage
   (NUMERIC_RECOMPUTE in its simplest sound form: a number the source does not state cannot be supported by it).

Only valid passages go to the entailment judge (the model call), and only one call per valid passage. Relevance
(J05) is judged per (claim, subtask the claim names), bound by the controller to the subtask specification digest.
The judge is a port; whether its verdicts may set claim status is decided by the controller from the judge's
calibration (C13.9): before phase 4 every check waits for a human QA decision.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Callable, Mapping, Protocol

from asmh.core.api import bytes_digest

ENTAILMENTS = ("SUPPORTS", "CONTRADICTS", "NEUTRAL", "ABSTAIN")
RELEVANCE = ("ANSWERS", "DOES_NOT_ANSWER")
APPLICABILITY = ("MATCH", "PARTIAL", "MISMATCH", "UNKNOWN")
_NUM = re.compile(r"(?<![\w.])[-+]?\d+(?:[.,]\d+)?(?:e[-+]?\d+)?(?![\w])", re.I)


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
    if not quote or not text:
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
    return normalise_ws(quote) in normalise_ws(hay)


def _numbers(s: str) -> set[float]:
    out = set()
    for m in _NUM.findall(str(s)):
        try:
            out.add(float(m.replace(",", ".")))
        except ValueError:
            continue
    return out


def numbers_stated(statement: str, quote: str) -> bool:
    """Every number of the statement appears in the quote (no number = nothing to recompute)."""
    need = _numbers(statement)
    return not need or need <= _numbers(quote)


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
        quote = p.get("quote") or ""
        ok = (text is not None and sid in sources and quote_in_snapshot(text, quote, p.get("locator"))
              and p.get("quote_digest") == bytes_digest(quote.encode("utf-8"))
              and (side == "CONTRADICTING" or numbers_stated(c["statement"], quote)))
        if not ok:
            return v
        v["valid_quote"] = True
        if self.judge is None:
            return v
        self.calls += 1
        url = (sources[sid].get("identity") or {}).get("url", "")
        wrapped = self.envelope(url, d, quote)
        e = self.judge.entailment(c["statement"], wrapped)
        v["entailment"] = e if e in ENTAILMENTS else "ABSTAIN"
        if side == "SUPPORTING" and v["entailment"] == "SUPPORTS" and hasattr(self.judge, "applicability"):
            self.calls += 1           # C09.15 applicability (environment, scale, versions) against the claim's context
            a = self.judge.applicability(c["statement"], dict(c.get("applicability") or {}, match=None), wrapped)
            if a in APPLICABILITY:
                v["applicability"] = a
        return v
