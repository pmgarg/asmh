"""The claim ledger over several rounds (S5.2.1, S5.3.3; LLD C09.3 "e = e U de", C09.13; SI-01 #4).

One research may take several runs. A later run hands in what it found; what the independent check has settled stays without being sent again.

  a claim of the ledger so far                       after a later submission
  checked, sent again unchanged (or not at all)      stays as it was checked; a new `resolution` text is taken
  checked, sent with another content                 PROPOSED: checked again
  not checked yet, or UNSUPPORTED, and not sent      withdrawn
  its page was read again with other content, or
  its source is worth something else now             PROPOSED: checked again (C09.13)
"""
from __future__ import annotations

import copy
from typing import Any, Mapping

from asmh.core.api import ValidationError
from asmh.research.semantics import digest

SETTLED = ("SUPPORTED", "CONTESTED", "CONTRADICTED", "UNSUPPORTED")
CHECKED_FIELDS = ("answers", "passage_verdicts", "independent_origins", "checked_by")


def _content(c: Mapping) -> str:
    side = lambda k: sorted((p.get("source_id"), p.get("quote_digest"), digest(dict(p.get("locator") or {}))) for p in c.get(k) or ())  # noqa: E731
    app = {k: v for k, v in (c.get("applicability") or {}).items() if k != "match"}
    return digest({"statement": c.get("statement"), "subtasks": sorted(c.get("subtask_ids") or ()), "materiality": c.get("materiality"),
                   "supporting": side("supporting"), "contradicting": side("contradicting"), "applicability": app,
                   "strength": c.get("experimental_strength")})


def _reopened(c: Mapping) -> dict[str, Any]:
    c = {k: copy.deepcopy(v) for k, v in c.items() if k not in CHECKED_FIELDS}
    return {**c, "status": "PROPOSED", "applicability": {**(c.get("applicability") or {}), "match": "UNKNOWN"}}


def merge(prior: Mapping | None, prior_der: Mapping[str, Mapping], new: Mapping, der: Mapping[str, Mapping]) -> tuple[dict, dict]:
    """(ledger, derivations) after `new`, whose claims are PROPOSED and whose sources the controller has derived from this run's own fetches."""
    if prior is None:
        return dict(new), dict(der)
    old_src = {s["source_id"]: s for s in prior.get("sources") or ()}
    sources, derived, changed = dict(old_src), {k: dict(v) for k, v in prior_der.items()}, set()
    for s in new.get("sources") or ():
        i, was = s["source_id"], old_src.get(s["source_id"])
        if was is not None and (was.get("identity") or {}).get("url") != (s.get("identity") or {}).get("url"):
            raise ValidationError(f"SR-12: source id {i} already names another page; give the new source its own id")
        got = der.get(i, {}).get("snapshot_digest")
        if was is not None and got is None and (s.get("identity") or {}).get("url"):
            continue                                              # not read again: what the controller derived when it was read stands
        if was is not None and (derived.get(i, {}).get("snapshot_digest") not in (None, got) or (was.get("quality"), was.get("fresh")) != (
                s.get("quality"), s.get("fresh"))):
            changed.add(i)
        sources[i], derived[i] = s, {**dict(der.get(i, {})), **({"checked_origin": derived[i]["checked_origin"]} if derived.get(i, {}).get("checked_origin")
                                                                  and i not in changed else {})}
    sent, claims = {c["id"]: c for c in new.get("claims") or ()}, []
    for c in prior.get("claims") or ():
        n = sent.pop(c["id"], None)
        if n is None and c.get("status") in ("PROPOSED", "UNSUPPORTED"):
            continue
        kept = c if n is None or c.get("status") in SETTLED and _content(n) == _content(c) else n
        if kept is c and n is not None and str(n.get("resolution") or "").strip():
            kept = {**c, "resolution": n["resolution"]}
        if kept is not n and changed & {p["source_id"] for k in ("supporting", "contradicting") for p in c.get(k) or ()}:
            kept = _reopened(kept)
        claims.append(kept)
    claims += [c for c in new.get("claims") or () if c["id"] in sent]
    return {**new, "claims": claims, "sources": list(sources.values())}, derived


__all__ = ["merge"]
