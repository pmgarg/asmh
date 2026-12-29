"""Which interfaces of a product need a sign-in, by what was approved (CR-0132 point 3, proposed; SEC-1, FR-RL-03, FR-VR-28).

The attack of SEC-1 does not sign in, so it covers no authenticated interface. Which ones there are is read here from the approved design, the requirements
and the threat model; what the running product shows is looked at beside it (asmh/release/attack.py). Each source can only add. That a running product
showed no sign-in takes nothing away, and where a source cannot answer, that is said and the item stays open.

* A requirement: HTTP 401, 403 or 407 in a criterion, or words of a sign-in, of a permission or of somebody who signed in. The words are a fixed list
  of English ones, so a person's signed answer "not security-relevant" (CR-0084) sets them aside, and a requirement that nobody answered is open.
* The design: the same words, or one of those answers, in an interface.
* The threat model: whoever is not ANONYMOUS there, or a mitigation in those words. Where the project's profile asks for a model and none is in force, it is open."""
from __future__ import annotations

import re
from typing import Any, Iterable, Iterator, Mapping

from asmh.req.api import SECURITY_PERSON, security_certain, security_topic, spoken

TOPICS = ("authentication", "authorization")
_SIGNED_IN = re.compile(r"(?<!not )(?<!non-)(?<!un)\b(?:logged[- ]in|signed[- ]in|authenticated|authori[sz]ed|registered)[- ](?=(?:user|customer|member|employee|person|people|"
                        r"visitor|client|tenant|account|owner|admin|manager|editor|author|staff|guest|student|patient|subscriber|team|caller|operator)\w*\b)", re.I)
_REFUSED = re.compile(r"(?<!\d)40[137](?!\d)")


def _words(text: Any) -> str | None:
    if (got := security_topic(text)) is not None and got[0] in TOPICS:
        return got[1]
    return m[0].strip(" -") if (m := _SIGNED_IN.search(spoken(text))) else None


def _leaves(x: Any) -> Iterator[str]:
    if isinstance(x, Mapping):
        for k, v in x.items():
            yield str(k)
            yield from _leaves(v)
    elif isinstance(x, (list, tuple)):
        for v in x:
            yield from _leaves(v)
    elif isinstance(x, (str, int)) and not isinstance(x, bool):
        yield str(x)


def _requirement(rid: str, d: Mapping[str, Any], answer: Mapping[str, Any] | None) -> str | None:
    crits = [c for c in d.get("acceptance_criteria") or () if isinstance(c, Mapping)]
    if any("HTTP 40" in (why := security_certain(rid, {"acceptance_criteria": [c]}) or "") for c in crits):
        return why
    if answer is None:
        return f"nobody answered in the signed review whether requirement {rid} is security-relevant, so whether it needs a sign-in is not established"
    if answer.get("by") == SECURITY_PERSON and answer.get("relevant") is False:
        return None
    said = [d.get("title"), d.get("statement"), *(c.get(k) for c in crits for k in ("given", "when", "then")),
            *(p.get("rule") for p in d.get("prohibitions") or () if isinstance(p, Mapping)), *([answer.get("why")] if answer.get("by") == SECURITY_PERSON else ())]
    hit = next((w for t in said if (w := _words(t))), None)
    return hit and f"requirement {rid} (\"{hit}\")"


def _interface(i: Mapping[str, Any]) -> str | None:
    about = [x for k in ("id", "name", "location", "signature", "consumes", "produces", "semantics") for x in _leaves(i.get(k))]
    errors = [str(e.get(k)) for e in (i.get("semantics") or {}).get("errors") or () if isinstance(e, Mapping) for k in ("code", "condition")]
    hit = next((w for t in about if (w := _words(t))), None) or next((m[0] for t in errors if (m := _REFUSED.search(t))), None)
    return hit and f"interface {i.get('id')} of the design (\"{hit}\")"


def _model(tm: Mapping[str, Any]) -> list[str]:
    out = []
    for who in tm["identities"]:
        if who["kind"] != "ANONYMOUS":
            at = sorted({f["interface"] for f in tm["data_flows"] if f.get("interface") and who["id"] in (f["source"], f["target"])})
            out.append(f"{who['id']} ({who['kind']}) at {', '.join(at) or 'an interface that is not named'} of the threat model")
    for a in tm["abuse_cases"]:
        if hit := _words(a["mitigation"]):
            out.append(f"abuse case {a['id']} of the threat model at {a.get('interface') or a['boundary']} (\"{hit}\")")
    return out


def signed_in_interfaces(requirements: Mapping[str, Mapping[str, Any]], answers: Mapping[str, Mapping[str, Any] | None], design: Mapping[str, Any] | None,
                         models: Iterable[Mapping[str, Any]], *, missing_model: str = "") -> list[str]:
    """What needs a sign-in, or is not established, each with its source; []: every source answers, and none names one. `requirements`: those in force;
    `answers`: asmh.req.security.answer_in_force of each; `missing_model`: why no threat model is in force that the project's profile asks for."""
    def answer(rid: str) -> Mapping[str, Any] | None:           # a derived requirement stays within its parent, whose answer covers it
        up = (requirements[rid].get("derived_from") or {}).get("parent") or requirements[rid].get("parent")
        return answers.get(rid) or answers.get(str(up.get("id") if isinstance(up, Mapping) else up))
    out = [why for rid, d in sorted(requirements.items()) if (why := _requirement(rid, d, answer(rid)))]
    if not requirements:
        out.append("no approved requirement says whether the product needs a sign-in")
    if design is None:
        out.append("no approved design says whether the product needs a sign-in")
    out += [why for i in (design or {}).get("interfaces") or () if (why := _interface(i))]
    out += [x for tm in models for x in _model(tm)]
    return out + ([f"no threat model says who uses the product: {missing_model}"] if missing_model else [])


__all__ = ["signed_in_interfaces"]
