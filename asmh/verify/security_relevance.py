"""VER-06 (owner decision 7, Dec 27 2026): which change is "security-relevant" for level 3 (LLD C13.4; FR-VR-05).

"Define a deterministic security-relevance trigger based on affected security requirements, trust boundaries, sensitive data,
authentication, authorization and affected threat-model interfaces. Retain the HIGH/CRITICAL risk trigger for every profile. Do not
automatically run mutation testing on every unrelated web-app task or exclude non-web security-sensitive tasks."

The HIGH/CRITICAL trigger is in ``service.select_levels`` and does not ask this module. A change (the criteria a task or a system
run verifies) is security-relevant, in ANY profile and with or without a threat model, when one of these holds:

1. certain: a requirement of its criteria, or the requirement it derives from, has an ISO/IEC 25010 security characteristic; the
   requirement's data class is SECRET or CUSTOMER_DATA; a criterion shows HTTP 401, 403 or 407.
2. answered: the requirement's independent review says that it is security-relevant (a security requirement, authentication or
   authorization, sensitive data, protection against an attack), or there is no answer for its present content (asmh/req/security.py).
   The rule proposes the answer from words, a person decides it; where only the rule answered, its words decide per criterion.
3. sensitive data: it names an asset that a threat model in force rates HIGH. MEDIUM alone is no trigger.
4. trust boundary or security-relevant interface: the change affects an interface at which a model in force has a flow over a trust
   boundary or an abuse case, WHATEVER the rating of the data there (owner's choice C, Dec 27 2026: "an affected security requirement,
   trust boundary, authentication or authorization mechanism, sensitive-data operation or security-relevant interface must trigger
   Level 3 verification regardless of risk rating"; "MEDIUM-risk data classification alone does not").

Where the interface does not tell one task from another, the ANSWER of the requirement's review decides 4 (V-ZD-03): it is shared by ALL
obligations of the design ("api"), or the change names none, or the design does not use the model's interface names. Only the "no" of a
PERSON counts there: the rule's words miss a boundary too often. A change that names an asset at the boundary, of any rating, counts in
spite of a "no", and so does one that covers the whole design. Level 3 is still not for "every unrelated web-app task" (decision 7).

The name of an interface ("IF-LOGIN") is a label and not a trigger of its own; a "no" says when a name points that way.

What it trusts: the requirement, its decided review, the design and the threat model as committed records. A builder writes none of
them. What it does not see (V-UA-03): in a development run, where nobody signs the review, the words alone answer, and they miss
ordinary sentences and other languages. The reason of a "no" is recorded with the attempt, and the task's risk class HIGH selects
level 3 whatever this module says."""
from __future__ import annotations

import re
from typing import Any, Iterable, Mapping

from asmh.req.api import SECURITY_PERSON as PERSON, SECURITY_RULE as RULE, requirement_text, security_by_words, security_certain, security_topic, spoken  # noqa: F401

_IDENTITY_STRIDE = {"SPOOFING": "authentication", "ELEVATION_OF_PRIVILEGE": "authorization"}
_COMMON = frozenset({"data", "record", "records", "information", "info", "list", "lists", "details", "detail", "content", "contents", "user", "users", "file",
                     "files", "entry", "entries", "item", "items", "table", "database", "store", "stored", "system", "service", "application", "value",
                     "values", "with", "from", "their", "this", "that", "page", "pages", "name", "names", "other"})


def _names(text: str, asset: Mapping[str, Any]) -> str | None:
    """A word of the asset's name that the text says (singular or plural)."""
    def stem(w: str) -> str:
        return re.sub(r"(?:ies|y)$", "i", w) if re.search(r"(?:ies|y)$", w) else re.sub(r"(?<!s)s$", "", w)
    said = {stem(w) for w in re.findall(r"[^\W\d_]{4,}", spoken(text).lower())}
    return next((w for w in re.findall(r"[^\W\d_]{4,}", spoken(f"{asset.get('name')} {asset.get('id')}").lower())
                 if w not in _COMMON and stem(w) in said), None)


def _model_interfaces(models: Iterable[Mapping[str, Any]]) -> tuple[dict[str, str], dict[str, list[Mapping]], set[str]]:
    """(interface -> why it is security-relevant, interface -> the assets there, every interface the models name)."""
    why: dict[str, str] = {}
    assets: dict[str, list[Mapping]] = {}
    known: set[str] = set()
    for tm in models:
        every = {a["id"]: a for a in tm["assets"]}
        known |= {i["id"] for i in tm["interfaces"]}
        for f in tm["data_flows"]:
            if f.get("interface") and f["crosses"]:
                carried = [every[a] for a in sorted(set(f.get("assets") or ()) & set(every), key=lambda a: (every[a].get("sensitivity") != "HIGH", a))]
                assets.setdefault(f["interface"], []).extend(carried)
                why.setdefault(f["interface"], f"carries {carried[0]['name'] if carried else 'data'} over the trust boundary {f['crosses'][0]}")
        for a in tm["abuse_cases"]:
            if a.get("interface"):
                asset = every.get(a.get("asset"))
                if asset:
                    assets.setdefault(a["interface"], []).append(asset)
                about = _IDENTITY_STRIDE.get(a["stride"]) or f"an abuse of {asset['name'] if asset else 'it'}"
                why.setdefault(a["interface"], f"has the abuse case {a['id']} ({about})")
    return why, assets, known


def _by_requirement(rid: str, data: Mapping[str, Any], parent: Mapping[str, Any] | None, wanted: set[str],
                    answer: Mapping[str, Any] | None) -> str | None:
    """Why the requirement alone makes the change security-relevant, or None: what is certain, then a missing answer, then the answer."""
    if hit := security_certain(rid, data, parent, wanted):
        return hit
    if answer is None:
        return f"requirement {rid} has no recorded answer whether it is security-relevant, which counts as yes"
    if answer["by"] == RULE:
        return security_by_words(rid, data, wanted)
    return f"requirement {rid} is security-relevant by the answer of {answer['who']}: {answer['why']}" if answer["relevant"] else None


def relevance(requirements: Mapping[str, Mapping[str, Any]], criteria: Iterable[str], *, comp: Mapping[str, Any] | None,
              models: Iterable[Mapping[str, Any]], answers: Mapping[str, Mapping[str, Any] | None], interfaces: Iterable[str] = (),
              parents: Mapping[str, Mapping[str, Any]] | None = None) -> tuple[bool, str]:
    """(security-relevant, why or why not). ``requirements``: id -> data of the requirements of ``criteria``; ``parents``: id ->
    data of the requirement each derives from; ``comp``: the design compilation in force; ``answers``: id -> the answer
    in force of its requirement review (asmh.req.security.answer_in_force), None when there is none; ``interfaces``: those the task names."""
    wanted = set(criteria or ())
    for rid, data in sorted(requirements.items()):
        hit = _by_requirement(rid, data, (parents or {}).get(rid), wanted, answers.get(rid))
        if hit:
            return True, hit
    none = "no security requirement, authentication, authorization or sensitive data in its requirements"
    if said_no := [f"{rid}: {a['why']} ({a['who']})" for rid, a in sorted(answers.items()) if a and a["by"] == PERSON]:
        none += f", which a person answered for {'; '.join(said_no)}"
    if guessed := sorted(rid for rid, a in answers.items() if a and a["by"] == RULE):
        none += f"; nobody determined it for {', '.join(guessed)}: the rule only knows some English words, and this run has no signed review"
    obligations = list((comp or {}).get("test_obligations") or ())
    mine = [o for o in obligations if wanted & set(o.get("criteria") or ())]
    affected = {i: f"obligation {o['id']} covers" for o in reversed(mine) for i in o.get("interfaces") or ()}
    affected.update({str(i): "the task names" for i in interfaces or () if i not in affected})
    described = {i["id"]: i for i in (comp or {}).get("interfaces") or () if i.get("id")}
    for i, how in sorted(affected.items()):
        got = security_topic(f"{i} . {(described.get(i) or {}).get('name') or ''}")
        if got:                                             # a label says no more: every task may pass a page called "login"
            none += f"; interface {i} is named after {got[0]}, which its requirements do not mention"
    models = list(models)
    if not models:
        return False, f"{none}; the project has no threat model"
    said = " ".join(t for d in requirements.values() for t in requirement_text(d, wanted))

    def about(assets: Iterable[Mapping[str, Any]]) -> tuple[str, str] | None:
        return next(((a["name"], w) for a in assets for w in [_names(said, a)] if w), None)

    def otherwise(reason: str) -> tuple[bool, str]:
        """No interface decides it: an operation on data rated HIGH counts by itself."""
        held = about(a for tm in models for a in tm["assets"] if a.get("sensitivity") == "HIGH")
        return (True, f"the change is about {held[0]} (\"{held[1]}\"), which the threat model rates HIGH") if held else (False, reason)
    why, assets, known = _model_interfaces(models)
    unasked = sorted(r for r in requirements if (answers.get(r) or {}).get("by") != PERSON)

    def undecided(reason: str) -> tuple[bool, str]:
        """The interface decides nothing although the model has a security-relevant one: the "no" of a person does, or it is a yes."""
        if why and unasked:
            return True, f"{reason}, and no person has answered for {', '.join(unasked)} whether it affects that boundary, which counts as yes"
        return otherwise(reason)
    if not affected and (named := about(a for i in why for a in assets.get(i, ()))):
        return True, f"the change names no interface and is about {named[0]} (\"{named[1]}\"), which is at a trust boundary of the threat model"
    if not affected:
        return undecided(f"{none}; {'no design in force' if comp is None else 'its obligations name no interface'}, so none was compared with the threat model")
    open_ = False
    others = [o for o in obligations if not wanted & set(o.get("criteria") or ())]
    for i, how in sorted(affected.items()):
        if i not in why:
            continue
        shared = bool(others) and all(i in (o.get("interfaces") or ()) for o in others)
        if not shared:
            return True, f"{how} interface {i} of the threat model, which {why[i]}"
        if named := about(assets.get(i, ())):
            return True, f"{how} interface {i} of the threat model and the change is about {named[0]} (\"{named[1]}\")"
        open_ = True
        none += f"; interface {i} of the threat model is shared by every obligation of the design and the change names no asset at it"
    designed = set(described) | {i for o in obligations for i in o.get("interfaces") or ()}
    missing, unknown = sorted(set(why) - designed), sorted(set(affected) - known)
    if missing and unknown:
        if not others:
            return True, (f"{affected[unknown[0]]} interface {unknown[0]}, which the threat model does not name; its interfaces {missing} are not in "
                          "the design and the change covers the whole design")
        if named := about(a for i in missing for a in assets.get(i, ())):
            return True, (f"{affected[unknown[0]]} interface {unknown[0]}, which the threat model does not name while its interfaces {missing} are not "
                          f"in the design, and the change is about {named[0]} (\"{named[1]}\")")
        open_ = True
        none += f"; the design does not use the threat model's interface names {missing}, and the change names no asset at them"
    if open_:
        return undecided(none)
    return otherwise(f"{none}, and no interface it affects is one at which the threat model has a flow over a trust boundary or an abuse case")


__all__ = ["relevance", "security_topic"]
