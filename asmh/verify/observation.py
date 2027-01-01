"""How each criterion of the approved requirements is verified, as one table that a person signs (review of 48bfbd9f, 1 January 2027).

Routing (:mod:`asmh.verify.capabilities`) reads what a criterion needs from its words, and words can hide a need: "the rate is read from BANK" names
another program, "the cart is emptied when the shop closes" waits for a time of day. So no route is relied on alone. The table says for every
criterion in force by which way it is verified, what that way does, and, from a closed list, what it cannot do (:data:`LIMITS`, read from the
capability register, never from a criterion). A person who knows what the criterion means answers for each one whether the way can show it.

The two halves, both needed at every gate (:func:`problems`):

* the register's: every criterion has a way, computed when the gate asks. A criterion without one makes no question
  (:func:`acknowledgements` refuses): a person's yes cannot give the verifier something it cannot do;
* the person's: a signed yes to exactly this table, with every criterion named. "No" and "not sure" are no yes.

The table holds the digest of the design, the id, version and words of every requirement, and the digest of the register. When one of them
changes, its digest (:func:`table_digest`) is another one, and a yes to the earlier table says nothing about it.

Who signed, and that the signature is valid, is checked at every gate, each time: on the plane by :func:`granted`, from the signed decision that is
kept beside the approval, and in the verification service from the same decision for itself (asmh.verify.controller_approved). Everything else is
pure: data in, data out.
"""
from __future__ import annotations

from datetime import datetime
from typing import Any, Callable, Iterable, Mapping

from asmh.core.api import AsmhError, ValidationError, record_digest, thaw
from asmh.verify.capabilities import (BLACK_BOX_TEST, CAPABILITIES, HUMAN_REVIEW, IN_PROCESS_TEST, PRODUCT_JOURNEY, PROTOCOL_TEST, REQUIREMENT_TEXT_FIELDS,
                                      TEST_HOST_CHECK, design_routes, overlap_stated, register, timing_covered)

FORMAT = "asmh-verification-methods/1"
SUBJECT = RECORD = "verification_methods"       # the subject type of the approval, and the type of the record that holds the table

SIGNED = "signed_verification_methods"           # the record that keeps a person's signed yes with its packet

# What a check does, in words for the person who signs.
WAYS: Mapping[str, str] = {
    BLACK_BOX_TEST: "the controller starts the product fresh, calls it over the network and compares its answer, and the files it wrote when the "
                    "obligation names some",
    IN_PROCESS_TEST: "a test calls the product's own code inside its sandbox and compares the result",
    PRODUCT_JOURNEY: "the controller installs the product, runs its commands or calls, can stop and start it again, and compares what it shows and stored",
    TEST_HOST_CHECK: "the controller calls the library from a program of its own and compares the values it gets back or the error that is thrown",
    PROTOCOL_TEST: "the controller opens a connection to the product, sends it the messages of the protocol and compares the messages that come back",
}
# The closed list: what a way may be unable to do -> (the words for the person, the entry of the register that says it can; None: no way can).
LIMITS: Mapping[str, tuple[str, str | None]] = {
    "TIME": ("wait for time to pass, or set a date or a time of day (something expires, is reminded, runs every night, counts as late)", None),
    "RESPONSE_TIME": ("measure how fast, how long or how much (an answer within 200 ms, for 1,000 users)", None),
    "OTHER_PROGRAM": ("use or look into a program, service, device or website that is not part of the product (a bank, mail, a login service)", None),
    "DATABASE": ("run a database server, a queue or a cache beside the product", "dependency_services"),
    "AT_ONCE": ("let several users or requests act at the same moment", "concurrency"),
    "MESSAGES": ("see messages or events that the product sends to others", "events"),
    "RESTART": ("stop the product and start it again", "restart"),
}
# How the controller measures a requirement's target itself (asmh.verify.quality_route), in words for the person.
MEASURED: Mapping[str, str] = {
    "TREE": "counted in the files that are merged", "RESPONSE_TIME": "from the answer times of these checks, one request after the other",
    "MEMORY": "from the memory that the product's sandbox used during these checks",
    "THROUGHPUT": "from the pace of these checks, which send one request after the other"}


def _also(route: str, obligation: Mapping, criteria_texts: Mapping, phase: int = 1, timing: Any = None) -> dict[str, str]:
    """{limit: what the controller does for THIS obligation although its way cannot do it in general} (phase 2): requests that the obligation
    states as sent together, and a response time that a current calibration covers. Only as far as it is stated: the words say how far."""
    out, contract = {}, obligation.get("contract") if isinstance(obligation.get("contract"), Mapping) else {}
    if overlap_stated(route, obligation, phase):
        out["AT_ONCE"] = "sends at the same moment, and only this: " + "; ".join(str(s) for s in contract["sequence"] if str(s).upper().startswith("CONCURRENT"))
    if timing_covered(route, obligation, criteria_texts, phase, timing):
        out["RESPONSE_TIME"] = f"measures, and only this: {dict(contract['timing'])}"
    return out


def cannot(route: str, can_also: Iterable[str] = ()) -> list[str]:
    """The limits of a route, by the register. `can_also`: limits that do not hold for this obligation (:func:`_also`)."""
    caps = CAPABILITIES.get(route)
    if caps is None or route == HUMAN_REVIEW:
        raise ValidationError(f"{route} is no way to verify a criterion")
    return [k for k, (_, entry) in LIMITS.items() if k not in set(can_also) and not (entry is not None and caps.get(entry) is True)]


def table(compilation: Mapping, design_digest: str, requirement_versions: Mapping[str, Any], criteria_texts: Mapping, **how: Any) -> dict[str, Any]:
    """The table of one design as it is NOW. `requirement_versions`: {id: version} of the approved requirements in force; `criteria_texts`: all
    their criteria (:func:`~asmh.verify.capabilities.criterion_text_entry`); `how`: what else :func:`~asmh.verify.capabilities.design_routes`
    takes (phase 2: phase, timing). The routes are computed here, never taken from the caller."""
    if not isinstance(design_digest, str) or not design_digest:
        raise ValidationError("the table names the design it is about by its digest")
    routes = design_routes(compilation, criteria_texts=criteria_texts, **how)
    ways: dict[str, list[dict[str, Any]]] = {str(c): [] for c in criteria_texts}
    for o in sorted((o for o in compilation.get("test_obligations") or () if isinstance(o, Mapping)), key=lambda o: str(o.get("id"))):
        oid = str(o.get("id"))
        route, why = routes.get(oid) or (None, "it has no route")
        contract = o.get("contract") if isinstance(o.get("contract"), Mapping) else {}
        trigger = contract.get("trigger") if isinstance(contract.get("trigger"), Mapping) else {}
        row = {"obligation": oid, "route": route, "interfaces": sorted(str(i) for i in o.get("interfaces") or ()),
               "trigger": {"kind": trigger.get("kind"), "ref": trigger.get("ref")}}
        also = _also(route, o, criteria_texts, **how) if route else {}
        row |= {"cannot": cannot(route, also), **({"also": also} if also else {})} if route else {"why_not": str(why)}
        for c in sorted({str(c) for c in o.get("criteria") or ()} & set(ways)):
            ways[c].append(row)
    rows, requirements = [], {}
    for cid, t in sorted(criteria_texts.items()):
        req = t.get("requirement") if isinstance(t, Mapping) else None
        if not isinstance(req, Mapping) or not req.get("id") or req.get("version") is None:
            raise ValidationError(f"criterion {cid} comes without the requirement and version it belongs to")
        requirements[str(req["id"])] = {"id": str(req["id"]), "version": int(req["version"]), "kind": req.get("kind"),
                                        **{k: req.get(k) for k in REQUIREMENT_TEXT_FIELDS}}
        rows.append({"criterion": str(cid), "requirement": f"{req['id']}@{int(req['version'])}", **{k: t.get(k) for k in ("given", "when", "then")},
                     **({"target": {"measured": req["measured"], "text": req.get("target")}} if req.get("measured") else {}), "ways": ways[str(cid)]})
    in_force = {str(k): int(v) for k, v in requirement_versions.items()}
    other = sorted({r for r, v in in_force.items() if (requirements.get(r) or {}).get("version") != v} | (set(requirements) - set(in_force)))
    if other:                                                # a requirement in force without a criterion too: it would stand in no row
        raise ValidationError(f"the criteria are not those of the requirement versions in force: {other}")
    return {"format": FORMAT, "design": design_digest, "register": record_digest({"routes": register(), "limits": {k: list(v) for k, v in LIMITS.items()}}),
            "requirements": [requirements[r] for r in sorted(requirements)], "criteria": rows}


def table_digest(t: Mapping[str, Any]) -> str:
    return record_digest(dict(t))


def without_way(t: Mapping[str, Any], criteria: Iterable[str] | None = None) -> list[str]:
    """Every criterion (of `criteria`, or all) that not all of its obligations can verify, or that has none: nothing a person could confirm."""
    only, out = None if criteria is None else {str(c) for c in criteria}, []
    for c in t.get("criteria") or ():
        if only is not None and c["criterion"] not in only:
            continue
        open_ = [w for w in c["ways"] if not w.get("route")]
        if not c["ways"]:
            out.append(f"{c['criterion']}: no obligation of the design verifies it")
        elif open_:
            out.append(f"{c['criterion']}: " + "; ".join(f"{w['obligation']} has no way ({w.get('why_not')})" for w in open_))
    known = {c["criterion"] for c in t.get("criteria") or ()}
    out += [f"{c}: no criterion of the approved requirements in force" for c in sorted((only or set()) - known)]
    return out if known else ["no approved criterion is in force"]


def acknowledgements(t: Mapping[str, Any]) -> list[str]:
    """What the approval asks the person to name one by one (its required_acknowledgements): every criterion in force. Refused while one of them
    has no way: such a table is never put to anybody."""
    if gaps := without_way(t):
        raise ValidationError("no person is asked to confirm a criterion that the verifier cannot observe: " + "; ".join(gaps[:8]))
    return [c["criterion"] for c in t["criteria"]]


def record(project_id: str, design_id: str, t: Mapping[str, Any]) -> dict[str, Any]:
    """The body of the record the approval shows (type :data:`RECORD`, id = the design record's id, written before the approval is asked for)."""
    return {"project_id": project_id, "design_id": design_id, "table_digest": table_digest(t), "table": dict(t)}


def problems(t: Mapping[str, Any], confirmed: Iterable[Mapping[str, Any]], criteria: Iterable[str] | None = None) -> list[str]:
    """Why the verification of this table, as computed NOW, may not be relied on for `criteria` (None: all); empty: it may. `confirmed`: what
    persons said yes to, each {digest: the table's, criteria: those they named}; the caller has checked who they are."""
    if gaps := without_way(t, criteria):
        return gaps                                          # whatever anybody signed
    now, need = table_digest(t), {c["criterion"] for c in t["criteria"]}
    named = [{str(x) for x in y.get("criteria") or ()} for y in confirmed if y.get("digest") == now]
    if not named:
        return ["no person has confirmed how the criteria in force are verified, for this design and these requirement versions"]
    if not any(need <= n for n in named):                    # one person for the whole table, not two halves
        return [f"{c}: the person who confirmed the table did not name it" for c in sorted(need - max(named, key=len))]
    return []


def confirmed_by_signature(trust_of: Callable[[], Any], now: Callable[[], datetime]) -> Callable[[Any, str], list[dict[str, Any]]]:
    """What the gates of the plane take as said (`TransitionEngine.confirmed_methods`): :func:`granted` with the register of reviewers and the time as
    they are at each question. A plane without a register confirms nothing."""
    return lambda view, project_id: granted(view, project_id, trust_of(), now())


def granted(view: Any, project_id: str, trust: Any, now: datetime) -> list[dict[str, Any]]:
    """Every yes in force to a table of this project that a person SIGNED: {digest, criteria}. The state GRANTED alone says nothing about who decided.
    What counts is the decision kept beside it (:data:`SIGNED`): its signature, by a key that is ACTIVE in `trust` now, over the packet of exactly this
    approval. Expired, withdrawn and stale ones do not count, nor one that differs from its signature in anything."""
    out = []
    for a in view.projections("approval"):
        d = thaw(a.data)
        if a.state == "GRANTED" and d.get("project_id") == project_id and d.get("kind") == "REVIEW" and (d.get("subject") or {}).get("type") == SUBJECT \
                and (yes := _signed(view.projection(f"record:{SIGNED}", a.entity_id), a.entity_id, d, trust, now)) is not None:
            out.append(yes)
    return out


def _signed(kept: Any, approval_id: str, d: Mapping[str, Any], trust: Any, now: datetime) -> dict[str, Any] | None:
    from asmh.evals.api import METHODS_SIGNERS, methods_of, verify_approval_review
    who, b, ends = d.get("approver") or {}, d.get("binds") or {}, d.get("expires_at")
    if trust is None or kept is None or not ends or datetime.fromisoformat(str(ends).replace("Z", "+00:00")) <= now:
        return None
    packet, signed = thaw(kept.data.get("packet")) or {}, thaw(kept.data.get("signed"))
    try:
        body, table_ = verify_approval_review(signed, packet, trust), methods_of(packet)
    except (AsmhError, KeyError, TypeError, AttributeError):
        return None
    asked = packet["approval"]
    if table_ is None or body["verdict"] != "APPROVE" or body["reviewer"]["role"] not in METHODS_SIGNERS \
            or (packet["project_id"], packet["approval_id"]) != (d.get("project_id"), approval_id) \
            or any(asked.get(k) != d.get(k) for k in ("kind", "subject", "binds", "binds_digest", "expires_at")) or d.get("binds_digest") != record_digest(b) \
            or (who.get("kind"), who.get("id")) != ("human", body["reviewer"]["identity"]) \
            or sorted(d.get("acknowledged_assumptions") or ()) != sorted(body["acknowledged_assumptions"]):
        return None
    return {"digest": table_digest(table_), "criteria": list(body["acknowledged_assumptions"])}


def problem(confirmed: Iterable[Mapping[str, Any]], compilation: Mapping, design_digest: str, requirement_versions: Mapping[str, Any], criteria_texts: Mapping,
            criteria: Iterable[str] | None = None, **how: Any) -> str | None:
    """For a gate of the plane: why `criteria` (None: all in force) may not be taken as verified by the design's obligations now. None only when
    the register gives each a way AND a person signed a yes to exactly this table (`confirmed`, from :func:`granted`)."""
    try:
        why = problems(table(compilation, design_digest, requirement_versions, criteria_texts, **how), confirmed, criteria)
    except ValidationError as e:
        return str(e)
    return "; ".join(why[:8]) + (f" (and {len(why) - 8} more)" if len(why) > 8 else "") if why else None


def shown(t: Mapping[str, Any]) -> list[dict[str, str]]:
    """The table for the eye: one {criterion, text} per question of the signing tool."""
    words = {r["id"]: r for r in t.get("requirements") or ()}
    out = []
    for c in t.get("criteria") or ():
        rid = str(c["requirement"]).rpartition("@")[0]
        lines = [f"Criterion {c['criterion']} (requirement {c['requirement']}: {(words.get(rid) or {}).get('statement')})",
                 *(f"  {k.capitalize():5} {c.get(k)}" for k in ("given", "when", "then"))]
        for w in c["ways"]:
            lines += [f"  Checked by {w['obligation']}: {WAYS.get(str(w['route']), w['route'])}",
                      *(f"    and {x}" for _, x in sorted((w.get("also") or {}).items())), "  This check cannot:"]
            lines += [f"    - {LIMITS[k][0] if k in LIMITS else k}" for k in w["cannot"]]
        if c.get("target"):
            lines += [f"  Beside these checks the controller itself measures, before every merge, this target and no other: {c['target']['text']} "
                      f"({MEASURED.get(c['target']['measured'], c['target']['measured'])})"]
        out.append({"criterion": str(c["criterion"]), "text": "\n".join(lines)})
    return out


__all__ = ["FORMAT", "LIMITS", "RECORD", "SIGNED", "SUBJECT", "WAYS", "acknowledgements", "cannot", "granted", "problem", "problems", "record", "shown", "table",
           "table_digest", "without_way"]
