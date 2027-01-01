"""The signed register of the platform administrators (phase 7, planning review P7-IR06; CR-0191 point 4): who may set up organisations.

The file `governance/reviewers/platform-administrators.json` of the protected governance branch lies beside the register of keys and holds orders, the
oldest first:

    {"format": "asmh-platform-administrators/1", "orders": [{"body": {...}, "signature": "..."}]}

An order gives the grant to one named person until a date (GRANT), or takes it back (REVOKE). An owner signs it on their own machine
(tools/reviewer_cli.py platform-administrator) with their OWNER_APPROVER key. The last order about a person decides. What makes a grant count:

* the whole file reads as orders, each with its number and the digest of the one before it: an order left out, put in or exchanged breaks the
  chain, and then nobody holds the grant;
* each order bears the signature of an owner whom the register of keys knows. A GRANT counts while that key counts; a REVOKE stands whatever
  becomes of the key that signed it, and ends the grant under every name of the person;
* nobody gives it to themselves. Who decides and who receives are two people by the register of keys alone: it has to say which person each of them
  is, and all names it knows for one person, ended keys included, are that person. The name written in the order is compared with the register and
  proves nothing. A GRANT for which the register does not show this, now or any more, does not count; the other orders do;
* it has not ended (at most :data:`MAX_DAYS` days; another order renews it).

:class:`PlatformAdministrators` is what a plane's directory asks (`Directory.platform`), at every use, so that an order taken into the branch
holds from then on without a restart. It reads this file and the register of keys out of one commit, the head of the branch now
(asmh.security.governance_head), and keeps how far the chain went: a file that is shorter, or another one up to there, is an older or an exchanged one,
and then nobody holds the grant. No file is no grant. What cannot be read or does not hold together gives nobody the grant and says why (`problem`);
everything else on the plane goes on.

Trusted, and who can write it: the governance branch (the owners', by reviewed changes), and the plane's folder `seen` only to refuse more, never to
give the grant. Not trusted: the control plane's own records, the identity provider's roles, a list of principals, a name in an order."""
from __future__ import annotations

import json
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Iterable, Mapping

from asmh.core.api import AsmhError, PolicyDenied, ValidationError, key_counts, one_person, record_digest
from asmh.evals.reviewers import OWNER_APPROVER, SSH_ED25519, ReviewerRegister, ReviewerTrust, ssh_verify

FILE, REGISTER = "governance/reviewers/platform-administrators.json", "governance/reviewers/register.json"
FORMAT, ORDER = "asmh-platform-administrators/1", "asmh-platform-administrator-order/1"
GRANT, REVOKE = "GRANT", "REVOKE"
MAX_DAYS = 366
FIELDS = ("format", "number", "previous", "action", "identity", "person", "reason", "decided_at", "expires_at", "signer")


def _utc(text: Any) -> datetime:
    try:
        t = datetime.fromisoformat(str(text).replace("Z", "+00:00"))
    except ValueError:
        raise ValidationError(f"{text!r} is not a time") from None
    if t.tzinfo is None:
        raise ValidationError(f"{text!r} names no time zone")
    return t.astimezone(timezone.utc)


def _iso(t: datetime) -> str:
    return t.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _form(body: Any, number: int, previous: str | None) -> None:
    if not isinstance(body, Mapping) or set(body) != set(FIELDS) or body["format"] != ORDER or body["action"] not in (GRANT, REVOKE):
        raise ValidationError(f"order {number} is no {ORDER} with exactly {', '.join(FIELDS)}")
    if (body["number"], body["previous"]) != (number, previous):
        raise ValidationError(f"order {number} does not follow the one before it: an order was left out, put in or exchanged")
    if not all(isinstance(body[k], str) and body[k].strip() for k in ("identity", "person", "reason")) or not isinstance(body["signer"], Mapping) \
            or set(body["signer"]) != {"identity", "role", "key_id"} or body["signer"]["role"] != OWNER_APPROVER:
        raise ValidationError(f"order {number} names the person it is about, a reason and the owner who signs it")
    at = _utc(body["decided_at"])
    if body["action"] == REVOKE:
        if body["expires_at"] is not None:
            raise ValidationError(f"order {number}: a revocation has no end")
    elif not timedelta(0) < _utc(body["expires_at"]) - at <= timedelta(days=MAX_DAYS):
        raise ValidationError(f"order {number}: the grant ends after it begins, at most {MAX_DAYS} days later")


def _owner_of(order: Mapping[str, Any], register: Any) -> Mapping[str, Any]:
    """The register's entry of the key that signed the order; refused when it is no owner's key or the signature is not over this body."""
    b = order["body"]
    s = b["signer"]
    e = register.find(s["identity"], OWNER_APPROVER, s["key_id"]) if register is not None else None
    if e is None or e["algorithm"] != SSH_ED25519:
        raise PolicyDenied(f"order {b['number']} is not signed with a public key that the register of keys knows as an owner's")
    if not ssh_verify(e["public_key"], e["identity"], dict(b), order.get("signature")):
        raise PolicyDenied(f"order {b['number']}: the signature is not over this order")
    return e


def names_of(entries: Iterable[Mapping[str, Any]], name: Any) -> tuple[set[str], bool]:
    """(every name the register knows for whoever goes by `name`, whether it says which person that is): the identities of all keys they ever had and
    the person behind them, followed until nothing new is found. Each as `one_person` writes it."""
    pairs = [{one_person(e["identity"]), one_person(e["person"])} for e in entries if one_person(e.get("person") or "")]
    out = {one_person(name)} - {""}
    while more := set().union(*(p for p in pairs if p & out)) - out:
        out |= more
    return out, any(p & out for p in pairs)


def grant_problem(body: Mapping[str, Any], register: Any) -> str | None:
    """Why the register does not show that the grant goes to another person than the one who signs it; None: it does."""
    (gets, known), (gives, signer_known) = names_of(register.entries, body["identity"]), names_of(register.entries, body["signer"]["identity"])
    n = body["number"]
    if gets & gives:
        return f"order {n}: {body['signer']['identity']} decides about themselves ({body['identity']} is the same person): another owner signs it"
    for who, there in ((body["identity"], known), (body["signer"]["identity"], signer_known)):
        if not there:
            return f"order {n}: the register of keys does not say which person {who} is, so nobody is shown to decide about somebody else: an owner adds the person there first"
    if one_person(body["person"]) not in gets:
        return f"order {n}: {body['identity']} is not {body['person']} by the register of keys"
    return None


def read_orders(doc: Any, trust: Any) -> list[tuple[dict[str, Any], Mapping[str, Any]]]:
    """Every order with the entry of its signer. Refused as a whole when one of them does not hold."""
    if not isinstance(doc, Mapping) or set(doc) != {"format", "orders"} or doc["format"] != FORMAT or not isinstance(doc["orders"], list):
        raise ValidationError(f"no {FORMAT}")
    out, previous = [], None
    for n, order in enumerate(doc["orders"], 1):
        if not isinstance(order, Mapping) or set(order) != {"body", "signature"}:
            raise ValidationError(f"order {n} is a body and its signature")
        _form(order["body"], n, previous)
        out.append((dict(order["body"]), _owner_of(order, getattr(trust, "register", None))))
        previous = record_digest(order["body"])
    return out


def holders(doc: Any, trust: Any, now: datetime, *, left_out: list[str] | None = None) -> dict[str, dict[str, Any]]:
    """{identity: the order} of everybody who holds the grant now. `left_out` gets the grants that do not count because of who the people are."""
    held: list[tuple[set[str], dict[str, Any], Mapping[str, Any]]] = []
    for body, entry in read_orders(doc, trust):
        names = names_of(trust.register.entries, body["identity"])[0]
        held = [h for h in held if not h[0] & names]                          # the last order about a person decides, by whichever name
        if body["action"] == GRANT:
            held.append((names, body, entry))
    out = {}
    for _, b, e in held:
        if key_counts(e) and _utc(b["decided_at"]) <= now < _utc(b["expires_at"]):
            if (why := grant_problem(b, trust.register)) is None:
                out[b["identity"]] = b
            elif left_out is not None:
                left_out.append(why)
    return out


def new_order(doc: Any, *, action: str, identity: str, person: str, reason: str, credential: Any, days: int | None = None, now: datetime | None = None) -> dict[str, Any]:
    """The body of the next order, for its owner to read and sign. `doc`: the file as the branch has it; None: there is none yet."""
    if credential.role != OWNER_APPROVER or credential.algorithm != SSH_ED25519:
        raise PolicyDenied("an owner orders this with their SSH-ED25519 key")
    before, at = [] if doc is None else doc["orders"], now or datetime.now(timezone.utc)
    body = {"format": ORDER, "number": len(before) + 1, "previous": record_digest(before[-1]["body"]) if before else None, "action": action, "identity": identity,
            "person": person, "reason": reason, "decided_at": _iso(at), "expires_at": _iso(at + timedelta(days=days)) if action == GRANT and days else None,
            "signer": {"identity": credential.identity, "role": credential.role, "key_id": credential.key_id}}
    _form(body, body["number"], body["previous"])
    return body


def phrase_of(body: Mapping[str, Any]) -> str:
    return f"{body['action']} PLATFORM ADMINISTRATOR " + record_digest(dict(body)).split(":", 1)[1][:16]


def signed(doc: Any, body: Mapping[str, Any], credential: Any, confirm: Callable[[str], str], trust: Any) -> dict[str, Any]:
    """The file with the order added, once its owner typed the phrase; it must hold together before it is given out."""
    phrase = phrase_of(body)
    typed = confirm(json.dumps(body, indent=1, sort_keys=True) + "\nWho holds this grant sets up organisations on the whole plane.\n\nType exactly: " + phrase + "\n")
    if not isinstance(typed, str) or typed.strip() != phrase:
        raise PolicyDenied("the owner did not confirm this exact order; nothing signed")
    out = {"format": FORMAT, "orders": [*([] if doc is None else doc["orders"]), {"body": dict(body), "signature": credential.sign(dict(body))}]}
    read_orders(out, trust)
    if body["action"] == GRANT and (why := grant_problem(body, trust.register)):
        raise PolicyDenied(why)
    return out


class PlatformAdministrators:
    """`at_head()`: {FILE: text or None, REGISTER: text}, both out of the commit that is the head of the protected branch now (`GovernanceHead`); it
    raises when nobody confirms that. `seen`: the plane's own file with the last order it has seen."""

    def __init__(self, at_head: Callable[[], Mapping[str, str | None]], seen: Path, clock: Callable[[], datetime]):
        self.at_head, self.seen, self.clock = at_head, Path(seen), clock
        self._lock = threading.Lock()

    def _not_older(self, orders: list[Mapping[str, Any]]) -> None:
        """The chain goes on from the last order this plane has seen; then that is kept, before anybody gets an answer."""
        from asmh.evals.review_files import write_text_atomic
        with self._lock:
            last = json.loads(self.seen.read_text(encoding="utf-8")) if self.seen.exists() else {"number": 0, "digest": None}
            n = last["number"]
            if type(n) is not int or n < 0 or len(orders) < n or (n and record_digest(orders[n - 1]["body"]) != last["digest"]):
                raise PolicyDenied(f"this plane has seen {n} orders, and the file does not go on from there: it is an older or an exchanged one")
            if len(orders) > n:
                self.seen.parent.mkdir(parents=True, exist_ok=True)
                write_text_atomic(self.seen, json.dumps({"number": len(orders), "digest": record_digest(orders[-1]["body"])}))

    def _now(self) -> tuple[dict[str, dict[str, Any]], str | None]:
        try:
            files = self.at_head()
            trust = ReviewerTrust(ReviewerRegister(json.loads(files[REGISTER])["entries"]))
            doc = {"format": FORMAT, "orders": []} if files[FILE] is None else json.loads(files[FILE])
            left_out: list[str] = []
            got = holders(doc, trust, self.clock(), left_out=left_out)
            self._not_older(doc["orders"])
            return got, "; ".join(left_out)[:500] or None
        except (AsmhError, OSError, ValueError, KeyError, TypeError, AttributeError) as e:
            return {}, f"the signed register of platform administrators cannot be used, so nobody holds the grant: {getattr(e, 'detail', None) or e} ({FILE})"[:500]

    def __call__(self, identity: Any) -> bool:
        return isinstance(identity, str) and identity in self._now()[0]

    def problem(self) -> str | None:
        return self._now()[1]


def plane_directory(principals: Mapping[str, Mapping[str, Any]], url: str, ref: str, state: Path, clock: Callable[[], datetime]) -> Any:
    """The directory of a plane with organisations: its people with their roles, and the platform grant from the signed register alone. `url`, `ref`:
    the protected governance branch, such as refs/heads/governance/phase1-controls. `state`: a folder of the plane that outlives it."""
    from asmh.policy.api import Directory
    from asmh.security.api import GovernanceHead
    return Directory(principals, platform=PlatformAdministrators(GovernanceHead(url, ref, Path(state) / "branch", (FILE, REGISTER)), Path(state) / "seen.json", clock))


__all__ = ["FILE", "GRANT", "MAX_DAYS", "PlatformAdministrators", "REGISTER", "REVOKE", "grant_problem", "holders", "names_of", "new_order", "phrase_of",
           "plane_directory", "read_orders", "signed"]
