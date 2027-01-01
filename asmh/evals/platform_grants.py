"""The signed register of the platform administrators (phase 7, planning review P7-IR06; CR-0191 point 4): who may set up organisations.

The file `governance/reviewers/platform-administrators.json` of the protected governance branch lies beside the register of keys and holds orders, the
oldest first:

    {"format": "asmh-platform-administrators/1", "orders": [{"body": {...}, "signature": "..."}]}

An order gives the grant to one named person until a date (GRANT), or takes it back (REVOKE). An owner signs it on their own machine
(tools/reviewer_cli.py platform-administrator) with their OWNER_APPROVER key. The last order about a person decides. What makes a grant count:

* the whole file reads as orders, each with its number and the digest of the one before it: an order left out, put in or exchanged breaks the
  chain, and then nobody holds the grant;
* each order bears the signature of an owner whom the register of keys knows. A GRANT counts while that key counts; a REVOKE stands whatever
  becomes of the key that signed it;
* nobody gives it to themselves: who decides and who receives are two people, by name and by the register's `person`;
* it has not ended (at most :data:`MAX_DAYS` days; another order renews it).

:class:`PlatformAdministrators` is what a plane's directory asks (`Directory.platform`), at every use, so that an order taken into the branch
holds from then on without a restart. No file is no grant. A file that cannot be read or does not hold together gives nobody the grant and
says why (`problem`); everything else on the plane goes on.

Trusted, and who can write it: the governance branch (the owners', by reviewed changes) and the register of keys on it. Not trusted: the
control plane's own records, the identity provider's roles, a list of principals. An older copy of the file hides a later REVOKE, as an
older copy of the register of keys does: `read` has to give the head of the branch."""
from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Mapping

from asmh.core.api import AsmhError, PolicyDenied, ValidationError, key_counts, one_person, record_digest
from asmh.evals.reviewers import OWNER_APPROVER, SSH_ED25519, ssh_verify

FILE = "governance/reviewers/platform-administrators.json"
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
    if one_person(b["identity"]) == one_person(e["identity"]) or one_person(b["person"]) in {one_person(e["identity"]), one_person(e.get("person") or e["identity"])}:
        raise PolicyDenied(f"order {b['number']}: {e['identity']} decides about themselves: another owner signs it")
    return e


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


def holders(doc: Any, trust: Any, now: datetime) -> dict[str, dict[str, Any]]:
    """{identity: the order} of everybody who holds the grant now."""
    last: dict[str, tuple[dict[str, Any], Mapping[str, Any]]] = {}
    for body, entry in read_orders(doc, trust):
        last[one_person(body["identity"])] = (body, entry)
    return {b["identity"]: b for b, e in last.values() if b["action"] == GRANT and key_counts(e) and _utc(b["decided_at"]) <= now < _utc(b["expires_at"])}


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
    return out


class PlatformAdministrators:
    """`read()`: the file's text at the head of the protected branch now, None: the branch has none. `trust_of()`: the register of keys now."""

    def __init__(self, read: Callable[[], str | bytes | None], trust_of: Callable[[], Any], clock: Callable[[], datetime]):
        self.read, self.trust_of, self.clock = read, trust_of, clock

    def _now(self) -> tuple[dict[str, dict[str, Any]], str | None]:
        try:
            text = self.read()
            return ({} if text is None else holders(json.loads(text), self.trust_of(), self.clock())), None
        except (AsmhError, OSError, ValueError, KeyError, TypeError, AttributeError) as e:
            return {}, f"the signed register of platform administrators cannot be used, so nobody holds the grant: {getattr(e, 'detail', None) or e} ({FILE})"[:500]

    def __call__(self, identity: Any) -> bool:
        return isinstance(identity, str) and identity in self._now()[0]

    def problem(self) -> str | None:
        return self._now()[1]


def plane_directory(principals: Mapping[str, Mapping[str, Any]], trust_of: Callable[[], Any], read: Callable[[], str | bytes | None],
                    clock: Callable[[], datetime]) -> Any:
    """The directory of a plane with organisations: its people with their roles, and the platform grant from the signed register alone."""
    from asmh.policy.api import Directory
    return Directory(principals, platform=PlatformAdministrators(read, trust_of, clock))


__all__ = ["FILE", "GRANT", "MAX_DAYS", "PlatformAdministrators", "REVOKE", "holders", "new_order", "phrase_of", "plane_directory", "read_orders", "signed"]
