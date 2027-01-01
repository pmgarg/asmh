"""Authenticated human QA pre-attestation (CR-0012 amendment 3 items 1-2, 6; K07; checkpoint 12 review E05/D1-D3).

A slice's runtime manifest template is attested BEFORE any trial by a human QA who signs the COMPLETE attestation body
with their own OpenSSH Ed25519 key (``ssh-keygen -Y sign``, SSHSIG namespace ``asmh-qa-attestation``, so a signature
made for anything else never verifies here). The body binds:

* the QA identity and the key id that signs (``qa``),
* the time (``attested_at``),
* the reference criterion CONTENT the obligations cover (``criteria``: id -> given/when/then),
* the template digest and every obligation digest,
* the owner-approved protocol digest the attestation is made under (``protocol_digest``),
* the project scope rule (``scope``: the protocol slice whose evaluation projects may use it),
* its use (``use``: QUALIFIED or DEVELOPMENT; owner requirement 2026-12-15 point 8).

Use (owner point 8: "Synthetic QA credentials are technically restricted to development execution and cannot produce
qualified evidence"): every register entry carries a required ``use`` (QUALIFIED | DEVELOPMENT, no default; an entry
without one is refused). A key signs only bodies of its own use, and a qualified check (``require_use="QUALIFIED"``)
refuses a DEVELOPMENT body, so a development key never yields an attestation a qualified trial accepts.

Only the public key is in the QA signer register (owner-provisioned, like governance/reviewers/register.json; format
``asmh-qa-signer-register/1``, role ``QA``, status ACTIVE|REVOKED). The builder never holds a QA key, and the
evaluation operator has no register entry, so neither can produce an attestation that verifies. Verification needs only
the register: what is signed is the RFC 8785 record digest of the body, so a stored ``body_digest`` + ``signature`` can
be re-verified later without the protected criterion content.

``verify_attestation(att, register)`` returns the problems (empty: authentic): unknown/revoked/role-mismatched key, a
signer identity that is not the body's QA, a body whose digest does not match what was signed (any edit, even with
every internal digest recomputed), a malformed body.

Independent review CP33-IR04: a project whose requirements are its own (no fixed slice) is attested LIVE, once its requirements and
design are approved: ``project_attestation_body`` (asmh-qa-project-attestation/1) binds the exact QA packet (project, requirements
digest, criterion texts, prohibitions, design interfaces), the whole manifest and every obligation, and the acceptance suite the
checks come from; and after the run ``verdict_body`` (asmh-qa-verdict/1) binds the QA person's PASS or FAIL to the exact evidence
packet (requirements, manifest, delivered commit and tree, product session and evidence). Formats are part of what is signed, so
none of the signatures verifies as another.

CR-0091 (owner decision F, Dec 27 2026): a manifest that replaces an earlier obligation needs the approval of an independent
person besides its author's signature. A QA reviewer gives it with ``replacement_approval_body``
(asmh-qa-replacement-approval/1), which binds the digest of the signed manifest body, the replaced obligations and a reason. Two
keys or two names are no proof of two people, so the owner states in the protected registers who holds a key (``person`` of an
entry); without it, or with the same person on both, the approval is refused (:func:`persons_problem`).

CLI for the QA human (their own machine; the private key never leaves it):
  python -m asmh.verify.qa_signers prepare --template T.json --criteria C.json --identity ID --public-key K.pub \\
      --protocol-digest sha256:... --scope SLICE-1 --out body.json
  python -m asmh.verify.qa_signers sign --body body.json --key ~/.ssh/asmh_qa_ed25519 --out attestation.json
  python -m asmh.verify.qa_signers verify --attestation attestation.json --register qa-signers.json
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
import unicodedata
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Mapping

from asmh.core.api import PolicyDenied, ValidationError, check_expiry, check_name, documents, key_counts, named_in, one_person, record_digest, thaw

NAMESPACE = "asmh-qa-attestation"
REGISTER_FORMAT = "asmh-qa-signer-register/1"
BODY_FORMAT = "asmh-qa-attestation/1"
PROJECT_FORMAT = "asmh-qa-project-attestation/1"
VERDICT_FORMAT = "asmh-qa-verdict/1"
REPLACEMENT_FORMAT = "asmh-qa-replacement-approval/1"
VERDICTS = ("PASS", "FAIL")
ROLE = "QA"
SSH_ED25519 = "SSH-ED25519"
USES = ("QUALIFIED", "DEVELOPMENT")
TIMEOUT_S = 120
NOT_QA = ("builder", "asmh-builder", "claude-builder", "claude", "asmh-eval-operator", "asmh-verification-controller",
          "asmh-integration-controller")


def _keygen() -> str:
    exe = shutil.which("ssh-keygen")
    if exe is None:
        raise ValidationError("ssh-keygen (OpenSSH) is required for QA attestation signatures and is not installed")
    return exe


def parse_public_key(line: str) -> tuple[str, str]:
    """`ssh-ed25519 <base64> [comment]` -> (canonical key, key id 'ssh-ed25519:SHA256:<fp>'). Ed25519 only."""
    parts = line.strip().split() if isinstance(line, str) else []
    if len(parts) < 2 or parts[0] != "ssh-ed25519":
        raise ValidationError("a QA key is an OpenSSH 'ssh-ed25519 AAAA...' public key")
    try:
        blob = base64.b64decode(parts[1], validate=True)
    except ValueError:
        raise ValidationError("public key is not valid base64") from None
    head = b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20"
    if not blob.startswith(head) or len(blob) != len(head) + 32:
        raise ValidationError("public key blob is not an Ed25519 key")
    fp = base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")
    return f"ssh-ed25519 {parts[1]}", f"ssh-ed25519:SHA256:{fp}"


def _signed(body_digest: str) -> bytes:
    return body_digest.encode()


# ------------------------------------------------------------------ the register (public keys only)
class QaSignerRegister:
    def __init__(self, entries: list[Mapping[str, Any]]):
        self.entries, seen = [], set()
        for e in entries:
            e = dict(e)
            ident = e.get("identity")
            check_name(ident, f"QA signer entry {e.get('key_id')}: identity")
            if one_person(ident) in NOT_QA:
                raise ValidationError(f"QA signer identity {ident!r} is not a human QA identity")
            if e.get("role") != ROLE or e.get("algorithm") != SSH_ED25519 or e.get("status") not in ("ACTIVE", "REVOKED"):
                raise ValidationError(f"QA signer entry {e.get('key_id')}: role QA, algorithm SSH-ED25519, ACTIVE|REVOKED")
            check_expiry(e)
            if e.get("use") not in USES:
                raise ValidationError(f"QA signer entry {e.get('key_id')}: use is required, one of {USES} (no default)")
            if "person" in e:                              # the name of the human who holds the key
                check_name(e["person"], f"QA signer entry {e.get('key_id')}: person")
            key, kid = parse_public_key(e.get("public_key", ""))
            if e.get("key_id") != kid or e["public_key"] != key:
                raise ValidationError(f"QA signer entry {e.get('key_id')}: key id is not the fingerprint of its key")
            if kid in seen:
                raise ValidationError(f"key id {kid} registered twice")
            seen.add(kid)
            self.entries.append(e)

    @classmethod
    def load(cls, path: Path) -> "QaSignerRegister":
        body = documents.read(path, "the QA signer register")
        if body.get("format") != REGISTER_FORMAT or not isinstance(body.get("entries"), list):
            raise ValidationError("not a QA signer register")
        return cls(body["entries"])

    def active(self, identity: str | None, key_id: str | None) -> Mapping[str, Any] | None:
        return next((e for e in self.entries if e["identity"] == identity and e["key_id"] == key_id
                     and key_counts(e)), None)

    def of(self, identity: str) -> list[Mapping[str, Any]]:
        """Every entry of the identity, ended ones too: they say who the person is, not that a signature counts."""
        return [e for e in self.entries if named_in(identity, [e["identity"]])]


def person_of(entry: Mapping | None) -> str:
    """Who holds the key of this register entry (QA signers or reviewers) by the owner's own statement, "" if it states nobody."""
    p = (entry or {}).get("person")
    return one_person(p) if isinstance(p, str) else ""


def persons_problem(author: str, wrote: Iterable[Mapping], approver: str, approves: Iterable[Mapping]) -> str | None:
    """Why ``approver`` is not shown to be another human than ``author``, None if they are two. ``wrote`` and ``approves``: their
    register entries as they are now; one entry that names the author's person is enough."""
    if named_in(approver, [author]):
        return f"{approver} wrote it: the author never approves it"
    a, b = ({person_of(e) for e in entries} - {""} for entries in (wrote, approves))
    if not a or not b:
        return (f"the registers do not say which person holds the key of {author if not a else approver}: "
                "two names are no proof of two people (the owner adds 'person' to the entry)")
    return f"{author} and {approver} are the same person: the author never approves it" if a & b else None


def register_entry(public_key_line: str, identity: str, *, use: str, registered_by: str, now: str | None = None,
                   person: str | None = None) -> dict:
    """A register entry for the owner to add (public key only); ``use`` QUALIFIED or DEVELOPMENT; ``person``: who holds the key."""
    key, kid = parse_public_key(public_key_line)
    e = {"identity": identity, "role": ROLE, "use": use, "algorithm": SSH_ED25519, "public_key": key, "key_id": kid,
         "status": "ACTIVE", "provisioned_at": now or datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
         "registered_by": registered_by, **({"person": person} if person is not None else {})}
    QaSignerRegister([e])
    return e


# ------------------------------------------------------------------ the attestation body
def _nfc(s: Any) -> str:
    return unicodedata.normalize("NFC", str(s or ""))


def obligation_digest(o: Mapping) -> str:
    from asmh.verify.manifest import obligation_digest as od
    return od(o)


def template_digest(template: Mapping) -> str:
    from asmh.verify.manifest import digest
    return digest(thaw(dict(template)))


def template_obligations(template: Mapping) -> list[Mapping]:
    return [o for o in list(template.get("journeys") or []) + list(template.get("checks") or [])
            if isinstance(o, Mapping) and o.get("source") != "CANDIDATE_SUITE"]


def template_digests(template: Mapping) -> dict:
    """{template_digest, obligations {id: digest}}: what an owner-approved protocol lists for a slice (independent of
    any attestation, so the protocol and its digest can exist before the QA signs a body naming that digest)."""
    return {"template_digest": template_digest(template),
            "obligations": {o["id"]: obligation_digest(o) for o in template_obligations(template)}}


def attestation_body(template: Mapping, *, qa_identity: str, key_id: str, criteria: Mapping[str, Mapping],
                     protocol_digest: str, scope: str, attested_at: str, use: str) -> dict:
    """The complete body a QA human signs (see the module docstring)."""
    obl = template_obligations(template)
    ids = [o.get("id") for o in obl]
    if not obl or len(ids) != len(set(ids)) or not all(isinstance(i, str) and i for i in ids):
        raise ValidationError("an attested template needs obligations with unique ids")
    named = {c for o in obl for c in o.get("criteria") or []}
    crit = {k: {f: _nfc(v.get(f)) for f in ("given", "when", "then")} for k, v in dict(criteria or {}).items()
            if isinstance(v, Mapping)}
    if named - set(crit) or any(not all(" ".join(x.split()) for x in crit[k].values()) for k in named):
        raise ValidationError(f"reference criterion content missing or empty for {sorted(named - set(crit)) or 'some'}")
    if not (isinstance(protocol_digest, str) and protocol_digest.startswith("sha256:")) or not scope:
        raise ValidationError("an attestation names the protocol digest and the slice scope it is made for")
    if use not in USES:
        raise ValidationError(f"an attestation names its use, one of {USES}")
    return {"format": BODY_FORMAT, "qa": {"identity": qa_identity, "key_id": key_id, "kind": "human", "role": ROLE},
            "attested_at": attested_at, "template_digest": template_digest(template),
            "obligations": {o["id"]: obligation_digest(o) for o in obl},
            "criteria": {k: crit[k] for k in sorted(named)}, "protocol_digest": protocol_digest,
            "scope": {"slice": scope, "projects": "EVALUATION"}, "use": use}


def _signer(qa_identity: str, key_id: str) -> dict:
    return {"identity": qa_identity, "key_id": key_id, "kind": "human", "role": ROLE}


def project_attestation_body(manifest: Mapping, packet: Mapping, *, qa_identity: str, key_id: str, attested_at: str, use: str,
                             acceptance: Mapping | None = None) -> dict:
    """What a QA human signs for ONE project's runtime manifest (CP33-IR04). ``packet``: the plane's QA packet
    (ProductValidation.qa_packet); ``acceptance``: {format, digest, checks} of the independent acceptance suite the checks
    were taken from (digests and ids only), None when the QA person wrote every check themselves."""
    obl = template_obligations(manifest)
    ids = [o.get("id") for o in obl]
    if not obl or len(ids) != len(set(ids)) or not all(isinstance(i, str) and i for i in ids):
        raise ValidationError("an attested manifest needs obligations with unique ids")
    if use not in USES:
        raise ValidationError(f"an attestation names its use, one of {USES}")
    for k in ("project_id", "requirements_digest"):
        if not isinstance(packet.get(k), str) or not packet[k]:
            raise ValidationError(f"the QA packet names no {k}")
    return {"format": PROJECT_FORMAT, "qa": _signer(qa_identity, key_id), "attested_at": attested_at,
            "project_id": packet["project_id"], "requirements_digest": packet["requirements_digest"],
            "packet_digest": record_digest(thaw(dict(packet))), "manifest_digest": template_digest(manifest),
            "obligations": {o["id"]: obligation_digest(o) for o in obl},
            "acceptance": thaw(dict(acceptance)) if acceptance is not None else None, "use": use}


def verdict_body(packet: Mapping, *, verdict: str, notes: str, qa_identity: str, key_id: str, decided_at: str, use: str) -> dict:
    """What a QA human signs after the run (CP33-IR04): their verdict on exactly this evidence packet."""
    if verdict not in VERDICTS:
        raise ValidationError(f"a QA verdict is one of {VERDICTS}")
    if use not in USES:
        raise ValidationError(f"a verdict names its use, one of {USES}")
    return {"format": VERDICT_FORMAT, "qa": _signer(qa_identity, key_id), "decided_at": decided_at,
            "packet_digest": record_digest(thaw(dict(packet))), "verdict": verdict, "notes": str(notes)[:2000], "use": use,
            **{k: packet.get(k) for k in ("project_id", "requirements_digest")}}


def replacement_approval_body(*, project_id: str, signed_manifest: str, replaced: Iterable[str], reason: str, qa_identity: str,
                              key_id: str, approved_at: str, use: str) -> dict:
    """What an independent QA reviewer signs for the obligations another person's signed manifest replaces (CR-0091).
    ``signed_manifest``: the record digest of that person's signed body, which binds the whole manifest and the packet."""
    if use not in USES:
        raise ValidationError(f"an approval names its use, one of {USES}")
    if not str(reason or "").strip():
        raise ValidationError("an approval states its reason")
    return {"format": REPLACEMENT_FORMAT, "qa": _signer(qa_identity, key_id), "approved_at": approved_at, "project_id": project_id,
            "signed_manifest": signed_manifest, "replaced": sorted(replaced), "reason": str(reason).strip()[:2000], "use": use}


def sign_attestation(body: Mapping, private_key: Path, *, namespace: str = NAMESPACE) -> dict:
    """The QA human signs on their own machine (ssh-keygen reads the private key and asks for its passphrase)."""
    d = record_digest(thaw(dict(body)))
    out = subprocess.run([_keygen(), "-q", "-Y", "sign", "-f", str(private_key), "-n", namespace], input=_signed(d),
                         capture_output=True, timeout=TIMEOUT_S)
    if out.returncode != 0 or b"BEGIN SSH SIGNATURE" not in out.stdout:
        raise PolicyDenied("ssh-keygen could not sign: " + out.stderr.decode(errors="replace").strip()[:200])
    return {"body": thaw(dict(body)), "body_digest": d, "signature": out.stdout.decode()}


def signature_valid(public_key: str, body_digest: str, signature: str, *, namespace: str = NAMESPACE) -> bool:
    if not isinstance(signature, str) or "BEGIN SSH SIGNATURE" not in signature:
        return False
    key, _ = parse_public_key(public_key)
    with tempfile.TemporaryDirectory() as tmp:
        allowed, sig = Path(tmp) / "allowed_signers", Path(tmp) / "sig"
        allowed.write_text(f'asmh-qa namespaces="{namespace}" {key}\n', encoding="utf-8")
        sig.write_text(signature, encoding="utf-8")
        out = subprocess.run([_keygen(), "-Y", "verify", "-f", str(allowed), "-I", "asmh-qa", "-n", namespace,
                              "-s", str(sig)], input=_signed(body_digest), capture_output=True, timeout=TIMEOUT_S)
    return out.returncode == 0


def verify_attestation(att: Mapping, register: QaSignerRegister | None, *, require_use: str | None = None,
                       fmt: str = BODY_FORMAT) -> list[str]:
    """Problems with ``att`` ({body, signature}); empty when a registered, ACTIVE human QA key signed exactly this body,
    the body's use is the key's use, and (``require_use``) the use a qualified check needs. ``fmt``: which signed statement
    is expected (a slice attestation, a project attestation or a verdict); a signature for another one is refused."""
    if register is None:
        return ["no QA signer register composed (fail closed)"]
    if not isinstance(att, Mapping) or not isinstance(att.get("body"), Mapping):
        return ["not a signed QA attestation ({body, signature})"]
    body = thaw(dict(att["body"]))
    if body.get("format") != fmt:
        return [f"attestation body format is not {fmt}"]
    qa = body.get("qa") if isinstance(body.get("qa"), Mapping) else {}
    if qa.get("kind") != "human" or qa.get("role") != ROLE or one_person(qa.get("identity", "")) in NOT_QA:
        return ["the attester is not a human in the QA role (K07: the operator or a service never attests)"]
    entry = register.active(qa.get("identity"), qa.get("key_id"))
    if entry is None:
        return [f"the attestation's signer {qa.get('identity')!r} / {qa.get('key_id')!r} is not an ACTIVE QA key in "
                "the QA signer register (forged, unregistered or revoked signer)"]
    d = record_digest(body)
    if att.get("body_digest") not in (None, d):
        return ["the attestation's body digest does not match its body"]
    if not signature_valid(entry["public_key"], d, att.get("signature")):
        return ["the QA signature does not verify over this exact body (modified or fabricated attestation)"]
    use = body.get("use")
    if use not in USES:
        return [f"the attestation names no use ({USES})"]
    if use != entry["use"]:
        return [f"a {entry['use']} QA key signed a {use} body: a key signs only bodies of its own use"]
    if require_use is not None and use != require_use:
        return [f"a {use} attestation where {require_use} is required (owner point 8: development QA credentials "
                "never produce qualified evidence)"]
    return []


# ------------------------------------------------------------------ CLI (the QA human's machine)
def _main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="python -m asmh.verify.qa_signers")
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("prepare")
    for a in ("--template", "--criteria", "--identity", "--public-key", "--protocol-digest", "--scope", "--out"):
        p.add_argument(a, required=True)
    p.add_argument("--use", required=True, choices=USES)
    s = sub.add_parser("sign")
    for a in ("--body", "--key", "--out"):
        s.add_argument(a, required=True)
    v = sub.add_parser("verify")
    for a in ("--attestation", "--register"):
        v.add_argument(a, required=True)
    a = ap.parse_args(argv)
    if a.cmd == "prepare":
        _key, kid = parse_public_key(Path(a.public_key).read_text(encoding="utf-8"))
        body = attestation_body(json.loads(Path(a.template).read_text()), qa_identity=a.identity, key_id=kid,
                                criteria=json.loads(Path(a.criteria).read_text()), protocol_digest=a.protocol_digest,
                                scope=a.scope, attested_at=datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                                use=a.use)
        Path(a.out).write_text(json.dumps(body, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
        print(f"body digest {record_digest(body)}: review it, then sign")
    elif a.cmd == "sign":
        att = sign_attestation(json.loads(Path(a.body).read_text()), Path(a.key))
        Path(a.out).write_text(json.dumps(att, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
        print(f"signed {att['body_digest']}")
    else:
        probs = verify_attestation(json.loads(Path(a.attestation).read_text()), QaSignerRegister.load(Path(a.register)))
        print("\n".join(probs) or "VALID")
        return 1 if probs else 0
    return 0


if __name__ == "__main__":
    sys.exit(_main())


__all__ = ["BODY_FORMAT", "NAMESPACE", "PROJECT_FORMAT", "REPLACEMENT_FORMAT", "USES", "VERDICTS", "VERDICT_FORMAT", "QaSignerRegister",
           "attestation_body", "person_of", "persons_problem", "project_attestation_body", "register_entry",
           "replacement_approval_body", "sign_attestation", "signature_valid",
           "template_digests", "verdict_body", "verify_attestation"]
