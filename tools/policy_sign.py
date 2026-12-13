#!/usr/bin/env python3
"""Owner-side policy signing CLI (S1.4.2 key ceremony; FR-POL-04; K6 section 6). Runs on a key holder's OWN machine,
with their own cosign key; it needs no repository secret and never sends a key anywhere.

Two different humans sign each policy bundle: its AUTHOR, then a SECURITY APPROVER on a second machine. Neither ever
sees the other's private key. The bundle loads only when both registered keys have signed (PolicyBundleRegistry).

  policy_sign.py register-entry --pub cosign.pub --principal NAME --role policy_author|security_approver|owner
                                [--role ...] [--kind human]
      print the policy-signers.json record for a public key (keyid = sha256 of the PEM). Send it (public key only)
      for the register; the entry is added by a reviewed governance change, never by this tool.
  policy_sign.py sign --bundle DIR --as author --principal NAME --reviewer NAME --decision-ref REF --key cosign.key
                      [--pub cosign.pub]
      the author's signature: writes DIR/signatures/bundle.dsse.json naming the reviewer and the decision.
  policy_sign.py cosign-review --bundle DIR --principal NAME --key cosign.key --register policy-signers.json
                               [--pub cosign.pub] [--yes]
      the security approver's co-signature on the same envelope, after showing what is being approved and checking
      the author's signature against the register; then the full signature check must pass.
  policy_sign.py verify --bundle DIR --register policy-signers.json
      the registry's signature check (author + different human security approver), without loading the bundle.

The key password is read from a terminal prompt (getpass), never from argv or the caller's environment; it is handed
only to the pinned cosign child process for the one signature. Needs the pinned cosign: run
`python3 tools/fetch_policy_tools.py` once (digest-checked download to ~/.cache/asmh/bin).
"""
from __future__ import annotations

import argparse
import getpass
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from asmh.core.api import AsmhError, ValidationError  # noqa: E402
from asmh.policy.api import (PolicyTrust, author_sign, check_bundle_signature, review_sign,  # noqa: E402
                             signed_statement)
from asmh.security.api import CosignKeySigner, key_id  # noqa: E402

ROLES = ("policy_author", "security_approver", "owner")
ALIASES = {"author": "policy_author"}


def _pub(args) -> str:
    path = Path(args.pub) if args.pub else Path(args.key).with_name("cosign.pub")
    pem = path.read_text("ascii")
    if "BEGIN PUBLIC KEY" not in pem:
        raise ValidationError(f"{path} is not a PEM public key")
    return pem


def _signer(args, prompt=getpass.getpass) -> CosignKeySigner:
    key = Path(args.key)
    if not key.is_file():
        raise ValidationError(f"no key file {key}")
    pem = _pub(args)
    cache: list[str] = []

    def password() -> str:
        if not cache:
            cache.append(prompt(f"Password for {key}: "))
        return cache[0]
    return CosignKeySigner(key, pem, password)


def register_entry(args) -> dict:
    pem = Path(args.pub).read_text("ascii")
    if "BEGIN PUBLIC KEY" not in pem or "PRIVATE" in pem:
        raise ValidationError("--pub must be the PUBLIC key (cosign.pub), never the private key")
    roles = sorted({ALIASES.get(r, r) for r in args.role})
    bad = [r for r in roles if r not in ROLES]
    if bad:
        raise ValidationError(f"unknown roles {bad}; one of {list(ROLES)}")
    rec = {"keyid": key_id(pem), "public_key_pem": pem, "principal": args.principal, "kind": args.kind,
           "roles": roles}
    PolicyTrust.from_records([rec])                       # the same check the register load does
    return rec


def _summary(bundle: Path) -> dict:
    env, st, digest = signed_statement(bundle)
    pred = st.get("predicate") or {}
    return {"bundle": (st.get("subject") or [{}])[0].get("name"), "version": pred.get("version"),
            "content_digest_now": digest, "digest_signed": pred.get("bundle_digest"), "author": pred.get("author"),
            "reviewer": pred.get("reviewed_by"), "decision_ref": pred.get("decision_ref"),
            "signatures": [s.get("keyid") for s in env.get("signatures", [])]}


def main(argv=None, *, prompt=getpass.getpass, confirm=input) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("register-entry")
    r.add_argument("--pub", required=True)
    r.add_argument("--principal", required=True)
    r.add_argument("--kind", default="human", choices=("human", "service"))
    r.add_argument("--role", action="append", required=True)
    s = sub.add_parser("sign")
    s.add_argument("--bundle", required=True)
    s.add_argument("--as", dest="as_", required=True, choices=("author",))
    s.add_argument("--principal", required=True)
    s.add_argument("--reviewer", required=True)
    s.add_argument("--decision-ref", required=True)
    s.add_argument("--key", required=True)
    s.add_argument("--pub")
    c = sub.add_parser("cosign-review")
    c.add_argument("--bundle", required=True)
    c.add_argument("--principal", required=True)
    c.add_argument("--key", required=True)
    c.add_argument("--pub")
    c.add_argument("--register", required=True)
    c.add_argument("--yes", action="store_true", help="skip the interactive confirmation")
    v = sub.add_parser("verify")
    v.add_argument("--bundle", required=True)
    v.add_argument("--register", required=True)
    args = ap.parse_args(argv)
    try:
        if args.cmd == "register-entry":
            print(json.dumps(register_entry(args), indent=1))
        elif args.cmd == "sign":
            author_sign(Path(args.bundle), author=args.principal, reviewer=args.reviewer,
                        decision_ref=args.decision_ref, signer=_signer(args, prompt))
            print(json.dumps({"signed_by": args.principal, "as": "author", **_summary(Path(args.bundle))}, indent=1))
        elif args.cmd == "cosign-review":
            bundle, trust = Path(args.bundle), PolicyTrust.from_file(Path(args.register))
            info = _summary(bundle)
            print(json.dumps({"you_are_approving": info}, indent=1))
            if info["content_digest_now"] != info["digest_signed"]:
                raise ValidationError("the bundle changed after the author signed it: refuse")
            if not args.yes and confirm("Approve this policy bundle as security approver? Type 'approve': ") \
                    != "approve":
                print("not approved; nothing signed", file=sys.stderr)
                return 1
            review_sign(bundle, reviewer=args.principal, signer=_signer(args, prompt), trust=trust)
            author, reviewer, ref = check_bundle_signature(bundle, trust)
            print(json.dumps({"verified": True, "author": author, "reviewer": reviewer, "decision_ref": ref}))
        else:
            author, reviewer, ref = check_bundle_signature(Path(args.bundle),
                                                           PolicyTrust.from_file(Path(args.register)))
            print(json.dumps({"verified": True, "author": author, "reviewer": reviewer, "decision_ref": ref}))
    except (AsmhError, OSError) as e:
        print(f"refused: {e}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
