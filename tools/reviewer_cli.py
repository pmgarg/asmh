"""Reviewer provisioning and signing CLI (review 04). Run on the owner's separate evaluation account, never by the
builder. No command accepts a key: keys live only in credential files (mode 0600) or a secret-manager mount.

  reviewer_cli.py provision --role ROLE --identity ID --credential-file PATH [--algorithm SSH-ED25519]
        create a new key in PATH (never overwritten) and print the PUBLIC register entry to add to
        governance/reviewers/register.json (HMAC-SHA256 by default; SSH-ED25519 makes a new dedicated OpenSSH key
        next to PATH, so anyone can verify from the register alone). Then
        governance/reviewers/register.json. ROLE is RELEVANCE_REVIEWER, HELDOUT_TASK_AUTHOR, EVALUATION_SERVICE or
        INDEPENDENT_VERIFIER (review 05); the register refuses one identity holding separated roles and any builder
        identity
  reviewer_cli.py prepare --registry evals/registry/registry.json --task TASK --verdict V --review-author NAME
        --review-ref REF --signer ID --key-id KID --out RECORD.json
        write an unsigned review record bound to the task's current digest and admitted tests
  reviewer_cli.py sign --credential-file PATH --record RECORD.json --out SIGNED.json
        show the record, ask the owner to type the confirmation phrase on the terminal, then sign
  reviewer_cli.py verify --registry ... --register governance/reviewers/register.json --credential-file PATH
        --record SIGNED.json
        verify against the current registry and register (HMAC: the verifier needs the key)
  reviewer_cli.py revoke --register PATH --key-id KID --reason TEXT
        mark a key REVOKED in the register file

The credential file path may also come from ASMH_REVIEWER_CREDENTIAL_FILE (a path, never a key).
"""
import argparse
import json
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from asmh.core.api import PolicyDenied, ValidationError  # noqa: E402
from asmh.evals.reviewers import (ALGORITHMS, HMAC, ROLES, VERDICTS, ReviewerRegister, ReviewerTrust,  # noqa: E402
                                  load_credential, prepare_record, provision, sign_record, verify_record)


def _tty_confirm(summary: str) -> str:
    if not sys.stdin.isatty():
        raise PolicyDenied("signing needs an interactive terminal: the owner must type the confirmation phrase")
    sys.stderr.write(summary)
    sys.stderr.flush()
    return input("> ")


def _cred_path(args) -> Path:
    p = args.credential_file or os.environ.get("ASMH_REVIEWER_CREDENTIAL_FILE")
    if not p:
        raise ValidationError("give --credential-file PATH or set ASMH_REVIEWER_CREDENTIAL_FILE to a path")
    return Path(p)


def _write_new(path: str, body: dict) -> None:
    with open(path, "x", encoding="utf-8") as f:
        json.dump(body, f, indent=1, sort_keys=True)
        f.write("\n")


def main(argv=None, confirm=_tty_confirm) -> int:
    ap = argparse.ArgumentParser(prog="reviewer_cli.py", description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("provision")
    p.add_argument("--role", required=True, choices=ROLES)
    p.add_argument("--identity", required=True)
    p.add_argument("--credential-file", required=True)
    p.add_argument("--algorithm", default=HMAC, choices=ALGORITHMS)
    p = sub.add_parser("prepare")
    for a in ("--registry", "--task", "--review-author", "--review-ref", "--signer", "--key-id", "--out"):
        p.add_argument(a, required=True)
    p.add_argument("--verdict", required=True, choices=VERDICTS)
    p.add_argument("--notes", default="")
    p = sub.add_parser("sign")
    p.add_argument("--credential-file")
    p.add_argument("--record", required=True)
    p.add_argument("--out", required=True)
    p = sub.add_parser("verify")
    p.add_argument("--registry", required=True)
    p.add_argument("--register", required=True)
    p.add_argument("--credential-file")
    p.add_argument("--record", required=True)
    p = sub.add_parser("revoke")
    p.add_argument("--register", required=True)
    p.add_argument("--key-id", required=True)
    p.add_argument("--reason", required=True)
    args = ap.parse_args(argv)
    try:
        if args.cmd == "provision":
            entry = provision(Path(args.credential_file), args.identity, args.role, algorithm=args.algorithm)
            print(json.dumps(entry, indent=1, sort_keys=True))
        elif args.cmd == "prepare":
            reg = json.loads(Path(args.registry).read_text(encoding="utf-8"))
            rec = prepare_record(reg, args.task, verdict=args.verdict, review_author=args.review_author,
                                 review_ref=args.review_ref, signer_identity=args.signer,
                                 signer_key_id=args.key_id, notes=args.notes)
            _write_new(args.out, rec)
            print(f"unsigned record written to {args.out}")
        elif args.cmd == "sign":
            cred = load_credential(_cred_path(args))
            rec = json.loads(Path(args.record).read_text(encoding="utf-8"))
            _write_new(args.out, sign_record(rec, cred, confirm))
            print(f"signed record written to {args.out}")
        elif args.cmd == "verify":
            reg = json.loads(Path(args.registry).read_text(encoding="utf-8"))
            held = [load_credential(_cred_path(args))] if (args.credential_file
                                                           or os.environ.get("ASMH_REVIEWER_CREDENTIAL_FILE")) else []
            trust = ReviewerTrust(ReviewerRegister.load(Path(args.register)), held)   # SSH-ED25519: register only
            att = verify_record(json.loads(Path(args.record).read_text(encoding="utf-8")), reg, trust)
            print(f"VERIFIED {att.verdict} task_digest={att.task_digest} tests={len(att.tests)} "
                  f"signer={att.reviewer} author={att.review_author}")
        elif args.cmd == "revoke":
            path = Path(args.register)
            new = ReviewerRegister.load(path).revoke(args.key_id, args.reason)
            path.write_text(json.dumps(new.dump(), indent=1, sort_keys=True) + "\n", encoding="utf-8")
            print(f"revoked {args.key_id}")
    except (PolicyDenied, ValidationError, FileExistsError, FileNotFoundError) as e:
        print(f"REFUSED: {e}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
