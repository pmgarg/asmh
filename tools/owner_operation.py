#!/usr/bin/env python3
"""Sign one owner operation for a running plane (asmh.sched.owner_operations; FR-VR-11). Runs on the owner's OWN machine
with their own cosign key, registered with role ``owner`` in governance/policies/policy-signers.json; the key and its
password never leave it.

  owner_operation.py sign --project prj_... --capability EVIDENCE_REVOCATION --operation revoke
                          --target evidence_id=evd_... --target reason=VERIFIER_DEFECT
                          --principal NAME --decision-ref REF --key cosign.key [--pub cosign.pub] [--hours 24]
                          --out operation.json
      shows exactly what is authorized, asks for a yes, and writes the signed file. Put it in the plane's directory
      <owner operations>/<project>/ : the plane applies it at its next maintenance round and moves it aside as
      ``applied``, or as ``refused`` with the reason in refused.txt.

Legal holds and project keys (SEC-04) are operations of the whole plane. Copy the plane's
<owner operations>/<operations project>/status.txt to this machine and pass it with --status: it names the plane and
the key status the signature is bound to. The signed file goes into that same directory.

  owner_operation.py sign --capability LEGAL_HOLD --operation place|release --project prj_... --status status.txt
                          --target scope=project|class:SPEC|art_... --target reason=... (key options as above)
  owner_operation.py sign --capability PROJECT_KEY_CONTROL --operation revoke|reinstate|shred --project prj_...
                          --status status.txt --target reason=... (key options as above)
      A shredded project cannot be recovered by anybody. Holds must be released first.

An operation is valid for at most 24 hours, for this project and target only, and is applied once."""
from __future__ import annotations

import argparse
import getpass
import json
import sys
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from asmh.core.api import AsmhError, ValidationError, canonical_json  # noqa: E402
from asmh.policy.api import LEGAL_HOLD, OWNER_OPERATIONS, PLANE_OPERATIONS, PROJECT_KEY_CONTROL  # noqa: E402
from asmh.policy.waiver_authority import PREDICATE  # noqa: E402
from asmh.security.api import IN_TOTO_PAYLOAD_TYPE, sign_envelope  # noqa: E402
from tools.policy_sign import _signer  # noqa: E402

STATEMENT_TYPE = "https://in-toto.io/Statement/v1"


def _status(args) -> tuple[str, dict]:
    """The plane and the project's entry of the status file the plane wrote for the owner."""
    if not args.status:
        raise ValidationError(f"{args.capability} needs --status: the status.txt of the plane's operations project")
    try:
        doc = json.loads(Path(args.status).read_text(encoding="utf-8"))
        return str(doc["plane"]), dict(doc["projects"][args.project])
    except KeyError:
        raise ValidationError(f"the status file names no project {args.project}") from None
    except (ValueError, TypeError):
        raise ValidationError("the status file is not the one the plane wrote (or it states why it has none)") from None


def predicate(args, now: datetime) -> dict:
    if args.operation not in OWNER_OPERATIONS.get(args.capability, ()):
        raise ValidationError(f"no operation {args.capability} {args.operation}; one of "
                              f"{ {k: list(v) for k, v in OWNER_OPERATIONS.items()} }")
    if not 0 < args.hours <= 24:
        raise ValidationError("--hours is above 0 and at most 24")
    target = dict(t.split("=", 1) for t in args.target if "=" in t)
    if len(target) != len(args.target) or not target:
        raise ValidationError("--target is name=value, each name once")
    bound = {}
    if args.capability in PLANE_OPERATIONS:
        plane, entry = _status(args)
        want = {"reason", "scope"} if args.capability == LEGAL_HOLD else {"reason"}
        if set(target) != want or not all(v.strip() for v in target.values()):
            raise ValidationError(f"{args.capability} names the targets {sorted(want)}")
        if args.capability == PROJECT_KEY_CONTROL:
            bound = {"plane": plane, "prior": entry["prior"]}
        else:
            target["plane"] = plane

    def iso(d: datetime) -> str:
        return d.strftime("%Y-%m-%dT%H:%M:%SZ")
    return {"capability": args.capability, "operation": args.operation, "projects": [args.project], "target": target, **bound,
            "decided_by": args.principal, "decision_ref": args.decision_ref, "nonce": uuid.uuid4().hex,
            "granted_at": iso(now), "expires_at": iso(now + timedelta(hours=args.hours))}


def sign(args, *, prompt=getpass.getpass, ask=input) -> dict:
    p = predicate(args, datetime.now(timezone.utc))
    print(json.dumps(p, indent=1, sort_keys=True))
    if not args.yes and ask("Sign this operation? Type yes: ").strip() != "yes":
        raise ValidationError("not signed")
    st = {"_type": STATEMENT_TYPE, "subject": [], "predicateType": PREDICATE, "predicate": p}
    env = sign_envelope(canonical_json(st), IN_TOTO_PAYLOAD_TYPE, [_signer(args, prompt)])
    Path(args.out).write_text(json.dumps(env, indent=1) + "\n", encoding="utf-8")
    return env


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    s = ap.add_subparsers(dest="cmd", required=True).add_parser("sign")
    for name in ("project", "capability", "operation", "principal", "decision-ref", "key", "out"):
        s.add_argument(f"--{name}", required=True)
    s.add_argument("--target", action="append", default=[], required=True)
    s.add_argument("--pub")
    s.add_argument("--status", help="the plane's status.txt (legal holds and project keys)")
    s.add_argument("--hours", type=float, default=24)
    s.add_argument("--yes", action="store_true")
    args = ap.parse_args(argv)
    try:
        sign(args)
    except (AsmhError, OSError) as e:
        print(f"REFUSED: {e}", file=sys.stderr)
        return 1
    print(f"written {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
