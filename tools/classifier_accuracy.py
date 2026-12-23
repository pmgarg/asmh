#!/usr/bin/env python3
"""Failure-classifier accuracy acceptance (owner decision 9, approved 2026-12-23; FR-VR-08 / AT-FR-VR-08, FR-SM-04 /
S1.9.5). Not a protected evidence tool: it produces the measurement; the requirement rows stay BLOCKED on OWNER until
the owner has labelled at least 20 real failures.

Decision 9, fixed BEFORE any result (asmh.verify.recovery_qualification.DECISION_9_*; never a command-line option):
the verdict is PASS only when n >= 20 REAL recorded failures carry the owner's blind label and the system's recorded
recovery class equals the owner's label on at least 80% of them; n < 20 is BLOCKED; otherwise FAIL.

  1. export   (on the runner, no key)
       python tools/classifier_accuracy.py export --archive-root DIR [--archive-root DIR2] --out-dir OUT
     Reads only the runner's run archives (asmh.evals.run_archive) that its archive inventory COMMITTED and whose seal
     verifies with the runner's seal key (SEALED, the committed digest); a committed archive that is missing, unsealed
     or altered refuses the export (a failure cannot be dropped to raise the accuracy). Only archive.json and
     projections.jsonl are read (never the protected tests, never held-out material). One case per failed task whose
     current diagnosis is bound to its failure. Writes
       OUT/packet.json          BLIND: random case ids F01.. in shuffled order, the failure evidence (observed failure
                                classes, failure source, attempt, task kind) and where to look (archive, project, task,
                                run, candidate); never the system's class or action, a submitted label or a confidence.
                                It carries the decision 9 thresholds, the classifier version, the archive inventory
                                heads and the COMMITMENT (salted sha256) of the system answers.
       OUT/sealed-answers.json  the system's recorded recovery class per case id and the salt (0600; the operator
                                keeps it; it never goes to the labeller)
       OUT/commitment.json      packet id, packet digest and answers commitment: commit it to the repository BEFORE the
                                packet goes to the owner (the printed line says so)
  2. label + sign (the owner, on their own machine; the builder never signs)
       the owner writes labels.json {"F01": "<recovery class>", ...} from packet.json alone, then
       python tools/reviewer_cli.py classifier-labels --packet packet.json --labels labels.json \\
              --credential-file PATH --out signed-labels.json
     signs (OWNER_APPROVER key, confirmation phrase typed on the terminal) the packet digest, the answers commitment,
     the thresholds and every label.
  3. import   python tools/classifier_accuracy.py import --packet packet.json --signed-labels signed-labels.json
     verifies the signature against the reviewer register (an ACTIVE OWNER_APPROVER entry; SSH-ED25519 from the
     register alone), the packet digest, the case ids and the classes.
  4. compute  python tools/classifier_accuracy.py compute --packet packet.json --answers sealed-answers.json \\
              --signed-labels signed-labels.json [--commitment commitment.json] [--out report.json]
     import, then the sealed answers must open the commitment the owner signed; prints the report. Exit 0 PASS,
     1 FAIL, 3 BLOCKED, 2 refused.
  count       python tools/classifier_accuracy.py count --archive-root DIR   how many real recorded failures exist.

Trust anchors: the runner's archive seal key and inventory (written only by the runner's archive writer; owner-signed
operations for retire/migrate), the reviewer register governance/reviewers/register.json (changed only by an owner-
merged governance PR), the owner's OWNER_APPROVER key (the owner's own machine). The answers commitment is hiding (a
32-byte random salt) and binding (sha256 over RFC 8785 JSON); the owner's signature fixes it before any result.
"""
from __future__ import annotations

import argparse
import json
import os
import secrets
import sys
from pathlib import Path
from typing import Any, Iterable, Mapping

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from asmh.core.api import PolicyDenied, ValidationError, record_digest  # noqa: E402
from asmh.evals import run_archive as RA  # noqa: E402
from asmh.evals.reviewers import OWNER_APPROVER, ReviewerRegister, ReviewerTrust  # noqa: E402
from asmh.verify.recovery_qualification import (DECISION_9_MIN_ACCURACY, DECISION_9_MIN_CASES,  # noqa: E402
                                                DECISION_9_REF, RECOVERY_CLASSES, classifier_version)

PACKET_FORMAT = "asmh-classifier-acceptance-packet/1"
ANSWERS_FORMAT = "asmh-classifier-sealed-answers/1"
LABELS_FORMAT = "asmh-classifier-owner-labels/1"
REPORT_FORMAT = "asmh-classifier-acceptance-report/1"
COMMITMENT_FORMAT = "asmh-classifier-answers-commitment/1"
ACCEPTANCE = {"min_cases": DECISION_9_MIN_CASES, "min_accuracy": DECISION_9_MIN_ACCURACY, "decision": DECISION_9_REF}
DEFAULT_REGISTER = ROOT / "governance/reviewers/register.json"
# what a packet case may carry: failure evidence and references, nothing the classifier decided
CASE_KEYS = ("case_id", "archive", "project_id", "task_id", "task_kind", "run_id", "candidate", "attempt",
             "failure_source", "observed_failures")
BLIND_STATEMENT = ("I labelled each failure from the packet's evidence alone, without seeing the system's "
                   "classification, its recovery action or any submitted diagnosis label.")
EXIT = {"PASS": 0, "FAIL": 1, "BLOCKED": 3}


# ------------------------------------------------------------------------------------------- 1. real failures
def _committed_archives(root: Path) -> tuple[list[Path], list[str]]:
    """(the archive directories the runner's inventory committed under `root`, problems). A committed archive that is
    missing, not SEALED or not the committed digest is a problem (it would hide failures)."""
    root = Path(root)
    if not root.is_dir():
        return [], [f"{root}: no archive root there"]
    st = RA.inventory_state(root)
    if st["status"] != RA.INV_VALID:
        return [], [f"{root}: the runner's archive inventory is {st['status']}: "
                    + ("; ".join(st["problems"]) or "no inventory")]
    out, probs = [], []
    for run in sorted(st["committed"]):
        d = root / f"run-{run}"
        if not d.is_dir() or d.is_symlink():
            probs.append(f"{root}: committed archive run-{run} is missing ({RA.ARCHIVE_LOST})")
            continue
        seal = RA.seal_status(d)
        if seal["status"] != RA.SEALED:
            probs.append(f"{d}: seal {seal['status']}: " + "; ".join(seal["problems"]))
            continue
        why = RA._inventory_problems(d, RA.SEALED)
        if why:
            probs.append(f"{d}: " + "; ".join(why))
            continue
        out.append(d)
    if st["pending"]:
        probs.append(f"{root}: interrupted archive writes pending ({', '.join(sorted(st['pending']))}): run the "
                     "replay's recovery first")
    return out, probs


def _rows(d: Path) -> tuple[dict, list[dict]]:
    meta = json.loads((d / "archive.json").read_text(encoding="utf-8"))
    rows = [json.loads(line) for line in (d / "projections.jsonl").read_text(encoding="utf-8").splitlines() if line]
    return meta, rows


def failure_cases(archive_roots: Iterable[Path]) -> tuple[list[dict], list[str]]:
    """Every real recorded failure of the committed, sealed archives: one per failed task whose current diagnosis is
    bound to its failure (last_failure.key == current_diagnosis.failure_key). Returns (cases, problems)."""
    cases, problems, seen = [], [], set()
    for root in archive_roots:
        dirs, probs = _committed_archives(Path(root))
        problems += probs
        for d in dirs:
            meta, rows = _rows(d)
            for r in rows:
                if r.get("type") != "task":
                    continue
                data = r.get("data") or {}
                cd = data.get("current_diagnosis") if isinstance(data.get("current_diagnosis"), Mapping) else {}
                lf = data.get("last_failure") if isinstance(data.get("last_failure"), Mapping) else {}
                key = cd.get("failure_key")
                cls = (cd.get("result") or {}).get("recovery_class") if isinstance(cd.get("result"), Mapping) else None
                if not key or lf.get("key") != key:
                    continue
                ident = (str(meta.get("project_id") or data.get("project_id")), str(key))
                if ident in seen:                      # one archive replaced by a later one of the same run
                    continue
                seen.add(ident)
                if cls not in RECOVERY_CLASSES:
                    problems.append(f"{d.name}: task {r.get('id')}: recorded class {cls!r} is not a recovery class")
                    continue
                cases.append({"archive": d.name, "project_id": data.get("project_id") or meta.get("project_id"),
                              "task_id": r.get("id"), "task_kind": data.get("kind"), "run_id": lf.get("run_id"),
                              "candidate": lf.get("candidate"), "attempt": lf.get("attempt"),
                              "failure_source": lf.get("source"),
                              "observed_failures": sorted(str(x) for x in (lf.get("observed") or [])),
                              "failure_key": str(key), "system_class": cls})
    return cases, problems


# ------------------------------------------------------------------------------------------- 2. blind packet
def commitment_of(answers: Mapping) -> str:
    """The binding, hiding commitment to the sealed answers (salt included)."""
    return record_digest({k: answers[k] for k in ("format", "packet_id", "salt", "answers")})


def make_packet(cases: list[dict], *, heads: Mapping[str, Any] | None = None, rng=None,
                created_at: str | None = None) -> tuple[dict, dict]:
    """(blind packet, sealed answers) from the cases. Case ids are random-order F01.. (shuffled), never derived from
    a failure key, and the packet case carries only CASE_KEYS."""
    if not cases:
        raise ValidationError("no real recorded failure to label: nothing exported")
    rng = rng or secrets.SystemRandom()
    order = list(cases)
    rng.shuffle(order)
    width = max(2, len(str(len(order))))
    packet_id = "cap_" + secrets.token_hex(8)
    rows, answers, refs = [], {}, {}
    for i, c in enumerate(order, 1):
        cid = f"F{i:0{width}d}"
        rows.append({k: (cid if k == "case_id" else c.get(k)) for k in CASE_KEYS})
        answers[cid] = c["system_class"]
        refs[cid] = c["failure_key"]
    sealed = {"format": ANSWERS_FORMAT, "packet_id": packet_id, "salt": secrets.token_hex(32), "answers": answers,
              "failure_keys": refs}
    packet = {"format": PACKET_FORMAT, "packet_id": packet_id, "created_at": created_at or _now(),
              "acceptance": dict(ACCEPTANCE), "classifier_version": classifier_version(),
              "allowed_classes": list(RECOVERY_CLASSES), "archive_heads": dict(heads or {}),
              "answers_commitment": commitment_of(sealed), "cases": rows,
              "instructions": "Open each failed run (archive, task, run, candidate) and give the recovery class the "
                              "failure really needed. Do not look at the system's diagnosis. Write labels.json as "
                              "{case_id: class}; a case you cannot judge is left out (it is not counted)."}
    return packet, sealed


def packet_digest(packet: Mapping) -> str:
    return record_digest(dict(packet))


def check_packet(packet: Mapping) -> None:
    if not isinstance(packet, Mapping) or packet.get("format") != PACKET_FORMAT or not packet.get("packet_id"):
        raise ValidationError(f"not a classifier acceptance packet ({PACKET_FORMAT})")
    if packet.get("acceptance") != ACCEPTANCE:
        raise ValidationError(f"the packet's acceptance {packet.get('acceptance')!r} is not decision 9's "
                              f"{ACCEPTANCE!r} (thresholds are fixed before results)")
    cases = packet.get("cases")
    if not isinstance(cases, list) or not cases:
        raise ValidationError("the packet holds no case")
    ids = [c.get("case_id") if isinstance(c, Mapping) else None for c in cases]
    if len(set(ids)) != len(ids) or not all(isinstance(i, str) and i for i in ids):
        raise ValidationError("packet case ids are missing or duplicated")
    for c in cases:
        extra = set(c) - set(CASE_KEYS)
        if extra:
            raise ValidationError(f"packet case {c['case_id']} carries {sorted(extra)}: not blind")


def write_export(out_dir: Path, packet: dict, sealed: dict) -> dict:
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    commitment = {"format": COMMITMENT_FORMAT, "packet_id": packet["packet_id"], "packet_digest": packet_digest(packet),
                  "answers_commitment": packet["answers_commitment"], "acceptance": packet["acceptance"],
                  "cases": len(packet["cases"]), "created_at": packet["created_at"]}
    for name, body, mode in (("sealed-answers.json", sealed, 0o600), ("packet.json", packet, 0o644),
                             ("commitment.json", commitment, 0o644)):
        fd = os.open(out_dir / name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), mode)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(body, f, indent=1, sort_keys=True)
            f.write("\n")
    return commitment


# ------------------------------------------------------------------------------------------- 3. the owner's labels
def labels_body(packet: Mapping, labels: Mapping[str, str], *, identity: str, key_id: str, labelled_at: str) -> dict:
    """What the owner signs (reviewer_cli.py classifier-labels): the exact packet, the commitment, the thresholds and
    every label. Refuses an unknown case id or class, and an empty label set."""
    check_packet(packet)
    if not isinstance(labels, Mapping) or not labels:
        raise ValidationError("no label given")
    ids = {c["case_id"] for c in packet["cases"]}
    for cid, cls in labels.items():
        if cid not in ids:
            raise ValidationError(f"label for {cid!r}: not a case of this packet")
        if cls not in RECOVERY_CLASSES:
            raise ValidationError(f"label {cid}: {cls!r} is not a recovery class ({', '.join(RECOVERY_CLASSES)})")
    return {"format": LABELS_FORMAT, "packet_id": packet["packet_id"], "packet_digest": packet_digest(packet),
            "answers_commitment": packet["answers_commitment"], "acceptance": dict(packet["acceptance"]),
            "labels": {k: labels[k] for k in sorted(labels)}, "labelled_by": identity, "role": OWNER_APPROVER,
            "key_id": key_id, "labelled_at": labelled_at, "blind": BLIND_STATEMENT}


def labels_summary(body: Mapping) -> str:
    from collections import Counter
    counts = Counter(body["labels"].values())
    return (f"Classifier acceptance packet {body['packet_id']}\nPacket digest {body['packet_digest']}\n"
            f"Answers commitment {body['answers_commitment']}\nAcceptance: {body['acceptance']['decision']}\n"
            f"{len(body['labels'])} label(s): " + ", ".join(f"{k} {v}" for k, v in sorted(counts.items())) +
            f"\nStatement: {body['blind']}")


def labels_phrase(body: Mapping) -> str:
    return "labels " + body["packet_digest"].split(":", 1)[1][:12]


def import_labels(packet: Mapping, signed: Mapping, trust: ReviewerTrust) -> dict:
    """The owner's verified labels for exactly this packet (PolicyDenied / ValidationError otherwise)."""
    check_packet(packet)
    if not isinstance(signed, Mapping) or signed.get("format") != LABELS_FORMAT:
        raise ValidationError(f"not signed classifier labels ({LABELS_FORMAT})")
    body, signer = signed.get("body"), signed.get("signer") or {}
    if not isinstance(body, Mapping) or body.get("format") != LABELS_FORMAT:
        raise ValidationError("signed labels without their body")
    if (body.get("labelled_by"), body.get("key_id"), body.get("role")) != (signer.get("identity"),
                                                                           signer.get("key_id"), OWNER_APPROVER):
        raise PolicyDenied("the labels name another signer, key or role than the signature")
    trust.verify(signer.get("identity"), OWNER_APPROVER, signer.get("key_id"), dict(body), signed.get("signature"),
                 "classifier labels")
    if body.get("packet_id") != packet["packet_id"] or body.get("packet_digest") != packet_digest(packet):
        raise PolicyDenied("the owner signed labels for another packet (or this packet changed after signing)")
    if body.get("answers_commitment") != packet["answers_commitment"] or body.get("acceptance") != ACCEPTANCE:
        raise PolicyDenied("the signed commitment or acceptance differs from the packet's")
    again = labels_body(packet, body.get("labels") or {}, identity=body["labelled_by"], key_id=body["key_id"],
                        labelled_at=body.get("labelled_at"))
    if again != dict(body):
        raise PolicyDenied("the signed labels are not a well-formed label set of this packet")
    return dict(body)


# ------------------------------------------------------------------------------------------- 4. the verdict
def verdict_of(n: int, correct: int) -> str:
    if n < DECISION_9_MIN_CASES:
        return "BLOCKED"
    return "PASS" if correct * 100 >= round(DECISION_9_MIN_ACCURACY * 100) * n else "FAIL"


def compute(packet: Mapping, sealed: Mapping, signed: Mapping, trust: ReviewerTrust, *,
            commitment: Mapping | None = None) -> dict:
    body = import_labels(packet, signed, trust)
    if not isinstance(sealed, Mapping) or sealed.get("format") != ANSWERS_FORMAT \
            or sealed.get("packet_id") != packet["packet_id"]:
        raise ValidationError("the sealed answers are not this packet's")
    try:
        opened = commitment_of(sealed)
    except (KeyError, TypeError) as e:
        raise ValidationError(f"the sealed answers are malformed ({type(e).__name__})") from None
    if opened != packet["answers_commitment"]:
        raise PolicyDenied("the system answers do not open the commitment made at export (changed after export)")
    if commitment is not None and (commitment.get("answers_commitment") != packet["answers_commitment"]
                                   or commitment.get("packet_digest") != packet_digest(packet)):
        raise PolicyDenied("the committed commitment.json differs from this packet")
    answers = sealed["answers"]
    if set(answers) != {c["case_id"] for c in packet["cases"]}:
        raise PolicyDenied("the sealed answers do not cover exactly the packet's cases")
    labels = body["labels"]
    confusion: dict[str, dict[str, int]] = {}
    correct = 0
    for cid, lab in labels.items():
        got = answers[cid]
        confusion.setdefault(lab, {}).setdefault(got, 0)
        confusion[lab][got] += 1
        correct += got == lab
    n = len(labels)
    verdict = verdict_of(n, correct)
    return {"format": REPORT_FORMAT, "packet_id": packet["packet_id"], "packet_digest": packet_digest(packet),
            "answers_commitment": packet["answers_commitment"], "classifier_version": packet["classifier_version"],
            "archive_heads": packet.get("archive_heads"), "acceptance": dict(ACCEPTANCE),
            "labelled_by": body["labelled_by"], "key_id": body["key_id"], "labelled_at": body["labelled_at"],
            "cases": len(packet["cases"]), "n": n, "unlabelled": len(packet["cases"]) - n, "correct": correct,
            "accuracy": round(correct / n, 6) if n else None, "confusion": confusion, "verdict": verdict,
            "reason": (f"{n} labelled real failure(s) < {DECISION_9_MIN_CASES}" if verdict == "BLOCKED" else
                       f"{correct}/{n} correct {'>=' if verdict == 'PASS' else '<'} {DECISION_9_MIN_ACCURACY:.0%}")}


# ------------------------------------------------------------------------------------------- CLI
def _now() -> str:
    from datetime import datetime, timezone
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _read(path: str) -> Any:
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError) as e:
        raise ValidationError(f"{path}: unreadable or not JSON ({type(e).__name__})") from None


def _trust(path: str) -> ReviewerTrust:
    return ReviewerTrust(ReviewerRegister.load(Path(path)))


def _heads(roots: Iterable[str]) -> dict:
    out = {}
    for r in roots:
        st = RA.inventory_state(Path(r))
        out[st["root"]] = st.get("head")
    return out


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="classifier_accuracy.py", description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name in ("export", "count"):
        p = sub.add_parser(name)
        p.add_argument("--archive-root", action="append", required=True)
        if name == "export":
            p.add_argument("--out-dir", required=True)
    p = sub.add_parser("import")
    p.add_argument("--packet", required=True)
    p.add_argument("--signed-labels", required=True)
    p.add_argument("--register", default=str(DEFAULT_REGISTER))
    p = sub.add_parser("compute")
    for a in ("--packet", "--answers", "--signed-labels"):
        p.add_argument(a, required=True)
    p.add_argument("--commitment")
    p.add_argument("--register", default=str(DEFAULT_REGISTER))
    p.add_argument("--out")
    a = ap.parse_args(argv)
    try:
        if a.cmd in ("export", "count"):
            cases, problems = failure_cases(a.archive_root)
            if a.cmd == "count":
                print(json.dumps({"real_failures": len(cases), "problems": problems,
                                  "needed": DECISION_9_MIN_CASES}, indent=1))
                return 0 if not problems else 2
            if problems:
                raise PolicyDenied("export refused: " + "; ".join(problems))
            packet, sealed = make_packet(cases, heads=_heads(a.archive_root))
            c = write_export(Path(a.out_dir), packet, sealed)
            print(f"{len(cases)} real failure(s) exported to {a.out_dir}/packet.json (give ONLY packet.json to the "
                  f"owner); keep sealed-answers.json private.\nCommit before labelling starts: "
                  f"{a.out_dir}/commitment.json  packet {c['packet_id']} {c['packet_digest']} answers "
                  f"{c['answers_commitment']}")
            return 0
        packet = _read(a.packet)
        if a.cmd == "import":
            body = import_labels(packet, _read(a.signed_labels), _trust(a.register))
            print(f"VERIFIED {len(body['labels'])} owner label(s) for {body['packet_id']} by {body['labelled_by']}")
            return 0
        rep = compute(packet, _read(a.answers), _read(a.signed_labels), _trust(a.register),
                      commitment=_read(a.commitment) if a.commitment else None)
        text = json.dumps(rep, indent=1, sort_keys=True)
        if a.out:
            Path(a.out).write_text(text + "\n", encoding="utf-8")
        print(text)
        return EXIT[rep["verdict"]]
    except (PolicyDenied, ValidationError, FileExistsError) as e:
        print(f"REFUSED: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
