"""The S2.8.4 evidence archive (FR-EV-21, AT-FR-EV-21): event logs, evidence bundles and digests of the nine seeded defects and the two
false-alarm controls on the composed phase 2 plane, for a HUMAN review. This tool never decides
one: `sign` shows the owner each case and signs their own answers into ``REVIEW.json``, bound to the archive's digest.

    python tests/dev/seeded_archive.py run DIR      # runs every case on the real product (Docker; about ten minutes) and checks DIR
    python tests/dev/seeded_archive.py check DIR    # re-checks an archive offline, without the product
    python tests/dev/seeded_archive.py sign DIR --digest sha256:... --credential-file PATH    # the owner's review, on their machine
    python tests/dev/seeded_archive.py verify DIR --register REGISTER.json    # the check, and the signed review

One directory per case: ``session.json`` (the committed session record), ``evidence.json`` (its bundle: every action and observation,
screenshots, exploration, replays), ``tickets.json``, ``manifest.json`` (the QA-attested runtime manifest), ``events.jsonl`` (the whole
project event log, hash-chained), ``source.diff`` (the seeded change). ``ARCHIVE.json`` names every file's digest and the commit.

``check`` trusts nothing in the directory but the hash chain's own arithmetic: whoever can write all of it can write a new consistent
one, so the reviewer compares ``archive_digest`` with the one the run printed. It refuses a missing case, a file that is absent,
added or changed, an evidence bundle that is not the one the session names, a session the event log did not commit, a broken chain, a
session verdict that does not follow from the archived bundle, and a case whose outcome is not the expected one."""
from __future__ import annotations

import difflib
import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if __name__ == "__main__":
    sys.path[0] = str(ROOT)

from asmh.core.api import thaw  # noqa: E402
from asmh.core.eventlog import verify_chain  # noqa: E402
from asmh.verify import journeys as J  # noqa: E402
from asmh.verify.product_validation import digest as pv_digest  # noqa: E402
from asmh.verify.service import CONTROLLER  # noqa: E402

ENV, FORMAT = "ASMH_SEEDED_ARCHIVE", "asmh-seeded-archive/1"
FILES = ("session.json", "evidence.json", "tickets.json", "manifest.json", "events.jsonl", "source.diff", "case.json")
REVIEW, REVIEW_FORMAT = "REVIEW.json", "asmh-seeded-review/1"
CONTROLS = ("control-correct-product", "control-clean-merge")
TESTS = ("tests/dev/test_p2_seeded_on_plane.py::test_seeded_defects_on_the_composed_plane",
         "tests/dev/test_p2_merge_regression.py::test_the_controller_decides_on_the_running_merge_tree")


# the nine seeded defects of FR-EV-21: (variant, stage that must catch it, defect classes that count)
NINE = {
    "cannot_start": ("INCREMENT", {"START_FAILURE"}),
    "dead_control": ("INCREMENT", {"CONTROL_NO_EFFECT"}),
    "fe_be_mismatch": ("INCREMENT", {"INTERFACE_MISMATCH"}),
    "no_persistence": ("INCREMENT", {"NOT_PERSISTED", "STATE_LOST_ON_RESTART"}),
    "state_lost_on_restart": ("INCREMENT", {"STATE_LOST_ON_RESTART"}),
    "crash_in_journey": ("INCREMENT", {"CRASH", "SERVER_ERROR"}),
    "mock_hides_integration": ("INCREMENT", {"DEPENDENCY_UNREACHABLE"}),
    "packaging_differs": ("RELEASE_CANDIDATE", {"PACKAGING_DIFFERENCE"}),
    "regression_after_integration": ("MERGE_CANDIDATE", {"REGRESSION_AFTER_INTEGRATION"}),
}


def _sha(p: Path) -> str:
    return "sha256:" + hashlib.sha256(p.read_bytes()).hexdigest()


def expected() -> dict[str, tuple[str, set]]:
    return NINE


def _diff(repo: Path, commit: str) -> str:
    """What the validated commit changes against the correct sample product."""
    git = lambda *a: subprocess.run(["git", "-C", str(repo), *a], capture_output=True, text=True, check=True).stdout  # noqa: E731
    sample = ROOT / "tests/dev/product_sample/repo"
    old = {str(f.relative_to(sample)): f.read_text() for f in sample.rglob("*") if f.is_file() and "__pycache__" not in f.parts}
    new = {n: git("show", f"{commit}:{n}") for n in git("ls-tree", "-r", "--name-only", commit).split("\n") if n and "__pycache__" not in n}
    return "".join(x for n in sorted(set(old) | set(new)) for x in difflib.unified_diff(
        old.get(n, "").splitlines(True), new.get(n, "").splitlines(True), f"sample/{n}", f"validated/{n}"))


def write_case(name: str, *, service, session, engine, repo: Path) -> None:
    """Called by the composed tests after a session; does nothing unless the run asked for an archive."""
    root = os.environ.get(ENV)
    if not root:
        return
    d = Path(root) / name
    d.mkdir(parents=True, exist_ok=False)
    rec = thaw(session.record)
    put = lambda n, x: (d / n).write_text(json.dumps(thaw(x), indent=1, sort_keys=True))  # noqa: E731
    put("session.json", rec)
    put("evidence.json", service.store.get(CONTROLLER, "evidence", rec["evidence_digest"], purpose="S2.8.4 evidence archive"))
    put("tickets.json", {t: service.tickets[t].record for t in rec["defect_tickets"]})
    put("manifest.json", service.registry.latest_active().manifest)
    with engine.store.read() as u:
        events = [e.as_dict() for e in u.events.since(0)]
    (d / "events.jsonl").write_text("".join(json.dumps(e, sort_keys=True) + "\n" for e in events))
    (d / "source.diff").write_text(_diff(repo, rec["binding"]["artifact"]))
    put("case.json", {"case": name, "stage": rec["stage"], "verdict": rec["verdict"], "session": rec["session"],
                      "classes": sorted({service.tickets[t].record["class"] for t in rec["defect_tickets"]})})


def _case_problems(name: str, d: Path) -> list[str]:
    j = {n: json.loads((d / n).read_text()) for n in FILES if n.endswith(".json")}
    rec, ev, case, tickets = j["session.json"], j["evidence.json"], j["case.json"], j["tickets.json"]
    events = [json.loads(x) for x in (d / "events.jsonl").read_text().splitlines()]
    p = []
    if pv_digest(ev) != rec.get("evidence_digest") or ev.get("session") != rec.get("session"):
        p.append("the evidence bundle is not the one the session record names")
    rep = verify_chain(events)
    if not events or rep.problems:
        p.append(f"event log: {[str(x.reason) for x in rep.problems][:3] or 'empty'}")
    logged = [r for e in events if isinstance(r := ((e.get("payload") or {}).get("projection") or {}).get("data", {}).get("record"), dict)]
    if rec not in logged:
        p.append("the session record is not in the event log")
    if set(tickets) != set(rec.get("defect_tickets") or ()) or any(t not in logged for t in tickets.values()):
        p.append("the tickets are not the session's committed ones")
    # the verdict again, from the archived bundle and the attested manifest (a comparison session may only make it worse)
    obs = {"phases": rec["phases"], "logs": ev["logs"], "journeys": ev["journeys"], "checks": ev["checks"], "exploration": ev["exploration"]}
    v = J.derive_product_verdict(obs, j["manifest.json"])["verdict"]
    worse = any((c or {}).get("verdict") != "PASS" for c in (rec.get("comparisons") or {}).values())
    if not (rec["verdict"] == v or (v == "PASS" and worse and rec["verdict"] == "FAIL")):
        p.append(f"verdict {rec['verdict']} does not follow from the bundle ({v})")
    if not ev.get("observations") or not (ev.get("exploration") or {}).get("job"):
        if rec["phases"].get("START") == "PASS":
            p.append("no observations or no exploratory job in the bundle")
    classes = {t.get("class") for t in tickets.values()}
    nine = expected()
    if name in CONTROLS:
        if rec["verdict"] != "PASS" or tickets:
            p.append(f"false alarm on a correct product: {rec['verdict']} {sorted(classes)}")
    elif rec["verdict"] != "FAIL" or not classes & nine[name][1] or rec["stage"] != nine[name][0]:
        p.append(f"not caught as expected: {rec['verdict']} at {rec['stage']}, classes {sorted(classes)}, expected {sorted(nine[name][1])}")
    if case != {"case": name, "stage": rec["stage"], "verdict": rec["verdict"], "session": rec["session"], "classes": sorted(classes)}:
        p.append("case.json does not state what the records say")
    return p


def _files(root: Path) -> dict[str, str]:
    return {str(f.relative_to(root)): _sha(f) for f in sorted(root.rglob("*")) if f.is_file() and f.relative_to(root) not in (Path("ARCHIVE.json"), Path(REVIEW))}


def seal(root: Path, commit: str) -> dict:
    """The index of a finished run (digests, never a review)."""
    a = {"format": FORMAT, "commit": commit, "files": _files(root), "review": {"status": "AWAITING_HUMAN_REVIEW", "reviewer": None}}
    (root / "ARCHIVE.json").write_text(json.dumps(a, indent=1, sort_keys=True))
    return a


def check(root: Path) -> list[str]:
    try:
        a = json.loads((root / "ARCHIVE.json").read_text())
    except (OSError, ValueError) as e:
        return [f"no readable ARCHIVE.json ({type(e).__name__})"]
    now, want = _files(root), a.get("files") or {}
    p = [f"{f}: {'missing' if f not in now else 'not in the index' if f not in want else 'changed'}"
         for f in sorted(set(now) | set(want)) if now.get(f) != want.get(f)]
    if a.get("format") != FORMAT:
        p.append(f"format {a.get('format')!r}")
    for name in [*expected(), *CONTROLS]:
        d = root / name
        lost = [n for n in FILES if not (d / n).is_file()]
        if lost:
            p.append(f"{name}: missing {lost}")
            continue
        try:
            p += [f"{name}: {x}" for x in _case_problems(name, d)]
        except (ValueError, KeyError, TypeError, AttributeError) as e:
            p.append(f"{name}: unreadable ({type(e).__name__}: {e})")
    return p


def archive_digest(root: Path) -> str:
    return _sha(root / "ARCHIVE.json")


def shown(root: Path, name: str) -> str:
    """One case for the person: the seeded change, what the validation session decided and the tickets it wrote."""
    rec, tickets = (json.loads((root / name / n).read_text()) for n in ("session.json", "tickets.json"))
    diff = (root / name / "source.diff").read_text().splitlines()
    more = [f"  ... {len(diff) - 60} more lines in {name}/source.diff"] if len(diff) > 60 else []
    want = "no defect: this product is correct" if name in CONTROLS else f"a defect of class {' or '.join(sorted(NINE[name][1]))}"
    return "\n".join([f"\n=== {name}: the session must find {want}", "The change against the correct product:",
                      *(f"  {x}" for x in diff[:60] or ["(none)"]), *more, f"The session's verdict on this product: {rec['verdict']} (stage {rec['stage']})",
                      *(f"  ticket {t['class']} at {t.get('where')}; reproduced by {json.dumps(t.get('reproduction'))[:300]}"
                        for t in tickets.values()), ""])


def sign(root: Path, digest: str, cred, *, ask, confirm, at: str) -> dict:
    """The owner's review: an answer in their own words for every case, bound to the digest they were given apart from the files."""
    sys.path.insert(0, str(ROOT / "tools"))
    import reviewer_cli as CLI
    from asmh.core.api import PolicyDenied
    if archive_digest(root) != digest:
        raise PolicyDenied(f"this archive's digest is {archive_digest(root)}, not the one you were given: nothing signed")
    problems = check(root)
    if problems:
        raise PolicyDenied("the archive does not check out: " + "; ".join(problems[:5]))
    if (root / REVIEW).exists():
        raise PolicyDenied(f"{root / REVIEW} exists: a review is written once")
    cases, note = {}, ""
    for name in [*NINE, *CONTROLS]:
        while name not in cases:
            v, _, why = ask(f"{note}{shown(root, name)}Is this result right? Type PASS or FAIL and, on the same line, what you looked at ").partition(" ")
            note = "Not taken: PASS or FAIL, then a few words on what you looked at, on the same line.\n"
            if v.upper() in ("PASS", "FAIL") and why.strip():
                cases[name], note = {"verdict": v.upper(), "evidence": why.strip()}, ""
    verdict = "ACCEPTED" if all(c["verdict"] == "PASS" for c in cases.values()) else "REJECTED"
    body = {"archive_digest": digest, "cases": cases, "verdict": verdict, "reviewed_by": cred.identity, "reviewed_at": at}
    return CLI._owner_sign(cred, REVIEW_FORMAT, body, f"Seeded-defect archive {digest}\nYour verdict: {verdict}",
                           f"{verdict.lower()} {digest[7:19]}", confirm)


def review_problems(root: Path, trust) -> list[str]:
    """Why the archive is not reviewed: no review, one that does not verify, one of another content, or a rejection."""
    from asmh.core.api import AsmhError
    try:
        s = json.loads((root / REVIEW).read_text())
        body, who = s["body"], s["signer"]
        if s["format"] != REVIEW_FORMAT or set(body) != {"archive_digest", "cases", "verdict", "reviewed_by", "reviewed_at"}:
            return ["the review is of another format"]
        trust.verify(str(who["identity"]), "OWNER_APPROVER", str(who["key_id"]), body, s["signature"], "seeded review")
        if body["reviewed_by"] != who["identity"] or body["archive_digest"] != archive_digest(root):
            return ["the review is about another content or by another person"]
        passed = set(body["cases"]) == {*NINE, *CONTROLS} and all(c["verdict"] == "PASS" for c in body["cases"].values())
    except FileNotFoundError:
        return ["no human review is recorded"]
    except (AsmhError, ValueError, KeyError, TypeError) as e:
        return [f"the review does not verify: {type(e).__name__}: {e}"[:300]]
    return [] if passed and body["verdict"] == "ACCEPTED" else ["the review does not accept every case"]


def _signed(argv: list[str]) -> int:
    import argparse
    from datetime import datetime, timezone
    from asmh.core.api import AsmhError
    from asmh.evals.reviewers import ReviewerRegister, ReviewerTrust, load_credential
    ap = argparse.ArgumentParser(prog="seeded_archive.py")
    ap.add_argument("cmd", choices=("sign", "verify"))
    ap.add_argument("dir")
    for x in ("--digest", "--credential-file", "--register"):
        ap.add_argument(x)
    a = ap.parse_args(argv)
    root = Path(a.dir).expanduser().resolve()
    if a.cmd == "verify":
        if not a.register:
            ap.error("verify needs --register")
        problems = check(root) + review_problems(root, ReviewerTrust(ReviewerRegister.load(Path(a.register))))
        print("\n".join(problems) or "the archive checks out and the owner accepted every case")
        return 1 if problems else 0
    if not a.digest or not a.credential_file:
        ap.error("sign needs --digest and --credential-file")
    try:
        ask = lambda t: input(t + "> ").strip()  # noqa: E731
        signed = sign(root, a.digest, load_credential(Path(a.credential_file).expanduser()), ask=ask, confirm=ask,
                      at=datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"))
    except AsmhError as e:
        print(f"REFUSED: {e}")
        return 1
    with open(root / REVIEW, "x", encoding="utf-8") as f:
        json.dump(signed, f, indent=1, sort_keys=True)
    print(f"signed review written to {root / REVIEW}")
    return 0


def main(argv: list[str]) -> int:
    if argv and argv[0] in ("sign", "verify"):
        return _signed(argv)
    if len(argv) != 2 or argv[0] not in ("run", "check"):
        print(__doc__)
        return 2
    root = Path(argv[1]).resolve()
    if argv[0] == "run":
        if root.exists() and any(root.iterdir()):
            print(f"{root} is not empty: an archive is written once")
            return 2
        root.mkdir(parents=True, exist_ok=True)
        if subprocess.run(["git", "-C", str(ROOT), "status", "--porcelain"], capture_output=True, text=True, check=True).stdout.strip():
            print("the working tree has uncommitted changes: the archive names the commit it was made from")
            return 2
        r = subprocess.run([sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", *TESTS], cwd=ROOT,
                           env={**os.environ, ENV: str(root), "ASMH_REQUIRE_GRADER": "1", "PYTHONPATH": str(ROOT)})
        if r.returncode != 0:
            print("the seeded tests did not all pass: no archive is sealed")
            return 1
        seal(root, subprocess.run(["git", "-C", str(ROOT), "rev-parse", "HEAD"], capture_output=True, text=True, check=True).stdout.strip())
    problems = check(root)
    print("\n".join(problems) or f"{len(expected())} defects and {len(CONTROLS)} controls check out; archive_digest {archive_digest(root)}; "
                                 "a human still has to review it")
    return 1 if problems else 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
