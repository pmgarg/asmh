#!/usr/bin/env python3
"""Required check of every PR into governance/phase1-controls (SI-02): owner records are well-formed, history is kept,
and a change that needs the owner's approval names it and is still the change that was approved.

Usage: check_governance_record.py <base-ref> <head-ref> --body-file <file with the PR description>

  records    every JSON file under governance/ that the PR touches parses; the PR's ledger passes model_budget lint
  history    no ledger entry is removed, no recorded spend or reservation is altered; the cap changes only together
             with cap_decision; signed archive checkpoints are only appended, each by an ACTIVE OWNER_APPROVER key
             of the BASE register (the signature itself is verified by the replay gate before every paid run)
  approval   the PR description carries one line
                 Owner approval: "<his words or the option he picked>" YYYY-MM-DD HH:MM UTC commit <sha>
             and the PR's change is still exactly the change at that commit (merging the base branch in is allowed).
             Not needed when the PR only records the actual cost of reserved runs or appends signed checkpoints.

The approval line is written by the builder. This check makes a missing or outdated approval stop the merge; it does
not prove that the owner said the words. Standard library only; python3 -I.
"""
from __future__ import annotations

import argparse
import importlib.util
import json
import re
import subprocess
import sys
from pathlib import Path

LEDGER = "governance/budget/model-spend.json"
CHECKPOINTS = "governance/archive-chain-checkpoints.json"
REGISTER = "governance/reviewers/register.json"
APPROVAL = re.compile(r'^Owner approval: "[^"\n]+" \d{4}-\d{2}-\d{2} \d{2}:\d{2} UTC commit ([0-9a-f]{8,40})$', re.M)
COST_KEYS = {"usd", "actions_run", "note"}          # what recording a finished run may add or change


def git(*args: str, stdin: str | None = None) -> str:
    return subprocess.run(["git", *args], capture_output=True, text=True, check=True, input=stdin).stdout


def show(ref: str, path: str) -> str | None:
    p = subprocess.run(["git", "show", f"{ref}:{path}"], capture_output=True, text=True)
    return p.stdout if p.returncode == 0 else None


def _model_budget():
    spec = importlib.util.spec_from_file_location("model_budget", Path(__file__).resolve().parent / "model_budget.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def ledger_change(base: dict, head: dict) -> tuple[list[str], bool]:
    """(errors, needs the owner's approval) of a ledger change."""
    errors = [f"ledger: {e}" for e in _model_budget().lint(head)]
    needs = {k: v for k, v in base.items() if k != "entries"} != {k: v for k, v in head.items() if k != "entries"}
    if base.get("cap_usd") != head.get("cap_usd") and base.get("cap_decision") == head.get("cap_decision"):
        errors.append("ledger: cap_usd changed without a new cap_decision")
    new = {e.get("run"): e for e in head.get("entries", [])}
    old = {e.get("run"): e for e in base.get("entries", [])}
    for run, was in old.items():
        now = new.get(run)
        if now is None:
            errors.append(f"ledger: entry {run} removed")
            continue
        if now.get("reserved_usd") != was.get("reserved_usd"):
            errors.append(f"ledger: reservation of {run} altered")
        if was.get("usd") is not None and now.get("usd") != was["usd"]:
            errors.append(f"ledger: recorded spend of {run} altered")
        changed = {k for k in was.keys() | now.keys() if was.get(k) != now.get(k)}
        if changed and not (changed <= COST_KEYS and was.get("usd") is None and now.get("usd") is not None):
            needs = True
    return errors, needs or bool(new.keys() - old.keys())


def checkpoint_change(base: dict, head: dict, register: dict) -> list[str]:
    was, now = base.get("checkpoints", []), head.get("checkpoints", [])
    errors = []
    if head.get("format") != base.get("format"):
        errors.append("checkpoints: format changed")
    if now[:len(was)] != was:
        errors.append("checkpoints: a signed checkpoint was removed or altered")
    active = {e["key_id"] for e in register.get("entries", [])
              if e.get("role") == "OWNER_APPROVER" and e.get("status") == "ACTIVE"}
    for c in now[len(was):]:
        body = c.get("body") or {}
        reviewer = body.get("reviewer") or {}
        if not c.get("signature") or reviewer.get("key_id") not in active:
            errors.append(f"checkpoints: generation {body.get('generation')} is not signed with the owner's active key")
    return errors


def change_id(base: str, ref: str) -> str:
    """Identity of what `ref` changes since it left `base`, independent of line numbers and of base merges."""
    diff = git("diff", "--no-ext-diff", "--no-textconv", "--binary", "--full-index", "-U0", f"{base}...{ref}")
    # patch-id skips binary content and modes; both are kept by the raw listing for files that are not plain text
    ids = git("patch-id", "--verbatim", stdin=diff).split()
    raw = [ln for ln in git("diff", "--numstat", "--summary", f"{base}...{ref}").splitlines()
           if ln.startswith(("-\t", " "))]
    blobs = [git("rev-parse", f"{ref}:{ln.split(chr(9), 2)[2]}").strip() for ln in raw if ln.startswith("-\t")
             and show(ref, ln.split("\t", 2)[2]) is not None]
    return "\n".join([ids[0] if ids else "", *raw, *blobs])


def approval_errors(base: str, head: str, body: str) -> list[str]:
    found = APPROVAL.findall(body.replace("\r\n", "\n"))
    if len(found) != 1:
        return ['approval: the PR description needs exactly one line: Owner approval: "<words>" YYYY-MM-DD HH:MM UTC '
                f"commit <sha> (found {len(found)})"]
    sha = found[0]
    if subprocess.run(["git", "merge-base", "--is-ancestor", sha, head], capture_output=True).returncode != 0:
        return [f"approval: approved commit {sha} is not in this PR"]
    if change_id(base, sha) != change_id(base, head):
        return [f"approval: the change is no longer the one approved at {sha}; ask the owner again"]
    return []


def check(base: str, head: str, body: str) -> list[str]:
    files = [f for f in git("diff", "--name-only", "--no-renames", "-z", f"{base}...{head}").split("\0") if f]
    if not files:
        return ["the PR changes nothing"]
    errors, needs = [], False
    fork = git("merge-base", base, head).strip()
    for f in files:
        text = show(head, f)
        doc = None
        if f.startswith("governance/") and f.endswith(".json") and text is not None:
            try:
                doc = json.loads(text)
            except ValueError as e:
                errors.append(f"{f}: not JSON ({e})")
                continue
        if f == LEDGER and doc is not None:
            errs, n = ledger_change(json.loads(show(fork, f) or "{}"), doc)
            errors += errs
            needs = needs or n
        elif f == CHECKPOINTS and doc is not None:
            errors += checkpoint_change(json.loads(show(fork, f) or "{}"), doc, json.loads(show(fork, REGISTER) or "{}"))
        elif f in (LEDGER, CHECKPOINTS):
            errors.append(f"{f}: removed")
        else:
            needs = True
    return errors + (approval_errors(base, head, body) if needs else [])


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("base")
    ap.add_argument("head")
    ap.add_argument("--body-file", required=True)
    a = ap.parse_args(argv)
    errors = check(a.base, a.head, Path(a.body_file).read_text(encoding="utf-8"))
    for e in errors:
        print("FAIL:", e)
    print("GOVERNANCE RECORD:", "FAIL" if errors else "PASS")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
