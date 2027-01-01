"""The archive of one research-to-code slice run and its human review (S2.7.6; FR-EV-19; LLD C17.13; AT-FR-EV-19).

An archive is a directory: `slice.json` (what ran, under which budget, what it cost, how both products were graded), the
event log and the records of each arm, the products as git bundles, and `MANIFEST.json` with the SHA-256 of every file. A
person reviews it and signs the digest of MANIFEST.json (`tools/reviewer_cli.py slice-review`); the signed file is kept
beside it as `human-review.json`.

`slice_problems` says why an archive does not show the slice. The digital thread and the baseline's trial are read from the
archived records; the model's provenance, the cost and the grades are what the harness wrote in `slice.json`. What is trusted:
the harness on the runner and the reviewer register given by the caller.
Before a review is signed the runner's own user can write every file; the signature is what fixes the content. An empty list
is needed before the research-to-code path may be called runtime-verified; a scripted run never has one.
"""
from __future__ import annotations

import json
import re
import shutil
import tempfile
from pathlib import Path
from typing import Any, Mapping

from asmh.core.api import AsmhError, ValidationError, bytes_digest, thaw

FORMAT, REVIEW_FORMAT = "asmh-slice-archive/1", "asmh-slice-review/1"
MANIFEST, REVIEW = "MANIFEST.json", "human-review.json"
REQUIRED = ("slice.json", "full/events.jsonl", "full/records.json", "full/product.bundle",
            "baseline/events.jsonl", "baseline/records.json", "baseline/product.bundle")
REVIEW_KEYS = {"run", "manifest_digest", "verdict", "notes", "minutes", "reviewed_by", "reviewed_at"}
ARMS = ("full", "baseline")
MATCH = 0.05                                    # CP15-04: the baseline's allocation is within 5% of the full run's


def _unfinished(d: Path) -> list[Path]:
    """What a process that was killed while it wrote `d` left: that folder's own, never those of another whose name begins the same."""
    own = re.compile(re.escape(f".{d.name}.") + r"[a-z0-9_]{8}\.tmp")           # tempfile.mkdtemp's random part
    return [p for p in d.parent.glob(".*.tmp") if own.fullmatch(p.name)]


def _filled(d: Path, run: str, parts: Mapping[str, bytes]) -> Path:
    """A private directory beside `d` with the parts and their manifest: it takes d's place whole or not at all."""
    if not run or not all(c.isalnum() or c in "._-" for c in run) or run.startswith("."):
        raise ValidationError("a slice run name is letters, digits, '.', '_' or '-'")
    d.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    for old in _unfinished(d):
        shutil.rmtree(old)
    new = Path(tempfile.mkdtemp(prefix=f".{d.name}.", suffix=".tmp", dir=d.parent))
    for rel, data in sorted(parts.items()):
        f = new / rel
        if not f.resolve().is_relative_to(new.resolve()) or rel in (MANIFEST, REVIEW):
            shutil.rmtree(new)
            raise ValidationError(f"archive part {rel!r} is not a path of its own inside the archive")
        f.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        f.write_bytes(data)
        f.chmod(0o600)
    m = new / MANIFEST
    m.write_text(json.dumps({"format": FORMAT, "run": run, "files": {k: bytes_digest(v) for k, v in sorted(parts.items())}},
                            indent=1, sort_keys=True), encoding="utf-8")
    m.chmod(0o600)
    return new


def write(root: Path, run: str, parts: Mapping[str, bytes]) -> Path:
    """A new private archive directory `root/slice-<run>`; an archive that exists is never replaced."""
    d = Path(root) / f"slice-{run}"
    if d.exists():
        raise FileExistsError(f"{d} is there already")
    _filled(d, run, parts).rename(d)
    return d


def keep(root: Path, run: str, arm: str, parts: Mapping[str, bytes]) -> None:
    """One arm of a pair whose other arm has not ended: `root/arm-<run>-<arm>`, in the place of what an earlier process kept of it. A whole copy
    is there at every moment: the earlier one is moved aside, and goes only when the new one has its place (V-QBC-01)."""
    d, aside = _arm(root, run, arm)
    new = _filled(d, run, parts)
    if d.exists():
        if aside.exists():
            shutil.rmtree(aside)
        d.rename(aside)
    new.rename(d)
    if aside.exists():
        shutil.rmtree(aside)


def _arm(root: Path, run: str, arm: str) -> tuple[Path, Path]:
    """(the folder of the arm, the one its earlier copy is moved to). A copy that a killed process had moved aside is put back."""
    if arm not in ARMS:
        raise ValidationError(f"an arm of a pair is one of {', '.join(ARMS)}")
    d = Path(root) / f"arm-{run}-{arm}"
    aside = d.with_name(f".{d.name}.before")
    if aside.exists() and not d.exists():
        aside.rename(d)
    return d, aside


def kept(root: Path, run: str, arm: str) -> dict[str, bytes] | None:
    """What `keep` wrote, or None where there is nothing; a copy that is not whole is an error, never nothing."""
    d, _ = _arm(root, run, arm)
    if not d.exists():
        return None
    try:
        files = dict(json.loads((d / MANIFEST).read_bytes())["files"])
        if any(not (d / rel).resolve().is_relative_to(d.resolve()) for rel in files):
            raise ValueError("a path outside the folder")
        parts = {rel: (d / rel).read_bytes() for rel in files}
    except (OSError, ValueError, KeyError, TypeError, RecursionError) as e:
        raise ValidationError(f"what was kept of the {arm} arm in {d} cannot be read ({type(e).__name__})") from None
    if bad := [rel for rel, data in parts.items() if bytes_digest(data) != files[rel]]:
        raise ValidationError(f"what was kept of the {arm} arm in {d} was changed: {', '.join(bad)[:200]}")
    return parts


def forget(root: Path, run: str) -> None:
    """The pair is archived: its two halves go, with what a killed process left of them, and nothing of another trial (V-QBC-02)."""
    for d, aside in [_arm(root, run, arm) for arm in ARMS]:
        for p in (d, aside, *_unfinished(d)):
            if p.exists():
                shutil.rmtree(p)


def _manifest_problems(d: Path) -> tuple[list[str], str]:
    f = d / MANIFEST
    if not f.is_file():
        return ["the archive has no manifest"], ""
    raw = b""
    try:
        raw = f.read_bytes()
        m = json.loads(raw)
        files, ok = dict(m["files"]), m["format"] == FORMAT and d.name == f"slice-{m['run']}"
    except (OSError, ValueError, KeyError, TypeError, RecursionError) as e:
        return [f"the manifest {MANIFEST} is not readable ({type(e).__name__})"], bytes_digest(raw)
    out = [] if ok else ["the manifest is of another format or another run"]
    links = [p for p in d.rglob("*") if p.is_symlink()]
    there = {str(p.relative_to(d)) for p in d.rglob("*") if p.is_file()} - {MANIFEST, REVIEW}
    out += [f"{p.relative_to(d)} is a link" for p in links]
    out += [f"missing: {x}" for x in sorted((set(files) | set(REQUIRED)) - there)]
    out += [f"not in the manifest: {x}" for x in sorted((there | set(REQUIRED)) - set(files))]
    out += [f"altered: {x}" for x in sorted(there & set(files)) if bytes_digest((d / x).read_bytes()) != files[x]]
    out += [f"empty: {x}" for x in REQUIRED if x in there and not (d / x).stat().st_size]
    return out, bytes_digest(raw)


def thread_problems(records: Mapping[str, Any]) -> list[str]:
    """The digital thread of the full run (LLD C17.13), each link read from committed records: an approved requirement, a
    question answered by an official source and accepted by the independent checker and a person, a decision that cites
    that claim, and one verified and merged increment."""
    rows = lambda t: [r for r in records.get(t) or () if isinstance(r, Mapping)]                     # noqa: E731
    out = []
    if not any(r["state"] == "APPROVED" for r in rows("requirement")):
        out.append("no approved requirement")
    if not rows("record:research_fetch"):
        out.append("no source was fetched through the research broker")
    checks = {r["data"]["ledger_id"] for r in rows("record:claim_check") if r["data"].get("status") == "APPLIED"
              and (r["data"].get("decided_by") or {}).get("kind") == "human"}
    good: dict[str, set] = {}
    for r in rows("record:claim_ledger"):
        led = r["data"]["ledger"]
        official = {s["source_id"] for s in led.get("sources") or () if s.get("quality") == "PRIMARY_OFFICIAL"}
        if r["id"] in checks:
            good[r["id"]] = {c["id"] for c in led.get("claims") or () if c.get("status") == "SUPPORTED" and c.get("answers")
                             and official & {x.get("source_id") for x in c.get("supporting") or ()}}
    if not any(good.values()):
        out.append("no claim that answers the question, rests on an official source and was accepted by a checker and a person")
    accepted = {r["data"]["adr"] for r in rows("record:adr_acceptance")}
    adrs = [r for r in rows("record:architecture_decision") if r["id"] in accepted]
    if not any(set(c) & good.get(ref.get("id"), set()) for r in adrs for ref in r["data"].get("evidence_refs") or ()
               for o in r["data"].get("options") or () if o.get("name") == r["data"].get("choice")
               for c in [o.get("evidence_claims") or ()]):
        out.append("no accepted architecture decision whose choice cites such a claim")
    if not any(r["data"].get("outcome") == "PASS" for r in rows("record:system_verification")):
        out.append("no passing independent system verification")
    if not any(r["data"].get("status") == "MERGED" for r in rows("record:merge_request")):
        out.append("no merged increment")
    return out


def review_body(directory: Path, *, verdict: str, notes: str, minutes: float, identity: str, at: str) -> dict[str, Any]:
    d = Path(directory)
    problems, digest = _manifest_problems(d)
    if problems:
        raise ValidationError("the archive is not complete: " + "; ".join(problems))
    if verdict not in ("ACCEPTED", "REJECTED") or not notes.strip() or not 0 < float(minutes) < 10_000:
        raise ValidationError("a slice review has a verdict ACCEPTED or REJECTED, notes and the minutes it took")
    return {"run": d.name.removeprefix("slice-"), "manifest_digest": digest, "verdict": verdict, "notes": notes,
            "minutes": float(minutes), "reviewed_by": identity, "reviewed_at": at}


def _review_problems(d: Path, digest: str, trust: Any) -> list[str]:
    f = d / REVIEW
    if not f.is_file():
        return ["no human review is recorded"]
    try:
        s = json.loads(f.read_text(encoding="utf-8"))
        body, who = s["body"], s["signer"]
        if s["format"] != REVIEW_FORMAT or set(body) != REVIEW_KEYS or trust is None:
            return ["the human review is of another format, or no reviewer register was given to verify it"]
        trust.verify(str(who["identity"]), "OWNER_APPROVER", str(who["key_id"]), body, s["signature"], "slice review")
    except (AsmhError, OSError, ValueError, KeyError, TypeError, RecursionError) as e:
        return [f"the human review {REVIEW} does not verify: {type(e).__name__}: {e}"[:300]]
    if body["reviewed_by"] != who["identity"] or body["manifest_digest"] != digest or f"slice-{body['run']}" != d.name:
        return ["the human review is about another archive or another content"]
    return [] if body["verdict"] == "ACCEPTED" else ["the human review rejected the result"]


def slice_problems(directory: Path, trust: Any = None) -> list[str]:
    """Why this archive does not show the slice; empty only for a complete, real, paired and reviewed run."""
    d = Path(directory)
    out, digest = _manifest_problems(d)
    if out:
        return out + _review_problems(d, digest, trust)
    try:
        s = json.loads((d / "slice.json").read_text(encoding="utf-8"))
        full, base = (json.loads((d / a / "records.json").read_text(encoding="utf-8")) for a in ("full", "baseline"))
        out += thread_problems(full)
        out += [f"{arm}: the model was {s['provenance'].get(arm)}, not a provider's" for arm in ("full", "baseline")
                if s["provenance"].get(arm) != "PROVIDER"]
        if s["outcome"] != "DONE":
            out.append(f"the full run ended {s['outcome']}")
        trials = [r["data"] for r in base.get("record:arm_trial") or ()]
        if len(trials) != 1 or trials[0].get("status") != "FINISHED" or trials[0].get("kind") != "STANDALONE":
            out.append("no finished standalone baseline")
        else:
            ref = float(s["budget_usd"])
            if trials[0].get("result") not in ("ELIGIBLE", "DIAGNOSTIC"):
                out.append(f"the baseline ended {trials[0].get('result')}")
            if not ref > 0 or abs(float(trials[0]["budget_usd"]) - ref) > MATCH * ref:
                out.append("the baseline's budget is not matched to the full run's")
        g = s["grading"]
        if not g["full"]["criteria"] or set(g["full"]["criteria"]) != set(g["baseline"]["criteria"]) \
                or g["full"]["suite_digest"] != g["baseline"]["suite_digest"]:
            out.append("the two products were not graded on the same criteria")
        if not all(isinstance(s["cost_usd"].get(a), (int, float)) and s["cost_usd"][a] > 0 for a in ("full", "baseline")):
            out.append("no measured cost of both workflows")
    except (OSError, ValueError, KeyError, TypeError, AttributeError, RecursionError) as e:
        out.append(f"the archive's content is not readable: {type(e).__name__}: {e}"[:300])
    return out + _review_problems(d, digest, trust)


def records_of(store: Any, project_id: str) -> bytes:
    """Every projection of the project, by type. Test bodies of the protected store are not projections."""
    out: dict[str, list] = {}
    with store.read() as u:
        for p in u.projections.list():
            if p.entity_id == project_id or p.data.get("project_id") == project_id:
                out.setdefault(p.entity_type, []).append({"id": p.entity_id, "state": p.state, "version": p.version, "data": thaw(p.data)})
    return json.dumps(out, sort_keys=True, default=str, indent=1).encode()


def events_of(store: Any, project_id: str) -> bytes:
    """The project's events with their payloads opened: under data protection the stored ones are sealed (the hash chain covers the stored
    form), and only the plane's own cipher opens them."""
    return b"".join(json.dumps({**thaw(e.envelope), "payload": thaw(e.payload)}, sort_keys=True, default=str).encode() + b"\n"
                    for e in store.iter_events() if e.project_id == project_id)


__all__ = ["FORMAT", "MANIFEST", "REVIEW", "REVIEW_FORMAT", "events_of", "forget", "keep", "kept", "records_of", "review_body",
           "slice_problems", "thread_problems", "write"]
