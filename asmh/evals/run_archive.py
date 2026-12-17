"""Run archive and $0 replay of the current checks over real agent output (owner, 2026-12-17 07:31 UTC: "we are not
validating code properly. We are wasting lots of credit").

Run 44 (USD 3.29) stopped at DESIGN because CR-0024's deterministic test analysis refused tests real agents wrote
(a wildcard design path, assertions through helpers). The composed suites passed: their scripted agents write one
neat shape of test. Checks must also be tried on what real agents produced, at no model cost, before credit is spent.

* :func:`write_archive` (called by the real-model trial in ``finally``) keeps a run's committed state on the runner
  under a private directory (0700/0600, never uploaded, never in a report): every projection of the project and the
  protected tests (body + controller facts). Protected tests are the project's own tier 2 tests, not held-out grading
  material.
* :func:`replay` loads every archive and re-runs the CURRENT deterministic checks with no model call: D's CR-0024
  analysis of every protected test against the run's design compilation, with C's criterion facets, as the
  operator's ``test_analysis_passes`` check reads it. It reports, per test, the outcome then and now.
* The gate: a test that the CURRENT analysis refuses but that passed independent verification on the verified
  candidate of its run (its obligation PASSED) is a probable false refusal. The real-model workflow refuses to spend
  while any exists. Every other refusal is listed for a person to read, never silently counted as fine.

Checkpoint 19 review CP19-04 (replay evidence authority). A positive case is no longer inferred from a SUCCEEDED task
alone. Each case is bound to the exact test (the digest of the archived body, equal to the digest the controller
recorded), the requirement version (the test's, equal to the version APPROVED in the run), the verified candidate (the
build task's obligation set) and the signed evidence ids of PASS observations of the test's obligation on it. Evidence
revoked in the run's store (archived with the run) or invalidated later (``evals/replay/invalidated.json``, e.g. the
vacuous results of runs 40/41/43, RM-43) never makes a positive case. A refusal is classified:

  REGRESSION          the case is a bound positive and a check that PASSED then refuses now: blocks the paid run;
  CORRECT_REJECTION   the invalidation list names the test as defective: refusing it now is right;
  STRENGTHENED        only checks the archived analysis did not have refuse it (a new or stricter check): listed;
  STILL_REFUSED       the analysis refused it then too;
  UNCONFIRMED         no bound positive (no evidence, revoked or invalidated evidence, stale test): listed.

An archive directory that misses a file or whose counts disagree is INCOMPLETE and also blocks (it cannot be
replayed); no archive at all is reported as such. The printed report carries handles, obligations, criteria,
classifications and check NAMES only; the analysis details (which can quote test code) go to a private report file
(0600) under the archive root, never to a job log of this public repository.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
from typing import Any, Iterable, Mapping

FORMAT = "asmh-run-archive/1"
INVALIDATIONS_FORMAT = "asmh-replay-invalidations/1"
FILES = ("archive.json", "projections.jsonl", "protected-tests.json")
BLOCKING = ("REGRESSION",)
PURPOSE = "run archive for the $0 replay of current checks (owner 2026-12-17)"


def _private_dir(path: Path) -> Path:
    path.mkdir(parents=True, exist_ok=True)
    os.chmod(path, 0o700)
    return path


def _write(path: Path, data: str) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(data)


def write_archive(root: Path, run: str, store: Any, project_id: str, protected: Any, controller: Mapping, *,
                  evidence_store: Any = None) -> Path:
    """Archive one run's committed state under ``root/run-<run>`` (replaced if it exists). Returns the directory.
    ``evidence_store``: B's signed evidence store of the project, whose revocations are archived with the run
    (CP19-04: revoked evidence never makes a positive replay case)."""
    d = _private_dir(Path(root) / f"run-{run}")
    with store.read() as u:
        rows = [{"type": p.entity_type, "id": p.entity_id, "state": p.state, "version": p.version,
                 "last_seq": p.last_seq, "data": p.data} for p in u.projections.list()
                if p.data.get("project_id") in (None, project_id) or p.entity_id == project_id]
    _write(d / "projections.jsonl", "".join(json.dumps(r, sort_keys=True, default=_plain) + "\n" for r in rows))
    tests = []
    if protected is not None:
        for row in protected.inventory(controller, purpose=PURPOSE):
            h = row["handle"]
            facts = protected.review_facts(controller, h, purpose=PURPOSE)
            rec = protected.record_of(controller, h, purpose=PURPOSE)
            body = protected.read_body(controller, h, purpose=PURPOSE)
            tests.append({"handle": h, "inventory": row, "facts": facts, "record": rec,
                          "body": body.decode("utf-8", errors="replace")})
    _write(d / "protected-tests.json", json.dumps(tests, indent=1, sort_keys=True, default=_plain))
    revoked = None
    if evidence_store is not None:
        try:
            revoked = sorted(str(i) for i in evidence_store.revoked_ids())
        except Exception:                            # noqa: BLE001 - unreadable: recorded as unknown, never as none
            revoked = None
    _write(d / "archive.json", json.dumps({"format": FORMAT, "run": str(run), "project_id": project_id,
                                           "projections": len(rows), "protected_tests": len(tests),
                                           "revoked_evidence": revoked}, indent=1))
    return d


def _plain(o: Any) -> Any:
    if isinstance(o, Mapping):
        return dict(o)
    if isinstance(o, (tuple, set, frozenset)):
        return list(o)
    if isinstance(o, bytes):
        return o.decode("utf-8", errors="replace")
    return str(o)


def load(d: Path) -> dict:
    d = Path(d)
    meta = json.loads((d / "archive.json").read_text(encoding="utf-8"))
    if meta.get("format") != FORMAT:
        raise ValueError(f"{d}: not a run archive")
    rows = [json.loads(line) for line in (d / "projections.jsonl").read_text(encoding="utf-8").splitlines() if line]
    return {**meta, "rows": rows, "tests": json.loads((d / "protected-tests.json").read_text(encoding="utf-8"))}


def _design(rows: list[dict]) -> Mapping | None:
    """The run's current design compilation (the record P07 read: latest, not superseded, valid K5 + overlay)."""
    from asmh.arch.api import DESIGN_RECORD
    from asmh.verify.api import validate_design_compilation
    recs = [r for r in rows if r["type"] == DESIGN_RECORD and not r["data"].get("superseded")]
    if not recs:
        return None
    content = max(recs, key=lambda r: (r.get("last_seq", 0), r["version"]))["data"].get("content")
    return content if isinstance(content, dict) and not validate_design_compilation(content) else None


def _criteria(rows: list[dict]) -> dict[str, dict]:
    out = {}
    for r in rows:
        if r["type"] == "requirement" and r["state"] == "APPROVED":
            for c in r["data"].get("acceptance_criteria") or ():
                out[c["id"]] = {k: c.get(k) for k in ("given", "when", "then")}
    return out


def _digest(body: str) -> str:
    return "sha256:" + hashlib.sha256(body.encode("utf-8")).hexdigest()


def _verified_cases(rows: list[dict]) -> dict[str, dict]:
    """Obligation -> {candidate, evidence_ids} for the obligations independently verified in the run: the expected
    obligations of a build task that SUCCEEDED (K2 T12 needs every expected obligation PASS on the frozen candidate
    with current signed evidence), with the evidence ids of its PASS observations on that candidate."""
    out: dict[str, dict] = {}
    for r in sorted(rows, key=lambda x: x.get("last_seq", 0)):
        if r["type"] != "task" or r["state"] != "SUCCEEDED" \
                or r["data"].get("kind") not in ("IMPLEMENTATION", "REPAIR"):
            continue
        obs = r["data"].get("obligation_set") or {}
        cand = obs.get("candidate") if isinstance(obs.get("candidate"), str) else None
        for e in obs.get("expected") or ():
            ob = str(e.get("id"))
            ev = sorted({str(o["evidence_id"]) for o in obs.get("observed") or ()
                         if isinstance(o, Mapping) and o.get("evidence_id") and o.get("outcome") == "PASS"
                         and str(o.get("obligation_id") or "").split("#", 1)[0] == ob})
            out[ob] = {"candidate": cand, "evidence_ids": ev, "task": r["id"]}
    return out


def _verified_obligations(rows: list[dict]) -> set[str]:
    return set(_verified_cases(rows))


def _approved_versions(rows: list[dict]) -> dict[str, int]:
    out: dict[str, int] = {}
    for r in rows:
        if r["type"] == "requirement" and r["state"] == "APPROVED":
            v = r["data"].get("version")             # the requirement's own version, never the entity's
            if isinstance(v, int) and not isinstance(v, bool):
                out[r["id"]] = max(out.get(r["id"], 0), v)
    return out


def load_invalidations(path: Path | None) -> list[dict]:
    """The repository's list of results invalidated after their run (owner CR-0022 condition: keep the history, never
    count a vacuous result): entries {run, handle?, obligation?, evidence_ids?, test_digest?, defective_test?, reason,
    ref}. Missing file: no invalidation."""
    if path is None or not Path(path).is_file():
        return []
    d = json.loads(Path(path).read_text(encoding="utf-8"))
    if d.get("format") != INVALIDATIONS_FORMAT:
        raise ValueError(f"{path}: not a replay invalidation list")
    return [dict(e) for e in d.get("entries") or ()]


def _invalidated(inv: Iterable[Mapping], run: str, case: Mapping) -> list[Mapping]:
    hits = []
    for e in inv:
        if str(e.get("run")) != str(run):
            continue
        if any(e.get(k) is not None and e.get(k) != case.get(k) for k in ("handle", "obligation", "test_digest")):
            continue
        ids = set(e.get("evidence_ids") or ())
        if ids and not ids & set(case.get("evidence_ids") or ()):
            continue
        hits.append(e)
    return hits


def replay_archive(a: Mapping, invalidations: Iterable[Mapping] = ()) -> dict:
    """The current analysis of every archived protected test of one run (no model call), each case bound to its test
    digest, requirement version, candidate and evidence, and every refusal classified (see the module text)."""
    from asmh.req.api import criterion_facets
    from asmh.verify.api import analyse_test as analyse
    inv = list(invalidations)
    comp = _design(a["rows"])
    crits = _criteria(a["rows"])
    verified = _verified_cases(a["rows"])
    approved = _approved_versions(a["rows"])
    revoked = a.get("revoked_evidence")
    obligations = {o["id"]: o for o in (comp or {}).get("test_obligations") or ()}
    out = []
    for t in a["tests"]:
        rec, facts = t["record"], t["facts"]
        then = facts.get("analysis") or {}
        ob_id = rec.get("obligation_id")
        req = rec.get("requirement") or {}
        digest = _digest(t["body"])
        v = verified.get(ob_id) or {}
        case = {"run": a["run"], "handle": t["handle"], "obligation": ob_id, "criterion": rec.get("criterion"),
                "test_digest": digest, "requirement": {"id": req.get("id"), "version": req.get("version")},
                "candidate": v.get("candidate"), "evidence_ids": list(v.get("evidence_ids") or ()),
                "then": then.get("ok"), "verified_obligation": ob_id in verified}
        unbound = []
        if facts.get("body_digest") != digest:
            unbound.append("the archived body is not the body the controller recorded")
        if approved.get(str(req.get("id"))) != req.get("version"):
            unbound.append("the test's requirement version is not the APPROVED one of its run (stale test)")
        if not case["verified_obligation"] or not case["candidate"] or not case["evidence_ids"]:
            unbound.append("no verified candidate with PASS evidence for the test's obligation")
        if revoked is not None and set(case["evidence_ids"]) & set(revoked):
            unbound.append("evidence revoked in the run's store")
        hits = _invalidated(inv, a["run"], case)
        if hits:
            unbound.append("invalidated: " + "; ".join(f"{h.get('ref')}: {h.get('reason')}" for h in hits))
        case["bound_positive"] = not unbound
        case["unbound"] = unbound
        ob, crit = obligations.get(ob_id), crits.get(rec.get("criterion"))
        if ob is None or crit is None:
            case.update(now=None, refused_by=[], classification="NOT_REPLAYABLE",
                        why="obligation or criterion not in the run's accepted design/requirements")
            out.append(case)
            continue
        fac = criterion_facets(crit)
        pol = next((p for p in ("REFUSAL", "ERROR", "LIMIT") if p in (fac.get("polarity") or ())), None)
        r = analyse(rec, t["body"].encode("utf-8"), ob, comp, values=list(fac.get("then_values") or ()), polarity=pol)
        refused_by = sorted(k for k, c in r["checks"].items() if c.get("ok") is False)
        case.update(now=r["ok"], refused_by=refused_by,
                    why="; ".join(f"{k}: {r['checks'][k]['detail']}" for k in refused_by))
        then_checks = then.get("checks") or {}
        if r["ok"]:
            case["classification"] = "ACCEPTED"
        elif any(h.get("defective_test") for h in hits):
            case["classification"] = "CORRECT_REJECTION"
        elif then.get("ok") is False:
            case["classification"] = "STILL_REFUSED"
        elif all(k not in then_checks for k in refused_by):
            case["classification"] = "STRENGTHENED"
        elif case["bound_positive"] and any((then_checks.get(k) or {}).get("ok") is not False for k in refused_by
                                            if k in then_checks):
            case["classification"] = "REGRESSION"
        else:
            case["classification"] = "UNCONFIRMED"
        out.append(case)
    return {"run": a["run"], "design": comp is not None, "revocations_archived": revoked is not None, "tests": out,
            "false_refusals": [x for x in out if x["classification"] in BLOCKING],
            "refusals": [x for x in out if x["now"] is False]}


def archive_problems(d: Path) -> list[str]:
    """Why an archive directory cannot be replayed (missing files, wrong format, counts that disagree)."""
    d = Path(d)
    missing = [f for f in FILES if not (d / f).is_file()]
    if missing:
        return [f"missing {', '.join(missing)}"]
    try:
        a = load(d)
    except (ValueError, KeyError, json.JSONDecodeError) as e:
        return [f"unreadable: {type(e).__name__}"]
    out = []
    if a.get("projections") != len(a["rows"]):
        out.append(f"{len(a['rows'])} projections archived, {a.get('projections')} recorded")
    if a.get("protected_tests") != len(a["tests"]):
        out.append(f"{len(a['tests'])} protected tests archived, {a.get('protected_tests')} recorded")
    return out


def replay(root: Path, *, invalidations: Path | None = None) -> dict:
    """Replay every archive under ``root``. ``ok`` is False while any REGRESSION or INCOMPLETE archive exists."""
    inv = load_invalidations(invalidations)
    runs, incomplete = [], []
    for d in sorted(Path(root).glob("run-*")):
        if not d.is_dir():
            continue
        probs = archive_problems(d)
        if probs:
            incomplete.append({"archive": d.name, "problems": probs})
            continue
        runs.append(replay_archive(load(d), inv))
    false = [x for r in runs for x in r["false_refusals"]]
    return {"archives": len(runs), "tests": sum(len(r["tests"]) for r in runs), "ok": not false and not incomplete,
            "false_refusals": false, "incomplete": incomplete, "refusals": [x for r in runs for x in r["refusals"]],
            "runs": runs}


def public_summary(r: Mapping) -> dict:
    """What may be printed (a public job log): no test body, no analysis detail (it can quote test code)."""
    keep = ("run", "handle", "obligation", "criterion", "then", "now", "verified_obligation", "bound_positive",
            "classification", "refused_by")
    return {"archives": r["archives"], "tests": r["tests"], "ok": r["ok"], "incomplete": r["incomplete"],
            "regressions": [{k: x[k] for k in keep} for x in r["false_refusals"]],
            "other_refusals": [{k: x[k] for k in keep} for x in r["refusals"] if x not in r["false_refusals"]]}


def write_private_report(root: Path, r: Mapping) -> Path:
    """The full replay (details included) in a 0600 file under the private archive root."""
    f = Path(root) / "replay-report.json"
    _write(f, json.dumps(r, indent=1, sort_keys=True, default=_plain))
    return f


__all__ = ["FORMAT", "INVALIDATIONS_FORMAT", "archive_problems", "load", "load_invalidations", "public_summary",
           "replay", "replay_archive", "write_archive", "write_private_report"]
