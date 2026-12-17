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
"""
from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any, Mapping

FORMAT = "asmh-run-archive/1"
PURPOSE = "run archive for the $0 replay of current checks (owner 2026-12-17)"


def _private_dir(path: Path) -> Path:
    path.mkdir(parents=True, exist_ok=True)
    os.chmod(path, 0o700)
    return path


def _write(path: Path, data: str) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(data)


def write_archive(root: Path, run: str, store: Any, project_id: str, protected: Any, controller: Mapping) -> Path:
    """Archive one run's committed state under ``root/run-<run>`` (replaced if it exists). Returns the directory."""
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
    _write(d / "archive.json", json.dumps({"format": FORMAT, "run": str(run), "project_id": project_id,
                                           "projections": len(rows), "protected_tests": len(tests)}, indent=1))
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


def _verified_obligations(rows: list[dict]) -> set[str]:
    """Obligations independently verified in the run: the expected obligations of a build task that SUCCEEDED (K2
    T12 needs every expected obligation PASS on the frozen candidate with current signed evidence)."""
    out = set()
    for r in rows:
        if r["type"] == "task" and r["state"] == "SUCCEEDED" and r["data"].get("kind") in ("IMPLEMENTATION", "REPAIR"):
            out |= {str(e.get("id")) for e in (r["data"].get("obligation_set") or {}).get("expected") or ()}
    return out


def replay_archive(a: Mapping) -> dict:
    """The current analysis of every archived protected test of one run (no model call)."""
    from asmh.req.api import criterion_facets
    from asmh.verify.api import analyse_test as analyse
    comp = _design(a["rows"])
    crits = _criteria(a["rows"])
    verified = _verified_obligations(a["rows"])
    obligations = {o["id"]: o for o in (comp or {}).get("test_obligations") or ()}
    out = []
    for t in a["tests"]:
        rec, facts = t["record"], t["facts"]
        ob = obligations.get(rec.get("obligation_id"))
        crit = crits.get(rec.get("criterion"))
        row = {"run": a["run"], "handle": t["handle"], "obligation": rec.get("obligation_id"),
               "criterion": rec.get("criterion"), "then": (facts.get("analysis") or {}).get("ok"),
               "verified_obligation": rec.get("obligation_id") in verified}
        if ob is None or crit is None:
            row.update(now=None, why="obligation or criterion not in the run's accepted design/requirements")
        else:
            fac = criterion_facets(crit)
            pol = next((p for p in ("REFUSAL", "ERROR", "LIMIT") if p in (fac.get("polarity") or ())), None)
            r = analyse(rec, t["body"].encode("utf-8"), ob, comp, values=list(fac.get("then_values") or ()),
                        polarity=pol)
            row.update(now=r["ok"], why="; ".join(f"{k}: {v['detail']}" for k, v in r["checks"].items()
                                                  if v.get("ok") is False))
        out.append(row)
    return {"run": a["run"], "design": comp is not None, "tests": out,
            "false_refusals": [x for x in out if x["now"] is False and x["verified_obligation"]],
            "refusals": [x for x in out if x["now"] is False]}


def replay(root: Path) -> dict:
    """Replay every archive under ``root``. ``ok`` is False while any probable false refusal exists."""
    runs = [replay_archive(load(d)) for d in sorted(Path(root).glob("run-*")) if (d / "archive.json").is_file()]
    false = [x for r in runs for x in r["false_refusals"]]
    return {"archives": len(runs), "tests": sum(len(r["tests"]) for r in runs), "ok": not false,
            "false_refusals": false, "refusals": [x for r in runs for x in r["refusals"]], "runs": runs}


__all__ = ["FORMAT", "load", "replay", "replay_archive", "write_archive"]
