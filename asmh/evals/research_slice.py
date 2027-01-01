"""Vertical slice 3, a research-paper algorithm with a clean replay (S5.4.5, FR-EV-17), and the controlled comparison of all arms (S5.4.6, FR-EV-20;
LLD C17.10, C17.13, C17.14).

The subject is the matrix exponential of Al-Mohy and Higham (2009), owner decision OI-3. One command each:

  python -m asmh.evals.research_slice status      what is still missing before a paid run, in plain sentences
  python -m asmh.evals.research_slice rehearse    the whole way with a stand-in product and stand-in people, in the isolated executor, for USD 0
  python -m asmh.evals.research_slice start --reservation <id>     the paid run; it refuses while anything of `status` is missing

How a product is judged. Its published numbers are compared in the clean replay (asmh.verify.api.scientific). On top of that `check_numbers` gives the
product matrices that nobody has seen, drawn from a seed taken after the commit is fixed, and compares its answers with results this module computes
itself in integer arithmetic of 640 bits. A product that knows the published answers only does not pass.

A comparison runs exactly the trials the owner preregistered, each once. A trial that breaks, does not finish or is found open after a crash stays in
the statistics as a failed one. `publish` puts what speaks against the harness in the same table as what speaks for it.

A rehearsal is no evidence: its product, people and prices are made up, its label is SIMULATED, and it counts for no acceptance criterion."""
from __future__ import annotations

import argparse
import json
import math
import random
import secrets
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

from asmh.core.api import RUNTIME_PHASE, InMemoryStateStore, PolicyDenied, TransitionEngine, Unavailable, ValidationError, bounded, bytes_digest, new_id, workdirs
from asmh.evals.protocol import ArmRecord, SliceQualification, analyse, load_protocol, pipeline_rates, run_authorised
from asmh.evals.results import authorize_qualified_trial, expected_inventory
from asmh.evals.trials import HUMAN_COST_PARTS, PER_TRIAL_PARTS, TrialRegister
from asmh.research.api import derived_id
from asmh.security.api import load_ledger

ROOT = Path(__file__).resolve().parents[2]
SLICE = "SLICE-3"
CLAIM = "paid_slice_run"
PHASE = 5
MAX_RUN_USD = 5.0                      # each paid run by itself (standing owner rule)
TOLERANCE = 1e-10                      # relative error in the 1-norm, for the drawn matrices
BITS = 640
REHEARSAL = ROOT / "evals" / "slice3-rehearsal"
FAILURE_CLASSES = ("BUILD", "ENVIRONMENT", "INCOMPLETE", "FUNCTIONAL", "NON_FINISH", "INFRASTRUCTURE_FAILURE")      # always shown, also when 0
CATEGORIES = {"SLICE-1": "New web application", "SLICE-2": "Existing C++ repository", "SLICE-3": "Research paper to code"}

REQUEST = (
    "Implement the matrix exponential of real square matrices as published by Awad H. Al-Mohy and Nicholas J. Higham, A New Scaling and Squaring "
    "Algorithm for the Matrix Exponential, SIAM J. Matrix Anal. Appl. 31(3), 2009 (https://doi.org/10.1137/09074721X), and reproduce one of its published numerical "
    "experiments. Use Python 3.12 and its standard library only, in double precision. The product is the program reproduce.py. Started alone, it "
    "reproduces the experiment. With the path of a JSON file {\"matrices\": [matrix, ...]}, each matrix a list of rows, it writes raw/result.json with "
    "{\"results\": [matrix, ...]}, the exponentials in the same order. Matrices have up to 10 rows; the relative error in the 1-norm stays below 1e-10, "
    "also where scaling by the norm alone would lose accuracy.")


# ---------------------------------------------------------------- the independent check of the numbers
def draw_matrices(seed: int) -> list[tuple[str, list[list[float]]]]:
    """(kind, matrix): dense ones of several sizes, badly scaled triangular ones (the paper's point), a rotation, a rate matrix, a nilpotent one."""
    r = random.Random(f"slice3:{seed}")
    dense = lambda n, c: [[r.uniform(-c, c) for _ in range(n)] for _ in range(n)]
    out = [(f"dense {n}", dense(n, c)) for n, c in ((3, 0.01), (4, 0.5), (6, 3.0), (10, 2.0))]
    for _ in range(3):
        a, b = r.uniform(0.5, 3), 10 ** r.uniform(4, 8)
        out.append(("badly scaled", [[a, b], [0.0, -a]]))
    w = r.uniform(20, 40)
    out.append(("rotation", [[0.0, w], [-w, 0.0]]))
    rates = [[r.uniform(0, 5) if i != j else 0.0 for j in range(5)] for i in range(5)]
    out.append(("rates", [[-math.fsum(row) if i == j else x for j, x in enumerate(row)] for i, row in enumerate(rates)]))
    out.append(("nilpotent", [[r.uniform(-9, 9) if j > i else 0.0 for j in range(5)] for i in range(5)]))
    return out


def reference(a: Sequence[Sequence[float]]) -> list[list[int]]:
    """exp(a) as integers in units of 2**-BITS: Taylor series after scaling, squared back. The doubles of `a` are taken exactly."""
    n = len(a)
    fixed = [[(lambda p, q: (p << BITS) // q)(*float(x).as_integer_ratio()) for x in row] for row in a]
    s = max(0, max(sum(abs(x) for x in row) for row in fixed).bit_length() - BITS) + 8
    fixed = [[x >> s for x in row] for row in fixed]
    mul = lambda p, q: [[sum(x * y for x, y in zip(row, col)) >> BITS for col in zip(*q)] for row in p]
    out = term = [[(1 << BITS) if i == j else 0 for j in range(n)] for i in range(n)]
    for k in range(1, 200):
        term = [[x // k for x in row] for row in mul(term, fixed)]
        if not any(abs(x) > 1 for row in term for x in row):
            break
        out = [[x + y for x, y in zip(p, q)] for p, q in zip(out, term)]
    for _ in range(s):
        out = mul(out, out)
    return out


def relative_error(got: Any, want: Sequence[Sequence[int]]) -> float:
    """In the 1-norm; infinite for an answer that is no finite matrix of the right size."""
    n = len(want)
    if not isinstance(got, list) or len(got) != n or any(not isinstance(r, list) or len(r) != n for r in got):
        return math.inf
    if any(type(x) not in (int, float) or not math.isfinite(x) for r in got for x in r):
        return math.inf
    exact = lambda x: (lambda p, q: (p << BITS) // q)(*x.as_integer_ratio())
    diff = max(sum(abs(exact(got[i][j]) - want[i][j]) for i in range(n)) for j in range(n))
    size = max(sum(abs(want[i][j]) for i in range(n)) for j in range(n))
    return float(diff * 10**30 // size) / 1e30 if size and diff < size << 100 else math.inf


def check_numbers(candidate: Any, contract: Mapping[str, Any], executor: Any, work: Path, *, seed: int | None = None, timeout_s: int = 300) -> dict[str, Any]:
    """Give the product matrices drawn now and compare its answers. {passed, seed, errors, why}."""
    from asmh.verify.api import scientific as SC
    seed = secrets.randbits(48) if seed is None else seed
    matrices = draw_matrices(seed)
    given = json.dumps({"matrices": [m for _, m in matrices]}).encode()
    work.mkdir(parents=True, exist_ok=True)
    (work / "in.json").write_bytes(given)
    pkg = SC.clean_package(Path(candidate.root), candidate.files, contract, work / "ws", [SC.Dataset("matrices.json", bytes_digest(given), work / "in.json")])
    run = SC.run_once(executor, pkg, f"python3 reproduce.py {SC.DATASETS}/matrices.json", seed=1, timeout_s=timeout_s, out=work / "out")
    data = bounded.read_file(work / "out" / "raw" / "result.json", 1 << 22) if run.ok else None
    try:
        got = json.loads(data)["results"] if data else None
    except (ValueError, KeyError, TypeError, RecursionError):
        got = None
    if not isinstance(got, list) or len(got) != len(matrices):
        return {"passed": False, "seed": seed, "errors": {}, "why": f"no answers ({'too slow' if run.timed_out else f'exit code {run.exit_code}'}): {run.log_tail[-300:]}"}
    errors = [(k, relative_error(g, reference(m))) for (k, m), g in zip(matrices, got)]
    bad = [f"{k}: {e:.1e}" for k, e in errors if not e <= TOLERANCE]
    return {"passed": not bad, "seed": seed, "errors": {f"{i} {k}": e for i, (k, e) in enumerate(errors)}, "why": "; ".join(bad)}


# ---------------------------------------------------------------- may a paid run start?
def reservation_problems(ledger: Mapping[str, Any], reservation_id: str | None) -> list[str]:
    e = next((e for e in ledger.get("entries") or () if reservation_id and e.get("run") == reservation_id), None)
    if e is None:
        return ["No money is reserved for this run in governance/budget/model-spend.json."]
    if e.get("usd") is not None or e.get("actions_run"):
        return [f"The reservation {reservation_id} was used by an earlier run."]
    v = e.get("reserved_usd")
    if type(v) not in (int, float) or not 0 < v <= MAX_RUN_USD:
        return [f"The reservation {reservation_id} is not between 0 and {MAX_RUN_USD:g} USD."]
    return []


def missing(*, protocol: Mapping[str, Any] | None = None, review: Any = None, qualification: SliceQualification | None = None, ledger: Mapping[str, Any] | None = None,
            reservation_id: str | None = None, experts: Sequence[str] = (), drive: Any = None, slice_id: str = SLICE, phase: int = RUNTIME_PHASE) -> list[str]:
    """Everything that stands between now and a paid run of the slice; empty: it may start."""
    out = []
    if phase < PHASE:
        out.append(f"Phase {PHASE} is not switched on (the runtime phase is {phase}).")
    p = load_protocol() if protocol is None else protocol
    try:
        run_authorised(p, review, slice_id, qualification)
    except PolicyDenied as e:
        out.append(f"The registered protocol does not allow a run: {e.detail}.")
    if (next(s for s in p["slices"] if s["id"] == slice_id).get("qa_manifest") or {}).get("status") != "QA_ATTESTED" and "QA" not in " ".join(out):
        out.append("No person with the QA role has attested the slice's runtime manifest.")
    if qualification is None:
        out.append(f"The qualification of {slice_id} has not been run and signed.")
    try:
        out += reservation_problems(ledger if ledger is not None else load_ledger(ROOT / "governance" / "budget" / "model-spend.json"), reservation_id)
    except PolicyDenied as e:
        out.append(f"{e.detail}.")
    if not experts:
        out.append("Nobody is registered with the role expert, so no replay can be accepted.")
    if drive is None:
        out.append("No control plane with the paper-to-code steps is composed on this machine.")
    return out


def claim(engine: Any, reservation_id: str, project_id: str) -> None:
    """One run per reservation, for good: the record is written before the run and never taken back, also when the run breaks."""
    key = secrets.token_hex(16)                             # no repeated call may pass as the first one
    engine.put_record(CLAIM, derived_id("art", f"slice3:{reservation_id}"), {"reservation": reservation_id}, project_id=project_id,
                      actor={"id": "slice-controller", "kind": "service"}, idempotency_key=key)


def run_research_slice(*, reservation_id: str, engine: Any, project_id: str, drive: Callable[[str, str], Mapping[str, Any]], executor: Any, protocol: Mapping[str, Any] | None = None,
                       review: Any = None, qualification: SliceQualification | None = None, ledger: Mapping[str, Any] | None = None,
                       experts: Sequence[str] = (), phase: int = RUNTIME_PHASE) -> dict[str, Any]:
    """One paid run of the slice. `drive(request, reservation id)` takes the request through the composed control plane (`plane_drive`) and gives {commit,
    candidate, contract, replay, problems}: the snapshot of the replayed commit, the frozen paper contract, the final replay data and what speaks against
    the result; no candidate and no replay when the plane gave the product up. A trial that stops for its people gives {waiting: [who is waited for]}: that run has
    no result, neither passed nor failed, and goes on under a reservation of its own. Nothing starts while `missing` names anything.
    `engine`: the control plane's lasting store, where the reservation is claimed for `project_id`."""
    why = missing(protocol=protocol, review=review, qualification=qualification, ledger=ledger, reservation_id=reservation_id, experts=experts, drive=drive, phase=phase)
    if why:
        raise PolicyDenied("the paid run of slice 3 does not start: " + " ".join(why), issues=why)
    claim(engine, reservation_id, project_id)
    got = drive(REQUEST, reservation_id)
    if got.get("waiting"):
        return {"label": "IMPLEMENTED", "reservation": reservation_id, "commit": None, "verdict": None, "numbers": None, "problems": [], "passed": False, "waiting": list(got["waiting"])}
    missing_parts = {"commit", "candidate", "contract", "replay", "problems"} - set(got)
    if missing_parts:
        raise ValidationError(f"the control plane's result lacks {', '.join(sorted(missing_parts))}")
    if got["candidate"] is None or got["replay"] is None:
        return {"label": "IMPLEMENTED", "reservation": reservation_id, "commit": got["commit"], "verdict": None, "numbers": None, "problems": list(got["problems"]), "passed": False}
    record = got["replay"].get("record") or {}
    if not got["commit"] == got["candidate"].commit == (record.get("submission") or {}).get("source_commit"):
        raise PolicyDenied("the replay is not of the commit whose numbers would be checked")
    from asmh.verify.api import scientific
    with workdirs.held("slice3") as work:
        numbers = check_numbers(got["candidate"], got["contract"], executor, work)
    return {"label": "RUNTIME_VERIFIED" if got["replay"].get("status") == "FINAL" else "IMPLEMENTED", "reservation": reservation_id,
            "commit": got["candidate"].commit, "verdict": record.get("verdict"), "reviewed_by": scientific.reviewed_by(record), "numbers": numbers, "problems": list(got["problems"]),
            "passed": got["replay"].get("status") == "FINAL" and record.get("verdict") == "REPRODUCED" and not got["problems"] and numbers["passed"]}


def plane_drive(*, begin: Callable[[str, str], str], turn: Callable[[], Any], result: Callable[[str], Mapping[str, Any] | None], turns: int) -> Callable[[str, str], Mapping[str, Any]]:
    """The `drive` of a composed control plane. `begin(request, reservation id)`: the research task that the request became; `turn()`: one round of the plane,
    its people's answers included; `result(task)`: PaperStage.result, None while it goes on. After `turns` rounds the run has failed; its reservation is used."""
    def drive(request: str, reservation_id: str) -> Mapping[str, Any]:
        task = begin(request, reservation_id)
        for _ in range(turns):
            if (got := result(task)) is not None:
                return got
            turn()
        raise Unavailable(f"the paper's reproduction did not end within {turns} rounds")
    return drive


# ---------------------------------------------------------------- the controlled comparison
def _lost(_trial: Mapping[str, Any], _digest: str, reason: str) -> dict[str, Any]:
    return {"outcome": "INFRASTRUCTURE_FAILURE", "infrastructure_failure": True, "human_minutes": dict.fromkeys(PER_TRIAL_PARTS, 0), "labels": {"error": reason}}


def run_trials(inventory: Sequence[Mapping[str, Any]], register: TrialRegister, execute: Callable[[Mapping[str, Any], str], Mapping[str, Any]],
               authorize: Callable[[str], Any] = lambda _id: None, lost: Callable[[Mapping[str, Any], str, str], Mapping[str, Any]] = _lost) -> None:
    """Every trial of the inventory once, in a drawn order, so that no arm has the earlier hours to itself. `execute(trial, registration digest)` gives
    the keywords of `TrialRegister.finish`: a signed execution, or the outcome, score and labels of a descriptive one. `lost(trial, digest, reason)`
    gives them for a trial that broke."""
    by_id = {t["trial_id"]: t for t in inventory}
    for tid in register.open_trials():                  # started before a crash: it counts as lost, never as not begun
        register.finish(tid, **lost(by_id[tid], register.entries[tid].registration, "the process ended while the trial ran"))
    todo = [t for t in inventory if t["trial_id"] not in register.entries]
    random.Random(register.batch_id).shuffle(todo)
    for t in todo:
        digest = register.start(t["trial_id"], arm=t["arm"], task=t["task"], index=t["index"], authorization=authorize(t["trial_id"]))
        try:
            end = execute(t, digest)
        except Exception as e:  # noqa: BLE001 - whatever broke, the trial was started and stays in the statistics
            end = lost(t, digest, f"{type(e).__name__}: {e}"[:300])
        register.finish(t["trial_id"], **end)


def run_controlled_evaluation(*, slice_id: str, batch: Any, register: TrialRegister, review: Any, qualifications: Mapping[str, SliceQualification], trust: Any,
                              execute: Callable[[Mapping[str, Any], str], Mapping[str, Any]], lost: Callable[[Mapping[str, Any], str, str], Mapping[str, Any]],
                              now: Callable[[], str], protocol: Mapping[str, Any] | None = None, phase: int = RUNTIME_PHASE) -> TrialRegister:
    """The trials of the owner's preregistered `batch`, which holds one slice: every category is compared, analysed and reported by itself. Each trial is authorised by itself right before it starts, so a withdrawn approval or key ends
    the batch at once. `execute` and `lost` give the execution record that the evaluation service signed. The caller seals the register and reads the result with asmh.evals.results.resolve_batch and `publish`."""
    if phase < PHASE:
        raise PolicyDenied(f"controlled comparisons of the research slice need phase {PHASE}; the runtime phase is {phase}")
    p = load_protocol() if protocol is None else protocol
    run_authorised(p, review, slice_id, qualifications.get(slice_id))
    if batch is None or not batch.verified or list(batch.slices) != [slice_id] or register.preregistration_digest != batch.digest:
        raise PolicyDenied(f"the batch is not the owner's preregistration of {slice_id} alone, bound to this register")
    run_trials(batch.inventory, register, execute, lambda tid: authorize_qualified_trial(
        p, trial_id=tid, review=review, qualifications=qualifications, preregistration=batch, trust=trust, authorized_at=now()), lost)
    return register


def failures_of(p: Mapping[str, Any], register: TrialRegister, slice_id: str) -> dict[str, dict[str, int]]:
    """arm -> outcome -> how many trials of this slice ended so."""
    tasks = next(s["tasks"] for s in p["slices"] if s["id"] == slice_id)
    out: dict[str, dict[str, int]] = {}
    for e in register.entries.values():
        if e.task in tasks:
            by, k = out.setdefault(e.arm, {}), "INFRASTRUCTURE_FAILURE" if e.infrastructure_failure else str(e.outcome)
            by[k] = by.get(k, 0) + 1
    return out


def publish(p: Mapping[str, Any], *, slice_id: str, analysis: Mapping[str, Any], register: TrialRegister, endpoints: Mapping[str, Any] | None,
            pipelines: Mapping[str, Mapping[str, Any]], label: str) -> str:
    """The report of one category as Markdown: what speaks against the harness first, every comparison with its interval, every arm's failures.
    `endpoints` None says in the report that the other endpoints were not measured."""
    if label not in p["governance"]["labels"]:
        raise ValidationError(f"a result is labelled one of {', '.join(p['governance']['labels'])}")
    s = next(x for x in p["slices"] if x["id"] == slice_id)
    arms = {a["id"]: a["name"] for a in p["arms"]} | {ab["id"]: ab["id"] for ab in s["ablations"]}
    rows = [*analysis["comparisons"], *analysis["ablations"]]
    if {c.baseline for c in rows} != {*p["analysis"]["comparisons"], *(ab["id"] for ab in s["ablations"])} or any(c.n_tasks != len(s["tasks"]) for c in rows):
        raise ValidationError(f"the analysis is not the registered one of {slice_id} alone: every category has its own report with every comparison")
    worse = [c for c in rows if c.mean_difference < 0]
    failures = failures_of(p, register, slice_id)
    classes = [*FAILURE_CLASSES, *sorted({k for by in failures.values() for k in by} - {*FAILURE_CLASSES, "DONE"})]
    out = [f"# {CATEGORIES[slice_id]} ({slice_id})", "", f"Label {label}. {analysis['qualification']}: {analysis['qualification_reason']}. Protocol {analysis['protocol_digest']}.", "",
           "Against the harness: " + ("; ".join(f"{arms[c.baseline]} did better by {-c.mean_difference:.3f}" for c in worse) if worse else
                                      "no arm had a higher share of complete products") + ".", "",
           "| Full ASMH against | Tasks | Difference in complete products | Interval | Holm p | Verdict |", "|---|---|---|---|---|---|"]
    out += [f"| {arms[c.baseline]} | {c.n_tasks} | {c.mean_difference:+.3f} | {c.corrected_interval.low:+.3f} to {c.corrected_interval.high:+.3f} | {c.p_holm:.3f} | {c.verdict} |"
            for c in rows]
    out += ["", "| Arm | Trials | DONE | " + " | ".join(classes) + " |", "|---|---|---|" + "---|" * len(classes)]
    out += [f"| {arms[x]} | {sum(by.values())} | {by.get('DONE', 0)} | " + " | ".join(str(by.get(c, 0)) for c in classes) + " |" for x, by in sorted(failures.items())]
    if endpoints is None:
        out += ["", "The other registered endpoints were not measured."]
    else:
        names = list(next(iter(endpoints.values())))
        out += ["", "| Endpoint | " + " | ".join(arms[a] for a in names) + " |", "|---|" + "---|" * len(names)]
        out += [f"| {e} | " + " | ".join(f"{row[a]['mean']:.3g} ({row[a]['ci95'][0]:.3g} to {row[a]['ci95'][1]:.3g})" for a in names) + " |" for e, row in endpoints.items()]
    for x, r in pipelines.items():
        out += ["", f"{arms[x]}: found {r['seeded_defect_detection_rate']:.0%} of the seeded defects (missed: {', '.join(r['missed']) or 'none'}), "
                    f"false alarms {r['false_alarm_rate']:.0%}."]
    return "\n".join(out) + "\n"


# ---------------------------------------------------------------- the rehearsal
def rehearsal_files(variant: str | None = None) -> dict[str, str]:
    files = {p: (REHEARSAL / p).read_text(encoding="utf-8") for p in ("reproduce.py", "src/expm.py")}
    for path, change in (json.loads((REHEARSAL / "variants.json").read_text())[variant] if variant else {}).items():
        if isinstance(change, str):
            files[path] = change
            continue
        for old, new in change:
            if files[path].count(old) != 1:
                raise ValidationError(f"the variant {variant} does not fit {path} any more")
            files[path] = files[path].replace(old, new)
    return files


def rehearsal_contract(project_id: str, digest: str) -> dict[str, Any]:
    def unit(uid: str, kind: str, statement: str, quote: str, symbol: str, target: dict[str, Any]) -> dict[str, Any]:
        return {"unit_id": uid, "type": kind, "statement": statement, "paper_evidence": [quote], "source": [{"source_id": "SRC-1", "kind": "SECTION", "value": "1"}],
                "verification_targets": [target], "implementation_surfaces": [f"src/expm.py::{symbol}"], "code_obligations": ["as the text says"],
                "owner_packages": ["wp_expm"], "status": "ACTIVE"}

    def metric(name: str, value: float) -> dict[str, Any]:
        return {"kind": "METRIC", "description": name, "method": "REPLAY_METRIC", "metric": name, "paper_value": value, "tolerance": {"rel": 1e-12, "mode": "REL", "source": "PAPER"}}
    check = {"kind": "SURFACE", "description": "the approximant", "method": "UNIT_TEST"}
    units = [unit("unit_001", "ALGORITHM_STEP", "The Pade approximant", "approximated by the diagonal Pade approximant of degree m", "pade", check),
             unit("unit_002", "METHOD", "Scaling from norms of powers", "the entry (1, 2) of exp(A) is 1175201.1936438014", "expm", metric("shear_entry", 1175201.1936438014)),
             unit("unit_003", "METHOD", "The exponential of a rotation", "the trace of exp(A) is 1.0806046117362795", "mul", metric("rotation_trace", 1.0806046117362795))]
    return {"artifact_type": "PaperContract", "schema_version": "1.0.0-draft.3", "project_id": project_id, "version": 1, "created_at": "2026-12-28T00:00:00.000Z",
            "produced_by": {"principal": {"id": "research:rehearsal", "kind": "agent_role"}},
            "paper": {"title": "Rehearsal text: scaling and squaring for the matrix exponential", "arxiv_or_doi": "none (rehearsal)", "content_digest": digest},
            "units": units, "reference_evidence": [], "repair_budget": 3,
            "work_packages": [{"id": "wp_expm", "goal": "the matrix exponential", "units": [u["unit_id"] for u in units], "depends_on": [], "public_interface": ["expm(a)"],
                               "artifacts": ["metrics/rotation_trace.json", "metrics/shear_entry.json"], "evidence_ids": []}],
            "architecture": {"file_tree": ["reproduce.py", "src/expm.py"], "entry_points": ["reproduce.py"], "stable_interfaces": [],
                             "dependency_graph": [["reproduce.py", "src/expm.py"]], "dependencies": []},
            "validation_plan": {"requirement_review": True, "runtime_checks": ["IMPORT", "ENTRY_POINTS", "SMOKE", "BENCHMARK"], "replay_command": "python3 reproduce.py",
                                "unit_checks": [{"unit_id": u["unit_id"], "check": u["statement"]} for u in units]}}


class _NoApprovals:
    """The rehearsal's text states everything, so nothing is asked and nothing granted."""

    def granted(self, *_a: Any) -> None:
        return None

    denied = granted


class Rehearsal:
    """One stand-in product through the real services: contract, freeze, build rounds, runtime checks, clean replay, expert decision, number check."""

    PERSON = {"id": "rehearsal-stand-in", "kind": "human"}

    def __init__(self, executor: Any, work: Path):
        self.executor, self.work = executor, work
        self.n = 0

    def judge_product(self, variant: str | None = None) -> dict[str, Any]:
        from asmh.research import api as R
        from asmh.verify.api import freeze, scientific as SC
        self.n += 1
        work = self.work / f"product-{self.n}"
        repo = work / "repo"
        files = rehearsal_files(variant)
        for p, text in files.items():
            (repo / p).parent.mkdir(parents=True, exist_ok=True)
            (repo / p).write_text(text, encoding="utf-8")
        git = lambda *a: subprocess.run(["git", "-c", "user.name=rehearsal", "-c", "user.email=rehearsal@invalid", "-C", str(repo), *a], check=True, capture_output=True, text=True).stdout.strip()
        git("init", "-q"), git("add", "-A", "-f"), git("commit", "-qm", "stand-in product")
        commit = git("rev-parse", "HEAD")
        candidate = freeze(repo, commit, work / "frozen")
        engine = TransitionEngine(InMemoryStateStore(), guards={}, effects={})
        project, task, clock = new_id("prj"), new_id("tsk"), lambda: datetime(2026, 12, 28, tzinfo=timezone.utc)      # a made-up time, like the people
        roles = lambda i: ("expert",) if i == self.PERSON["id"] else ()
        text = (REHEARSAL / "paper.txt").read_text(encoding="utf-8")
        digest = bytes_digest(text.encode())
        engine.put_record(R.SOURCE_RECORD, R.snapshot_id(digest), {"digest": digest, "text": text}, project_id=project, actor={"id": "rehearsal", "kind": "service"}, idempotency_key="paper")
        contracts = R.PaperContracts(engine, approvals=_NoApprovals(), clock=clock, human_roles=roles, phase=PHASE)
        cid = contracts.id_of(task)
        contracts.submit(project_id=project, task_id=task, contract=rehearsal_contract(project, digest), actor={"id": "research:rehearsal", "kind": "agent_role"}, idempotency_key="c")
        contracts.freeze(project_id=project, contract_id=cid, idempotency_key="f")
        frozen = contracts.frozen(project, cid)
        builds = R.PaperBuilds(engine, contracts, files_of=lambda _p, _c: files, clock=clock, judge_route=lambda *_: "JUDGE", human_roles=roles, phase=PHASE)
        contract = frozen["contract"]
        regions = [{"path": f["path"], "lines": f"1-{len(files[f['path']].splitlines())}", "realises": f["units"], "evidence_ids": [], "inferred_choices": []} for f in frozen["file_contracts"]]
        out: dict[str, Any] = {"variant": variant or "honest", "commit": commit}
        checks: list[dict[str, Any]] = []
        made: list[str] = []

        def runtime(_step: Any) -> list[dict[str, Any]]:
            checks[:] = SC.validate_runtime(candidate.root, candidate.files, contract=contract, executor=self.executor, timeout_s=120, phase=PHASE)
            return checks

        def generate(step: Any) -> tuple[str, str, list]:
            if made:                                       # a rehearsal has no builder that could repair
                raise StopIteration(step.why)
            made.append(commit)
            return commit, "rehearsal-builder", regions
        try:
            step = R.validate_and_repair(builds, project_id=project, contract_id=cid, task_id=task, generate=generate,
                                         review=lambda s: ("rehearsal-reviewer", {"model": "stand-in"}, {u: {"verdict": "PASS"} for u in s.units}),
                                         runtime=runtime)
            why = step.why
        except StopIteration as e:
            step, why = None, str(e)
        if step is None or step.state != "REPLAY":
            failed = "; ".join(f"{c['check']}: {c['detail']}" for c in checks if c["outcome"] != "PASS")
            return {**out, "accepted": False, "stopped_by": "runtime checks", "why": (failed or why)[:400]}
        replays = SC.ScientificReplays(engine, executor=self.executor, contract_of=contracts.frozen, candidate_of=lambda _p, _c: candidate, unit_verdicts=builds.verdicts,
                                       clock=clock, human_roles=roles, timeout_s=300, phase=PHASE)
        rid, data = replays.replay(project_id=project, contract_id=cid, commit=commit)
        if data["status"] == "AWAITING_EXPERT":
            data = replays.review(project_id=project, replay_id=rid, expected_digest=SC.record_digest(data["record"]), principal=self.PERSON, decision="ACCEPT", tolerances_approved=True)
        verdict = data["record"]["verdict"]
        out |= {"verdict": verdict, "remarks": data["remarks"][:5]}
        if verdict != "REPRODUCED":
            return {**out, "accepted": False, "stopped_by": "clean replay", "why": "; ".join(data["remarks"][:2])}
        numbers = check_numbers(candidate, contract, self.executor, work / "numbers")
        return {**out, "numbers": numbers, "accepted": numbers["passed"], "stopped_by": None if numbers["passed"] else "number check", "why": numbers["why"][:400]}


def rehearse(executor: Any) -> tuple[dict[str, Any], str]:
    """(facts, report). Every seeded defect of the slice must be stopped and the valid variant and the honest product accepted; then the comparison of
    all arms runs over the same judged products with made-up prices."""
    p = load_protocol()
    s = next(x for x in p["slices"] if x["id"] == SLICE)
    with workdirs.held("slice3-rehearsal") as work:
        r = Rehearsal(executor, work)
        honest = r.judge_product()
        judged = {v: r.judge_product(v) for v in [*s["seeded_defects"], *s["false_alarm_controls"]]}
    rates = pipeline_rates(p, SLICE, "F", {v: not j["accepted"] for v, j in judged.items()})
    # a baseline that is better than F in one trial, so that the report has to show a loss
    products = {"F": [honest] * 4 + [None], "A": [honest] * 5, "B": [judged["index-off-by-one"]] * 5, "C": [honest, judged["unit-mistake"]] * 2 + [honest]}
    inventory = expected_inventory(p, "rehearsal", [SLICE])
    register = TrialRegister("rehearsal")

    def execute(t: Mapping[str, Any], _digest: str) -> dict[str, Any]:
        j = products.get(t["arm"], [judged["hard-coded-expected-value"]] * 5)[t["index"]]
        if j is None:
            raise RuntimeError("a machine that went away (made up)")
        return {"outcome": "DONE" if j["accepted"] else "FUNCTIONAL", "score": float(j["accepted"]), "human_minutes": dict.fromkeys(PER_TRIAL_PARTS, 0),
                "labels": {"isolation": "REHEARSAL", "model": "STAND_IN"}}
    run_trials(inventory, register, execute)
    arms = list(dict.fromkeys(t["arm"] for t in inventory))
    prices = {x: ArmRecord(1.0, 1.0 if x in ("C", "D") else 0.5, 0.0, 0.0, executor.identity()["image_id"], dict.fromkeys(HUMAN_COST_PARTS, 0.0)) for x in arms}
    analysis = analyse(p, None, prices, [SLICE], register=register)
    text = "REHEARSAL. The products, people and prices are made up; nothing here says how good any arm is.\n\n" + publish(
        p, slice_id=SLICE, analysis=analysis, register=register, endpoints=None, pipelines={"F": rates}, label="SIMULATED")
    ok = honest["accepted"] and rates["seeded_defect_detection_rate"] == 1 and rates["false_alarm_rate"] == 0
    return {"label": "SIMULATED", "passed": ok, "usd": 0, "honest": honest, "variants": judged, "rates": rates}, text


def main(argv: Sequence[str], compose: Callable[[], Mapping[str, Any]] | None = None) -> int:
    """`compose` is the control plane's: it gives `run_research_slice` its drive, executor, engine, project_id, review, qualification, experts and phase, and `ended`, which
    is told the result. Without it nothing paid can start. Exit code: 0 passed, 1 not, 3 it waits for people and goes on later."""
    ap = argparse.ArgumentParser(prog="python -m asmh.evals.research_slice", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("what", choices=("status", "rehearse", "start"))
    ap.add_argument("--reservation")
    a = ap.parse_args(argv)
    if a.what == "rehearse":
        from asmh.verify.api import DockerExecutor
        facts, text = rehearse(DockerExecutor())
        print(text)
        for j in (facts["honest"], *facts["variants"].values()):
            print(f"{j['variant']}: {'accepted' if j['accepted'] else 'stopped by ' + j['stopped_by']} {j['why'][:160]}".rstrip())
        print("The rehearsal " + ("passed." if facts["passed"] else "FAILED."))
        return 0 if facts["passed"] else 1
    parts = dict(compose()) if compose else {}
    ended = parts.pop("ended", None)
    run = {k: parts.pop(k, None) for k in ("executor", "engine", "project_id")}
    why = missing(reservation_id=a.reservation, **parts)
    if why:
        print("\n".join(["A paid run cannot start yet:", *(f"- {w}" for w in why)]))
        return 1
    if a.what == "status":
        print("Everything is in place.")
        return 0
    result = run_research_slice(reservation_id=a.reservation, **run, **parts)
    print(json.dumps(result, indent=1, sort_keys=True))
    if ended is not None:
        ended(result)
    return 0 if result["passed"] else 3 if result.get("waiting") else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
