"""The ONE implementation of the aggregate model-spend reservation rules (cold review cp21 P1-1/P1-2/P1-3; checkpoint 20
re-review CP20-06). Pure and standard library only, with no asmh import: tools/model_budget.py (the workflow gate, run
as `python3 -I tools/model_budget.py`, which puts the repository root on sys.path explicitly) and B's RoutedGateway
(asmh.security.model_routes, before every paid call) both evaluate a reservation through `evaluate`, so they refuse
exactly the same cases with the same `code`.

Ledger. {cap_usd, cap_decision, entries: [{run, purpose, workstream, reserved_usd, usd (actual, null while open)}]}.
The ledger file is AUTHORITY only when it comes from the protected governance ref: callers pass its path explicitly
(the workflow writes `git show refs/remotes/origin/governance/phase1-controls:governance/budget/model-spend.json` to the runner's
temp directory and hands that path to the gate and the run, ASMH_MODEL_LEDGER); nothing here, in the gateway or in
the gate defaults to the copy inside the dispatched checkout for a reservation-bound decision.

Purposes. The caller says which kind of paid run it is composing; the rules are not hard-coded to the trial:

  purpose    workstreams   the entry's purpose text must name             per-run max   continuation
  trial      A, EXIT       "real-model-trial.yml"                          USD 10        <base>-resume-<N>
  smoke      C             "pi-smoke.yml"                                  USD 1         none
  benchmark  A, EXIT       "benchmark" or "kvm-bench-env.yml"              USD 10        none

A reservation belongs to exactly one purpose: an entry whose purpose text names the markers of another purpose too is
refused (no reservation serves two kinds of run). MAX_RUN_USD (USD 10, owner message 2026-12-15 14:02 UTC) bounds
every purpose; a purpose may be stricter.

evaluate(ledger, run, usd, purpose) admits X = usd under reservation RUN only if ALL hold, checked in this order
(the first failing rule's code is the refusal):
  RUN_ID            RUN is a non-empty string, and not a malformed continuation id ("-resume" followed by anything
                    but "-<N>", N >= 1 without leading zeros, e.g. "-resume-0", "-resume-01", "-resume-x");
  BUDGET            X is a finite number > 0;
  LEDGER_LINT       the ledger lints clean (cap with the owner's decision, every field, no run listed twice, no actual
                    above its reservation, committed within the cap);
  UNKNOWN           exactly one entry has run == RUN, compared exactly (no prefix, case or whitespace folding);
  CLOSED            that entry is OPEN (usd null): a reservation with recorded spend is never reused (single use);
  PURPOSE           its workstream and purpose text are the caller's purpose, and no other purpose's;
  RESERVED          its reserved_usd is a positive number;    OVER_RESERVATION   X <= reserved_usd;
  OVER_RUN_MAX      X <= the purpose's per-run maximum;
  continuation rules (below), only for a RUN that is a continuation id;
  OVER_CAP          the aggregate cap holds with the run's own reservation counted ONCE, as itself: committed(ledger)
                    already counts the open reservation at reserved_usd, so committed - reserved_usd + X <= cap.

Continuation (trial only). `<base>-resume-<N>`, N >= 1 a decimal without leading zeros, continues the trial reserved
under `<base>`; the legacy `<base>-resume` is read as N = 1 (compatibility with the CP20 trial code). Each
continuation is its own single-use ledger reservation:
  NO_CONTINUATION   the purpose has no continuation (smoke, benchmark): a continuation id is refused;
  RESUME_NESTED     `<base>` is not itself a continuation id ("-resume-resume", "-resume-2-resume-1" refused);
  RESUME_BASE       `<base>` exists exactly once and is a reservation of the same purpose;
  RESUME_BASE_OPEN  `<base>` is CLOSED: the original run ended and its actual spend is on the ledger;
  RESUME_ORDER      continuations 1 .. N-1 each exist exactly once (generation 1 under either spelling, never both) and
                    are CLOSED; generation N has no second spelling; no later continuation (> N) has recorded spend;
  RESUME_OVER_TRIAL the trial's spend is cumulative and never reset: base.usd + sum(resume_i.usd, i < N) + X <=
                    min(base.reserved_usd, per-run max), and this continuation's own reserved_usd fits the same
                    remainder, so the ledger never holds more for one trial than was authorised for it.

Runtime aggregate (checkpoint 22 CP21-05). `allowance(ledger, run, purpose)` is the largest X `evaluate` admits; B's
gateway makes it the limit of the reservation's ONE runtime account in the runner registry, across every route,
client, gateway instance and concurrent call (asmh.security.reservation_registry `reserve` / `settle`).

Runtime single use. The ledger rules make a reservation single use once its spend is recorded. Between dispatch and
that record the trial itself binds the id: a reservation id is consumed by exactly one trial generation. The trial
(asmh/evals/trial_resume.py, tests/dev/kvm_real_model_trial.py) writes the reservation id into the trial identity
record of the generation it starts and refuses an id that any earlier generation of that trial already consumed, so a
second dispatch on the same still-open `-resume-<N>` spends nothing. `continuation_of(run)` gives (base, N) for that.
For EVERY purpose (trial, smoke, benchmark) B's RoutedGateway also claims the reservation id for its process in the
runner-local consumed-reservation registry before the first paid call (asmh.security.reservation_registry; cold
review 2 N2-10): another process on the same id is refused, after a crash too.
"""
from __future__ import annotations

import math
import re
from dataclasses import dataclass
from typing import Any, Mapping

MAX_RUN_USD = 10.0              # per-run maximum, owner message 2026-12-15 14:02 UTC
EPS = 1e-9
LEGACY_RESUME_SUFFIX = "-resume"
_NUMBERED = re.compile(r"^(?P<base>.+)-resume-(?P<n>[1-9][0-9]{0,5})\Z", re.DOTALL)
_RESUME_WORD = re.compile(r"-resume(?:-|$)")


@dataclass(frozen=True)
class Purpose:
    """What kind of paid run a reservation serves; passed in by the composition that builds the paid path."""
    name: str
    workstreams: tuple[str, ...]
    markers: tuple[str, ...]        # the entry's purpose text names at least one (case-insensitive)
    max_run_usd: float = MAX_RUN_USD
    continuation: bool = False
    label: str = ""                 # how messages name it

    @property
    def title(self) -> str:
        return self.label or self.name

    def names(self, entry: Mapping[str, Any]) -> bool:
        text = str(entry.get("purpose") or "").lower()
        return any(m.lower() in text for m in self.markers)


TRIAL = Purpose("trial", ("A", "EXIT"), ("real-model-trial.yml",), MAX_RUN_USD, continuation=True,
                label="real-model trial")
SMOKE = Purpose("smoke", ("C",), ("pi-smoke.yml",), 1.0, label="Pi smoke")
BENCHMARK = Purpose("benchmark", ("A", "EXIT"), ("benchmark", "kvm-bench-env.yml"), MAX_RUN_USD, label="benchmark")
PURPOSES = {p.name: p for p in (TRIAL, SMOKE, BENCHMARK)}


@dataclass(frozen=True)
class Verdict:
    ok: bool
    code: str                       # "OK" or the refusal rule (module docstring)
    reason: str

    def __bool__(self) -> bool:
        return self.ok


def _num(x: Any) -> bool:
    return isinstance(x, (int, float)) and not isinstance(x, bool) and math.isfinite(x)


def committed(d: Mapping[str, Any]) -> float:
    """Actual spend where known, otherwise the full reservation."""
    total = 0.0
    for e in d.get("entries", []):
        v = e.get("usd") if e.get("usd") is not None else e.get("reserved_usd")
        total += v if _num(v) else 0.0
    return round(total, 6)


def lint(d: Mapping[str, Any]) -> list[str]:
    errs = []
    if not _num(d.get("cap_usd")) or d["cap_usd"] <= 0 or not d.get("cap_decision"):
        errs.append("cap_usd must be positive and carry the owner's decision")
    entries = d.get("entries")
    if not isinstance(entries, list):
        return errs + ["entries must be a list"]
    runs = set()
    for i, e in enumerate(entries):
        if not isinstance(e, Mapping):
            errs.append(f"entry {i}: not an object")
            continue
        for k in ("run", "purpose", "workstream", "reserved_usd"):
            if k not in e:
                errs.append(f"entry {i}: missing {k}")
        if not _num(e.get("reserved_usd")) or e["reserved_usd"] < 0:
            errs.append(f"entry {i}: reserved_usd {e.get('reserved_usd')!r} is not a non-negative number")
        if e.get("usd") is not None and (not _num(e["usd"]) or e["usd"] < 0):
            errs.append(f"entry {i}: usd {e.get('usd')!r} is not a non-negative number or null")
        if e.get("run") in runs:
            errs.append(f"entry {i}: run {e.get('run')} listed twice")
        runs.add(e.get("run"))
        if isinstance(e.get("run"), str) and (not e["run"].isprintable() or any(c.isspace() for c in e["run"])):
            errs.append(f"entry {i}: run {e['run']!r} has whitespace or control characters")
        if _num(e.get("usd")) and _num(e.get("reserved_usd")) and e["usd"] > e["reserved_usd"] + EPS:
            errs.append(f"entry {i}: actual spend {e['usd']} exceeds its reservation {e.get('reserved_usd')}")
    if _num(d.get("cap_usd")) and committed(d) > d["cap_usd"] + EPS:
        errs.append(f"committed {committed(d)} exceeds the cap {d.get('cap_usd')}")
    return errs


def check_unbound(d: Mapping[str, Any], usd: float) -> tuple[bool, str]:
    """The unbound aggregate check (no reservation named): spent + open reservations + X <= cap. Kept for the
    smoke and benchmark workflows' first step (kvm-bench-env.yml, pi-smoke.yml)."""
    if not (_num(usd) and usd > 0):
        return False, "a paid run needs a positive budget"
    errs = lint(d)
    if errs:
        return False, "ledger does not lint: " + "; ".join(errs)
    remaining = round(d["cap_usd"] - committed(d), 6)
    ok = usd <= remaining + EPS
    return ok, f"cap {d['cap_usd']}, committed {committed(d)}, remaining {remaining}, requested {usd}"


def continuation_of(run: str) -> tuple[str, int] | None:
    """(base, N) when `run` names a continuation (`<base>-resume-<N>`, legacy `<base>-resume` = N 1), else None."""
    if not isinstance(run, str):
        return None
    m = _NUMBERED.match(run)
    if m:
        return m.group("base"), int(m.group("n"))
    if run.endswith(LEGACY_RESUME_SUFFIX) and len(run) > len(LEGACY_RESUME_SUFFIX):
        return run[: -len(LEGACY_RESUME_SUFFIX)], 1
    return None


def continuation_ids(base: str, n: int) -> tuple[str, ...]:
    """Every spelling of continuation N of `base` (the legacy spelling only for N 1)."""
    return (f"{base}-resume-{n}", f"{base}{LEGACY_RESUME_SUFFIX}") if n == 1 else (f"{base}-resume-{n}",)


def _all(d: Mapping[str, Any], run: str) -> list[Mapping[str, Any]]:
    return [e for e in d.get("entries", []) if isinstance(e, Mapping) and e.get("run") == run]


def _purpose_refusal(e: Mapping[str, Any], purpose: Purpose) -> str:
    if e.get("workstream") not in purpose.workstreams:
        return f"workstream {e.get('workstream')!r} is not one of {list(purpose.workstreams)}"
    if not purpose.names(e):
        return f"its purpose does not name {' or '.join(purpose.markers)}"
    others = [p.name for p in PURPOSES.values() if p.name != purpose.name and p.names(e)]
    if others:
        return f"its purpose also names a {'/'.join(others)} reservation (a reservation serves one kind of run)"
    return ""


def _no(code: str, reason: str) -> Verdict:
    return Verdict(False, code, reason)


def evaluate(d: Mapping[str, Any], run: str, usd: float, purpose: Purpose) -> Verdict:
    """Admit `usd` under the exact reservation `run` for a paid run of `purpose` (rules in the module docstring)."""
    if not isinstance(purpose, Purpose):
        return _no("PURPOSE", f"no reservation purpose given ({purpose!r}); the composition must pass one")
    if not isinstance(run, str) or not run.strip():
        return _no("RUN_ID", "a reservation run id is required")
    if _RESUME_WORD.search(run) and continuation_of(run) is None:
        return _no("RUN_ID", f"reservation {run!r} is a malformed continuation id (<base>-resume-<N>, N >= 1)")
    if not (_num(usd) and usd > 0):
        return _no("BUDGET", "a paid run needs a positive budget")
    if not isinstance(d, Mapping):
        return _no("LEDGER_LINT", "ledger does not lint: not an object")
    errs = lint(d)
    if errs:
        return _no("LEDGER_LINT", "ledger does not lint: " + "; ".join(errs))
    found = _all(d, run)
    if not found:
        return _no("UNKNOWN", f"reservation {run!r} is not in the ledger")
    e = found[0]
    if e.get("usd") is not None:
        return _no("CLOSED", f"reservation {run!r} is closed (actual spend {e['usd']} recorded); a reservation is "
                             f"single use")
    why = _purpose_refusal(e, purpose)
    if why:
        return _no("PURPOSE", f"reservation {run!r} is not a {purpose.title} reservation: {why}")
    reserved = e.get("reserved_usd")
    if not (_num(reserved) and reserved > 0):
        return _no("RESERVED", f"reservation {run!r} has no positive reserved_usd")
    if usd > reserved + EPS:
        return _no("OVER_RESERVATION", f"requested {usd} exceeds reservation {run!r} ({reserved})")
    if usd > purpose.max_run_usd + EPS:
        return _no("OVER_RUN_MAX", f"requested {usd} exceeds the per-run maximum {purpose.max_run_usd} of a "
                                   f"{purpose.title} run")
    note = ""
    cont = continuation_of(run)
    if cont is not None:
        v = _continuation(d, run, cont, usd, reserved, purpose)
        if not v.ok:
            return v
        note = v.reason
    others = round(committed(d) - reserved, 6)
    if others + usd > d["cap_usd"] + EPS:
        return _no("OVER_CAP", f"cap {d['cap_usd']}, committed without {run} {others}, requested {usd}: over the cap")
    return Verdict(True, "OK", f"{purpose.title} reservation {run} (reserved {reserved}), cap {d['cap_usd']}, "
                               f"committed without it {others}, requested {usd}, remaining after "
                               f"{round(d['cap_usd'] - others - usd, 6)}{note}")


def allowance(d: Mapping[str, Any], run: str, purpose: Purpose) -> tuple[Verdict, float]:
    """The aggregate amount reservation `run` authorises for a paid run of `purpose` (checkpoint 22 CP21-05): the
    LARGEST X that `evaluate` admits, i.e. min(reserved_usd, the purpose's per-run maximum, the cap less every other
    commitment, and for a continuation what the trial has left). (verdict, amount): a refusal is evaluate's own
    verdict and code with amount 0. B's gateway makes this the limit of the reservation's ONE runtime account (every
    route, client, gateway instance and concurrent call of the claiming process together), and tools/model_budget.py
    `allowance` prints it, so the workflow gate, the gateway's per-call check and the runtime account agree."""
    probe = evaluate(d, run, EPS, purpose)
    if not probe.ok:
        return probe, 0.0
    e = _all(d, run)[0]
    amount = min(float(e["reserved_usd"]), purpose.max_run_usd,
                 round(d["cap_usd"] - (committed(d) - e["reserved_usd"]), 6))
    cont = continuation_of(run)
    if cont is not None:
        base = _all(d, cont[0])[0]
        spent = base["usd"] + sum(x["usd"] for i in range(1, cont[1]) for r in continuation_ids(cont[0], i)
                                  for x in _all(d, r))
        amount = min(amount, round(min(base["reserved_usd"], purpose.max_run_usd) - spent, 6))
    amount = round(amount, 6)
    v = evaluate(d, run, amount, purpose)
    return (v, amount) if v.ok else (v, 0.0)


def _continuation(d, run: str, cont: tuple[str, int], usd: float, reserved: float, purpose: Purpose) -> Verdict:
    base_id, n = cont
    if not purpose.continuation:
        return _no("NO_CONTINUATION", f"reservation {run!r} is a continuation; a {purpose.title} run has none")
    if _RESUME_WORD.search(base_id):
        return _no("RESUME_NESTED", f"reservation {run!r} resumes a resume ({base_id!r}); continuations are numbered "
                                    f"on the original trial: <base>-resume-<N>")
    bases = _all(d, base_id)
    if len(bases) != 1:
        return _no("RESUME_BASE", f"resume {run!r}: base reservation {base_id!r} is not in the ledger")
    base = bases[0]
    why = _purpose_refusal(base, purpose)
    if why:
        return _no("RESUME_BASE", f"resume {run!r}: base reservation {base_id!r} is not a {purpose.title} reservation: "
                                  f"{why}")
    if base.get("usd") is None:
        return _no("RESUME_BASE_OPEN", f"resume {run!r}: base reservation {base_id!r} is still open (its actual spend "
                                       f"is not recorded)")
    if len([r for r in continuation_ids(base_id, n) if _all(d, r)]) > 1:
        return _no("RESUME_ORDER", f"resume {run!r}: continuation {n} of {base_id!r} is reserved under two spellings")
    spent = base["usd"]
    for i in range(1, n):
        prior = [x for r in continuation_ids(base_id, i) for x in _all(d, r)]
        if len(prior) != 1:
            return _no("RESUME_ORDER", f"resume {run!r}: continuation {i} of {base_id!r} is "
                                       f"{'not in the ledger' if not prior else 'reserved under two spellings'}; "
                                       f"continuations run in order")
        if prior[0].get("usd") is None:
            return _no("RESUME_ORDER", f"resume {run!r}: continuation {i} ({prior[0].get('run')!r}) is still open; "
                                       f"continuations run in order")
        spent += prior[0]["usd"]
    for e in d.get("entries", []):
        c = continuation_of(e.get("run")) if isinstance(e, Mapping) else None
        if c is not None and c[0] == base_id and c[1] > n and e.get("usd") is not None:
            return _no("RESUME_ORDER", f"resume {run!r}: a later continuation {e.get('run')!r} of {base_id!r} already "
                                       f"recorded spend")
    authorised = min(base["reserved_usd"], purpose.max_run_usd)
    left = round(authorised - spent, 6)
    if reserved > left + EPS:
        return _no("RESUME_OVER_TRIAL", f"resume {run!r} reserves {reserved} but trial {base_id!r} has only {left} of "
                                        f"its authorised {authorised} left (spent {round(spent, 6)})")
    if usd > left + EPS:
        return _no("RESUME_OVER_TRIAL", f"resume {run!r}: requested {usd} plus the trial's spend {round(spent, 6)} "
                                        f"exceeds its authorised {authorised}")
    return Verdict(True, "OK", f", continuation {n}: continues {base_id} (spent {round(spent, 6)} of {authorised})")
