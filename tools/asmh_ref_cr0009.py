#!/usr/bin/env python3
"""CR-0009 (APPROVED 2026-12-12 19:52 UTC): align the reference kernel with the normative K2 guard text for
resume_supported / resume_not_supported (R06/R08) and run_cancelled (T19), WITHOUT editing the frozen baseline
(design/baseline/tools/asmh_ref is part of the frozen baseline; approved changes are overlays).

`applied()` patches an imported asmh_ref for the duration of a with-block:

* resume_supported: the run's runtime declares resume=session AND the task's checkpoint carries an
  adapter_resume_token (and the adapter has not reported that it cannot resume); resume_not_supported is its
  negation. The kernel defaulted to resumable.
* run.create_or_resume (T03 effect) resumes only under the same rule; otherwise a new run (restart) is created.
* checkpoint() records the adapter_resume_token the runtime presents in its checkpoint state, if any.
* run_cancelled: LEASED/RUNNING need the run CANCELLED or never started (REQUESTED/NEGOTIATING), or the cancellation
  coupled in the same transaction (R11/R16); CANCELLING alone is refused. VERIFYING needs the verification
  controller's recorded stop of THIS run's verification job (task field verification_stop {by, run}).

`python tools/asmh_ref_cr0009.py diff [suite ...]` runs the reference suites with and without the overlay (one
process per suite and mode) and prints every changed verdict; CR-0009 records them.
"""
from __future__ import annotations

import contextlib
import json
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BASELINE = ROOT / "design" / "baseline"
CONTROLLER = "asmh-verification-controller"
SUITES = ["rev7_attacks", "rev8_attacks", "rev9_attacks", "rev10_attacks", "rev11_attacks", "rev12_attacks",
          "rev13_attacks", "rev14_attacks", "rev15_attacks", "rev16_attacks", "rev17_attacks", "rev18_attacks",
          "rev19_attacks", "rev20_attacks", "rev21_attacks", "rev23_attacks", "rev24_attacks", "rev25_attacks",
          "rev26_attacks", "rev27_attacks", "rev28_attacks", "rev29_attacks", "rev30_attacks", "lifecycle"]


def _ref():
    p = str(BASELINE / "tools")
    if p not in sys.path:
        sys.path.insert(0, p)
    from asmh_ref import kernel, predicates            # noqa: PLC0415 (read-only executable specification)
    return kernel, predicates


def _resumable(K, run) -> bool:
    rt = next((r for r in K.env.runtimes if r.get("id") == run.get("runtime", "pi")), {})
    task = K.db["task"].get(run.get("task"), {})
    token = (task.get("checkpoint") or {}).get("adapter_resume_token")
    if run.get("resumable") is False:          # the adapter reported that it cannot resume: never resumed (stricter)
        return False
    return rt.get("resume") == "session" and isinstance(token, str) and bool(token)


@contextlib.contextmanager
def applied():
    kernel, P = _ref()
    R = P.R

    def resume_supported(K, m, e, a, c):
        return R(_resumable(K, e), "adapter does not declare resume=session or the checkpoint has no adapter_resume_token")

    def resume_not_supported(K, m, e, a, c):
        return R(not _resumable(K, e), "runtime can resume from this checkpoint")

    def run_cancelled(K, m, e, a, c):
        r = K.db["execution_run"].get(e.get("run"))
        if e.get("state") == "VERIFYING":
            stop = e.get("verification_stop") or {}
            return R(r is not None and stop.get("by") == CONTROLLER and stop.get("run") == e.get("run"),
                     "the verification job of this run was not stopped by the verification controller")
        return R(r is None or r["state"] in ("CANCELLED", "REQUESTED", "NEGOTIATING") or c.get("run_cancel_coupled"),
                 "run not cancelled (CANCELLING is not a confirmation)")

    def eff_run_create_or_resume(self, m, e, arg, ctx):
        r = self.db["execution_run"].get(e.get("run"))
        if not r or r["state"] in self.sm["execution_run"]["terminal"] or (r["state"] == "SUSPENDED"
                                                                          and not _resumable(self, r)):
            prev = r["id"] if r else None
            r = self.create("execution_run", task=e["id"], token=e["lease_token"])
            if prev:
                r["restart_of"] = prev
            e["run"] = r["id"]
        else:
            r["token"] = e["lease_token"]

    orig_checkpoint = kernel.Kernel.checkpoint

    def checkpoint(self, tid, state, token):
        cp = orig_checkpoint(self, tid, state, token)
        tok = state.get("adapter_resume_token") if isinstance(state, dict) else None
        if isinstance(tok, str) and tok:
            cp["adapter_resume_token"] = tok
        return cp

    saved_p = {k: P.PREDICATES[k] for k in ("resume_supported", "resume_not_supported", "run_cancelled")}
    saved_k = {"eff_run_create_or_resume": kernel.Kernel.eff_run_create_or_resume, "checkpoint": orig_checkpoint}
    P.PREDICATES.update(resume_supported=resume_supported, resume_not_supported=resume_not_supported,
                        run_cancelled=run_cancelled)
    kernel.Kernel.eff_run_create_or_resume = eff_run_create_or_resume
    kernel.Kernel.checkpoint = checkpoint
    try:
        yield
    finally:
        P.PREDICATES.update(saved_p)
        for k, v in saved_k.items():
            setattr(kernel.Kernel, k, v)


# ------------------------------------------------------------------------------------------- suite diff
def _verdicts(suite: str) -> dict:
    import importlib                                                     # noqa: PLC0415
    _ref()
    m = importlib.import_module(f"asmh_ref.{suite}")
    if suite == "lifecycle":
        out = {}
        for case in m.run_all(str(BASELINE)):
            for i, ch in enumerate(case.checks):
                out[f"{case.variant}#{i}:{ch['check'][:80]}"] = "pass" if ch["pass"] else "FAIL"
        return out
    rs = m.results(str(BASELINE))
    def verdict(r: dict) -> str:
        if "bypass" in r:                     # rev22+ result schema
            return "BYPASS" if r["bypass"] else ("info" if r["bypass"] is None else "held")
        if r.get("kind") == "INFO":           # rev7-rev21 regression schema: pass = refused or INFO
            return "info"
        return "held" if r["pass"] else "BYPASS"
    return {f"{r['id']}:{r['case'][:80]}": verdict(r) for r in rs}


def _child(suite: str, overlay: bool) -> None:
    with (applied() if overlay else contextlib.nullcontext()):
        try:
            v = _verdicts(suite)
        except Exception as exc:                                          # noqa: BLE001
            v = {"__error__": f"{type(exc).__name__}: {exc}"[:300]}
    print(json.dumps(v))


def _run(suite: str, overlay: bool) -> dict:
    p = subprocess.run([sys.executable, str(Path(__file__).resolve()), "child", suite, "1" if overlay else "0"], capture_output=True,
                       text=True, cwd=str(BASELINE / "tools"), timeout=1800)
    try:
        return json.loads(p.stdout.strip().splitlines()[-1])
    except (IndexError, json.JSONDecodeError):
        return {"__error__": p.stderr[-300:]}


def diff(suites: list[str]) -> dict:
    jobs = [(s, o) for s in suites for o in (False, True)]
    with ThreadPoolExecutor(max_workers=4) as pool:
        got = dict(zip(jobs, pool.map(lambda j: _run(*j), jobs)))
    report = {}
    for s in suites:
        before, after = got[(s, False)], got[(s, True)]
        changed = {k: [before.get(k), after.get(k)] for k in sorted(set(before) | set(after))
                   if before.get(k) != after.get(k)}
        report[s] = {"cases": len(after), "changed": changed}
    return report


if __name__ == "__main__":
    if sys.argv[1:2] == ["child"]:
        _child(sys.argv[2], sys.argv[3] == "1")
    elif sys.argv[1:2] == ["diff"]:
        print(json.dumps(diff(sys.argv[2:] or SUITES), indent=1))
    else:
        sys.exit(__doc__)
