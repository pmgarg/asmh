"""Checkpoint 23 pass 3 (impl/phase1-ws-a/cp23/pass3-evals-runtime.md), Info 2 and Info 4. Lands WITH the protected
workflow patch cp23/cp23-workflows-B-flag.patch (it fails on the tree without it). Static, USD 0.

* Info 2: ``python -I`` implies ``-E``, so the job-wide PYTHONDONTWRITEBYTECODE is ignored by every isolated step: on a
  root runner a missing standard-library ``.pyc`` would be written into the PINNED interpreter's ``__pycache__`` and the
  next pin check fail closed. Every ``python``/``python3`` started with ``-I`` in any workflow also carries ``-B``.
* Info 4: a first bootstrap (NO_CHECKPOINT), a chain grown past the owner's signed head (CHECKPOINT_STALE) or an
  expired checkpoint fails the paid replay gate until the owner signs a checkpoint; after every replay gate step of a
  paid job, a step that runs only when that gate failed writes ``replay_checks.py --checkpoint-request --out FILE``
  (with the governance checkpoint list and register, isolated bytecode), prints it, and uploads it for the owner.
"""
from __future__ import annotations

import re
from pathlib import Path

import yaml

WF = Path(__file__).resolve().parents[2] / ".github" / "workflows"
PAID = "asmh-paid"
PY = re.compile(r"^python(3(\.\d+)?)?$")


def _runs():
    for p in sorted(WF.glob("*.yml")):
        d = yaml.safe_load(p.read_text())
        for job_name, job in (d.get("jobs") or {}).items():
            for step in job.get("steps") or ():
                if step.get("run"):
                    yield p.name, job_name, step


def _invocations(script: str):
    """(flags, text) of every python/python3 start in a shell script: the single-dash options before the script."""
    text = re.sub(r"\\\n", " ", script)
    for line in text.splitlines():
        # quotes dropped, command substitutions opened up: `X="$(uv run python -I ...)"` is a start too
        toks = line.replace('"', "").replace("'", "").replace("$(", " ").replace(")", " ").split()
        for i, t in enumerate(toks):
            if not PY.match(t.rsplit("/", 1)[-1]):
                continue
            flags, j = [], i + 1
            while j < len(toks) and toks[j].startswith("-") and not toks[j].startswith("--"):
                if toks[j] in ("-m", "-c"):
                    break
                flags.append(toks[j])
                j += 2 if toks[j] in ("-X", "-W") else 1
            yield flags, line.strip()


def _letters(flags) -> set:
    return {c for f in flags if not f.startswith("-X") and not f.startswith("-W") for c in f[1:]}


def test_every_isolated_python_start_in_a_workflow_also_writes_no_bytecode():
    bad, seen = [], 0
    for name, job, step in _runs():
        for flags, line in _invocations(str(step["run"])):
            if "I" in _letters(flags):
                seen += 1
                if "B" not in _letters(flags):
                    bad.append((name, job, step.get("name"), line[:120]))
    assert seen >= 25 and bad == [], bad


def test_the_parser_sees_the_forms_the_workflows_use():
    got = [sorted(_letters(f)) for f, _ in _invocations(
        'python3 -I tools/x.py\nX="$(uv run --frozen python -I -B tools/y.py --a b)"\n'
        '.venv/bin/python -I -S -X pycache_prefix="$RUNNER_TEMP/p" tools/z.py \\\n  --w d\n'
        'PYTHONPYCACHEPREFIX="$(mktemp -d)" uv run --frozen python -B tools/replay_checks.py "$HOME/a"\n')]
    assert got == [["I"], ["B", "I"], ["I", "S"], ["B"]]


def _paid_jobs():
    for name in ("real-model-trial.yml", "pi-smoke.yml", "qualify-slice.yml", "kvm-bench-env.yml"):
        d = yaml.safe_load((WF / name).read_text())
        for job_name, job in (d.get("jobs") or {}).items():
            r = job.get("runs-on")
            if PAID in ({r} if isinstance(r, str) else set(r or ())):
                yield name, job_name, list(job.get("steps") or ())


def test_a_failed_replay_gate_hands_the_owner_a_checkpoint_request():
    seen = 0
    for name, job, steps in _paid_jobs():
        gates = [i for i, s in enumerate(steps) if "tools/replay_checks.py" in str(s.get("run") or "")
                 and "--checkpoint-request" not in str(s.get("run"))]
        assert gates, (name, job)
        for i in gates:
            sid = steps[i].get("id")
            assert sid, (name, job, steps[i].get("name"))
            cond = f"failure() && steps.{sid}.outcome == 'failure'"
            req, up = steps[i + 1], steps[i + 2]
            run = str(req.get("run") or "")
            env = req.get("env") or {}
            assert req.get("if") == cond and up.get("if") == cond, (name, sid)
            assert ('PYTHONPYCACHEPREFIX="$(mktemp -d)" uv run --frozen python -B tools/replay_checks.py '
                    '--checkpoint-request --out "$REQUEST" "$HOME/asmh-run-archive"') in run
            assert "NO_CHECKPOINT" in run and "CHECKPOINT_STALE" in run
            assert env.get("ASMH_ARCHIVE_CHECKPOINTS") == "${{ runner.temp }}/archive-chain-checkpoints.json"
            assert env.get("ASMH_REVIEWER_REGISTER") == "${{ runner.temp }}/reviewer-register.json"
            assert str(env.get("PYTHONDONTWRITEBYTECODE")) == "1"
            assert env.get("REQUEST") == "${{ runner.temp }}/archive-chain-checkpoint-request.json"
            assert str(up.get("uses", "")).startswith("actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02")
            assert up["with"]["path"] == env["REQUEST"] and up["with"]["if-no-files-found"] == "ignore"
            seen += 1
    assert seen == 5
