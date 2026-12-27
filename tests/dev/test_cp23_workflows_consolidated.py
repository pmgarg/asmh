"""Checkpoint 23 full review F-EVALS-04 (regression; lands with the protected consolidated workflow patch
cp23/cp23-all-workflows.patch = FEVALS-04 + CP22-02 + CP22-04 + FEVALS-05, merged by hand): every workflow parses
with no duplicate mapping key (GitHub rejects or ambiguously reads one), and in every paid workflow each step that
reads the provider key or spends starts through tools/trusted_run.py in an interpreter started ``-I -S`` (CP22-02:
verification before any of the environment's start-up code runs), after a replay step of the same dispatch
(FEVALS-05 / CP22-04). Static, USD 0."""
from pathlib import Path

import yaml

WF = Path(__file__).resolve().parents[2] / ".github" / "workflows"
PAID = "asmh-paid"
# a step that reads the provider key or spends model credit
PAID_MARKERS = ("check-key", "tools/pi_smoke.py", "tools/qualify_slice.py", "tools/bench_env.py trial",
                "tools/pipeline_baseline.py \"$MODE\"", "\"$RUN_TEST\"")
TRUSTED = ".venv/bin/python -I -S"


class _Strict(yaml.SafeLoader):
    pass


def _no_duplicates(loader, node, deep=False):
    seen = set()
    for k, _v in node.value:
        key = loader.construct_object(k, deep=deep)
        assert key not in seen, f"duplicate key {key!r} at line {k.start_mark.line + 1}"
        seen.add(key)
    return yaml.SafeLoader.construct_mapping(loader, node, deep=deep)


_Strict.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _no_duplicates)


def test_every_workflow_parses_without_a_duplicate_key():
    for p in sorted(WF.glob("*.yml")):
        assert isinstance(yaml.load(p.read_text(), Loader=_Strict), dict), p.name


def test_every_key_reading_or_paid_step_starts_through_trusted_run_after_a_replay():
    bad, seen = [], 0
    for p in sorted(WF.glob("*.yml")):
        d = yaml.safe_load(p.read_text())
        for name, job in (d.get("jobs") or {}).items():
            r = job.get("runs-on")
            if PAID not in ({r} if isinstance(r, str) else set(r or ())):
                continue
            replayed = False
            for step in job.get("steps") or ():
                run = str(step.get("run") or "")
                if "tools/replay_checks.py" in run:
                    replayed = True
                lines = [ln for ln in run.splitlines() if any(m in ln for m in PAID_MARKERS)
                         and "tools/model_budget.py" not in ln and not ln.lstrip().startswith(("test ", "case "))]
                for ln in lines:
                    seen += 1
                    if TRUSTED not in ln or "tools/trusted_run.py" not in ln:
                        bad.append((p.name, step.get("name"), "not started through trusted_run -I -S"))
                    if "check-key" not in ln and not replayed:
                        bad.append((p.name, step.get("name"), "paid step without a replay step before it"))
    assert seen >= 6 and bad == [], bad


# ------------------------------------------- cp23 fix wave 2 (P2-EVALS-02, P2-EVALS-01, F-EVALS-01 R1/R2/R3): v2 patch
PAID_WORKFLOWS = ("real-model-trial.yml", "pi-smoke.yml", "qualify-slice.yml", "kvm-bench-env.yml")


def _paid_jobs():
    for name in PAID_WORKFLOWS:
        d = yaml.load((WF / name).read_text(), Loader=_Strict)
        for job_name, job in (d.get("jobs") or {}).items():
            r = job.get("runs-on")
            if PAID in ({r} if isinstance(r, str) else set(r or ())):
                yield name, job_name, list(job.get("steps") or ())


def _index(steps, pred):
    return [i for i, s in enumerate(steps) if pred(str(s.get("run") or ""))]


def test_every_step_of_a_workflow_keeps_its_run_or_uses():
    """A composed patch never leaves a step without its body (pass 2: the ledger step lost its `run`)."""
    bad = []
    for p in sorted(WF.glob("*.yml")):
        d = yaml.load(p.read_text(), Loader=_Strict)
        for job_name, job in (d.get("jobs") or {}).items():
            for s in job.get("steps") or ():
                if not (str(s.get("run") or "").strip() or s.get("uses")):
                    bad.append((p.name, job_name, s.get("name")))
    assert bad == []


def test_the_interpreter_pin_wraps_uv_sync_before_the_fetch_and_the_gate():
    """verify_interpreter_pin.sh /usr/bin/python3.12 < uv sync < verify_interpreter_pin.sh .venv/bin/python < fetch <
    the execution gate, once each, in every paid job; the fetch runs -B with a fresh pycache_prefix."""
    seen = 0
    for name, job, steps in _paid_jobs():
        sysp = _index(steps, lambda r: r.strip().startswith("sh tools/verify_interpreter_pin.sh /usr/bin/python3.12"))
        sync = _index(steps, lambda r: "uv sync --frozen" in r)
        venv = _index(steps, lambda r: r.strip() == "sh tools/verify_interpreter_pin.sh .venv/bin/python")
        fetch = _index(steps, lambda r: "tools/execution_gate.py fetch" in r)
        gate = _index(steps, lambda r: "tools/execution_gate.py --wheels" in r)
        assert [len(sysp), len(sync), len(venv), len(fetch)] == [1, 1, 1, 1], (name, job)
        assert gate and sysp[0] < sync[0] < venv[0] < fetch[0] < gate[0], (name, job, sysp, sync, venv, fetch, gate)
        f = str(steps[fetch[0]]["run"])
        assert " -I -S -B -X pycache_prefix=\"$(mktemp -d)\" " in f, f
        s = steps[sync[0]]
        assert str((s.get("env") or {}).get("PYTHONDONTWRITEBYTECODE")) == "1" and "PYTHONPYCACHEPREFIX=" in s["run"]
        seen += 1
    assert seen == 4


def test_every_replay_step_gets_the_governance_checkpoints_and_isolated_bytecode():
    seen = 0
    for name, job, steps in _paid_jobs():
        cps = _index(steps, lambda r: "governance/archive-chain-checkpoints.json" in r and "git show" in r)
        assert len(cps) == 1, (name, job)
        for i in _index(steps, lambda r: "tools/replay_checks.py" in r):
            env = steps[i].get("env") or {}
            assert cps[0] < i and env.get("ASMH_ARCHIVE_CHECKPOINTS") == "${{ runner.temp }}/archive-chain-checkpoints.json"
            assert str(env.get("PYTHONDONTWRITEBYTECODE")) == "1"
            for ln in str(steps[i]["run"]).splitlines():
                if "tools/replay_checks.py" in ln:
                    assert 'PYTHONPYCACHEPREFIX="$(mktemp -d)" uv run --frozen python -B tools/replay_checks.py' in ln
            seen += 1
    assert seen >= 5


def test_the_governance_files_of_the_patch_parse():
    import json
    import sys
    gov = WF.parents[1] / "governance"
    sys.path.insert(0, str(WF.parents[1]))
    from asmh.evals import interpreter_pin as IP
    from asmh.evals import replay_gate as RG
    from asmh.evals.reviewers import ReviewerRegister, ReviewerTrust
    entries = IP.parse((gov / "interpreter-pin.txt").read_text())
    assert [e["kind"] for e in entries] == ["system"] and entries[0]["executable"] == "/usr/bin/python3.12"
    cp = json.loads((gov / "archive-chain-checkpoints.json").read_text())
    assert set(cp) == {"format", "checkpoints"} and cp["format"] == RG.CHECKPOINTS_FORMAT
    trust = ReviewerTrust(ReviewerRegister.load(gov / "reviewers/register.json"))             # none (fails closed), or the owner's signed ones
    assert [RG.checkpoint_signature_problems(c, trust) for c in cp["checkpoints"]] == [[]] * len(cp["checkpoints"])
    generations = [c["body"]["generation"] for c in cp["checkpoints"]]
    assert generations == sorted(set(generations))


def test_every_paid_job_writes_no_bytecode_and_never_sets_a_job_wide_pycache_prefix():
    for name, job, _steps in _paid_jobs():
        d = yaml.load((WF / name).read_text(), Loader=_Strict)
        env = d["jobs"][job].get("env") or {}
        assert str(env.get("PYTHONDONTWRITEBYTECODE")) == "1" and "PYTHONPYCACHEPREFIX" not in env, (name, job)
