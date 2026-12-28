"""The clean package of a paper-to-code submission, one isolated run of it, and what that run left (S5.2.4; LLD C13.11).

What stays of a submission is decided by what a file is, never by what the submission says about it:

  source code                  stays (helper files too), unless the contract declares it as an artifact
  settings and plain text      stay only when the frozen contract names the file and it stands in no output folder
  everything else              goes: outputs, logs, figures, tables, arrays, databases, pickles, links, caches

A run gets the package read-only, no network, its seed in ASMH_REPLAY_SEED, the datasets' folder in ASMH_DATASETS and the only writable folder in
ASMH_BUILD_OUT. Only regular files that this run wrote under the folders of KINDS count; `metrics/<name>.json` holds one metric as
{"value": number, "overflow": bool, "converged": bool}. That text for the authors is OUTPUT_RULES.
"""
from __future__ import annotations

import json
import os
import shlex
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any, Iterable, Mapping, Sequence

from asmh.core.api import ValidationError, bounded, bytes_digest
from asmh.verify.scientific.numeric import Shown

KINDS = {"raw": "RAW_OUTPUT", "logs": "LOG", "metrics": "METRIC", "convergence": "CONVERGENCE_RECORD", "figures": "FIGURE", "tables": "TABLE"}
OUTPUT_FOLDERS = frozenset(KINDS) | {"output", "outputs", "result", "results", "cache", "caches", ".cache", "__pycache__", "checkpoints", "plots"}
SOURCE = frozenset(".py .pyi .c .h .cc .cpp .cxx .hpp .hh .f .f90 .f95 .rs .go .java .kt .jl .r .m .js .ts .sh .cu .cl .cmake .sql .lean".split())
SETTINGS = frozenset(".toml .cfg .ini .yaml .yml .json .txt .md .rst .lock .in".split()) | {""}
DATASETS = "_asmh_datasets"
MAX_FILES, MAX_FILE, MAX_TOTAL = 2000, 32 << 20, 256 << 20
LOCKFILES = ("requirements.lock", "requirements.txt", "uv.lock", "poetry.lock", "pyproject.toml")

OUTPUT_RULES = (
    "The replay starts from your source files alone: every output, log, figure, table, data file and cache in the package is deleted first. It runs "
    "the declared replay command once per seed, without network and with the package read-only. Read the seed from the environment variable "
    "ASMH_REPLAY_SEED and datasets from the folder in ASMH_DATASETS. Write only under the folder in ASMH_BUILD_OUT, in raw/, logs/, metrics/, "
    "convergence/, figures/ or tables/. Write each metric of the contract to metrics/<metric name>.json as "
    '{"value": <number>, "overflow": <true or false>, "converged": <true or false>}; a metric without this file counts as not reproduced.')


@dataclass(frozen=True)
class Dataset:
    """One dataset of the approved registry. `path` None: the registry has no copy, so nothing can be replayed."""
    name: str
    digest: str
    path: Path | None
    substituted: bool = False


@dataclass(frozen=True)
class Clean:
    root: Path
    kept: Mapping[str, str]                 # path -> digest
    removed: tuple[str, ...]


@dataclass(frozen=True)
class Run:
    seed: int
    exit_code: int | None
    timed_out: bool
    log_tail: str
    files: Mapping[str, str]                # admissible files this run wrote: path -> digest
    problems: tuple[str, ...]
    metrics: Mapping[str, Any]              # metric name -> parsed JSON, or None when it is not readable

    @property
    def ok(self) -> bool:
        return self.exit_code == 0 and not self.timed_out


def stays(path: str, named: Iterable[str], artifacts: Iterable[str]) -> bool:
    p = PurePosixPath(path)
    if path in set(artifacts) or p.parts[0] == DATASETS or "__pycache__" in p.parts:
        return False
    if p.suffix.lower() in SOURCE:
        return True
    return p.suffix.lower() in SETTINGS and path in set(named) and not OUTPUT_FOLDERS & {x.lower() for x in p.parts[:-1]}


def clean_package(root: Path, files: Mapping[str, str], contract: Mapping[str, Any], dest: Path, datasets: Sequence[Dataset] = ()) -> Clean:
    """Copy what stays of the frozen candidate (`root`, `files`: path -> digest) to `dest`. Each copied byte is the frozen one."""
    named = {*contract["architecture"]["file_tree"], *(p for u in contract["units"] for p in u.get("file_contracts") or ())}
    artifacts = {a for w in contract["work_packages"] for a in w["artifacts"]}
    dest.mkdir(parents=True, exist_ok=True)
    kept: dict[str, str] = {}
    for path in sorted(files):
        if not stays(path, named, artifacts):
            continue
        data = bounded.read_file(root / path, MAX_FILE)              # a link is no regular file
        if data is None:
            continue
        if bytes_digest(data) != files[path]:
            raise ValidationError(f"{path} is not the frozen file any more")
        to = dest / path
        to.parent.mkdir(parents=True, exist_ok=True)
        to.write_bytes(data)
        kept[path] = files[path]
    for d in datasets:
        if d.path is None or "/" in d.name or d.name in ("", ".", ".."):
            raise ValidationError(f"dataset {d.name!r} cannot be mounted")
        data = bounded.read_file(d.path, MAX_TOTAL)
        if data is None or bytes_digest(data) != d.digest:
            raise ValidationError(f"dataset {d.name} is not the registered content {d.digest}")
        (dest / DATASETS).mkdir(exist_ok=True)
        (dest / DATASETS / d.name).write_bytes(data)
    for folder, _dirs, names in os.walk(dest):
        os.chmod(folder, 0o755)
        for n in names:
            os.chmod(os.path.join(folder, n), 0o644)
    return Clean(dest, kept, tuple(sorted(files.keys() - kept.keys())))


def run_once(executor: Any, pkg: Clean, command: str, *, seed: int, timeout_s: int, out: Path, smoke: bool = False) -> Run:
    """The declared entry point, once, in the isolated executor. `out` is this run's own empty folder."""
    if out.exists() and any(out.iterdir()):
        raise ValidationError("a replay run starts with an empty output folder")
    env = [f"ASMH_REPLAY_SEED={seed}", f"ASMH_DATASETS={DATASETS}", *(["ASMH_REPLAY_SMOKE=1"] if smoke else [])]
    r = executor.build(pkg.root, ["env", *env, *shlex.split(command)], timeout_s, out)
    files, problems, metrics = collect(out, set(pkg.kept.values()))
    return Run(seed, r.exit_code, r.timed_out, r.log_tail, files, tuple(problems), metrics)


def collect(out: Path, submitted: set[str]) -> tuple[dict[str, str], list[str], dict[str, Any]]:
    """The admissible files under `out`. A file that is byte for byte one of the submission's own was copied, not made."""
    files: dict[str, str] = {}
    problems: list[str] = []
    metrics: dict[str, Any] = {}
    total = 0
    for folder in KINDS:
        for at, dirs, names in os.walk(out / folder):
            dirs.sort()
            for n in sorted(names):
                path = Path(at, n)
                rel = path.relative_to(out).as_posix()
                if len(files) >= MAX_FILES or total > MAX_TOTAL:
                    return files, [*problems, "the run wrote more than the replay reads; the rest is not counted"], metrics
                data = bounded.read_file(path, MAX_FILE)
                if data is None:
                    problems.append(f"{rel} is no regular file or too large")
                    continue
                total += len(data)
                digest = bytes_digest(data)
                if data and digest in submitted:
                    problems.append(f"{rel} is a copy of a submitted file, not a result")
                    continue
                files[rel] = digest
                if folder == "metrics" and rel.count("/") == 1 and n.endswith(".json"):
                    metrics[n[:-5]] = _metric(data)
    return files, problems, metrics


def _once(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    if len({k for k, _ in pairs}) != len(pairs):
        raise ValueError("a name stands twice")             # which one counts would be the reader's choice
    return dict(pairs)


def _metric(data: bytes) -> dict[str, Any] | None:
    try:
        m = json.loads(data, object_pairs_hook=_once) if len(data) <= 1 << 16 else None
    except (ValueError, RecursionError):
        return None
    if not isinstance(m, dict) or type(m.get("overflow")) is not bool or type(m.get("converged")) is not bool:
        return None
    v = m.get("value")
    if type(v) is int:
        v = float(v) if abs(v) < 1 << 1023 else None
    return {"value": v if type(v) is float else None, "overflow": m["overflow"], "converged": m["converged"]}


def shown(name: str, run: Run) -> Shown:
    """What one run showed for one metric. A run that did not end well shows nothing."""
    rel = f"metrics/{name}.json"
    if not run.ok:
        return Shown(run.seed, None, problem="the run took too long" if run.timed_out else f"the run ended with exit code {run.exit_code}")
    if name not in run.metrics:
        return Shown(run.seed, None, problem=f"the run wrote no {rel}")
    m = run.metrics[name]
    if m is None:
        return Shown(run.seed, None, artifact=rel, problem=f"{rel} does not hold value, overflow and converged")
    return Shown(run.seed, m["value"], m["overflow"], m["converged"], rel)
