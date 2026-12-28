"""The owner's two signatures for a paid tool that has no plane of its own: the smoke run (tools/pi_smoke.py), the benchmark trial
(tools/bench_env.py trial), the pipeline baseline (tools/pipeline_baseline.py calibrate|run) and the two development runs with a model
(kvm_explorer_model_run.py, research_level1_run.py). Review finding V-VA-04: some could be dispatched with money under a reservation alone.

* **The protocol** (owner decision EV2-09): as for every paid run, tests/dev/owner_protocol.py.
* **The data** (owner decision 21): what such a tool sends to the provider are files of this repository. The owner's signed statement
  names them by their digest and is for one reservation. It lies beside the protocol's review on the PROTECTED governance ref:
  ``governance/reviews/data-admission/<reservation>.json``.

The owner's steps: ``python -m tests.dev.owner_paid_tool --tool NAME --reservation RUN --out PACKET.json`` writes the packet (no key),
``tools/reviewer_cli.py data-admission --packet PACKET.json --credential-file KEY --out SIGNED.json`` signs it.
Fail closed: anything else refuses before the provider key is read, so nothing is spent."""
from __future__ import annotations

import argparse
import ast
import hashlib
import json
from pathlib import Path
from typing import Mapping

from tests.dev.owner_policy import GOVERNANCE_REF, ROOT, OwnerPolicyRefused, protected_register
from tests.dev.owner_protocol import REGISTER_PATH, OwnerProtocol, OwnerProtocolRefused, PaidRun, owner_signed_protocol

ADMISSIONS_DIR = "governance/reviews/data-admission"
# tool -> what it sends: the description the owner signs, and the committed files (or folders) that hold it. The digest covers also every
# module of tests/ and tools/ that one of these files imports, directly or not (:func:`admitted_files`): a prompt or a document often lies there.
# The harness's own code (asmh/) is bound by the protocol's candidate.
DATA = {"pi_smoke": ("the synthetic calculator task of the smoke run", ("tools/pi_smoke.py", "tests/dev/test_pi_composed.py")),
        "bench_env": ("the synthetic calculator task of the benchmark trial", ("tools/bench_env.py",)),
        "pipeline_baseline": ("the tasks of the evaluation corpus, written for this project", ("tools/pipeline_baseline.py", "evals/corpus")),
        "kvm_explorer_model_run": ("the synthetic product the exploration looks at",
                                   ("tests/dev/kvm_explorer_model_run.py", "tests/dev/product_sample")),
        "research_level1_run": ("the synthetic documents and questions of the level 1 research",
                                ("tests/dev/research_level1_run.py", "tests/dev/research_world.py", "tests/dev/test_research_broker.py"))}
MODULE_ROOTS = ("", "tests/dev/", "tools/")            # where the drivers' imports are looked up (they put tests/dev on the path themselves)


# what a tool lets its caller choose beside budget and model; the owner signs it with the run (V-ZA-04)
SETTINGS = {"pipeline_baseline": {"mode", "tasks", "trials", "upstream", "price", "continue"}, "research_level1_run": {"fetch"}}


def _imported(f: Path, root: Path) -> set[Path]:
    """The modules of tests/ and tools/ that a file imports anywhere in it, also inside a function."""
    names = set()
    for n in ast.walk(ast.parse(f.read_bytes())):
        if isinstance(n, ast.Import):
            names |= {a.name for a in n.names}
        elif isinstance(n, ast.ImportFrom) and n.module:
            names |= {n.module, *(f"{n.module}.{a.name}" for a in n.names)}
    found = {root / f"{base}{name.replace('.', '/')}.py" for name in names for base in MODULE_ROOTS}
    return {p for p in found if p.relative_to(root).parts[0] in ("tests", "tools") and p.is_file()}


def admitted_files(tool: str, root: Path = ROOT) -> list[Path]:
    """Every file that can hold what the tool sends: the named files and folders, and what the named modules import from tests/ and tools/."""
    out, todo = set(), []
    for name in DATA[tool][1]:
        at = root / name
        if at.is_dir():
            out |= {f for f in at.rglob("*") if f.is_symlink() or not f.is_dir() and "__pycache__" not in f.parts}
        else:
            todo.append(at)
    while todo:
        if (f := todo.pop()) not in out:
            out.add(f)
            todo += _imported(f, root) if f.suffix == ".py" and not f.is_symlink() else ()
    return sorted(out)


def data_digest(tool: str, root: Path = ROOT) -> str:
    h = hashlib.sha256()
    for f in admitted_files(tool, root):
        body = str(f.readlink()).encode() if f.is_symlink() else f.read_bytes()
        h.update(f"{f.relative_to(root).as_posix()}\0{hashlib.sha256(body).hexdigest()}\n".encode())
    return "sha256:" + h.hexdigest()


def statement(tool: str, reservation: str, root: Path = ROOT) -> dict:
    from asmh.core.api import RUNTIME_PHASE, data_statement_of
    return data_statement_of(project_id=f"paid-tool:{tool}:{reservation}", request_ref=None, repository=None, provenance="SYNTHETIC_FIXTURE",
                             dataset={"description": DATA[tool][0], "source": ", ".join(DATA[tool][1]) + " and the test and tool modules they import", "digest": data_digest(tool, root)},
                             phase=RUNTIME_PHASE)


def require_owner(tool: str, reservation: str, **kw) -> dict:
    """What the owner signed for this paid run, for its report (:func:`owner_signed_run`)."""
    return owner_signed_run(tool, reservation, **kw)[1]


def owner_signed_run(tool: str, reservation: str, *, budget_usd: float, model: str, settings: Mapping[str, str] | None = None,
                     protocol: bytes | None = None, admission: bytes | None = None, register: bytes | None = None,
                     root: Path = ROOT) -> tuple[OwnerProtocol, dict]:
    """(the protocol under the owner's review for this run, what the owner signed, for its report); OwnerProtocolRefused when either
    signature is missing or for something else. The records and the register are parameters for the tests; a run passes none of them."""
    from asmh.core.api import AsmhError, verify_data_statement
    from asmh.evals.reviewers import ReviewerRegister, ReviewerTrust
    settings = dict(settings or {})
    if set(settings) != SETTINGS.get(tool, set()):
        raise OwnerProtocolRefused(f"{tool} says {sorted(settings)} of what it is about to do, not {sorted(SETTINGS.get(tool, set()))}")
    signed = owner_signed_protocol(PaidRun(reservation, budget_usd, tool, model, settings), record=protocol, register=register, root=root)
    path = f"{ADMISSIONS_DIR}/{reservation.removeprefix('reservation:')}.json"
    try:
        raw = protected_register(root, path) if admission is None else admission
    except OwnerPolicyRefused as e:
        raise OwnerProtocolRefused(f"the data {tool} sends have no owner-signed admission for {reservation} (tests/dev/owner_paid_tool.py): {e}") from None
    try:
        trust = ReviewerTrust(ReviewerRegister(json.loads(protected_register(root, REGISTER_PATH) if register is None else register)["entries"]))
        body = verify_data_statement(json.loads(raw), trust, expect=statement(tool, reservation, root))
    except (AsmhError, OwnerPolicyRefused, KeyError, TypeError, ValueError, RecursionError) as e:
        raise OwnerProtocolRefused(f"the data admission {GOVERNANCE_REF}:{path} is refused: {e}") from None
    return signed, {"protocol_review": signed.as_report(),
                    "data_admission": {k: body[k] for k in ("attested_by", "attested_at", "dataset", "provenance")}}


def main(argv: list[str] | None = None) -> int:
    from asmh.core.api import data_admission_packet
    ap = argparse.ArgumentParser(description="the unsigned data-admission packet of a paid tool")
    ap.add_argument("--tool", choices=sorted(DATA), required=True)
    ap.add_argument("--reservation", required=True)
    ap.add_argument("--out", type=Path, required=True)
    a = ap.parse_args(argv)
    a.out.write_text(json.dumps(data_admission_packet(statement(a.tool, a.reservation)), indent=1) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
