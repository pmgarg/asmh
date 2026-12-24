# ASMH v1.0 - Adaptive SDLC Meta-Harness (implementation)

Implementation of the frozen design baseline **1.0.0-draft.6** (`design/baseline/`, digests in
`design/baseline.lock.json`). Persistent instructions for every implementation session: [AGENTS.md](AGENTS.md).
Current state and how to resume: [governance/PROGRESS.md](governance/PROGRESS.md).

## Layout
| Path | Owner role | Content |
|---|---|---|
| `design/baseline/` | owner (immutable) | Frozen design package, verbatim; verified by `tools/verify_baseline.py` |
| `design/overlays/` | owner | Approved change-request overlays only |
| `design/research/` | owner | Pinned digests of the master document and papers (PDFs live outside Git) |
| `implementation/` | owner | Implementation kit: inventory, prompts, accounting lint |
| `asmh/` | builder | Harness source, LLD-0.1 layout (one package per component, public interface in `api.py`) |
| `tests/dev/` | builder | Developer tests |
| `acceptance/` | reviewer | Protected acceptance tests (builders may not edit) |
| `evidence/` | reviewer | Reviewer-verified evidence (append-only) |
| `candidates/` | builder | Candidate evidence (raw logs with digests) attached to a handoff; not acceptance |
| `governance/` | owner / reviewer / builder | Ledger, plans, change requests, handoffs, progress |

## Commands (same in CI and locally)
```
uv sync --frozen
uv run lint-imports --no-cache                        # LLD-0.1 import rule
uv run python tools/run_tests.py                      # all tests; fails on any skip/xfail
uv run python tools/gen_k5_examples.py && uv run python tools/gen_models.py && uv run python tools/gen_k2_tables.py && git diff --exit-code
npm ci --prefix tools/ajv_check && node tools/ajv_check/check.js .
uv run python tools/run_contract_validator.py --checks CHK-00,...,CHK-16   # or no --checks for all CHK-00..19
python3 -I tools/verify_baseline.py && python3 -I implementation/check_inventory.py governance/implementation-ledger.json
```

## Starting a control plane from phase 2 on
The repository ships the control plane as a library; a deployment starts it with one call. From phase 2 on two kinds of signed files
decide on it: the policy bundle, which its author and a security reviewer signed, and the owner's decisions on the research sources, a
research depth, a claim check, the requirement review and the stakeholder map, which people sign on their own machine
(`tools/reviewer_cli.py`). The start needs a file that says whose signatures count (`tools/control_plane_deployment.example.json`):
```python
from asmh.evals.deployment_start import start_control_plane

deployment = start_control_plane(
    store, directory, clock, deployed_phase=2, sandbox_roots=sandbox_roots,
    checkout=checkout,                            # the dispatched checkout: its own copies of the registers are never trusted
    config_path="/etc/asmh/control-plane.json",   # default $ASMH_CONTROL_PLANE_CONFIG
    dependencies="/etc/asmh/dependencies.json")   # default $ASMH_DEPENDENCY_CONFIG (tools/dependency_deployment.example.json)
cp = deployment.cp                                # recovered, with the signed bundle in force; deployment.problems names what is missing
jobs = cp.maintenance(project_id)                 # call jobs.run_due() regularly: it writes the packets and applies the signed files
```
The start is refused without the signers' register, the reviewer register or a bundle that two registered people signed, and for a bundle
that is older than one this store already had in force. Without the dependency file it starts, and no package reaches a project. Neither
register, nor a folder above it, may be writable by another account: a checkout made with umask 002 needs `chmod -R g-w`. Registers held by
a separate governance account are named with `"register_owners": [uid]` in the file; the plane then only reads them.

`python -m asmh.evals.deployment_start` checks the two files without a real store: it prints the bundle that would be in force and what is
missing, or why the start is refused. `deployment.qualified_problems()` names what a qualified trial still needs on the running plane:
the event log's anchor, data protection and the model inventory.

For each project the plane writes `<directory>/<project>/research/packet.json`. The owner copies it, signs (for example
`reviewer_cli.py research-catalog --packet packet.json --catalog catalog.yaml --out catalog.json --credential-file KEY`) and puts only the
signed file back beside it. Without the channel nothing opens: no page is fetched and a claim check waits for good.
