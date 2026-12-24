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
The repository ships the control plane as a library; a deployment composes and starts it. From phase 2 on the owner decides the
research sources, a research depth, a claim check, the requirement review and the stakeholder map with files they sign on their own
machine (`tools/reviewer_cli.py`). The plane verifies those files against the reviewer register, so it needs the register and a directory:
```python
from asmh.sched.api import owner_channel
from asmh.sched.composition import ControlPlane

channel = owner_channel("/srv/governance/governance/reviewers/register.json",   # the protected governance checkout, never a workspace
                        "/var/lib/asmh/decisions", sandbox_roots=sandbox_roots)  # made for the control plane's account alone
cp = ControlPlane(store, directory, clock, deployed_phase=2, sandbox_roots=sandbox_roots, **channel)
cp.start()                                 # recovery; cp.startup_problems and the log `asmh.startup` name what is missing
jobs = cp.maintenance(project_id)          # call jobs.run_due() regularly: it writes the packets and applies the signed files
```
Neither path, nor a folder above it, may be writable by another account: a checkout made with umask 002 needs `chmod -R g-w`. A register
held by a separate governance account is named with `register_owners=(uid,)`; the plane then only reads it.

For each project the plane writes `<directory>/<project>/research/packet.json`. The owner copies it, signs (for example
`reviewer_cli.py research-catalog --packet packet.json --catalog catalog.yaml --out catalog.json --credential-file KEY`) and puts only the
signed file back beside it. Without the channel nothing opens: no page is fetched and a claim check waits for good.
