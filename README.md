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
