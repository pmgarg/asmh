# Development environment readiness (bootstrap step 2)

Inspected 2026-12-11 02:05-02:10 UTC in the Claude Code cloud container used for this session. Re-inspect on every
new host; nothing here is a property of the final production environment.

| Item | Observed | Status |
|---|---|---|
| Host | Linux 6.18 x86_64 (Firecracker guest VM), Ubuntu 24.04.5, 4 vCPU, 15 GiB RAM, 60 GiB free | OK for build/test |
| KVM / virtualization | `/dev/kvm` absent; CPU flags show no vmx/svm (already a microVM guest) | **UNAVAILABLE** - real microVM tests (S0.3.7, phase 1 sandbox E1.5) cannot run here; Docker-only substitution is not allowed (bootstrap step 2) |
| Python | CPython 3.12.13 via uv (DD-01 requires 3.12); system 3.13 not used | OK |
| Dependency pinning | `uv.lock` (Python), `tools/ajv_check/package-lock.json` (Node), GitHub Actions pinned by commit SHA | OK |
| Git | 2.43.0; repository initialised locally (`main`) | OK; **remote not yet chosen** (owner decision pending) |
| GitHub | `gh` authenticated as the owner's account, but no repository is attached to this session; branch protection and CODEOWNERS cannot be applied until the repo exists | **BLOCKED** (owner decision) |
| CI | Workflow written (`.github/workflows/ci.yml`); every job also run locally with the same commands | CI on GitHub **NOT YET RUN** |
| Docker | Engine 29.9.3; daemon was stopped, started for this session with root | Available (not a sandbox substitute) |
| Node | v22 (ajv differential validator) | OK |
| Java | present (TLA+ TLC for S0.5.3 needs `tla2tools.jar` from GitHub releases) | Not yet checked |
| Model / runtime credentials | No model-provider API key in the environment | **UNAVAILABLE** - blocks real baselines (S0.3.5, S0.4.3) and every builder-agent run |
| Budget | No authorised spend limit recorded | **Owner decision needed** before any paid model run |
| Network | Egress through an allowlist proxy (GitHub, PyPI, npm and similar allowed; e.g. `releases.astral.sh` denied) | OK for packages; real external integrations limited |
| Independent reviewer | No separate reviewer identity or credentials exist yet | **Needed** before any story can be ACCEPTED |
| Developer Design Guide | Not supplied in the kit or project files | UNAVAILABLE (explanatory only; normative docs are complete) |

Secrets: none present; none written to source or logs.
