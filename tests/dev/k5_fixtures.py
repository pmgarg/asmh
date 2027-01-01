"""K5 core-entity fixture data for tests that create entities directly on an engine (FR-DT-01, checkpoint 24).

Every core-entity write is validated against its K5 schema (asmh.core.entities), so a test that creates a project,
task, run or requirement directly gives it the K5 fields its schema requires. The engine records created_at, created_by
and data_class itself. Each helper takes the test's own fields as overrides; nothing here relaxes a check."""
from __future__ import annotations

from typing import Any

REQUEST_REF = {"artifact_id": "art_" + "0" * 26, "digest": "sha256:" + "0" * 64}
BUDGET = {"tokens": 1_000_000, "cost_usd": 10.0, "wall_seconds": 36_000}
ROLE_OF = {"DISCOVERY": "planner", "ELICITATION": "planner", "PLANNING": "planner", "RESEARCH": "research",
           "VERIFICATION_JOB": "verifier"}
# V-VD-01: a signed owner operation counts only from an owner the project was created with; this is owner_signing.owner_key's
SIGNING_OWNER = {"id": "olivia-owner", "kind": "human"}
PRE_SPEC = ("DISCOVERY", "ELICITATION", "PLANNING", "RESEARCH")
FILLER_REQ = "req_" + "0" * 26
KIND_OF = {"builder": "IMPLEMENTATION", "planner": "PLANNING", "research": "RESEARCH", "verifier": "VERIFICATION_JOB"}
VERIFICATION_CONTROLLER = {"id": "asmh-verification-controller", "kind": "service"}


def k5_project(**data: Any) -> dict[str, Any]:
    """A K5 project (name, scope, owners, kind, risk class, not on hold) plus the test's fields."""
    owner = data.get("owner")
    out = {"name": "test project", "scope": "test scope", "kind": "GREENFIELD", "risk_class": "LOW",
           "on_hold": False,
           "owners": [{"id": owner if isinstance(owner, str) and owner else "owner", "kind": "human"},
                      dict(SIGNING_OWNER)]}
    if data.get("request_accepted") is True:
        out["request_ref"] = dict(REQUEST_REF)      # an accepted request is always recorded with its reference
    out.update(data)
    return out


def k5_task(**data: Any) -> dict[str, Any]:
    """A K5 task of the test's kind (default PLANNING under the project request) plus the test's fields."""
    kind = data.get("kind") or KIND_OF.get(data.get("role"), "PLANNING")
    data = {**data, "kind": kind}
    out: dict[str, Any] = {"kind": kind, "role": ROLE_OF.get(kind, "builder"), "objective": "test objective",
                           "completion_check": "test completion check", "depends_on": [], "required_policies": [],
                           "risk_class": "LOW", "budget": dict(BUDGET), "attempt": 0, "max_attempts": 3,
                           "requirement_refs": []}
    if kind in PRE_SPEC and not data.get("requirement_refs"):
        out["authorization_basis"] = {"kind": "PROJECT_REQUEST", "request_ref": dict(REQUEST_REF)}
    elif kind == "OPERATIONS":
        out["authorization_basis"] = {"kind": "MAINTENANCE", "maintenance_item": "art_" + "1" * 26}
    elif kind == "VERIFICATION_JOB":
        out["assurance_type"] = "TEST_AUTHORING"
        out["authorization_basis"] = {"kind": "ASSURANCE_ORDER", "ordered_by": dict(VERIFICATION_CONTROLLER),
                                      "subject_ref": dict(REQUEST_REF)}
    else:
        out["authorization_basis"] = {"kind": "APPROVED_REQUIREMENTS"}
        if kind in ("IMPLEMENTATION", "REPAIR", "DESIGN"):
            out["requirement_refs"] = [{"id": FILLER_REQ, "version": 1}]
        if kind in ("IMPLEMENTATION", "REPAIR"):
            out["acceptance_criteria_refs"] = [f"{FILLER_REQ}.AC1"]
    out.update(data)
    basis = out.get("authorization_basis")
    if isinstance(basis, dict) and basis.get("kind") == "PROJECT_REQUEST" and "request_ref" not in basis:
        out["authorization_basis"] = {**basis, "request_ref": dict(REQUEST_REF)}   # as production records it
    return out


def k5_run(task_id: str, /, **data: Any) -> dict[str, Any]:
    """A K5 execution run of `task_id` (task_ref, mode START) plus the test's fields."""
    out = {"task_id": task_id, "task_ref": {"id": task_id, "version": 1}, "mode": "START"}
    out.update(data)
    return out


def k5_requirement(**data: Any) -> dict[str, Any]:
    """A K5 functional requirement (title, statement, kind, priority, one criterion) plus the test's fields."""
    out = {"title": "test requirement", "statement": "the system shall do the tested thing", "kind": "FUNCTIONAL",
           "priority": "MANDATORY", "version": 1,
           "acceptance_criteria": [{"id": f"{FILLER_REQ}.AC1", "given": "a state", "when": "an action",
                                    "then": "an observable outcome"}]}
    out.update(data)
    return out


def k5_approval(**data: Any) -> dict[str, Any]:
    """A K5 approval record (a REQUESTED ASK approval of a test action) plus the test's fields. A decided state needs
    `approver` (a human) and `decided_at` (K5 allOf)."""
    out = {"record_type": "APPROVAL", "kind": "ASK", "scope": {"action": "test.action", "target": "test-target"},
           "binds": {}, "binds_digest": "sha256:" + "0" * 64, "required_role": "owner",
           "expires_at": "2099-01-01T00:00:00Z"}
    out.update(data)
    return out


def k5_decided(**data: Any) -> dict[str, Any]:
    """The decision fields K5 requires of a GRANTED, ACTIVE, DENIED or REVOKED approval."""
    return {"approver": {"id": "owner", "kind": "human"}, "decided_at": "2026-01-01T00:00:00Z", **data}


def k5_waiver(**data: Any) -> dict[str, Any]:
    """A K5 waiver record (one approval table, record_type WAIVER) of one gate item plus the test's fields."""
    out = k5_approval(record_type="WAIVER", kind="WAIVER",
                      waiver={"gate": "QUALITY", "items": ["Q-1"], "authority": "owner", "reason": "test",
                              "risk_accepted": "test risk", "compensating_controls": ["manual review"]})
    out.update(data)
    return out


FILLER_TASK = "tsk_" + "0" * 26
DECIDED = ("GRANTED", "ACTIVE", "DENIED", "REVOKED")


RELEASE_GATES = ("REQUIREMENTS", "ARCHITECTURE", "FUNCTIONALITY", "REGRESSION", "QUALITY", "SECURITY", "SUPPLY_CHAIN",
                 "DATA", "COMPLIANCE", "OPERATIONS")


def k5_release(**data: Any) -> dict[str, Any]:
    """A K5 release (name, source commit, one signed artifact, its ten gates PENDING) plus the test's fields."""
    out = {"name": "test release", "source_commit": "0" * 40,
           "artifacts": [{"name": "app", "digest": "sha256:" + "0" * 64, "signature_ref": "sig/app",
                          "provenance_ref": "prov/app", "sbom_ref": "sbom/app"}],
           "gates": [{"gate": g, "stage": "PRE_STAGING", "state": "PENDING", "evidence_ids": [],
                      "evaluated_at": "2026-01-01T00:00:00Z"} for g in RELEASE_GATES]}
    out.update(data)
    return out


# owner decision 4 (2026-12-23, CR-0039 item 1): the run states reachable only after a start, and the fixture values of
# the five fields K5 requires there (a fixture run placed in such a state records them, as R04 does on the plane)
RUN_STARTED = frozenset({"RUNNING", "SUSPENDED", "RESUMING", "COMPLETED"})
K5_RUN_STARTED = {"runtime": {"name": "fixture-runtime", "version": "1", "adapter_digest": "sha256:" + "f1" * 32},
                  "model": {"provider": "anthropic", "model_id": "claude-haiku-5-5", "model_version": "2026-10-01"},
                  "policy_bundle": {"version": "1.0.0", "digest": "sha256:" + "ab" * 32},
                  "config_digest": "sha256:" + "f2" * 32, "context_bundle_digest": "sha256:" + "f3" * 32}


def k5_entity(machine: str, data: Any, state: str | None = None) -> dict[str, Any]:
    """The test's `data` for an entity of `machine` placed in `state`, completed with the K5 fields its schema requires
    there (only fields the test did not give). Other entity types are returned unchanged."""
    d = dict(data or {})
    if machine == "project":
        out = k5_project(**d)
        if out.get("on_hold") is True and "hold_reason" not in out:
            out["hold_reason"] = "HUMAN"
        return out
    if machine == "task":
        out = k5_task(**d)
        if state == "SUSPENDED":
            out.setdefault("suspended_from", "RUNNING")
            out.setdefault("suspension_reason", "fixture")
        return out
    if machine == "execution_run":
        out = k5_run(d.get("task_id") or FILLER_TASK, **d)
        if out.get("mode") == "RESTART":
            out.setdefault("restart_of", "run_" + "0" * 26)
            out.setdefault("checkpoint_seq", 0)
        if state in RUN_STARTED or state == "STARTING":
            # owner decision 4 (CR-0039): a started run records its model and settings; a fixture run placed in
            # STARTING stands for one whose start request was built (its R04 in an engine without the plane's R04
            # recorder then commits, as on the plane)
            for k, v in K5_RUN_STARTED.items():
                out.setdefault(k, v)
        return out
    if machine == "requirement":
        out = k5_requirement(**d)
        if state == "APPROVED":
            out.setdefault("approver", {"id": "owner", "kind": "human"})
        return out
    if machine in ("approval", "waiver"):
        out = (k5_waiver if machine == "waiver" else k5_approval)(**d)
        if state in DECIDED:
            out = {**k5_decided(), **out}
        return out
    if machine == "release":
        return k5_release(**d)
    return d


SYNTHETIC_DATASET = {"description": "harness test fixture (synthetic)", "source": "tests/dev"}
_SYNTHETIC_OWNER_KEYS: dict[str, Any] = {}
# the reviewer register a test plane composed for its synthetic owner keys, by state store (its file, or the store
# object): a later plane on the same store (a "new process" of the test) composes the same register, as a production
# plane composes the governance register at every start
_SYNTHETIC_TRUST_BY_STORE: dict[Any, Any] = {}
_SYNTHETIC_KEY_DIR: list[Any] = []


def synthetic_owner_key(identity: str) -> tuple[dict, Any]:
    """CR-0029: a SYNTHETIC OWNER_APPROVER SSH-ED25519 key for `identity`, made once per test process by ssh-keygen in
    a private temporary directory (removed at exit), or kept with the trial's other synthetic keys in $ASMH_DEV_KEY_ROOT:
    the next process of a persistent trial verifies the admission this one signed. Never the owner's key: the owner's key
    is never generated, read or used by any test. Returns (public register entry, loaded credential)."""
    import json
    import os
    from pathlib import Path
    from asmh.core.api import workdirs
    from asmh.evals.reviewers import OWNER_APPROVER, _provision_ssh, load_credential
    if identity not in _SYNTHETIC_OWNER_KEYS:
        if not _SYNTHETIC_KEY_DIR and os.environ.get("ASMH_DEV_KEY_ROOT"):
            d = Path(os.environ["ASMH_DEV_KEY_ROOT"]) / "synthetic-owners"
            d.mkdir(mode=0o700, parents=True, exist_ok=True)
            _SYNTHETIC_KEY_DIR.append(d)
        if not _SYNTHETIC_KEY_DIR:
            d = workdirs.make("synthetic-owner-keys")     # mode 0700, removed at exit; owned: a sweep never takes it
            _SYNTHETIC_KEY_DIR.append(d)
        path = _SYNTHETIC_KEY_DIR[0] / f"{identity}.json"
        public = path.with_suffix(".entry")
        if public.is_file():
            entry = json.loads(public.read_text())
        else:
            entry = _provision_ssh(path, identity, OWNER_APPROVER, now=None, passphrase="")
            public.write_text(json.dumps(entry))
        _SYNTHETIC_OWNER_KEYS[identity] = (entry, load_credential(path))
    return _SYNTHETIC_OWNER_KEYS[identity]


def synthetic_owner_credential_file(identity: str) -> Any:
    """The credential file of the synthetic owner key of `identity` (made by synthetic_owner_key)."""
    synthetic_owner_key(identity)
    return _SYNTHETIC_KEY_DIR[0] / f"{identity}.json"


def _remember_trust(store: Any, trust: Any) -> None:
    path = getattr(store, "path", None)
    if path is not None:
        _SYNTHETIC_TRUST_BY_STORE[str(path)] = trust
    else:
        try:
            setattr(store, "_synthetic_owner_trust", trust)      # an in-memory store: on the object itself
        except AttributeError:
            pass


def composed_synthetic_trust(store: Any) -> Any:
    """The register an earlier test plane on `store` composed for its synthetic owner keys (None: none)."""
    path = getattr(store, "path", None)
    if path is not None:
        return _SYNTHETIC_TRUST_BY_STORE.get(str(path))
    return getattr(store, "_synthetic_owner_trust", None)


def trust_synthetic_owner(cp: Any, identity: str) -> Any:
    """The plane's reviewer register with the synthetic owner key of `identity` added (a new ReviewerTrust over the
    plane's register plus that public entry; the plane's other entries and held keys are kept)."""
    from asmh.evals.reviewers import OWNER_APPROVER, ReviewerRegister, ReviewerTrust
    entry, cred = synthetic_owner_key(identity)
    t = cp.reviewer_trust
    if t is None:
        cp.reviewer_trust = ReviewerTrust(ReviewerRegister([entry]))
    elif t.register.find(identity, OWNER_APPROVER, entry["key_id"]) is None:
        other = t.register.active(identity, OWNER_APPROVER)
        if other is not None:
            raise AssertionError(f"test setup: the plane's register already holds another ACTIVE OWNER_APPROVER key of "
                                 f"{identity} ({other['key_id']}); use k5_fixtures.synthetic_owner_key({identity!r}) "
                                 f"as that identity's owner key")
        cp.reviewer_trust = ReviewerTrust(t.register.add(entry), list(t._keys.values()))
    _remember_trust(cp.store, cp.reviewer_trust)
    return cred


def typed_phrase(summary: str) -> str:
    """The confirmation phrase a person types (the test reads it from the prompt the signing step shows)."""
    import re
    return re.search(r"Type exactly: (.+)\n", summary).group(1).strip()


def admit_synthetic(cp: Any, project_id: str, *, by: Any = None, provenance: str = "SYNTHETIC_FIXTURE") -> dict:
    """Checkpoint 27 CP26-02 (CR-0025), CR-0029: the project's owner attests that its data are a synthetic test fixture
    (every project of tests/dev is one) by a SIGNED data-admission statement, through the plane's only admission path
    (ControlPlane.data_admission_packet -> signed -> admit_project_data). The signer is the project's owner (`by`,
    default its first committed owner) holding a SYNTHETIC OWNER_APPROVER key added to the plane's reviewer register.
    Phase 1 refuses every model gateway, runtime start and dependency path of a project without it."""
    from asmh.core.api import sign_data_statement
    if by is None:
        with cp.store.read() as u:
            proj = u.projections.get("project", project_id)
        by = dict(proj.data["owners"][0])
    cred = trust_synthetic_owner(cp, by["id"])
    packet = cp.data_admission_packet(project_id, provenance=provenance, dataset=SYNTHETIC_DATASET)
    out = cp.admit_project_data(project_id, sign_data_statement(packet, cred, typed_phrase))
    if getattr(cp, "phase2", None) is not None:       # phase 2 (S2.7.2): the owner states where production is, or that
        cp.phase2.trajectory.register_environments(   # there is none; without it no task can leave verification
            project_id, [{"name": "production", "kind": "PRODUCTION", "production": "NONE"}], actor=by)
    return out
