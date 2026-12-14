"""The protected-input declaration of an evaluation project, resolved from authenticated records (checkpoint 16
CP16-06; FR-VR-04, SR-15, CR-0012 amendment 3, K07; LLD C12.1).

A worker's context is scanned for protected material (TaskContext, ProtectedSources). For an evaluation project the
material that scan must cover is not whatever a caller passes: it is resolved here from records whose authority is
checked here, and declared once, durably, as `record:protected_inputs <project>` (format FORMAT):

* the project's own evaluation data (immutable since creation by the trial runner, asmh.core evaluation): the protocol
  digest, the slice and the arm;
* the protocol: its digest must be the project's (asmh.evals protocol_digest); it names the slice's tasks and the
  slice's QA-attested manifest (template digest + obligation digests);
* the owner-signed trial preregistration (asmh.evals verify_preregistration with the owner trust): same protocol,
  the slice, and for every task the frozen grader's hidden suite digest and hidden criteria digest;
* the evaluation service's held-out corpus (the Z6 store: `held_out(task) -> {"files": {path: bytes}, "criteria":
  [ids]}`, the evaluator's authenticated loader): every task's files must hash to the preregistered suite digest
  (`hidden_suite_digest`) and its criterion ids to the preregistered criteria digest; nothing empty, nothing
  substituted;
* the human QA's signed pre-attestation (asmh.verify verify_attestation against the owner-provisioned QA signer
  register): made under this protocol digest for this slice, for EVALUATION projects, over exactly the template and
  obligations the protocol registers; its reference criterion content is the QA reference material;
* D's protected test store of the project (read as the verification controller): its suite digest at declaration.

The declaration binds all of these (digests only, never material) and carries its own `declaration_digest`. It is
frozen once the trial has started (the project has an execution run or a trial authorization): a different
declaration is then refused, the same one is a no-op. Only the trial conductor or trial runner service declares it.

`ProtectedSources(require_declaration=True)` accepts only such a declaration and checks the material it scans against
it; every run's scan record (record:context_scan) names the declaration digest, and `context_scan_problems` finds the
worker runs of a project whose scan evidence is missing or names another declaration. Text scanning remains a
defence in depth: the primary separation is that protected material is never mounted into a builder sandbox and D's
store refuses any reader but the controller and reviewers.
"""
from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import Any, Callable, Mapping, Sequence

from asmh.core.api import thaw
from asmh.core.interfaces import PolicyDenied, record_digest

FORMAT = "asmh-protected-inputs/2"
DECLARATION = "protected_inputs"
DECLARERS = frozenset({("asmh-trial-conductor", "service"), ("asmh-trial-runner", "service")})
WORKER_EXEMPT_KINDS = frozenset({"VERIFICATION_JOB"})       # the assurance job sees its own inputs (AUTH-4)


def hidden_suite_digest(files: Mapping[str, bytes]) -> str:
    """The digest a preregistration names for one task's hidden suite: over (path, sha256 of the bytes)."""
    return record_digest({str(p): "sha256:" + hashlib.sha256(bytes(b)).hexdigest() for p, b in sorted(files.items())})


def hidden_criteria_digest(criterion_ids: Sequence[str]) -> str:
    """As asmh.evals results.criteria_digest: the public digest of a task's hidden criterion ids."""
    return record_digest(sorted(str(c) for c in criterion_ids))


def _material_digest(items: Sequence[str | bytes]) -> dict[str, Any]:
    h = hashlib.sha256()
    for x in items:
        b = x if isinstance(x, (bytes, bytearray)) else str(x).encode()
        h.update(hashlib.sha256(b).digest())
    return {"count": len(items), "digest": "sha256:" + h.hexdigest()}


@dataclass(frozen=True)
class ResolvedProtectedInputs:
    """The declaration (what is recorded) and the material it was resolved from (what the scan reads)."""
    declaration: Mapping[str, Any]
    qa_reference: tuple[str, ...]
    grader_material: tuple[bytes, ...]

    @property
    def digest(self) -> str:
        return str(self.declaration["declaration_digest"])


def resolve_protected_inputs(engine: Any, project_id: str, *, protocol: Mapping[str, Any],
                             preregistration: Mapping[str, Any], owner_trust: Any,
                             qa_attestation: Mapping[str, Any], qa_register: Any,
                             held_out: Callable[[str], Mapping[str, Any]], protected_store: Any,
                             controller: Mapping[str, str]) -> ResolvedProtectedInputs:
    """Resolve and check every source (see the module docstring); PolicyDenied names the first problem."""
    from asmh.evals.api import protocol_digest, verify_preregistration
    from asmh.verify.api import verify_attestation
    with engine.store.read() as u:
        prj = u.projections.get("project", project_id)
    ev = dict(thaw(prj.data).get("evaluation") or {}) if prj is not None else {}
    if not ev:
        raise PolicyDenied(f"{project_id} is not an evaluation project: no protected-input declaration")
    slice_id, arm, pd = ev.get("slice"), ev.get("arm"), ev.get("protocol_digest")
    if not slice_id:
        raise PolicyDenied(f"evaluation project {project_id} names no protocol slice")
    if protocol_digest(protocol) != pd:
        raise PolicyDenied(f"the protocol is not the one evaluation project {project_id} was created under")
    sl = next((s for s in protocol.get("slices") or () if s.get("id") == slice_id), None)
    if sl is None:
        raise PolicyDenied(f"protocol has no slice {slice_id}")
    a = protocol.get("analysis") or {}
    arms = {a.get("candidate"), *(a.get("comparisons") or ()), *(x.get("id") for x in sl.get("ablations") or ())}
    if arm not in arms:
        raise PolicyDenied(f"arm {arm} is not an arm of slice {slice_id}")
    tasks = sorted(sl.get("tasks") or ())
    if not tasks:
        raise PolicyDenied(f"slice {slice_id} has no tasks: nothing to declare")

    pre = verify_preregistration(preregistration, owner_trust, protocol)      # owner signature, protocol, M03
    if pre.protocol_digest != pd or slice_id not in pre.slices:
        raise PolicyDenied(f"the preregistration is not for protocol {pd} slice {slice_id}")
    suites = dict(thaw(pre.grading).get("suites") or {})
    grader, by_task = [], {}
    for t in tasks:
        want = suites.get(t)
        if not isinstance(want, Mapping):
            raise PolicyDenied(f"the preregistration freezes no hidden suite for task {t}")
        got = held_out(t)
        files = dict((got or {}).get("files") or {})
        crits = list((got or {}).get("criteria") or ())
        if not files or not crits:
            raise PolicyDenied(f"the held-out corpus has no hidden suite or criteria for task {t} (an empty corpus is "
                               "never the registered one)")
        if hidden_suite_digest(files) != want.get("suite_digest"):
            raise PolicyDenied(f"task {t}: the held-out suite is not the preregistered one (substituted)")
        if hidden_criteria_digest(crits) != want.get("criteria_digest"):
            raise PolicyDenied(f"task {t}: the hidden criteria are not the preregistered ones (missing or added "
                               "criterion)")
        grader += [bytes(files[p]) for p in sorted(files)]
        by_task[t] = {"suite_digest": want["suite_digest"], "criteria_digest": want["criteria_digest"]}

    problems = verify_attestation(qa_attestation, qa_register)
    if problems:
        raise PolicyDenied("QA pre-attestation: " + "; ".join(problems))
    body = thaw(dict(qa_attestation["body"]))
    reg = dict(sl.get("qa_manifest") or {})
    if body.get("protocol_digest") != pd or (body.get("scope") or {}) != {"slice": slice_id, "projects": "EVALUATION"}:
        raise PolicyDenied("the QA pre-attestation is not for this protocol, slice and evaluation projects")
    if reg.get("status") != "QA_ATTESTED" or body.get("template_digest") != reg.get("template_digest") \
            or sorted((body.get("obligations") or {}).values()) != sorted(reg.get("obligation_digests") or ()):
        raise PolicyDenied("the QA pre-attestation does not cover exactly the manifest the protocol registers")
    criteria = dict(body.get("criteria") or {})
    if not criteria or any(not all(str((c or {}).get(f, "")).strip() for f in ("given", "when", "then"))
                           for c in criteria.values()):
        raise PolicyDenied("the QA pre-attestation lacks reference criterion content")
    qa = [f"{c['given']}\n{c['when']}\n{c['then']}" for _, c in sorted(criteria.items())]

    if protected_store is None:
        raise PolicyDenied(f"no protected test store for project {project_id}")
    tests = list(protected_store.inventory(controller, purpose="PROTECTED_INPUT_DECLARATION")) \
        if callable(getattr(protected_store, "inventory", None)) else None
    if tests is None:
        raise PolicyDenied("the protected store offers no inventory read (D ws-d-cp23b)")
    data = {"format": FORMAT, "project_id": project_id, "protocol_digest": pd, "slice": slice_id, "arm": arm,
            "preregistration": pre.digest, "qa_attestation": record_digest(body), "tasks": by_task,
            "qa_reference_criteria": _material_digest(qa), "grader_material": _material_digest(grader),
            "protected_store": {"suite_digest": protected_store.suite_digest(), "tests": len(tests)}}
    data["declaration_digest"] = record_digest(data)
    return ResolvedProtectedInputs(data, tuple(qa), tuple(grader))


def declare_protected_inputs_from_records(engine: Any, project_id: str, *, actor: Mapping[str, str],
                                          **sources: Any) -> ResolvedProtectedInputs:
    """Resolve (resolve_protected_inputs) and record the project's declaration. A restart with the same declaration
    changes nothing; a different one is refused once the trial has started."""
    if (str(actor.get("id")), str(actor.get("kind"))) not in DECLARERS:
        raise PolicyDenied(f"{actor.get('kind')}:{actor.get('id')} may not declare protected inputs (only the trial "
                           "conductor or runner service)")
    res = resolve_protected_inputs(engine, project_id, **sources)
    with engine.store.read() as u:
        cur = u.projections.get(f"record:{DECLARATION}", project_id)
        started = any(r.data.get("project_id") == project_id for r in u.projections.list("execution_run")) or any(
            p.data.get("project_id") == project_id for p in u.projections.list("record:trial_authorization"))
    if cur is not None and thaw(cur.data).get("declaration_digest") == res.digest:
        return res
    if cur is not None and started:
        raise PolicyDenied(f"project {project_id}: the protected-input declaration is frozen once the trial has "
                           "started; a replacement is refused")
    engine.put_record(DECLARATION, project_id, dict(res.declaration), project_id=project_id, actor=dict(actor),
                      idempotency_key="protected-inputs:" + res.digest[7:39],
                      expected_version=0 if cur is None else cur.version)
    return res


def context_scan_problems(store: Any, project_id: str) -> list[str]:
    """Worker runs of the project whose context-scan evidence is missing, or does not name the project's current
    declaration (digest and per-source digests). Empty = every applicable run is bound to the declaration."""
    with store.read() as u:
        decl = u.projections.get(f"record:{DECLARATION}", project_id)
        d = thaw(decl.data) if decl is not None else {}
        if d.get("format") != FORMAT:
            return [f"project {project_id} has no authenticated protected-input declaration"]
        out = []
        for r in u.projections.list("execution_run"):
            if r.data.get("project_id") != project_id:
                continue
            task = u.projections.get("task", r.data.get("task_id"))
            if task is None or task.data.get("kind") in WORKER_EXEMPT_KINDS:
                continue
            if r.state == "REQUESTED":            # no context is built before the start
                continue
            scan = u.projections.get("record:context_scan", r.entity_id)
            s = thaw(scan.data) if scan is not None else {}
            if not s:
                out.append(f"run {r.entity_id}: no context-scan evidence")
                continue
            b = (s.get("binding") or {}).get("declaration") or {}
            inv = s.get("inventory") or {}
            if b.get("digest") != d["declaration_digest"]:
                out.append(f"run {r.entity_id}: its scan names declaration {b.get('digest')}, not the project's")
            elif any(inv.get(k) != d.get(k) for k in ("qa_reference_criteria", "grader_material")):
                out.append(f"run {r.entity_id}: its scan inventory differs from the declaration")
    return out
