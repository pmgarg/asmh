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

FORMAT = "asmh-protected-inputs/3"         # /3 (CP17-05): bound to the exact trial authorization
DECLARATION = "protected_inputs"
DECLARERS = frozenset({("asmh-trial-conductor", "service"), ("asmh-trial-runner", "service")})
SCAN_WRITER = {"id": "asmh-context-builder", "kind": "service"}   # the only writer of record:context_scan
SCAN_RECORD = "context_scan"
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
                             controller: Mapping[str, str], authorization: Any = None) -> ResolvedProtectedInputs:
    """Resolve and check every source (see the module docstring); PolicyDenied names the first problem.

    `authorization` (CP17-05): the trial's verified asmh.evals TrialAuthorization. With it the declaration is bound
    to the exact authorized execution: the project's trial and arm, the protocol and slice, the SAME preregistration
    (its digest and batch: a second batch's preregistration under the same protocol is refused), the trial's task,
    index, frozen grader and hidden suite, and the QA manifest it was authorized under. Without it the declaration
    records `authorization: None`, which `declaration_problems(..., authorization=a)` refuses: a registered
    (qualified) execution needs the bound declaration."""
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
    bound = None
    if authorization is not None:
        bound = _authorization_binding(authorization, ev, pd, slice_id, arm, pre)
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
    if bound is not None:
        t = bound["task"]
        if t not in by_task or dict(by_task[t]) != {"suite_digest": bound["grading"]["suite"].get("suite_digest"),
                                                   "criteria_digest": bound["grading"]["suite"].get("criteria_digest")}:
            raise PolicyDenied(f"the trial's authorized hidden suite for task {t} is not the declared one (CP17-05)")
        if bound["grading"].get("grader") != (thaw(pre.grading) or {}).get("grader"):
            raise PolicyDenied("the trial's authorized grader is not the preregistered one (CP17-05)")
        if dict(bound["qa_manifest"]) != reg:
            raise PolicyDenied("the trial was authorized under another QA manifest than the slice's (CP17-05)")
    data = {"format": FORMAT, "project_id": project_id, "protocol_digest": pd, "slice": slice_id, "arm": arm,
            "batch_id": pre.batch_id, "authorization": bound,
            "preregistration": pre.digest, "qa_attestation": record_digest(body), "tasks": by_task,
            "qa_reference_criteria": _material_digest(qa), "grader_material": _material_digest(grader),
            "protected_store": {"suite_digest": protected_store.suite_digest(), "tests": len(tests)}}
    data["declaration_digest"] = record_digest(data)
    return ResolvedProtectedInputs(data, tuple(qa), tuple(grader))


def _authorization_binding(a: Any, ev: Mapping[str, Any], pd: str, slice_id: str, arm: str,
                           pre: Any) -> dict[str, Any]:
    """What of the trial's authorization the declaration binds; PolicyDenied when it is not this exact trial."""
    if not getattr(a, "verified", False) or not str(getattr(a, "digest", "")).startswith("sha256:"):
        raise PolicyDenied("the trial authorization is not a verified, unaltered authorization (CP17-05)")
    if (a.trial_id, a.arm) != (ev.get("trial_id"), arm):
        raise PolicyDenied(f"the authorization is for trial {a.trial_id} arm {a.arm}, not this project's "
                           f"{ev.get('trial_id')} arm {arm} (CP17-05)")
    if (a.protocol_digest, a.slice_id) != (pd, slice_id):
        raise PolicyDenied("the authorization is for another protocol or slice than the project's (CP17-05)")
    if a.preregistration_digest != pre.digest or a.batch_id != pre.batch_id:
        raise PolicyDenied(f"the preregistration {pre.digest} (batch {pre.batch_id}) is not the one trial {a.trial_id} "
                           f"was authorized under ({a.preregistration_digest}, batch {a.batch_id}): two "
                           "preregistrations under one protocol are never mixed (CP17-05)")
    e = pre.entry(a.trial_id)
    if e is None or (e.get("task"), e.get("arm"), int(e.get("index", -1))) != (a.task, a.arm, int(a.index)):
        raise PolicyDenied(f"trial {a.trial_id} is not that task, arm and index in the preregistered inventory (CP17-05)")
    return {"digest": a.digest, "trial_id": a.trial_id, "batch_id": a.batch_id, "task": a.task, "index": int(a.index),
            "preregistration_digest": a.preregistration_digest, "grading": thaw(a.grading),
            "qa_manifest": thaw(a.qa_manifest)}


def _history(u: Any, project_id: str, record_type: str) -> dict[str, list[dict[str, Any]]]:
    """Every version of every record:<record_type> of the project, oldest first: {id: [{data, actor, version}]}."""
    out: dict[str, list[dict[str, Any]]] = {}
    for ev in u.events.since(0, project_id=project_id):
        pr = ((ev.payload or {}).get("projection") or {})
        if pr.get("entity_type") != f"record:{record_type}":
            continue
        a = thaw(ev.envelope.get("actor")) or {}
        out.setdefault(str(pr.get("entity_id")), []).append(
            {"data": thaw(pr.get("data") or {}), "actor": (str(a.get("id")), str(a.get("kind"))),
             "version": pr.get("version")})
    return out


def declaration_problems(store: Any, project_id: str, *, authorization: Any = None) -> list[str]:
    """CP17-05: why the project's protected-input declaration is not the authoritative, immutable one (empty = it is).
    From the event history, not the latest projection: exactly one version, written by the trial conductor or runner,
    format FORMAT, its declaration digest recomputes, for this project's evaluation (protocol, trial, arm). With
    `authorization` (a registered execution) it must be bound to exactly that authorization."""
    with store.read() as u:
        hist = _history(u, project_id, DECLARATION).get(project_id) or []
        prj = u.projections.get("project", project_id)
    if not hist:
        return [f"project {project_id} has no protected-input declaration"]
    out: list[str] = []
    if len(hist) != 1:
        out.append(f"project {project_id}: the protected-input declaration has {len(hist)} versions (it is written once)")
    if any(h["actor"] not in DECLARERS for h in hist):
        out.append(f"project {project_id}: a protected-input declaration version was written by "
                   f"{sorted({':'.join(h['actor']) for h in hist if h['actor'] not in DECLARERS})}, not the trial "
                   "conductor or runner")
    d = {k: v for k, v in hist[-1]["data"].items() if k != "project_id"}
    d["project_id"] = hist[-1]["data"].get("project_id")
    if d.get("format") != FORMAT:
        return out + [f"project {project_id}: the declaration is not format {FORMAT} (resolved from authenticated "
                      "records and bound to the trial authorization)"]
    body = {k: v for k, v in d.items() if k != "declaration_digest"}
    if record_digest(body) != d.get("declaration_digest"):
        out.append(f"project {project_id}: the declaration's digest does not recompute (altered)")
    ev = dict(thaw(prj.data).get("evaluation") or {}) if prj is not None else {}
    if (d.get("protocol_digest"), d.get("slice"), d.get("arm")) != (ev.get("protocol_digest"), ev.get("slice"),
                                                                     ev.get("arm")):
        out.append(f"project {project_id}: the declaration is not for this evaluation project's protocol, slice and arm")
    b = d.get("authorization") or {}
    if b and b.get("trial_id") != ev.get("trial_id"):
        out.append(f"project {project_id}: the declaration is bound to trial {b.get('trial_id')}, not this project's")
    if authorization is not None:
        if not b:
            out.append(f"project {project_id}: the declaration is not bound to a trial authorization (CP17-05)")
        elif (b.get("digest"), b.get("preregistration_digest"), b.get("batch_id"), b.get("task")) != (
                getattr(authorization, "digest", None), getattr(authorization, "preregistration_digest", None),
                getattr(authorization, "batch_id", None), getattr(authorization, "task", None)) \
                or d.get("preregistration") != getattr(authorization, "preregistration_digest", None):
            out.append(f"project {project_id}: the declaration is bound to another authorization, batch, task or "
                       "preregistration than the trial's (CP17-05)")
    return out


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
    if cur is not None:
        probs = declaration_problems(engine.store, project_id)
        if probs:
            raise PolicyDenied(f"project {project_id}: the existing protected-input declaration is not authoritative; "
                               "it is never replaced (CP17-05)", issues=probs)
        if thaw(cur.data).get("declaration_digest") == res.digest:
            return res                                  # a restart with the same records: nothing changes
        raise PolicyDenied(f"project {project_id}: the protected-input declaration is immutable: it is frozen once "
                           "the trial has started, and a different declaration is refused (CP17-05)")
    engine.put_record(DECLARATION, project_id, dict(res.declaration), project_id=project_id, actor=dict(actor),
                      idempotency_key="protected-inputs:" + res.digest[7:39], expected_version=0)
    return res


def started_runs(u: Any, project_id: str) -> set[str]:
    """The project's runs that a committed transition ever brought to STARTING (K2 R03), read from the event history: the state a run ended in does
    not say whether it began. One that was rejected, expired, cancelled or failed before that had no context, no sandbox and no model call (FR-13-9)."""
    seen = (((ev.payload or {}).get("projection") or {}) for ev in u.events.since(0, project_id=project_id))
    return {str(p.get("entity_id")) for p in seen if p.get("entity_type") == "execution_run" and p.get("state") == "STARTING"}


def context_scan_problems(store: Any, project_id: str, *, authorization: Any = None) -> list[str]:
    """Why the project's worker-run context scans are not all bound to its authoritative declaration (empty = they
    are). CP17-05: the declaration itself must pass `declaration_problems` (with `authorization` for a registered
    execution), and EVERY version of every run's record:context_scan is checked, from the event history: written by
    the context builder service only, naming the declaration digest (and the trial authorization it is bound to),
    with the declared inventory. A started worker run without a scan, a scan of a run that is not a worker run of
    this project, a stale version (an earlier declaration) or one by another writer are each a problem."""
    out = declaration_problems(store, project_id, authorization=authorization)
    if out:
        return out
    with store.read() as u:
        d = thaw(u.projections.get(f"record:{DECLARATION}", project_id).data)
        scans = _history(u, project_id, SCAN_RECORD)
        runs = {r.entity_id: r for r in u.projections.list("execution_run") if r.data.get("project_id") == project_id}
        started = started_runs(u, project_id)
        workers = {}
        for rid, r in runs.items():
            task = u.projections.get("task", r.data.get("task_id"))
            if task is not None and task.data.get("kind") not in WORKER_EXEMPT_KINDS:
                workers[rid] = r
    want_auth = (d.get("authorization") or {}).get("digest")
    for rid in sorted(set(scans) - set(workers)):
        out.append(f"context scan {rid}: not a worker run of project {project_id} (foreign or substituted scan)")
    for rid in sorted(workers):
        versions = scans.get(rid) or []
        if not versions:
            if rid in started:                    # no context is built before the start
                out.append(f"run {rid}: no context-scan evidence")
            continue
        for v in versions:
            s = v["data"]
            tag = f"run {rid}: scan v{v['version']}"
            if v["actor"] != (SCAN_WRITER["id"], SCAN_WRITER["kind"]):
                out.append(f"{tag} was written by {':'.join(v['actor'])}, not the context builder (unauthorized)")
                continue
            b = (s.get("binding") or {}).get("declaration") or {}
            inv = s.get("inventory") or {}
            if s.get("run_id") != rid:
                out.append(f"{tag} names run {s.get('run_id')} (substituted)")
            elif b.get("digest") != d["declaration_digest"]:
                out.append(f"{tag} names declaration {b.get('digest')}, not the project's (stale or substituted)")
            elif want_auth is not None and b.get("authorization") != want_auth:
                out.append(f"{tag} is not bound to the trial authorization the declaration names")
            elif any(inv.get(k) != d.get(k) for k in ("qa_reference_criteria", "grader_material")):
                out.append(f"{tag} inventory differs from the declaration")
    return out
