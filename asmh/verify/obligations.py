"""Expected obligation sets and obligation completeness (LLD C13.15, C13.16; SR-10; FR-VR-23; S1.16.4).

* `expected_obligations(compilation, criteria, frozen)` is every test obligation of the CURRENT accepted design
  compilation that covers one of the task's criteria, plus every obligation frozen on the task at lease time (review
  RV9-H08-a: frozen obligations are never removed by a later compilation). Tier 2 obligations require the
  CONTROLLER_OBSERVED channel. The compilation schema has no `mandatory` flag on a test obligation, so every
  compiled obligation is mandatory.
* `derive_obligations` recomputes `missing`, `complete` and `mandatory_pass` from the expected set and the observed
  evidence (SR-10): only CURRENT observations of the CURRENT candidate count; candidate-reported results never
  satisfy an obligation that requires controller observation; an empty expected set is never complete (INV-14: for
  IMPLEMENTATION and REPAIR tasks it means the design is incomplete and blocks T12).
* `build_obligation_set` produces the K5 `obligation-set` artifact with the derived fields filled in by the
  controller (never by an agent); `check_obligation_set` refuses a record whose derived fields disagree.
* `verification_outcome` is the verification decision for a candidate: any missing obligation fails verification
  (FR-VR-23), whatever the individual test results say.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable, Iterable, Mapping

from asmh.core.api import RUNTIME_PHASE, AsmhError, ValidationError, says_none

CONTROLLER = "CONTROLLER_OBSERVED"
CANDIDATE = "CANDIDATE_REPORTED"
BUILD_TASK_KINDS = ("IMPLEMENTATION", "REPAIR")


HTTP_VERBS = ("GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS")


def _path_of(text: Any) -> str | None:
    """The fixed path of an HTTP binding written as "/p", "VERB /p", a URL or "/p?query": no query or fragment, and cut
    before the first pattern segment ({id}, <id>, :id, or a wildcard such as * or *.json): "/*" is "/" (any path),
    "/files/*" is "/files" (any path under it). None when the text holds no path."""
    from urllib.parse import urlsplit
    if not isinstance(text, str) or not text.strip():
        return None
    w = text.split()
    t = w[1] if len(w) >= 2 and w[0].upper() in HTTP_VERBS else w[0]
    path = urlsplit(t).path if "://" in t else t.split("?", 1)[0].split("#", 1)[0]
    if not path.startswith("/"):
        return None
    keep = []
    for seg in path.split("/")[1:]:
        if seg.startswith((":", "<")) or "{" in seg or "*" in seg:
            break
        keep.append(seg)
    return ("/" + "/".join(keep)).rstrip("/") or "/"


def http_paths(interface: Mapping) -> list[str]:
    """Every fixed HTTP path an APPROVED design interface names, from the same sources ``served_over_network`` reads:
    signature path/route/url/http, the interface's own ``http`` binding, and "VERB /path" operations (signature
    operation, semantics operation, name). One reader for both, so a served interface's operation is always nameable."""
    sig = interface.get("signature") if isinstance(interface.get("signature"), Mapping) else {}
    sem = interface.get("semantics") if isinstance(interface.get("semantics"), Mapping) else {}
    texts: list[Any] = [sig.get(k) for k in ("path", "route", "url")]
    for h in (sig.get("http"), interface.get("http")):
        if isinstance(h, Mapping):
            texts += [h.get(k) for k in ("path", "route", "url")]
        else:
            texts.append(h)
    for op in (sig.get("operation"), sem.get("operation"), interface.get("name")):
        w = str(op or "").split()
        if w and w[0].upper() in HTTP_VERBS:
            texts.append(op)
    return list(dict.fromkeys(p for p in map(_path_of, texts) if p))


def served_over_network(interface: Mapping) -> bool:
    """Whether an APPROVED design interface is reachable through the running service (an HTTP binding, method or path, or
    an operation named by an HTTP verb): such an interface is never CLI-only, whatever kind it is labelled (CR-0018)."""
    sig = interface.get("signature") if isinstance(interface.get("signature"), Mapping) else {}
    sem = interface.get("semantics") if isinstance(interface.get("semantics"), Mapping) else {}
    if any(k in sig for k in ("method", "path", "http", "route", "url")) or isinstance(interface.get("http"), Mapping):
        return True
    for op in (sig.get("operation"), sem.get("operation"), interface.get("name")):
        w = str(op or "").split()
        if w and w[0].upper() in HTTP_VERBS:
            return True
    return bool(http_paths(interface))


def is_tested_command(interface: Mapping, *, phase: int = RUNTIME_PHASE) -> bool:
    """Owner decision 3 of 2026-12-24: a command the controller's test host runs in a protected test: a CLI_COMMAND the APPROVED design
    binds to C or C++ (what the phase 2 toolchain sandbox builds; phase 1 refuses such a design) and declares pure, without state
    effects. A command that writes, installs or packages keeps CR-0018's journey. ``phase``: the phase
    the control plane is deployed at; in phase 1 every command keeps that journey (there is no test host)."""
    binding = interface.get("binding") if isinstance(interface.get("binding"), Mapping) else {}
    sem = interface.get("semantics") if isinstance(interface.get("semantics"), Mapping) else {}
    return (phase >= 2 and interface.get("kind") == "CLI_COMMAND" and str(binding.get("language")).lower() in ("c", "cpp")
            and sem.get("pure") is True and sem.get("state_effects") == [])


def cli_only_criteria(interfaces: Iterable[Mapping] | None, *, phase: int = RUNTIME_PHASE) -> frozenset[str]:
    """CR-0018: the :func:`command_criteria` that only the product-validation journey verifies: all but those whose every command
    protected tests run (:func:`is_tested_command`); these are planned, tested and verified like any other criterion."""
    its = [i for i in interfaces or () if isinstance(i, Mapping)]
    return frozenset(c for c in command_criteria(its) if not all(
        is_tested_command(i, phase=phase) for i in its if c in map(str, i.get("realises") or ())))


def command_criteria(interfaces: Iterable[Mapping] | None) -> frozenset[str]:
    """CR-0018: criteria whose realising interfaces in the APPROVED design are all CLI_COMMAND interfaces the running
    service does not expose (packaging, build and install scripts). They are verified by a mandatory controller-observed
    product-validation journey (cli step, then the file it writes), not by a protected test."""
    realisers: dict[str, list[Mapping]] = {}
    for i in interfaces or ():
        if isinstance(i, Mapping):
            for c in i.get("realises") or ():
                realisers.setdefault(str(c), []).append(i)
    return frozenset(c for c, its in realisers.items()
                     if its and all(i.get("kind") == "CLI_COMMAND" and not served_over_network(i) for i in its))


def cli_only_obligation(obligation: Mapping, cli_only: Iterable[str]) -> bool:
    """An obligation all of whose criteria are CLI-only (CR-0018): no protected test is ordered for it and it is not part
    of a build task's T12 expected set; the product-validation journey covers it."""
    crit = set(obligation.get("criteria") or ())
    return bool(crit) and crit <= set(cli_only)


def expected_obligations(compilation: Mapping | None, criteria: Iterable[str],
                         frozen: Iterable[Mapping] = ()) -> list[dict]:
    """K5 obligation-set `expected[]` for a task with `criteria`, from the accepted design compilation record."""
    crit = set(criteria)
    out: dict[str, dict] = {}
    for o in (compilation or {}).get("test_obligations", []) if compilation else []:
        if set(o.get("criteria", [])) & crit:
            out[o["id"]] = {"id": o["id"], "kind": "CRITERION", "ref": ",".join(sorted(set(o["criteria"]) & crit)),
                            "mandatory": True, "requires_controller_observation": o.get("tier") == 2,
                            # CR-0020: the settings its tests launch the candidate with (B's currency check reads it)
                            **({"launch_settings": sorted(o["launch_settings"])} if o.get("launch_settings") else {}),
                            # CR-0022: side-effecting obligations (B's T12 guard needs the disk observation for them)
                            **({"side_effects": sorted(map(str, se))} if (se := [
                                x for x in ((o.get("contract") or {}).get("expected") or {}).get("side_effects") or ()
                                if not says_none(x)]) else {})}
    for f in frozen:                       # frozen at lease: kept even if a later compilation drops or weakens them
        cur = out.get(f["id"])
        if cur is None:
            out[f["id"]] = dict(f)
        else:                              # never weaker than either version
            if f.get("launch_settings") and sorted(f["launch_settings"]) != cur.get("launch_settings"):
                cur["launch_settings"] = sorted(set(cur.get("launch_settings") or ()) | set(f["launch_settings"]))
            if f.get("side_effects"):
                cur["side_effects"] = sorted(set(cur.get("side_effects") or ()) | set(f["side_effects"]))
            cur["mandatory"] = cur["mandatory"] or bool(f["mandatory"])
            cur["requires_controller_observation"] = (cur["requires_controller_observation"]
                                                      or bool(f["requires_controller_observation"]))
    return [out[k] for k in sorted(out)]


BUILDER_KINDS = ("IMPLEMENTATION", "REPAIR")


def downstream_criteria(tasks: Mapping[str, Mapping], task_id: str) -> set[str]:
    """Criteria realised by the build tasks of ``tasks`` that depend, directly or transitively, on ``task_id``."""
    down, frontier = set(), {task_id}
    while frontier:
        frontier = {t for t, d in tasks.items() if t not in down and t != task_id and frontier & set(d.get("depends_on") or ())}
        down |= frontier
    return {c for t in down if tasks[t].get("kind") in BUILDER_KINDS for c in tasks[t].get("acceptance_criteria_refs") or ()}


def expected_of(tasks: Mapping[str, Mapping], compilation: Mapping, task_id: str, *, phase: int = RUNTIME_PHASE) -> list[dict]:
    """The obligations that the build task ``task_id`` of ``tasks`` (the project's tasks in force) must verify. The rule
    is asmh.verify.build_jobs.task_expected's; the verification controller's service applies it too (asmh/verify/controller_approved.py)."""
    task = tasks[task_id]
    criteria = tuple(task.get("acceptance_criteria_refs") or ())
    cli_only = cli_only_criteria(compilation.get("interfaces"), phase=phase)
    # CR-0018: obligations of CLI-only criteria are satisfied only by the MERGE_CANDIDATE product-validation journey
    covers = {o["id"]: set(o.get("criteria") or ()) for o in compilation.get("test_obligations") or [] if not cli_only_obligation(o, cli_only)}
    full = [e for e in expected_obligations(compilation, criteria) if e["id"] in covers]
    later = downstream_criteria(tasks, task_id) - set(criteria)
    return [e for e in full if not covers[e["id"]] & later] or full


@dataclass(frozen=True)
class ObligationDerivation:
    missing: tuple[str, ...]
    complete: bool
    mandatory_pass: bool
    failing: tuple[str, ...]           # mandatory obligations observed but not all PASS
    ignored: tuple[str, ...]           # observations that could not count, with the reason


def derive_obligations(expected: Iterable[Mapping], observed: Iterable[Mapping],
                       current_candidate: Mapping | None = None) -> ObligationDerivation:
    """SR-10. `observed[]` items are K5 obligation-set observations; with `current_candidate` an observation that
    names another candidate (`candidate` key: source_commit) is not current."""
    exp = list(expected)
    ids = [e["id"] for e in exp]
    if len(ids) != len(set(ids)):
        raise ValidationError("expected obligation set lists an obligation twice")
    byid = {e["id"]: e for e in exp}
    got: dict[str, list[Mapping]] = {}
    ignored = []
    for o in observed:
        oid = o["obligation_id"]
        if oid not in byid:
            ignored.append(f"{o['evidence_id']}: obligation {oid} is not expected")
            continue
        if not o["current"]:
            ignored.append(f"{o['evidence_id']}: not CURRENT")
            continue
        if current_candidate is not None and o.get("candidate", current_candidate["source_commit"]) != \
                current_candidate["source_commit"]:
            ignored.append(f"{o['evidence_id']}: evidence of another candidate")
            continue
        if byid[oid]["requires_controller_observation"] and o["channel"] != CONTROLLER:
            ignored.append(f"{o['evidence_id']}: {o['channel']} cannot satisfy {oid} (controller observation required)")
            continue
        got.setdefault(oid, []).append(o)
    missing, failing = [], []
    for e in exp:
        g = got.get(e["id"], [])
        if not g:
            missing.append(e["id"])
        elif e["mandatory"] and not all(x["outcome"] == "PASS" for x in g):
            failing.append(e["id"])
    complete = not missing and len(exp) > 0
    mand_missing = any(byid[m]["mandatory"] for m in missing)
    mandatory_pass = complete and not failing and not mand_missing
    return ObligationDerivation(tuple(missing), complete, mandatory_pass, tuple(failing), tuple(ignored))


def resolved_observations(observed: Iterable[Mapping], store: Any, current: Any, *, candidate: str | None,
                          evidence_status: Callable[[Mapping, Any, Iterable[str]], str]) -> list[dict]:
    """Review A08: the obligation guards (obligations_complete, mandatory_obligations_pass) must not trust the
    obligation-set marker. Every observation, whatever its channel, is re-resolved in B's signed evidence store; it keeps
    ``current`` True only if the record verifies on read, is CURRENT now, names the set's candidate and carries the
    observation's outcome and channel. Anything else is ``current`` False with the reason (``resolution``), so
    ``verification_outcome`` treats it as missing (INV-14: CURRENT signed evidence for every expected obligation).
    No store: nothing resolves (fail closed)."""
    out = []
    try:
        revoked = set(store.revoked_ids()) if store is not None else None
    except AsmhError:
        revoked = None
    for o in observed:
        o = dict(o)
        why = None
        if store is None or revoked is None:
            why = "no readable evidence store (fail closed)"
        else:
            try:
                rec = store.get(o.get("evidence_id"))
            except AsmhError as e:
                rec, why = None, f"not signed evidence in the store ({type(e).__name__})"
            if rec is not None:
                status = evidence_status(rec, current, revoked)
                if status != "CURRENT":
                    why = status
                elif candidate is None or rec["subject"]["source_commit"] != candidate or \
                        o.get("candidate", candidate) != candidate:
                    why = "evidence of another candidate"
                elif rec["result"]["outcome"] != o.get("outcome"):
                    why = f"observation claims {o.get('outcome')}, signed evidence says {rec['result']['outcome']}"
                elif (rec.get("observation") or {}).get("channel") != o.get("channel"):
                    why = "observation channel differs from the signed record"
        if why:
            o["current"], o["resolution"] = False, why
        out.append(o)
    return out


def build_obligation_set(*, project_id: str, version: int, created_at: str, task_id: str, candidate: Mapping,
                         expected: list[dict], observed: list[dict], controller_run: str | None = None) -> dict:
    """K5 obligation-set artifact, derived fields computed here (the controller is the only producer)."""
    d = derive_obligations(expected, observed)
    prod = {"principal": {"id": "asmh-verification-controller", "kind": "service"}, "task_id": task_id}
    if controller_run:
        prod["run_id"] = controller_run
    rec = {"artifact_type": "ObligationSet", "schema_version": "1.0.0-draft.3", "project_id": project_id,
           "version": version, "created_at": created_at, "produced_by": prod, "task_id": task_id,
           "candidate": dict(candidate), "expected": [dict(e) for e in expected],
           "observed": [{k: v for k, v in o.items() if k not in ("candidate",)} for o in observed],
           "missing": list(d.missing), "complete": d.complete, "mandatory_pass": d.mandatory_pass}
    _validate(rec)
    return rec


def _validate(rec: Mapping) -> None:
    """K5 obligation-set with the CR-0020 overlay (expected launch_settings, observed launch_configuration_digest)."""
    from asmh.verify.launch import schema_errors
    errs = schema_errors("obligation-set", rec)
    if errs:
        raise ValidationError(f"not a valid K5 obligation-set: {errs[:3]}")


def check_obligation_set(rec: Mapping, task_kind: str | None = None) -> list[str]:
    """SR-10 on a stored or proposed record: schema, derived fields recomputed, non-empty set for build tasks."""
    _validate(dict(rec))
    d = derive_obligations(rec["expected"], rec["observed"])
    e = []
    if task_kind in BUILD_TASK_KINDS and not rec["expected"]:
        e.append("SR-10: empty expected obligation set for an IMPLEMENTATION or REPAIR task (design incomplete)")
    for k, v in (("missing", list(d.missing)), ("complete", d.complete), ("mandatory_pass", d.mandatory_pass)):
        if rec[k] != v:
            e.append(f"SR-10: {k}={rec[k]!r} but derived {v!r}")
    if rec["produced_by"]["principal"] != {"id": "asmh-verification-controller", "kind": "service"}:
        e.append("SR-10: obligation sets are produced only by the verification controller")
    return e


@dataclass(frozen=True)
class VerificationOutcome:
    outcome: str                       # PASS | FAIL
    reasons: tuple[str, ...]
    guards: Mapping[str, bool]         # K2 T12 guards obligations_complete, mandatory_obligations_pass
    failing: tuple[str, ...] = ()      # mandatory obligations with current evidence that is not all PASS (N4-03)


def verification_outcome(expected: Iterable[Mapping], observed: Iterable[Mapping], task_kind: str,
                         current_candidate: Mapping | None = None) -> VerificationOutcome:
    exp = list(expected)
    d = derive_obligations(exp, observed, current_candidate)
    r = []
    if not exp and task_kind not in BUILD_TASK_KINDS:
        # reference kernel obligations_complete / mandatory_obligations_pass: a task kind without build obligations whose
        # expected set is empty has nothing to be missing or failing (C13.2: no test obligation covers it)
        return VerificationOutcome("PASS", ("expected obligation set is empty (non-build kind)",) + d.ignored,
                                   {"obligations_complete": True, "mandatory_obligations_pass": True})
    if not exp:
        r.append("expected obligation set is empty" + (" (design incomplete, INV-14)" if task_kind in BUILD_TASK_KINDS
                                                       else ""))
    if d.missing:
        r.append(f"missing obligations {list(d.missing)}")
    if d.failing:
        r.append(f"mandatory obligations not PASS {list(d.failing)}")
    ok = d.complete and d.mandatory_pass
    return VerificationOutcome("PASS" if ok else "FAIL", tuple(r) + d.ignored,
                               {"obligations_complete": d.complete, "mandatory_obligations_pass": d.mandatory_pass},
                               tuple(d.failing))
