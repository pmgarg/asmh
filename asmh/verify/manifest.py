"""Application runtime manifest registration (S1.18.1; FR-VR-36, LLD C13.23/C13.24, review K01/K02/K07/K08).

The manifest is untrusted data written by the project (often by a coding agent). :class:`RuntimeManifestRegistry` registers a
version only when every rule of the reference kernel's ``register_runtime_manifest`` holds:

* every section is present; the profile names a known category, non-empty known adapters and known oracles;
* the install script is a committed relative path; the product sandbox network is DENY_EXCEPT_DECLARED;
* every check is a valid obligation (oracles.check_spec_errors), every mandatory journey acts and checks an outcome;
* every MANDATORY criterion of an APPROVED requirement is covered by a mandatory obligation that a human with the QA role ATTESTED
  (digest of the obligation, :meth:`attest_obligations`); the manifest's own ``source`` label never counts (RV23-K07-a);
* every specification prohibition is a critical item of a mandatory attested JUDGED code review of the source (P10 §3.3);
* a product whose approved design keeps durable state needs the STATE_MODEL oracle with a write-restart-observe journey (K07);
  otherwise, a product that stores data needs a write-restart-observe obligation;
* obligations name only criteria of known requirements, ids are unique;
* a new version never narrows an earlier one silently (K08): an earlier still-mandatory obligation is unchanged, or REPLACED through
  a listed replacement that keeps its criteria covered, decided by a human with the QA or owner role with a reason; declared
  dependencies, pages and operations are never dropped.

A registered manifest is bound to the requirements digest; :meth:`active` returns it only while that digest is current (a
requirement change makes it STALE and P12 ``runtime_manifest_current`` refuses).
"""
from __future__ import annotations

import copy
import re
import unicodedata
from dataclasses import dataclass, field
from typing import Any, Callable, Iterable, Mapping

from asmh.core.api import PolicyDenied, ValidationError, bytes_digest, canonical_json, named_in, new_id, quotas, record_digest, thaw
from asmh.schemas import k5
from asmh.verify import oracles as OR

# A's capability inventory (CR-0022 owner direction): oracles phase 1 cannot judge are refused at registration, as G4
# refuses timing obligations - latencies in the shared product sandbox are not calibrated, so a bound is noise.
UNCALIBRATED_ORACLES = {
    "TEMPORAL": "timing in the product sandbox is not calibrated, so a time bound or ordering-in-time cannot be judged",
    "PERFORMANCE": "latency and throughput in the product sandbox are not calibrated, so a performance bound cannot be judged",
}
from asmh.verify.obligations import command_criteria
from asmh.verify.partial_views import declaration_problems, operations_of, views_by_entity, views_in_words
from asmh.verify.qa_signers import (PROJECT_FORMAT, REPLACEMENT_FORMAT, QaSignerRegister, persons_problem, signature_valid,
                                    template_digest, template_obligations, verify_attestation)

MANIFEST_KEYS = ("build", "install", "startup", "dependencies", "readiness", "interfaces", "journeys", "resource_budgets",
                 "monitoring", "cleanup", "environment", "profile")
PRODUCT_CATEGORIES = ("WEB_APPLICATION", "SERVICE", "DESKTOP_APPLICATION", "MOBILE_APPLICATION", "CLI_TOOL", "LIBRARY",
                      "SCIENTIFIC_COMPUTATION", "EMBEDDED_OR_PROTOCOL", "DATA_PIPELINE", "ROBOTICS_OR_SIMULATION", "OTHER")
DEPENDENCY_ROLES = ("DATASTORE", "CACHE", "MESSAGE_BUS", "EXTERNAL_READWRITE", "EXTERNAL_READONLY", "STATELESS_SERVICE")
STATELESS_ROLES = ("EXTERNAL_READONLY", "STATELESS_SERVICE", "CACHE")
READ_KINDS = ("list", "get", "read", "search", "health")
PURE_KINDS = ("compute", "convert", "validate", "render", "transform", "calculate")
READ_VERBS = ("GET", "HEAD", "OPTIONS")
NEUTRAL_INTERFACE_KINDS = ("UI_VIEW", "CONFIG_SCHEMA")
ACT_STEPS = ("ui", "api", "cli", "device", "observe")
CHECK_STEPS = ("expect_listed", "expect_stored", "check")
STATE_EXPECTATIONS = ("expect_listed", "expect_stored")
CLI_MAX_TIMEOUT_S = 600
CLI_PLACEHOLDERS = ("{artifact}", "{target}")
QA_ROLES = frozenset({"qa"})
REPLACEMENT_ROLES = frozenset({"qa", "owner"})
QA_REPLACEMENT = ("QA_REPLACEMENT", "approve")                   # the owner's operation (asmh.sched.owner_operations, CR-0091)
REPLACEMENT_REQUEST_FORMAT = "asmh-qa-replacement-request/1"


def digest(obj) -> str:
    return bytes_digest(canonical_json(obj))


# In an outline of a manifest whose checks lie with the verification controller's service (asmh/verify/acceptance_suite.py): the digests of what is
# not here. Taken at its word only where that service runs the product, which knows the whole; refused in every other manifest (:meth:`problems`).
WITHHELD = "withheld"


def withheld(o: Any) -> Mapping[str, str] | None:
    """{obligation, content}: the digests of a check whose content is not here."""
    oracle = o.get("oracle") if isinstance(o, Mapping) else None
    return oracle.get(WITHHELD) if isinstance(oracle, Mapping) else None


def obligation_content(o: Mapping) -> str:
    """The digest of an obligation without the criteria it names and its flag."""
    if (kept := withheld(o)) is not None:
        return str(kept["content"])
    return digest({k: v for k, v in o.items() if k not in ("criteria", "mandatory")})


def obligation_digest(o: Mapping) -> str:
    """What a QA human attests: the obligation (criteria included) without its source label and mandatory flag."""
    if (kept := withheld(o)) is not None:
        return str(kept["obligation"])
    return digest({k: v for k, v in (o or {}).items() if k not in ("source", "mandatory")})


def obligation_facts(version: int, kind: str, o: Mapping) -> dict:
    """What a later version is compared with (FR-VR-36): an obligation's identity, flags and digest, none of its content.
    ``only_prohibitions``: the prohibitions of a source review that shows no criterion and judges nothing else."""
    items = (o.get("oracle") or {}).get("checklist") or [] if (o.get("oracle") or {}).get("type") == "JUDGED" else []
    bans = [i.get("prohibition") if isinstance(i, Mapping) else None for i in items]
    return {"version": version, "kind": kind, "id": o.get("id"), "mandatory": bool(o.get("mandatory", True)),
            "criteria": sorted(o.get("criteria") or []),
            "content": obligation_content(o),
            "only_prohibitions": sorted(bans) if bans and all(bans) and not o.get("criteria") else []}


def declared_obligations(m: Mapping) -> list[dict]:
    """What the manifest declares and the product is judged by without a journey or check that says so, as obligations of their own: what each
    list and page shows and may leave out, what each operation does to which entity, what a dependency is for, and that the state of the product is
    followed. A declaration changed after the first manifest can excuse what an earlier version called a fault, so it is replaced like a check,
    with another person's approval (FR-VR-36, CR-0091; V-XDD-04: a page said to show another entity was compared with nothing)."""
    itf = m.get("interfaces") if isinstance(m.get("interfaces"), Mapping) else {}
    shows = {v: ent for ent, views in views_by_entity(itf).items() for v in views}
    out = [{"id": f"view:{v}", "criteria": [], "shows": shows.get(v), "leaves_out": said} for v, said in views_in_words(itf).items()]
    for o in operations_of(itf):
        required = o.get("required") or []
        out.append({"id": f"operation:{o['name']}", "criteria": [], "does": {
            "kind": o.get("kind"), "entity": o.get("entity"), "transform": o.get("transform") or {},
            "required": sorted(map(str, required)) if isinstance(required, (list, tuple)) else required}})
    out += [{"id": f"dependency:{d['name']}", "criteria": [], "role": d.get("role")} for d in m.get("dependencies") or ()
            if isinstance(d, Mapping) and d.get("name")]
    return out + ([{"id": "oracle:STATE_MODEL", "criteria": [], "follows": "every accepted write, in every list and page"}]
                  if _follows_state(m.get("profile")) else [])


def _follows_state(profile: Any) -> bool:
    oracles = profile.get("oracles") if isinstance(profile, Mapping) else None
    return isinstance(oracles, (list, tuple)) and "STATE_MODEL" in oracles


def manifest_obligations(m: Mapping, version: int) -> list[dict]:
    return [obligation_facts(version, kind, o) for kind, os in (("journey", m.get("journeys")), ("check", m.get("checks")),
                                                                ("declaration", declared_obligations(m)))
            for o in os or [] if isinstance(o, Mapping)]


def replaced_obligations(previous: Iterable[Mapping], m: Mapping, mandatory_criteria: Iterable[str],
                         mandatory_prohibitions: Iterable[str], open_o: Iterable[str] = ()) -> list[tuple[dict, set]]:
    """FR-VR-36: every (earlier obligation, mandatory criteria it still has to show) that ``m`` drops or changes. An obligation
    that showed only criteria, or judged only prohibitions, none of which is mandatory any more needs no replacement."""
    mand, bans, new = set(mandatory_criteria), set(mandatory_prohibitions), {o["id"]: o for o in manifest_obligations(m, 0)}
    out = []
    for p in previous:
        keep = set(p["criteria"]) & mand
        if p["id"] not in set(open_o) and (p["criteria"] and not keep
                                           or p["only_prohibitions"] and not set(p["only_prohibitions"]) & bans):
            continue
        n = new.get(p["id"])
        if n is None or n["content"] != p["content"] or (p["mandatory"] and not n["mandatory"]) or not keep <= set(n["criteria"]):
            out.append((dict(p), keep))
    return out


# ------------------------------------------------------------------ durable-state rules (same semantics as asmh_ref.product_validation)
def is_write_op(o: Mapping) -> bool:
    if o.get("kind") in READ_KINDS:
        return False
    if o.get("kind") in PURE_KINDS and not o.get("entity"):
        return False
    return True


def interface_state(i) -> str:
    """STATEFUL, READ, NEUTRAL, PURE or UNDECIDED (which counts as STATEFUL) for one interface of the APPROVED design."""
    if not isinstance(i, dict):
        return "UNDECIDED"
    sem = i.get("semantics") if isinstance(i.get("semantics"), dict) else {}
    if i.get("kind") == "DATA_ENTITY" or sem.get("state_effects"):
        return "STATEFUL"
    if sem.get("pure") is True and sem.get("state_effects") == []:
        return "PURE"
    if i.get("kind") in NEUTRAL_INTERFACE_KINDS and sem.get("operation") in (None, "", "render", "view") and not sem.get("actions") \
            and sem.get("pure") is True:
        return "NEUTRAL"
    op = str((i.get("signature") or {}).get("operation") or sem.get("operation") or "").split()
    if i.get("kind") == "API_OPERATION" and op and op[0].upper() in READ_VERBS:
        return "READ"
    return "UNDECIDED"


KEEPS_NOTHING = ("READ", "NEUTRAL", "PURE")


def design_state(interfaces) -> str | None:
    if interfaces is None:
        return None
    return "STATELESS" if all(interface_state(i) in KEEPS_NOTHING for i in interfaces) else "STATEFUL"


def cli_commands(manifest) -> dict:
    """The CLI commands the manifest declares (``interfaces.cli``: [{name, argv, timeout_s}]), by name (CR-0017 part 1)."""
    itf = (manifest or {}).get("interfaces") if isinstance((manifest or {}).get("interfaces"), dict) else {}
    return {c.get("name"): c for c in itf.get("cli") or [] if isinstance(c, dict) and isinstance(c.get("name"), str)}


def _exploration_problems(m) -> list[str]:
    """Why the exploration jobs would refuse what this manifest declares: said when QA registers it, not after the product was built (V-OBB-03)."""
    from asmh.verify.explorer_job import input_problems, job_inputs       # they read this module
    from asmh.verify.native_explorer import native_input_problems, native_inputs
    try:
        return input_problems(job_inputs(m)) + native_input_problems(native_inputs(m))
    except (AttributeError, KeyError, TypeError, ValueError) as e:
        return [f"they cannot be read ({type(e).__name__}: {str(e)[:120]})"]


def cli_command_errors(manifest) -> list[str]:
    E = []
    itf = (manifest or {}).get("interfaces") if isinstance((manifest or {}).get("interfaces"), dict) else {}
    names = []
    for c in itf.get("cli") or []:
        if not isinstance(c, dict) or not isinstance(c.get("name"), str) or not c.get("name"):
            E.append(f"FR-VR-36 (CR-0017): CLI command {c!r} needs a name")
            continue
        names.append(c["name"])
        argv = c.get("argv")
        if not isinstance(argv, list) or not argv or not all(isinstance(a, str) and a for a in argv):
            E.append(f"FR-VR-36 (CR-0017): CLI command {c['name']} needs argv, a non-empty list of strings")
        t = c.get("timeout_s", 120)
        if isinstance(t, bool) or not isinstance(t, int) or not 0 < t <= CLI_MAX_TIMEOUT_S:
            E.append(f"FR-VR-36 (CR-0017): CLI command {c['name']} timeout_s must be an integer in (0, {CLI_MAX_TIMEOUT_S}]")
    if len(names) != len(set(names)):
        E.append("FR-VR-36 (CR-0017): CLI command names must be unique")
    return E


def _safe_relpath(p) -> bool:
    return isinstance(p, str) and bool(p) and not p.startswith("/") and ".." not in p.split("/") and "\\" not in p \
        and "\0" not in p


def file_expectation(step) -> dict | None:
    """The installer-state expectation of a journey step (CR-0017 part 1): ``{"do": "expect_stored", "file": {"path",
    "digest" | "contains"}}``. K5 closes the journey step list and the CR adds no K5 overlay, so the CR's ``expect_file``
    is the durable-store expectation with a file under the install target as its store."""
    if isinstance(step, Mapping) and step.get("do") == "expect_stored" and "file" in step:
        return step["file"] if isinstance(step["file"], Mapping) else {}
    return None


def runs_cli_then_file(journey: Mapping, manifest) -> bool:
    """A journey that runs a CLI command the manifest declares and, after it, checks a file the command wrote (CR-0018)."""
    cmds, ran = cli_commands(manifest), False
    for s in journey.get("steps") or []:
        if not isinstance(s, Mapping):
            continue
        if s.get("do") == "cli" and s.get("command") in cmds:
            ran = True
        elif ran and file_expectation(s) is not None:
            return True
    return False


def judges_cli_output(check: Mapping, manifest, realisers: Iterable[Mapping]) -> bool:
    """A CLI channel check of a command-line product (category CLI_TOOL) whose deterministic oracle judges what a declared command
    says. What kind of criterion it is comes from the approved design, never from the manifest: every interface that realises
    it (``realisers``) is declared PURE there. A command that writes, installs or packages keeps CR-0018's journey, since it
    could do nothing and still print or exit as expected. An oracle a silent command would satisfy does not count: each is
    evaluated against a command that prints nothing and exits 0, and a property needs two values. An exit status counts only
    as an error code the design declares."""
    realisers = list(realisers)
    if not realisers or any(interface_state(i) != "PURE" for i in realisers):
        return False
    if ((manifest or {}).get("profile") or {}).get("category") != "CLI_TOOL" or check.get("channel") != "CLI":
        return False
    cmds, acts, o = cli_commands(manifest), check.get("actions") or [], check.get("oracle") or {}
    if not acts or not all(isinstance(a, Mapping) and a.get("op") == "cli" and a.get("command") in cmds for a in acts):
        return False
    kind, field = o.get("type"), str(o.get("field")).split(".")[0]
    if field == "exit_code":
        declared = {c for i in realisers for c in (i.get("signature") or {}).get("exit_codes") or () if type(c) is int and c != 0}
        return kind == "EXPECTED_OUTPUT" and type(o.get("expected")) is int and o["expected"] in declared
    if field not in ("stdout", "stderr", "json"):
        return False
    if kind == "PROPERTY":
        if o.get("property") not in OR.PROPERTIES or len(acts) < 2:
            return False
        o = {"observations": list(range(len(acts))), **o}
    elif kind == "EXPECTED_OUTPUT" and o.get("expected") is None:
        return False
    silent = {"observation": {"status": "PASS", "exit_code": 0, "stdout": "", "stderr": ""}}
    return kind in ("EXPECTED_OUTPUT", "PROPERTY", "NUMERICAL", "DIFFERENTIAL") and OR.evaluate(dict(o), [silent] * len(acts))[0] != "PASS"


def cli_observations(manifest, criterion: str, *, checks: bool, interfaces=None) -> tuple[list[Mapping], list[Mapping]]:
    """The mandatory (journeys, checks) that observe a CLI-only criterion. ``checks``: a phase 2 control plane, whose CLI adapter
    runs the installed command itself (asmh.verify.cli_runtime); phase 1 has journeys only (CR-0018). ``interfaces``: the
    approved design's, which say whether the criterion is about a command's output (judges_cli_output)."""
    named = lambda k: [x for x in (manifest or {}).get(k) or [] if isinstance(x, Mapping) and x.get("mandatory", True)  # noqa: E731
                       and criterion in (x.get("criteria") or ())]
    real = [i for i in interfaces or () if isinstance(i, Mapping) and criterion in map(str, i.get("realises") or ())]
    return [j for j in named("journeys") if runs_cli_then_file(j, manifest)], \
        [c for c in named("checks") if judges_cli_output(c, manifest, real)] if checks else []


def cli_only_errors(manifest, approved_interfaces, attested: Callable[[Mapping], bool],
                    cli_checks: bool = False) -> list[str]:
    """CR-0018 items 1, 4 and 5: every criterion the APPROVED design realises only through CLI_COMMAND interfaces the service
    does not expose must be named by a mandatory, QA-attested journey that runs a declared CLI command and then checks the
    file it writes; and the service may not serve such an interface (its name in ``interfaces.api``), since a criterion the
    running service exposes needs a protected test, not a journey. ``cli_checks`` (phase 2): of a command-line product a
    QA-attested CLI check of the command's output or exit status observes the criterion too (cli_observations)."""
    if approved_interfaces is None:
        return []
    cli_only = command_criteria(approved_interfaces)        # product validation observes every command, tested or not
    if not cli_only:
        return []
    E = []
    itf = (manifest or {}).get("interfaces") if isinstance((manifest or {}).get("interfaces"), dict) else {}
    served = {o.get("name") for o in itf.get("api") or [] if isinstance(o, dict)}
    cli_names = {i.get("name") for i in approved_interfaces if isinstance(i, Mapping) and i.get("kind") == "CLI_COMMAND"
                 and set(map(str, i.get("realises") or ())) & cli_only}
    both = sorted(n for n in cli_names & served if n)
    if both:
        E.append(f"FR-VR-36 (CR-0018): the approved design declares {both} CLI-only, but the manifest serves them in "
                 "interfaces.api; an interface the running service exposes is verified by a protected test")
    miss = sorted(c for c in cli_only if not any(attested(x) for xs in cli_observations(
        manifest, c, checks=cli_checks, interfaces=approved_interfaces) for x in xs))
    if miss:
        E.append(f"FR-VR-36 (CR-0018): CLI-only criteria {miss} have no mandatory QA-attested journey that runs a declared "
                 "CLI command and then checks the file it writes" +
                 (", nor, for a command the design declares pure, a check of its output or declared error code (CLI_TOOL)"
                  if cli_checks else ""))
    return E


def cli_step_errors(journey: Mapping, manifest) -> list[str]:
    """Registration checks of ``cli`` steps and file expectations (CR-0017 part 1)."""
    E, cmds, jid = [], cli_commands(manifest), journey.get("id")
    for s in journey.get("steps") or []:
        if not isinstance(s, dict):
            continue
        if s.get("do") == "device":
            E.append(f"FR-VR-36: journey {jid} has a device step; the product sandbox has no device adapter in phase 1, so "
                     "the journey could never pass (W4-D2): refused at registration")
        if s.get("do") == "cli" and s.get("command") not in cmds:
            E.append(f"FR-VR-36 (CR-0017): journey {jid} runs CLI command {s.get('command')!r}, which the manifest does "
                     "not declare in interfaces.cli")
        f = file_expectation(s)
        if f is not None:
            if s.get("entity") is not None:
                E.append(f"FR-VR-36 (CR-0017): journey {jid} expects a file and an entity in one step; use two steps")
            if not _safe_relpath(f.get("path")):
                E.append(f"FR-VR-36 (CR-0017): journey {jid} file path {f.get('path')!r} must be relative to the "
                         "install target, without '..'")
            dg, cont = f.get("digest"), f.get("contains")
            ok_dg = isinstance(dg, str) and re.fullmatch(r"sha256:[0-9a-f]{64}", dg) is not None
            ok_c = isinstance(cont, str) and bool(cont)
            if ok_dg == ok_c or (dg is not None and not ok_dg) or (cont is not None and not ok_c):
                E.append(f"FR-VR-36 (CR-0017): journey {jid} file expectation needs exactly one of a sha256 digest or a "
                         "non-empty content fragment")
    return E


def has_state_model_restart(manifest) -> bool:
    if "STATE_MODEL" not in (((manifest or {}).get("profile") or {}).get("oracles") or []):
        return False
    act = ("ui", "api", "cli", "device")
    for j in (manifest or {}).get("journeys") or []:
        if not isinstance(j, dict) or not j.get("mandatory", True):
            continue
        k = [x.get("do") for x in j.get("steps") or [] if isinstance(x, dict)]
        for i, x in enumerate(k):
            if x == "restart" and any(y in act for y in k[:i]) and any(y in STATE_EXPECTATIONS for y in k[i + 1:]):
                return True
    return False


def needs_restart_check(manifest, sitemap=None, reported_dependencies=None) -> bool:
    itf = (manifest or {}).get("interfaces") or {}
    ops = list(itf.get("api") or []) + list((sitemap or {}).get("api") or [])
    writes = {o.get("name") for o in ops if isinstance(o, dict) and is_write_op(o)}
    if any(not isinstance(o, dict) for o in ops) or writes:
        return True
    roles = {d.get("name"): d.get("role") for d in (manifest or {}).get("dependencies") or [] if isinstance(d, dict)}
    for d in list((manifest or {}).get("dependencies") or []) + list(reported_dependencies or []):
        role = (d.get("role") or roles.get(d.get("name"))) if isinstance(d, dict) else roles.get(d)
        if role not in STATELESS_ROLES:
            return True
    return any(isinstance(c, dict) and c.get("api") in writes for p in (itf.get("pages") or {}).values() for c in (p or []))


def has_restart_check(manifest) -> bool:
    for c in (manifest or {}).get("checks") or []:
        if not isinstance(c, dict) or not c.get("mandatory", True):
            continue
        ops = [a.get("op") for a in c.get("actions") or [] if isinstance(a, dict)]
        if "restart" in ops:
            i = ops.index("restart")
            if any(o in ("api", "click", "call") for o in ops[:i]) and any(o in ("api", "click", "call", "page", "db") for o in ops[i + 1:]):
                return True
    act, chk = ("ui", "api", "cli", "device"), ("expect_listed", "expect_stored", "check")
    for j in (manifest or {}).get("journeys") or []:
        if not j.get("mandatory", True):
            continue
        k = [x.get("do") for x in j.get("steps") or [] if isinstance(x, dict)]
        for i, x in enumerate(k):
            if x == "restart" and any(y in act for y in k[:i]):
                after = k[i + 1:]
                w = next((n for n, y in enumerate(after) if y in act), len(after))
                if any(y in chk for y in after[:w]):
                    return True
    return False


# ------------------------------------------------------------------ requirements view (trusted records from asmh.req)
@dataclass(frozen=True)
class RequirementsView:
    """What the registry needs from the requirement store, read from controller-owned records (C's asmh.req), never from the
    manifest: the requirements digest, the MANDATORY criteria of APPROVED requirements, every known criterion, the prohibitions of
    mandatory requirements and the approved design's interfaces (None before any design)."""
    digest: str
    mandatory_criteria: tuple[str, ...]
    known_criteria: frozenset[str]
    mandatory_prohibitions: tuple[str, ...] = ()
    approved_interfaces: tuple | None = None
    cli_checks: bool = False              # a phase 2 control plane: its CLI adapter observes commands (cli_observations)


def binding_errors(m: Mapping, req: RequirementsView, is_attested: Callable[[Mapping], bool]) -> list[str]:
    """The registration rules that read the requirements and the approved design (not the manifest alone). Checked at
    registration AND again before every merge against the requirements and design in force then (run 33: a manifest
    registered before the design existed, or before a requirement was APPROVED, never met them; the requirements digest
    does not cover the design or a requirement's state): FR-VR-33/36 mandatory coverage, CR-0018 CLI-only journeys, FR-VR-17
    prohibitions, K07 durable state, and criteria of known requirements only."""
    E: list[str] = []
    obl = [j for j in list(m.get("journeys") or []) + list(m.get("checks") or []) if isinstance(j, Mapping)]
    cov = {c for j in obl if j.get("mandatory", True) and is_attested(j) for c in j.get("criteria") or []}
    miss = [c for c in req.mandatory_criteria if c not in cov]
    if miss:
        E.append(f"FR-VR-33/36: mandatory criteria with no mandatory QA-attested verification obligation: {miss}")
    E += cli_only_errors(m, req.approved_interfaces, is_attested, req.cli_checks)
    crit = {i.get("prohibition") for j in obl if j.get("mandatory", True) and is_attested(j)
            and (j.get("oracle") or {}).get("type") == "JUDGED"
            and any(isinstance(a, dict) and a.get("op") == "source" for a in j.get("corroborate") or [])
            for i in (j.get("oracle") or {}).get("checklist") or [] if isinstance(i, dict) and i.get("critical")}
    pmiss = [p for p in req.mandatory_prohibitions if p not in crit]
    if pmiss:
        E.append(f"FR-VR-17 (P10): specification prohibitions with no critical item in a mandatory code review of the source: {pmiss}")
    ds = design_state(list(req.approved_interfaces) if req.approved_interfaces is not None else None)
    if ds == "STATEFUL" and not has_state_model_restart(m):
        E.append("FR-VR-36 (K07): the approved design keeps durable state, so the profile must use the STATE_MODEL oracle with a "
                 "mandatory journey that writes, restarts and compares the views with the expected state")
    elif needs_restart_check(m) and not has_restart_check(m):
        E.append("FR-VR-36: a product that keeps durable state needs a mandatory obligation that writes, restarts and then observes")
    for j in obl:
        bad = [c for c in j.get("criteria") or [] if c not in req.known_criteria]
        if bad:
            E.append(f"FR-VR-36: obligation {j.get('id')} names criteria of no known requirement: {bad}")
    return E


@dataclass(frozen=True)
class RegisteredManifest:
    id: str
    record: dict
    digest: str
    status: str                 # ACTIVE | SUPERSEDED
    signed: dict | None = None  # {body, signature} of the QA person who signed it (:meth:`RuntimeManifestRegistry.register_signed`)
    signer: str | None = None   # the QA identity whose signature vouches for it

    @property
    def manifest(self) -> dict:
        return self.record["manifest"]

    @property
    def version(self) -> int:
        return self.record["manifest_version"]


def _signer_of(row: Mapping) -> str | None:
    att = row.get("attestation")
    return str(att["qa"]["id"]) if isinstance(att, Mapping) else None


class ReplacementApprovalNeeded(PolicyDenied):
    """A signed manifest is in order and only the approval of its replacements by an independent person is missing (CR-0091).
    ``request``: what that person is shown; ``refused``: why the approval that was given is none."""

    def __init__(self, request: dict, refused: list[str]):
        super().__init__("FR-POL-06 (CR-0091): the manifest replaces " + ", ".join(r["obligation"] for r in request["replaced"]) +
                         ": an owner or a QA reviewer who is not its author approves that" + (f" (refused: {'; '.join(refused)})" if refused else ""))
        self.request, self.refused = request, refused


def _obligations(m: Mapping) -> list[Mapping]:
    return [o for o in [*(m.get("journeys") or []), *(m.get("checks") or []), *declared_obligations(m)] if isinstance(o, Mapping)]


def _who(principal: Mapping) -> str:
    return f"{principal.get('kind')}:{principal.get('id')}"


@quotas.one_act
@dataclass
class RuntimeManifestRegistry:
    project_id: str
    clock: Callable[[], str]
    # trusted role records (B's role store); roles claimed in a request never count
    human_roles: Callable[[str], Iterable[str]] = lambda _id: ()
    engine: object | None = None               # TransitionEngine: persists versions as record:runtime_manifest
    # the entries the owner's reviewer register holds of an identity now; without it no owner is shown to be another person (CR-0091)
    owner_entries: Callable[[str], list[Mapping]] = lambda _id: []
    # why the PERFORMANCE checks of a manifest cannot be judged (asmh.verify.product_timing, from phase 2); None: that oracle is refused (CR-0022)
    timing: Callable[[Mapping], list[str]] | None = None
    _versions: list[RegisteredManifest] = field(default_factory=list)
    _attested: dict[str, dict] = field(default_factory=dict)
    _authors: dict[str, set[str]] = field(default_factory=dict)      # obligation digest -> everybody who attested it as their own

    def __post_init__(self):
        if self.engine is not None:
            with self.engine.store.read() as u:
                rows = [thaw(p.data) for p in u.projections.list("record:runtime_manifest")]
                att = [thaw(p.data) for p in u.projections.list("record:obligation_attestation")]
            rows = sorted((r for r in rows if r["record"]["project_id"] == self.project_id),
                          key=lambda r: r["record"]["manifest_version"])
            self._versions = [RegisteredManifest(r["id"], r["record"], r["digest"],
                                                 "ACTIVE" if i == len(rows) - 1 else "SUPERSEDED", r.get("signed"), _signer_of(r)) for i, r in enumerate(rows)]
            for a in att:
                if a.get("project_id") == self.project_id:
                    self._attested.setdefault(a["digest"], a)
                    self._authors.setdefault(a["digest"], set()).add(a["by"])

    # ------------------------------------------------------------------ authority
    def _roles(self, principal: Mapping | None) -> set[str]:
        if not isinstance(principal, Mapping) or principal.get("kind") != "human":
            return set()
        return set(self.human_roles(str(principal.get("id"))))

    def attest_obligations(self, obligations: Iterable[Mapping], principal: Mapping) -> list[str]:
        """A human with the QA role attests the exact obligations they authored (K07, RV23-K07-a). CANDIDATE_SUITE checks are never
        attested. Returns the attested digests."""
        if not QA_ROLES & self._roles(principal):
            raise PolicyDenied("K07: only a human with the QA role attests verification obligations")
        out = []
        for o in obligations or []:
            if not isinstance(o, Mapping) or o.get("source") == "CANDIDATE_SUITE":
                continue
            d = obligation_digest(dict(o))
            rec = {"project_id": self.project_id, "digest": d, "obligation": o.get("id"), "by": _who(principal), "at": self.clock()}
            wrote = self._authors.setdefault(d, set())
            if rec["by"] not in wrote and self.engine is not None:       # a second author is on record too: neither approves it (CR-0091)
                self.engine.put_record("obligation_attestation", new_id("art"), rec, project_id=self.project_id, actor=dict(principal),
                                       idempotency_key=f"attest:{self.project_id}:{d}" + (f":{rec['by']}" if wrote else ""))
            wrote.add(rec["by"])
            self._attested.setdefault(d, rec)
            out.append(d)
        return out

    def attested(self, o: Mapping) -> bool:
        return o.get("source", "QA_AUTHORED") == "QA_AUTHORED" and obligation_digest(dict(o)) in self._attested

    def current_problems(self, req: RequirementsView, *, signers: Any = None) -> list[str]:
        """Why the ACTIVE manifest bound to ``req`` cannot verify the requirements and design in force NOW (run 33):
        binding_errors against ``req``. A manifest a QA pre-attested (CR-0012 amendment 3) is read through the criterion
        mappings recorded at registration (its obligations name reference criteria); a mandatory criterion without one
        needs a new registration, and its QA signature must still verify with a key that is ACTIVE, for that use, in the
        QA signer register ``signers`` now (a key revoked after registration no longer vouches for it). No ACTIVE manifest
        bound to ``req``: one problem."""
        ma = self.active(req.digest)
        if ma is None:
            return ["no ACTIVE runtime manifest bound to the current requirements: QA registers it (FR-VR-36, K04)"]
        extra = {}
        if self.engine is not None:
            with self.engine.store.read() as u:
                p = u.projections.get("record:runtime_manifest", ma.id)
            extra = thaw(p.data) if p is not None else {}
        own = self._own_replacement(ma, extra, signers)
        if extra.get("mappings") is None:
            return own + [f"the ACTIVE runtime manifest v{ma.version} no longer fits the current requirements or design: {e}"
                    for e in binding_errors(ma.manifest, req, self.attested)]
        cmap = {x.get("criterion"): x.get("reference_criterion") for x in extra["mappings"] if isinstance(x, Mapping)}
        E = own + self._signature_problems(extra, signers, ma.version) + [f"mandatory criterion {c} has no QA-attested mapping in the ACTIVE manifest v{ma.version} (CR-0012 A3)"
             for c in req.mandatory_criteria if c not in cmap]
        ifaces = None if req.approved_interfaces is None else tuple(
            dict(i, realises=[cmap.get(c, c) for c in (i.get("realises") or [])]) for i in req.approved_interfaces)
        mapped = RequirementsView(digest=req.digest, mandatory_criteria=tuple(cmap[c] for c in req.mandatory_criteria if c in cmap),
                                  known_criteria=frozenset(req.known_criteria) | set(cmap.values()),
                                  mandatory_prohibitions=req.mandatory_prohibitions, approved_interfaces=ifaces,
                                  cli_checks=req.cli_checks)
        signed = lambda o: o.get("source", "QA_AUTHORED") == "QA_AUTHORED"  # noqa: E731 - the template was signed whole
        return E + [f"the ACTIVE runtime manifest v{ma.version} no longer fits the current requirements or design: {e}"
                    for e in binding_errors(ma.manifest, mapped, signed)]

    # ------------------------------------------------------------------ registration
    def problems(self, manifest, req: RequirementsView, *, decided_by: Mapping | None = None, reason: str = "",
                 open_defect_obligations: Iterable[str] = (),
                 attested: Callable[[Mapping], bool] | None = None, authors: Iterable[str] = (), approved: bool = False,
                 outlined: bool = False
                 ) -> tuple[list[str], dict | None]:
        """All rule violations of registering ``manifest`` now (empty list -> registrable) and the normalised manifest.
        ``attested``: which obligations count as QA-attested (default: this project's human attestations). ``authors``: who
        wrote this manifest besides the attesters of its obligations; an author never decides about a replacement (CR-0091). ``approved``:
        the caller verified just now that ``decided_by`` approved the replacements of this signed manifest and is another person.
        ``open_defect_obligations``: the journeys and checks an open defect ticket is about; one of them never leaves the manifest
        without a listed replacement, also when no mandatory criterion needs it any more (its ticket could never be replayed).
        ``outlined``: checks may name their content by digest (:data:`WITHHELD`)."""
        is_attested = attested or self.attested
        if not isinstance(manifest, Mapping):
            return ["FR-VR-36: the runtime manifest must be an object"], None
        m = copy.deepcopy(dict(manifest))
        if not outlined and any(withheld(o) is not None for k in ("journeys", "checks") for o in m.get(k) or []):
            return ["FR-VR-36: the manifest withholds a part of itself, and no service of the verification controller holds that part"], None
        E = [f"runtime manifest section {k!r} missing" for k in MANIFEST_KEYS if k not in m]
        if E:
            return E, None
        m.setdefault("checks", [])
        prof = m.get("profile") if isinstance(m.get("profile"), dict) else {}
        if prof.get("category") not in PRODUCT_CATEGORIES:
            E.append(f"FR-VR-36: profile category {prof.get('category')!r} unknown")
        ad, orc = list(prof.get("adapters") or []), list(prof.get("oracles") or [])
        if not ad or any(a not in OR.CHANNELS for a in ad):
            E.append(f"FR-VR-36: profile adapters {ad} must be non-empty and known ({OR.CHANNELS})")
        if any(o not in OR.ORACLE_TYPES for o in orc):
            E.append(f"FR-VR-36: profile oracles {orc} must be known ({OR.ORACLE_TYPES})")
        used = set(orc) | {((x.get("oracle") or {}).get("type")) for x in m.get("checks") or [] if isinstance(x, dict)} | {
            ((s.get("oracle") or {}).get("type")) for j in m.get("journeys") or [] if isinstance(j, dict)
            for s in j.get("steps") or [] if isinstance(s, dict)}
        for o in sorted(t for t in used if t in UNCALIBRATED_ORACLES and (t != "PERFORMANCE" or self.timing is None)):
            E.append(f"FR-VR-36 (CR-0022 inventory): the {o} oracle is refused{' in phase 1' if self.timing is None else ''}: {UNCALIBRATED_ORACLES[o]}; "
                     "state the criterion without a time or latency bound, or leave it to human review")
        if not isinstance(m["journeys"], list) or not isinstance(m["checks"], list) or not isinstance(m["dependencies"], list) \
                or not isinstance(m["interfaces"], dict):
            return E + ["FR-VR-36: journeys, checks and dependencies are lists and interfaces an object"], None
        if "PERFORMANCE" in used and self.timing is not None:
            E += self.timing(m)
        for d in m["dependencies"]:
            if not isinstance(d, dict) or not d.get("name"):
                E.append(f"FR-VR-36: dependency {d!r} needs a name")
            elif d.get("role") is not None and d.get("role") not in DEPENDENCY_ROLES:
                E.append(f"FR-VR-36: dependency {d.get('name')} role {d.get('role')!r} unknown")
        for o in m["interfaces"].get("api") or []:
            for f, ops in ((o or {}).get("transform") or {}).items():
                try:
                    OR.normalise("x", ops)
                except OR.Unverifiable as e:
                    E.append(f"FR-VR-36: operation {o.get('name')} transform of {f}: {e}")
        E += [f"FR-VR-36: {why}" for why in declaration_problems(m["interfaces"])]
        E += [f"FR-VR-36: the exploration cannot take these interfaces: {why}" for why in _exploration_problems(m)]
        scr = (m.get("install") or {}).get("script") if isinstance(m.get("install"), dict) else None
        if not isinstance(scr, str) or not scr.strip() or scr.startswith("/") or ".." in scr.split("/"):
            E.append("FR-VR-39 (P09): install.script must name a setup script committed in the repository (relative path)")
        env = m.get("environment") if isinstance(m.get("environment"), dict) else None
        net = env.get("network", "DENY_EXCEPT_DECLARED") if env is not None else None
        if net != "DENY_EXCEPT_DECLARED":
            E.append(f"FR-VR-39 (P09): product sandbox network {net!r}; only DENY_EXCEPT_DECLARED is allowed")
        E += OR.limit_errors(env.get("limits") if env is not None else None, "FR-VR-36 (P10): environment")
        E += cli_command_errors(m)
        for c in m["checks"]:
            E += OR.check_spec_errors(c, orc)
        obl = [("journey", j) for j in m["journeys"] if isinstance(j, dict)] + [("check", c) for c in m["checks"] if isinstance(c, dict)]
        if len(obl) != len(m["journeys"]) + len(m["checks"]):
            E.append("FR-VR-36: every journey and check must be an object")
        if not obl:
            E.append("FR-VR-36: no verification obligation (journey or check)")
        E += binding_errors(m, req, is_attested)
        for j in m["journeys"]:
            if not isinstance(j, dict):
                continue
            kinds = [s.get("do") for s in j.get("steps") or [] if isinstance(s, dict)]
            if j.get("mandatory", True) and not (any(k in ACT_STEPS for k in kinds) and any(k in CHECK_STEPS for k in kinds)):
                E.append(f"FR-VR-36: mandatory journey {j.get('id')} has no action step or no outcome check")
            if any(k in STATE_EXPECTATIONS for k in kinds) and "STATE_MODEL" not in orc:
                E.append(f"FR-VR-36: journey {j.get('id')} uses expected-state steps; declare the STATE_MODEL oracle in the profile")
            E += cli_step_errors(j, m)
            for s in j.get("steps") or []:
                if isinstance(s, dict) and s.get("do") == "check":
                    t = (s.get("oracle") or {}).get("type")
                    if t not in OR.ORACLE_TYPES or t == "STATE_MODEL" or t not in orc:
                        E.append(f"FR-VR-36: journey {j.get('id')} check oracle {t!r} unknown or not in the profile")
        ids = [j.get("id") for _, j in obl]
        if len(ids) != len(set(ids)):
            E.append("FR-VR-36: obligation ids must be unique across journeys and checks")
        E += self._version_problems(m, req, decided_by, reason, set(open_defect_obligations), set(authors), approved)
        return list(dict.fromkeys(E)), m

    def previous_obligations(self) -> list[dict]:
        """The facts of every obligation of every version so far, for the QA person who signs the next one (no content)."""
        return [f for v in self._versions for f in manifest_obligations(v.manifest, v.version)]

    def _replaced(self, m: Mapping, req: RequirementsView, open_o: set) -> tuple[list[str], set[str]]:
        """What is wrong with the replacements ``m`` lists, and the earlier obligations it does replace."""
        E: list[str] = []
        mand = set(req.mandatory_criteria)
        newo = {j.get("id"): j for j in _obligations(m)}
        repl = {r.get("obligation"): r for r in m.get("replacements") or [] if isinstance(r, dict)}
        used = set()
        for prev in self._versions:
            pm = prev.manifest
            for j, keep in replaced_obligations(manifest_obligations(pm, prev.version), m, mand, req.mandatory_prohibitions, open_o):
                r = repl.get(j.get("id"))
                if r is None:
                    E.append(f"FR-VR-36: the new manifest changes or drops {j['kind']} {j.get('id')} of v{prev.version} without a listed replacement")
                    continue
                by = [newo.get(b) for b in r.get("by") or []]
                if not by or any(b is None or not b.get("mandatory", True) for b in by):
                    E.append(f"FR-VR-36: replacement of {j.get('id')} names missing or optional obligations")
                    continue
                covered = {c for b in by for c in b.get("criteria") or []}
                if not keep <= covered:
                    E.append(f"FR-VR-36: replacement of {j.get('id')} loses coverage of {sorted(keep - covered)}")
                    continue
                used.add(j.get("id"))
            for what, get in (("dependency", lambda x: {d.get("name") for d in x.get("dependencies") or [] if isinstance(d, dict)}),
                              ("page", lambda x: set((x.get("interfaces") or {}).get("pages") or {})),
                              ("oracle", lambda x: {"STATE_MODEL"} if _follows_state(x.get("profile")) else set()),
                              ("operation", lambda x: {o.get("name") for o in (x.get("interfaces") or {}).get("api") or [] if isinstance(o, dict)})):
                if get(pm) - get(m):
                    E.append(f"FR-VR-36: manifest drops declared {what}(s) {sorted(get(pm) - get(m))}")
        return E, used

    def _version_problems(self, m, req, decided_by, reason, open_o, authors, approved) -> list[str]:
        E, used = self._replaced(m, req, open_o)
        if used:
            if not (approved or REPLACEMENT_ROLES & self._roles(decided_by)) or not str(reason or "").strip():
                E.append(f"FR-VR-36 (K08): replacing obligations {sorted(used)} needs a decision by a human with the QA or owner role, "
                         "with a reason")
            elif not approved and named_in(_who(decided_by), authors | {f"human:{a}" for a in self._replacement_authors(m, used, len(self._versions) + 1)}):
                E.append(f"FR-POL-06 (CR-0091): {decided_by['id']} wrote the replacement of {sorted(used)}: its author never approves it; "
                         "an owner or a QA reviewer who did not write it does")
            else:
                m["replacement_decision"] = {"by": {"kind": decided_by["kind"], "id": decided_by["id"]}, "reason": str(reason), "replaced": sorted(used)}
        return E

    def register(self, manifest, req: RequirementsView, *, produced_by: Mapping, decided_by: Mapping | None = None,
                 reason: str = "", open_defect_obligations: Iterable[str] = ()) -> RegisteredManifest:
        E, m = self.problems(manifest, req, decided_by=decided_by, reason=reason, open_defect_obligations=open_defect_obligations,
                             authors=(_who(produced_by),))
        if E:
            raise ValidationError("runtime manifest refused: " + "; ".join(E), problems=E)
        # owner point 8: the plain path carries no QA signature; a qualified reader never accepts it
        return self._store(m, req, produced_by=produced_by, extra={"attestation_use": UNSIGNED, "attestation_key": None})

    def _store(self, m: dict, req: RequirementsView, *, produced_by: Mapping, extra: Mapping | None = None
               ) -> RegisteredManifest:
        n = len(self._versions) + 1
        record = {"artifact_type": "ApplicationRuntimeManifest", "schema_version": "1.0.0-draft.3", "project_id": self.project_id,
                  "version": 1, "created_at": self.clock(), "produced_by": {"principal": dict(produced_by)}, "manifest_version": n,
                  "requirements_digest": req.digest, "mandatory_criteria": list(req.mandatory_criteria), "manifest": m}
        k5().validate("artifacts/application-runtime-manifest.schema.json", record)
        d = digest(record)
        aid = new_id("art")
        if self.engine is not None:
            self.engine.put_record("runtime_manifest", aid, {"id": aid, "record": record, "digest": d, **thaw(extra or {})},
                                   project_id=self.project_id,
                                   actor=dict(produced_by), idempotency_key=f"manifest:{self.project_id}:{n}")
        self._versions = [RegisteredManifest(v.id, v.record, v.digest, "SUPERSEDED", v.signed, v.signer) for v in self._versions]
        reg = RegisteredManifest(aid, record, d, "ACTIVE", thaw(extra or {}).get("signed"), _signer_of(extra or {}))
        self._versions.append(reg)
        return reg

    @staticmethod
    def _signature_problems(extra: Mapping, signers: Any, version: int) -> list[str]:
        att = extra.get("attestation") if isinstance(extra.get("attestation"), Mapping) else {}
        qa = att.get("qa") if isinstance(att.get("qa"), Mapping) else {}
        if signers is None:
            return [f"the ACTIVE runtime manifest v{version} is pre-attested and no QA signer register is composed "
                    "(fail closed)"]
        entry = signers.active(qa.get("id"), att.get("key_id"))
        if entry is None:
            return [f"the QA key {att.get('key_id')!r} of {qa.get('id')!r} that attested the ACTIVE runtime manifest "
                    f"v{version} is not ACTIVE in the QA signer register now (revoked or removed)"]
        if entry.get("use") != att.get("use") or extra.get("attestation_use") != att.get("use"):
            return [f"the ACTIVE runtime manifest v{version}: attestation use {att.get('use')!r} is not its key's use"]
        if not signature_valid(entry["public_key"], att.get("body_digest"), att.get("signature")):
            return [f"the QA signature of the ACTIVE runtime manifest v{version} does not verify"]
        return []

    # ------------------------------------------------------------------ CR-0012 amendment 3: pre-attested per slice
    def register_preattested(self, template: Mapping, preattested: Mapping, req: RequirementsView, *, registrar: Mapping,
                             approved_digests: Iterable[str], protocol_digest: str, scope: str | None,
                             signers: QaSignerRegister | None, operator_allowed: Callable[[str], bool],
                             criteria_texts: Mapping[str, Mapping], require_use: str | None = None,
                             open_defect_obligations: Iterable[str] = ()) -> RegisteredManifest:
        """The evaluation operator REGISTERS a slice's manifest template that a human QA pre-attested (never attests).

        ``req`` is this project's CURRENT requirements view (the caller reads it from committed state). Refused unless: the
        registrar is the evaluation operator and ``operator_allowed(project)`` is True; ``preattested`` ({body, signature})
        verifies against the QA signer register ``signers`` (a registered, ACTIVE human QA key signed exactly this body:
        asmh.verify.qa_signers) and names this ``protocol_digest`` and this project's slice ``scope``; the template and every obligation are byte-identical
        to what was attested (digests recomputed) and every digest is in the owner-approved protocol's
        ``approved_digests`` (from the owner-approved protocol ``protocol_digest``); coverage is exact in BOTH directions
        (``criteria_texts``: id -> given/when/then + requirement {id, version} of THIS project's APPROVED requirements,
        read by the caller from committed state): every mandatory trial criterion equals one attested reference criterion
        and every attested reference criterion is matched, and the project has no mandatory prohibition (owner decision
        12:00 UTC: exact match, else human QA); and every registration rule holds. The manifest records each mapping
        (trial requirement id + version, criterion, reference criterion, attested obligation digests, protocol digest)
        and only digests of the protected reference content. The record
        keeps the human QA as attester and the operator as registrar; no attestation is created here.
        ``require_use`` (owner point 8): "QUALIFIED" refuses a DEVELOPMENT attestation; the record stores the
        attestation's use and key (``attestation_use``, ``attestation_key``) for ``manifest_attestation``."""
        E = preattestation_problems(template, preattested, registrar=registrar, project_id=self.project_id,
                                    operator_allowed=operator_allowed, signers=signers,
                                    approved_digests=approved_digests, protocol_digest=protocol_digest, scope=scope,
                                    require_use=require_use)
        if E:
            raise PolicyDenied("pre-attested manifest refused: " + "; ".join(E), problems=E)
        body = preattested["body"]
        cmap, unmatched, missing = criteria_coverage(req.mandatory_criteria, criteria_texts, body["criteria"])
        why = []
        if unmatched:
            why.append(f"trial mandatory criteria {unmatched} equal no QA-attested reference criterion exactly")
        if missing:
            why.append(f"attested reference criteria {missing} are matched by no mandatory trial criterion")
        if req.mandatory_prohibitions:
            why.append(f"mandatory prohibitions {list(req.mandatory_prohibitions)} have no attested coverage")
        if why:
            raise PolicyDenied("CR-0012 A3 item 3: no exact authorised mapping (" + "; ".join(why) +
                               "): a human QA registration is needed", problems=why)
        mapped = RequirementsView(digest=req.digest,
                                  mandatory_criteria=tuple(cmap[c] for c in req.mandatory_criteria),
                                  known_criteria=frozenset(req.known_criteria) | set(cmap.values()),
                                  approved_interfaces=req.approved_interfaces, cli_checks=req.cli_checks)
        names = {o.get("id"): set(o.get("criteria") or []) for o in template_obligations(template)}
        # the version binding {id, version} only (checkpoint 23 Fverify-01 added the requirement's kind/statement/NFR
        # fields to the routing texts; the QA attestation binds the requirement version, as before)
        mappings = [{"requirement": {k: v for k, v in dict((criteria_texts[c] or {}).get("requirement") or {}).items()
                                     if k in ("id", "version")}, "criterion": c,
                     "reference_criterion": ref,
                     "obligations": sorted(body["obligations"][oid] for oid, cs in names.items() if ref in cs),
                     "protocol_digest": protocol_digest} for c, ref in sorted(cmap.items())]
        if any(not m["requirement"].get("id") or m["requirement"].get("version") is None for m in mappings):
            raise PolicyDenied("CR-0012 A3 item 3: a mapped criterion has no requirement id and version")
        att = set(dict(body["obligations"]).values())
        E, m = self.problems(template, mapped, open_defect_obligations=open_defect_obligations, attested=lambda o: o.get("source", "QA_AUTHORED") == "QA_AUTHORED"
                             and obligation_digest(dict(o)) in att)
        if E:
            raise ValidationError("runtime manifest refused: " + "; ".join(E), problems=E)
        attestation = {"qa": {"kind": "human", "id": str(body["qa"]["identity"])}, "key_id": body["qa"]["key_id"],
                       "attested_at": body["attested_at"], "body_digest": record_digest(thaw(dict(body))),
                       "signature": preattested["signature"], "template_digest": body["template_digest"],
                       "protocol_digest": body["protocol_digest"], "scope": dict(body["scope"]), "use": body["use"]}
        return self._store(m, req, produced_by=registrar,
                           extra={"attestation": attestation, "registrar": dict(registrar), "mappings": mappings,
                                  "attestation_use": body["use"], "attestation_key": body["qa"]["key_id"]})

    # ------------------------------------------------------------------ CP33-IR04: signed live for this project
    def register_signed(self, manifest: Mapping, signed: Mapping, packet: Mapping, req: RequirementsView, *,
                        registrar: Mapping, signers: QaSignerRegister | None, require_use: str | None = None,
                        open_defect_obligations: Iterable[str] = (), approval: Mapping | None = None,
                        outlined: bool = False) -> RegisteredManifest:
        """Register the runtime manifest a human QA wrote and SIGNED for exactly this project, its requirements and its
        design in force now (``packet``: ProductValidation.qa_packet recomputed by the caller from committed state, never
        the caller's copy). The registrar is the verification controller, which attests nothing: the obligations count
        as QA-attested only because their digests are in the body a registered, ACTIVE QA key signed. Every ordinary
        registration rule applies (coverage of every mandatory criterion, CLI-only journeys, prohibitions, durable
        state). The replacements the signed manifest lists need the approval of an owner or a QA reviewer who is not the person
        who signed it (FR-POL-06, CR-0091): ``approval``, another QA key's signature over exactly this signed manifest, or an owner
        operation QA_REPLACEMENT / approve in the log. Without one, ReplacementApprovalNeeded says what waits for it. Each criterion maps to itself, so ``current_problems`` re-verifies the key and signature at every merge."""
        from asmh.verify.service import CONTROLLER
        if dict(registrar or {}) != CONTROLLER:
            raise PolicyDenied("K07: only the verification controller registers a signed QA manifest")
        bad = [f"K07: {b}" for b in verify_attestation(signed, signers, require_use=require_use, fmt=PROJECT_FORMAT)]
        if bad:
            raise PolicyDenied("signed QA manifest refused: " + "; ".join(bad), problems=bad)
        body = thaw(dict(signed["body"]))
        why = []
        if body.get("project_id") != self.project_id or packet.get("project_id") != self.project_id:
            why.append("it was signed for another project")
        if body.get("requirements_digest") != req.digest or packet.get("requirements_digest") != req.digest:
            why.append("it was signed for other requirements than the ones in force (stale)")
        if body.get("packet_digest") != record_digest(thaw(dict(packet))):
            why.append("it answers another QA packet: the criteria, prohibitions or design in force are not the ones reviewed")
        if body.get("manifest_digest") != template_digest(manifest) and not (outlined and any(map(withheld, manifest.get("checks") or []))):
            # an outline has another digest: the service that holds the whole compared it, and compares it again before every run
            why.append("the manifest differs from the one QA signed")
        obl = {o.get("id"): obligation_digest(dict(o)) for o in template_obligations(manifest)}
        if obl != dict(body.get("obligations") or {}):
            why.append("the manifest's obligations are not exactly the signed ones")
        if why:
            raise PolicyDenied("signed QA manifest refused: " + "; ".join(why), problems=why)
        att = set(obl.values())
        # EV2-02, CR-0091: the author's signature covers the list of replacements and their reasons, so the registrar and the runner
        # can add nothing to it; the decision about it is another person's. The protected registers say who holds which key.
        open_o, digest_ = set(open_defect_obligations), record_digest(body)
        used = sorted(self._replaced(manifest, req, open_o)[1])
        wrote = self._replacement_authors(manifest, used, len(self._versions) + 1, body["qa"]["identity"])
        got, refused = self._replacement_approval(digest_, used, wrote, approval, signers, require_use) if used else (None, [])
        why = "; ".join(dict.fromkeys(str(r.get("reason") or "").strip() for r in manifest.get("replacements") or []
                                      if isinstance(r, Mapping) and r.get("obligation") in used))
        E, m = self.problems(manifest, req, decided_by=got["by"] if got else {"kind": "human", "id": str(body["qa"]["identity"])},
                             approved=bool(used), reason=why, attested=lambda o: o.get("source", "QA_AUTHORED") == "QA_AUTHORED"
                             and obligation_digest(dict(o)) in att, open_defect_obligations=open_defect_obligations, outlined=outlined)
        if E:
            raise ValidationError("runtime manifest refused: " + "; ".join(E), problems=E)
        if used and got is None:
            raise ReplacementApprovalNeeded(self._ask_replacement(manifest, signed, packet, digest_, used), refused)
        attestation = {"qa": {"kind": "human", "id": str(body["qa"]["identity"])}, "key_id": body["qa"]["key_id"],
                       "attested_at": body["attested_at"], "body_digest": digest_,
                       "signature": signed["signature"], "template_digest": body["manifest_digest"],
                       "packet_digest": body["packet_digest"], "acceptance": body.get("acceptance"), "use": body["use"]}
        named = sorted({c for o in template_obligations(manifest) for c in o.get("criteria") or []} | set(req.mandatory_criteria))
        return self._store(m, req, produced_by=registrar,
                           extra={"attestation": attestation, "signed": {"body": body, "signature": signed["signature"]},
                                  "registrar": dict(registrar),
                                  "mappings": [{"criterion": c, "reference_criterion": c} for c in named],
                                  "attestation_use": body["use"], "attestation_key": body["qa"]["key_id"],
                                  **({"replacement_approval": got} if got else {})})

    # ------------------------------------------------------------------ CR-0091: an independent person approves a replacement
    def _records(self, name: str) -> list[dict]:
        if self.engine is None:
            return []
        with self.engine.store.read() as u:
            return [{**thaw(p.data), "record": p.entity_id} for p in u.projections.list(f"record:{name}")
                    if p.data.get("project_id") == self.project_id]

    def _replacement_authors(self, m: Mapping, used: Iterable[str], version: int, signer: str | None = None) -> list[str]:
        """Who wrote what takes over ``used`` in ``m``, the manifest of ``version``: whoever signed it, whoever signed any of these checks
        as a replacement before (a colleague's signature under the same content takes nothing from its author, V-ZA-03), and
        whoever signed the first version that holds one."""
        now = {o.get("id"): obligation_digest(dict(o)) for o in _obligations(m)}
        by = {b for r in m.get("replacements") or [] if isinstance(r, Mapping) and r.get("obligation") in set(used) for b in r.get("by") or []}
        return self._authors_of({now[b] for b in by if b in now}, by, version, signer)

    def _authors_of(self, held: set[str], names: set[str], version: int, signer: str | None) -> list[str]:
        out = {signer} - {None} | {w.partition(":")[2] for d in held for w in self._authors.get(d, ())}
        for r in self._records("replacement_request"):
            # a request from before its digests were kept: the names are all there is to say what it held
            if r["version"] <= version and (held & set(r["holds"]) if "holds" in r else names & {b for x in r["replaced"] for b in x["by"]}):
                out.add(r["author"]["identity"])
        first: dict[str, RegisteredManifest] = {}
        for v in self._versions:
            if v.version < version:
                for o in _obligations(v.manifest):
                    first.setdefault(obligation_digest(dict(o)), v)
        return sorted(out | {v.signer for d, v in first.items() if d in held and v.signer})

    def _not_independent(self, wrote: Iterable[str], signers: QaSignerRegister, approver: str, entries: list[Mapping]) -> str | None:
        """Why ``approver`` (``entries``: theirs in the owner's registers now) is not shown to be another person than each of ``wrote``.
        An author whose key ended is still who they were."""
        return next((why for a in wrote if (why := persons_problem(a, signers.of(a), approver, entries))), None)

    def _replacement_approval(self, signed_manifest: str, used: list[str], wrote: list[str], approval: Mapping | None,
                              signers: QaSignerRegister | None, require_use: str | None) -> tuple[dict | None, list[str]]:
        """({by, ...} of an independent person's approval of exactly this signed manifest, why ``approval`` is none)."""
        refused: list[str] = []
        for op in self._records("owner_operation"):
            if (op.get("capability"), op.get("operation")) == QA_REPLACEMENT and op["target"].get("signed") == signed_manifest \
                    and op["result"].get("replaced") == used:
                who = op["by"]["id"]
                if why := self._not_independent(wrote, signers, who, self.owner_entries(who)):
                    refused.append(why)
                    continue
                return {"by": {"kind": "human", "id": who}, "role": "owner", "person": op["result"].get("person"),
                        "operation": op["record"], "signed_manifest": signed_manifest, "reason": op["target"]["reason"]}, []
        if approval is None:
            return None, refused
        bad = verify_attestation(approval, signers, require_use=require_use, fmt=REPLACEMENT_FORMAT)
        if bad:
            return None, bad
        body = thaw(dict(approval["body"]))
        if body.get("project_id") != self.project_id or body.get("signed_manifest") != signed_manifest:
            bad.append("it was signed for another manifest than the one that waits")
        if body.get("replaced") != used:
            bad.append("it does not name exactly the obligations this manifest replaces")
        if not str(body.get("reason") or "").strip():
            bad.append("it states no reason")
        same = self._not_independent(wrote, signers, body["qa"]["identity"], [signers.active(body["qa"]["identity"], body["qa"]["key_id"])])
        bad += [same] if same else []
        return (None, bad) if bad else ({
            "by": {"kind": "human", "id": body["qa"]["identity"]}, "role": "qa", "key_id": body["qa"]["key_id"], "use": body["use"],
            "body_digest": record_digest(body), "signature": approval["signature"], "approved_at": body["approved_at"],
            "signed_manifest": signed_manifest, "reason": body["reason"]}, [])

    def _ask_replacement(self, m: Mapping, signed: Mapping, packet: Mapping, signed_manifest: str, used: list[str]) -> dict:
        """What the approver is shown: every replaced obligation as it was and what takes it over, with the signed manifest and its packet,
        so that their own machine can check all of it. The log keeps the names and digests only."""
        body = signed["body"]
        now = {o.get("id"): o for o in _obligations(m)}
        rows = [{"obligation": r["obligation"], "by": sorted(r["by"]), "reason": str(r.get("reason") or "")}
                for r in m["replacements"] if r.get("obligation") in used]
        ask = {"project_id": self.project_id, "signed_manifest": signed_manifest, "author": dict(body["qa"]), "use": body["use"], "replaced": rows,
               "version": len(self._versions) + 1, "packet_digest": body["packet_digest"]}
        if self.engine is not None and not any(r["signed_manifest"] == signed_manifest for r in self._records("replacement_request")):
            holds = sorted({obligation_digest(dict(now[b])) for r in rows for b in r["by"]})
            self.engine.put_record("replacement_request", new_id("art"), {**ask, "holds": holds, "at": self.clock()}, project_id=self.project_id,
                                   actor={"id": "asmh-verification-controller", "kind": "service"},
                                   idempotency_key=f"replacement:{self.project_id}:{signed_manifest}")
        was = {r["obligation"]: [{"version": v.version, "obligation": o} for v in self._versions for o in _obligations(v.manifest)
                                 if o.get("id") == r["obligation"]] for r in rows}
        return thaw({"format": REPLACEMENT_REQUEST_FORMAT, **ask, "signed_body": body, "manifest": m, "packet": packet,
                     "replaced": [{**r, "before": was[r["obligation"]], "after": [now[b] for b in r["by"]]} for r in rows]})

    def open_requests(self) -> list[dict]:
        return [r for r in self._records("replacement_request") if r["version"] == len(self._versions) + 1]

    def waiting_replacements(self, signers: QaSignerRegister | None) -> list[dict]:
        """The signed manifests that would be the next version and whose replacements nobody approved yet. An owner's approval that the
        registers do not show to be another person's now leaves it waiting; without ``signers`` every approval is taken as one that counts."""
        by = [(op["target"].get("signed"), op["by"]["id"]) for op in self._records("owner_operation")
              if (op.get("capability"), op.get("operation")) == QA_REPLACEMENT]
        return [r for r in self.open_requests() if not any(
            s == r["signed_manifest"] and (signers is None or not self._not_independent(self._request_authors(r), signers, o, self.owner_entries(o)))
            for s, o in by)]

    def _request_authors(self, ask: Mapping) -> list[str]:
        return self._authors_of(set(ask.get("holds") or ()), {b for r in ask["replaced"] for b in r["by"]}, ask["version"], ask["author"]["identity"])

    def approve_replacement(self, target: Mapping, owner: Mapping, signers: QaSignerRegister | None) -> dict:
        """The owner's signed approval (``owner``: their entry in the reviewer register) of one waiting signed manifest: the facts the
        operation's record keeps. The manifest itself is verified again when it is registered."""
        ask = next((r for r in self.waiting_replacements(signers) if r["signed_manifest"] == target["signed"]), None)
        if ask is None:
            raise ValidationError(f"no signed QA manifest {target['signed']} waits for the approval of its replacements")
        if signers is None:
            raise PolicyDenied("no QA signer register composed (fail closed)")
        same = self._not_independent(self._request_authors(ask), signers, str(owner.get("identity")), [owner]) if owner else "the approver's key is not in the register"
        if same:
            raise PolicyDenied(f"FR-POL-06 (CR-0091): {same}")
        return {"signed": target["signed"], "replaced": sorted(r["obligation"] for r in ask["replaced"]), "person": owner["person"]}

    def _own_replacement(self, ma: RegisteredManifest, extra: Mapping, signers: Any) -> list[str]:
        """Why the replacements of the ACTIVE manifest are not approved by an independent person now (CR-0091): also of a manifest
        registered before this rule, and of one whose approver's key was revoked since."""
        d = ma.manifest.get("replacement_decision")
        if not d:
            return []
        said = f"the ACTIVE runtime manifest v{ma.version} replaces {list(d['replaced'])}, and "
        att, got = extra.get("attestation"), extra.get("replacement_approval")
        if not isinstance(att, Mapping):
            return [said + "its author approved that"] if named_in(d["by"]["id"], self._replacement_authors(ma.manifest, d["replaced"], ma.version)) else []
        if signers is None or not isinstance(got, Mapping) or got.get("signed_manifest") != att.get("body_digest"):
            return [said + "no independent person approved that"]
        wrote = self._replacement_authors(ma.manifest, d["replaced"], ma.version, att["qa"]["id"])
        if got.get("role") == "owner":
            same = self._not_independent(wrote, signers, got["by"]["id"], self.owner_entries(got["by"]["id"]))
            if same is None and not any(op["record"] == got.get("operation") for op in self._records("owner_operation")):
                same = "the owner's operation is not in the log"
        else:
            entry = signers.active(got["by"]["id"], got.get("key_id"))
            same = self._not_independent(wrote, signers, got["by"]["id"], [entry]) if entry else "the approver's key is not ACTIVE in its register now"
            if same is None and (entry["use"] != got.get("use")
                                 or not signature_valid(entry["public_key"], got.get("body_digest"), got.get("signature"))):
                same = "the approver's signature does not verify"
        return [said + same] if same else []

    # ------------------------------------------------------------------ queries
    def versions(self) -> tuple[RegisteredManifest, ...]:
        return tuple(self._versions)

    def active(self, requirements_digest: str) -> RegisteredManifest | None:
        """The ACTIVE manifest while it is bound to the current requirements; None when missing or STALE (P12)."""
        a = next((v for v in reversed(self._versions) if v.status == "ACTIVE"), None)
        return a if a is not None and a.record["requirements_digest"] == requirements_digest else None

    def latest_active(self) -> RegisteredManifest | None:
        """The latest ACTIVE manifest even when stale: only for PRODUCTION_HEALTH of a release made under it."""
        return next((v for v in reversed(self._versions) if v.status == "ACTIVE"), None)


# ------------------------------------------------------------------ CR-0012 amendment 3: per-slice human QA pre-attestation
# characters that mark a span whose whitespace may carry meaning (code, quoted strings, JSON, tables): a criterion part
# containing any of them, or a tab or line break, is never matched automatically (review E06 item 2): it goes to a
# human QA. Apostrophes are ordinary text and are not in the set.
STRUCTURED_MARKS = frozenset('`"\u201c\u201d{}[]|\t\n\r')


def structured_criterion(c: Mapping) -> bool:
    """True when whitespace collapse could change the meaning of a part of ``c`` (see STRUCTURED_MARKS)."""
    return any(ch in STRUCTURED_MARKS for k in ("given", "when", "then")
               for ch in unicodedata.normalize("NFC", str((c or {}).get(k) or "")).strip())


def normalised_criterion(c: Mapping) -> tuple[str, str, str]:
    """(given, when, then) under the conservative normalisation of CR-0012 amendment 3 item 3: Unicode NFC, runs of
    whitespace collapsed to one space, leading/trailing space removed. No case folding and no punctuation, number,
    unit or negation change (so "512 MB" and "512 mb", or "is" and "is not", never match). Only applied to criteria
    that are not structured_criterion (those are never matched automatically)."""
    return tuple(" ".join(unicodedata.normalize("NFC", str((c or {}).get(k) or "")).split())
                 for k in ("given", "when", "then"))


def criteria_coverage(mandatory: Iterable[str], texts: Mapping[str, Mapping], reference: Mapping[str, Mapping]
                      ) -> tuple[dict[str, str], list[str], list[str]]:
    """Bidirectional exact ONE-TO-ONE coverage (CR-0012 amendment 3, review E06): (trial criterion -> reference
    criterion, unmatched trial criteria, reference criteria no trial criterion matched). A pair matches only when the
    normalised texts are equal AND that text occurs exactly once among the trial's mandatory criteria and exactly once
    among the reference criteria. Unmatched (left for a human QA): unknown text or an empty part; a structured
    criterion (whitespace-meaningful, see STRUCTURED_MARKS) on either side; a text repeated on either side (every
    trial criterion and every reference criterion with that text stays unmatched)."""
    by_ref: dict[tuple, list[str]] = {}
    for rid, c in sorted(dict(reference or {}).items()):
        if isinstance(c, Mapping) and not structured_criterion(c):
            by_ref.setdefault(normalised_criterion(c), []).append(rid)
    by_trial: dict[tuple, list[str]] = {}
    unmatched = []
    for c in sorted(set(mandatory)):
        t = texts.get(c)
        key = normalised_criterion(t) if isinstance(t, Mapping) and not structured_criterion(t) else None
        if key and all(key):
            by_trial.setdefault(key, []).append(c)
        else:
            unmatched.append(c)
    mapping = {}
    for key, cs in by_trial.items():
        refs = by_ref.get(key, [])
        if len(cs) == 1 and len(refs) == 1:
            mapping[cs[0]] = refs[0]
        else:
            unmatched.extend(cs)
    missing = sorted(set(dict(reference or {})) - set(mapping.values()))
    return dict(sorted(mapping.items())), sorted(unmatched), missing


def preattestation_problems(template: Mapping, att: Mapping, *, registrar: Mapping, project_id: str,
                            operator_allowed: Callable[[str], bool], signers: QaSignerRegister | None,
                            approved_digests: Iterable[str], protocol_digest: str, scope: str | None,
                            require_use: str | None = None) -> list[str]:
    """Why the operator may not register ``template`` under the signed QA attestation ``att`` in ``project_id``
    (empty: it may). The attestation must verify against the QA signer register (asmh.verify.qa_signers) and bind this
    template, these obligations, this protocol digest and this slice scope."""
    from asmh.verify.protected_store import EVAL_OPERATOR
    E = []
    if dict(registrar or {}) != EVAL_OPERATOR or operator_allowed(project_id) is not True:
        E.append("CR-0012 A3 item 2: only the evaluation operator registers pre-attested content, in an evaluation "
                 "project whose rule check passes")
    bad = verify_attestation(att, signers, require_use=require_use)
    if bad:
        return E + [f"K07: {b}" for b in bad]
    body = att["body"]
    if body.get("protocol_digest") != protocol_digest:
        E.append("the attestation was made under another protocol than the owner-approved one")
    sc = body.get("scope") if isinstance(body.get("scope"), Mapping) else {}
    if not scope or sc.get("slice") != scope or sc.get("projects") != "EVALUATION":
        E.append(f"the attestation's scope {dict(sc)} does not cover this project's slice {scope!r}")
    approved = set(approved_digests or ())
    if template_digest(template) != body.get("template_digest"):
        E.append("the manifest template differs from the one QA attested (template digest mismatch)")
    if body.get("template_digest") not in approved:
        E.append("the template digest is not in the owner-approved protocol (qa_preattested)")
    obl = template_obligations(template)
    att_o = dict(body.get("obligations") or {})
    if sorted(o.get("id") for o in obl) != sorted(att_o):
        E.append("the template's obligations are not exactly the attested set")
    for o in obl:
        d = obligation_digest(dict(o))
        if att_o.get(o.get("id")) != d:
            E.append(f"obligation {o.get('id')} differs from its QA attestation (modified obligation)")
        if d not in approved:
            E.append(f"obligation {o.get('id')} digest is not in the owner-approved protocol (qa_preattested)")
    return E


UNSIGNED = "UNSIGNED"


def manifest_attestation(engine: Any, project_id: str) -> dict | None:
    """Owner point 8, from committed state: how the project's ACTIVE runtime manifest (record:runtime_manifest of the
    highest manifest_version, as RuntimeManifestRegistry reads it) is attested: {use (QUALIFIED | DEVELOPMENT |
    UNSIGNED), key (QA key id or None), digest (manifest record digest), id, manifest_version}. None: no manifest.
    A record written before uses were recorded, or by anyone but a registry path, reads as UNSIGNED."""
    with engine.store.read() as u:
        rows = [thaw(p.data) for p in u.projections.list("record:runtime_manifest")]
    rows = [r for r in rows if (r.get("record") or {}).get("project_id") == project_id]
    if not rows:
        return None
    r = max(rows, key=lambda x: x["record"]["manifest_version"])
    use = r.get("attestation_use")
    att = r.get("attestation") if isinstance(r.get("attestation"), Mapping) else {}
    signed = use in ("QUALIFIED", "DEVELOPMENT") and att.get("use") == use and att.get("key_id") == r.get("attestation_key")
    out = {"use": use if signed else UNSIGNED, "key": r.get("attestation_key") if signed else None,
           "digest": r.get("digest"), "id": r.get("id"), "manifest_version": r["record"]["manifest_version"]}
    if signed and att.get("packet_digest"):              # CP33-IR04: signed live for this project's own requirements
        out |= {"signer": att["qa"]["id"], "requirements_digest": r["record"]["requirements_digest"],
                **{k: att.get(k) for k in ("packet_digest", "body_digest", "acceptance")}}
    return out


def runtime_manifest_current(registry: RuntimeManifestRegistry, requirements_digest: str) -> bool:
    """Guard P12: a release candidate needs an ACTIVE manifest bound to the current requirements."""
    return registry.active(requirements_digest) is not None


def require_active(registry: RuntimeManifestRegistry, requirements_digest: str) -> RegisteredManifest:
    """No current manifest, no validation (APV-16): a session without an ACTIVE manifest bound to the current requirements is
    refused, never run with a default."""
    a = registry.active(requirements_digest)
    if a is None:
        raise ValidationError("FR-VR-36: no current application runtime manifest (missing, or stale after a requirement change)")
    return a
