"""Verifier capability register (phase 1; A's capability-gap review 2026-12-16, after real-model runs 26 and 35).

Every verification route says what it can OBSERVE, and :func:`obligation_route` maps one test obligation of an approved
design to the route that verifies it, or to the missing capability that no route has. A calls it from P07 and the design
committer (an obligation no route can observe is refused in run, naming the capability, so the design agent can
re-express it, else the run escalates VERIFICATION_LIMITATION before planning); the protected-test committer and the
TEST_REVIEW binding use the same function, so a test needing an unavailable capability is refused when written, not after
the builder's attempts. Pure and deterministic: data in, (route, None) or (None, reason) out. Nothing is weakened: a
mandatory obligation without a route is a stop, never a pass.

CP21-02 (checkpoint 22): a route must cover ALL of an obligation's needs, not the first one it can serve. Every
interface it names must resolve and be one the route can exercise or observe (a HARDWARE_INTERFACE, EVENT_MESSAGE,
PROTOCOL_MESSAGE or JOB interface never is, whatever binding it declares; an HTTP operation beside it does not hide
it); the trigger's kind must be one the route performs and its ref must name an interface of the obligation the route
can trigger; concurrency, dependency services, published events and latency bounds are read from every step, effect
and covered criterion text as whole words. Anything else fails closed with the reason (UNVERIFIABLE path).

Routes (the integration code as of CR-0020):

* ``BLACK_BOX_TEST`` (C13.1 candidate_blackbox, CONTROLLER_OBSERVED, tier 1 or 2): a protected pytest file in the
  controller's driver container calling the candidate over one per-test internal network (HTTP/TCP at ASMH_TARGET). The
  candidate is the harness's Python service command, started once per test, with only declared launch settings
  (CR-0020); read-only workspace, /tmp tmpfs, no dependency services, no restart, no view of its logs. CR-0022: a
  test that declares a ``disk`` expectation gets a separate writable working directory the controller lists after it
  stopped the candidate (created/changed/removed paths, CONTROLLER_OBSERVED); obligations with expected side_effects
  route here and their tests must declare it.
* ``IN_PROCESS_TEST`` (candidate_in_process, CANDIDATE_REPORTED): pytest inside the candidate's sandbox. Never satisfies
  an obligation that needs controller observation (tier 2), so it routes tier 1 only.
* ``PRODUCT_JOURNEY`` (product validation MERGE_CANDIDATE session): QA-attested journeys with api, cli, restart,
  expect_listed and expect_stored steps; in phase 1 it is the verifying route only for CLI-only criteria (CR-0018).
* ``HUMAN_REVIEW`` (CR-0017): prohibitions and properties a person judges from the source; not a test obligation route.
"""
from __future__ import annotations

import re
from typing import Any, Mapping

from asmh.verify.disk import side_effect_problems, side_effects
from asmh.verify.obligations import HTTP_VERBS, _path_of, cli_only_criteria, http_paths, served_over_network

BLACK_BOX_TEST, IN_PROCESS_TEST, PRODUCT_JOURNEY, HUMAN_REVIEW = (
    "BLACK_BOX_TEST", "IN_PROCESS_TEST", "PRODUCT_JOURNEY", "HUMAN_REVIEW")
ALL_OPERATORS = frozenset({"EQUALS", "NOT_EQUALS", "CONTAINS", "MATCHES", "LESS_THAN", "GREATER_THAN",
                           "WITHIN_TOLERANCE", "RAISES", "EMITS", "STATE_IS"})

CAPABILITIES: dict[str, dict[str, Any]] = {
    BLACK_BOX_TEST: {
        "channel": "CONTROLLER_OBSERVED", "tiers": (1, 2),
        "interface_kinds": frozenset({"API_OPERATION", "DATA_ENTITY", "STATE_MACHINE", "CONFIG_SCHEMA"}),
        "requires_network_interface": True,
        "trigger_kinds": frozenset({"CALL"}),
        # RAISES on a network-served operation = the error response (status/body) the test observes (run 36)
        "operators": ALL_OPERATORS - {"EMITS"},
        "launch_settings": True, "restart": False, "stored_files": False, "dependency_services": False,
        "events": False, "concurrency": False, "runtime_languages": frozenset({"python"}),
        "disk_view": frozenset({"working_directory"}),                  # CR-0022
    },
    IN_PROCESS_TEST: {
        "channel": "CANDIDATE_REPORTED", "tiers": (1,),
        "interface_kinds": frozenset({"API_OPERATION", "DATA_ENTITY", "STATE_MACHINE", "NUMERIC_ROUTINE", "LIBRARY_API",
                                      "CONFIG_SCHEMA", "DATA_PIPELINE_STAGE"}),
        "requires_network_interface": False,
        "trigger_kinds": frozenset({"CALL"}),
        "operators": ALL_OPERATORS - {"EMITS"},
        "launch_settings": False, "restart": False, "stored_files": True, "dependency_services": False,
        "events": False, "concurrency": False, "runtime_languages": frozenset({"python"}),
    },
    PRODUCT_JOURNEY: {
        "channel": "CONTROLLER_OBSERVED", "tiers": (2,),
        "interface_kinds": frozenset({"CLI_COMMAND"}),
        "requires_network_interface": False,
        "trigger_kinds": frozenset({"CLI"}),
        "operators": frozenset({"EQUALS", "CONTAINS", "STATE_IS"}),
        "launch_settings": False, "restart": True, "stored_files": True, "dependency_services": True,
        "events": False, "concurrency": False, "runtime_languages": frozenset({"python", "shell"}),
    },
    HUMAN_REVIEW: {"channel": "HUMAN", "tiers": (), "interface_kinds": frozenset(), "trigger_kinds": frozenset(),
                   "operators": frozenset(), "prohibitions": True},
}

# design interface kinds no phase 1 route observes for a tier-2 obligation, with the capability that is missing
MISSING_FOR_KIND = {
    "UI_VIEW": "a browser driver for protected tests (product validation has one for journeys only; phase 2)",
    "EVENT_MESSAGE": "an event/message bus the verifier can publish to and observe",
    "PROTOCOL_MESSAGE": "a protocol conformance harness",
    "HARDWARE_INTERFACE": "hardware, device or simulator access",
    "JOB": "control of the candidate's clock or scheduler",
    "LIBRARY_API": "a controller-observed test host for library calls (in-process results are candidate-reported)",
    "NUMERIC_ROUTINE": "a controller-observed test host for library calls (in-process results are candidate-reported)",
    "DATA_PIPELINE_STAGE": "a controller-observed pipeline stage runner",
}
MISSING_FOR_TRIGGER = {
    "UI_ACTION": "a browser driver for protected tests (phase 2)",
    "EVENT": "an event bus the verifier can publish to",
    "MESSAGE": "a message bus the verifier can publish to",
    "SCHEDULE": "control of the candidate's clock or scheduler",
}
RESTART_WORDS = ("restart", "reboot", "after a crash", "survives", "persist")


UNRESOLVED = "names no interface of the design"

# A's capability inventory G4 (2026-12-17): the register's own limits, enforced by the router (a test route that cannot
# honour them is never chosen; the obligation escalates as a verifier capability gap)
UNSUPPORTED_LEVELS = {"PROTOCOL_CONFORMANCE": "a protocol conformance harness",
                      "HIL_SIMULATION": "a hardware-in-the-loop simulator"}
CONCURRENCY_WORDS = ("concurrent", "concurrently", "concurrency", "in parallel", "parallel requests", "simultaneous",
                     "simultaneously", "at the same time", "race condition")
DEPENDENCY_WORDS = ("postgres", "postgresql", "mysql", "mariadb", "mongodb", "redis", "memcached", "kafka", "rabbitmq",
                    "nats", "elasticsearch", "message bus", "message queue", "database server", "external service",
                    "external api", "third-party service", "third party service", "smtp", "s3 bucket")


def _phrases(words) -> re.Pattern:
    """CP21-02: whole words or phrases (an optional plural s), so "redistribute" is not Redis and "kafkaesque" not
    Kafka, while REDIS_URL or kafka.topic still are; whitespace inside a phrase is any whitespace."""
    alt = "|".join(r"\s+".join(map(re.escape, w.split())) for w in sorted(words, key=len, reverse=True))
    return re.compile(rf"(?<![a-z0-9-])(?:{alt})s?(?![a-z0-9-])")


_CONCURRENCY_RE = _phrases(CONCURRENCY_WORDS)
_DEPENDENCY_RE = _phrases(DEPENDENCY_WORDS)
# CP21-02: an event or message the product publishes (the register: events False on every route)
_EVENT_RE = re.compile(r"(?<![\w-])(?:publish(?:es|ed|ing)?|emit(?:s|ted|ting)?|broadcast(?:s|ed|ing)?)(?![\w-])"
                       r"(?:\W+[\w.-]+){0,3}?\W+(?:events?|messages?|notifications?)(?![\w-])|"
                       r"(?<![\w-])(?:events?|messages?|notifications?)\W+(?:is|are|gets?|was|were|be)\W+"
                       r"(?:published|emitted|broadcast)(?![\w-])|(?<![\w-])(?:event|message) (?:bus|broker)(?![\w-])")
# CP21-02: a latency bound written in a step or criterion (the contract's own `timing` is checked as before)
_TIMING_RE = re.compile(r"(?<![\w-])(?:within|under|in (?:less|no more) than|at most|no more than|faster than|"
                        r"less than)\s+\d+(?:\.\d+)?\s*(?:ms|milliseconds?|s|secs?|seconds?)(?![\w-])|"
                        r"(?<![\w-])(?:latency|p9[59]|p99\.9|response time)(?![\w-])")


def _need_text(obligation: Mapping, criteria_texts: Mapping | None) -> str:
    """CP21-02: every place a need can be written: the obligation's scenario step, the contract's preconditions,
    fixtures, sequence, expected effects (outputs, state changes, events, side effects, errors) and cleanup, and the
    given/when/then of every criterion the obligation covers. Inputs and assertion values are data, not needs."""
    contract = obligation.get("contract") if isinstance(obligation.get("contract"), Mapping) else {}
    parts = [obligation.get("scenario_step")] + [contract.get(k) for k in ("preconditions", "fixtures", "sequence",
                                                                           "expected", "cleanup")]
    out = " ".join(_all_text(p) for p in parts if p)
    if criteria_texts:
        out += " " + _criteria_text(obligation, criteria_texts)
    return " ".join(out.lower().split())


def register_limit(obligation: Mapping, compilation: Mapping, route: str, *,
                   criteria_texts: Mapping | None = None) -> str | None:
    """Why ``route`` cannot honour this obligation under its register entry (None: it can): a timing bound, concurrent
    requests, dependency services, published events, a non-Python interface binding, or a test level no executor runs.
    CP21-02: the needs are read from every step, effect and covered criterion text (``criteria_texts``), as whole
    words, not only from the preconditions, sequence and fixtures."""
    oid = obligation.get("id")
    cap = CAPABILITIES[route]
    contract = obligation.get("contract") if isinstance(obligation.get("contract"), Mapping) else {}
    level = obligation.get("level")
    if level in UNSUPPORTED_LEVELS:
        return f"{oid}: level {level} needs {UNSUPPORTED_LEVELS[level]}"
    if isinstance(contract.get("timing"), Mapping) and contract["timing"]:
        return (f"{oid}: a timing bound ({dict(contract['timing'])}) needs a latency-qualified harness; the verifier's "
                "test traffic crosses a container network or vsock relay whose timing is not calibrated")
    text = _need_text(obligation, criteria_texts)
    if not cap.get("concurrency") and (m := _CONCURRENCY_RE.search(text)):
        return (f"{oid}: concurrent requests ({m.group(0)!r} in its steps, effects or criterion text) need a "
                f"concurrency harness the {route} route does not have")
    if not cap.get("dependency_services") and (m := _DEPENDENCY_RE.search(text)):
        return (f"{oid}: its steps, effects or criterion text need a dependency service ({m.group(0)!r}: database, "
                f"cache, bus or external service), which the {route} route never starts")
    if not cap.get("events") and (m := _EVENT_RE.search(text)):
        return (f"{oid}: a published event or message ({m.group(0)!r} in its steps, effects or criterion text) needs "
                "an event/message bus the verifier can observe")
    if (m := _TIMING_RE.search(text)):
        return (f"{oid}: a timing bound ({m.group(0)!r} in its steps, effects or criterion text) needs a "
                "latency-qualified harness; the verifier's test traffic timing is not calibrated")
    langs = {str((i.get("binding") or {}).get("language")) for i in _interfaces(obligation, compilation)
             if isinstance(i.get("binding"), Mapping) and (i.get("binding") or {}).get("language")}
    other = sorted(l for l in langs if l.lower() not in cap.get("runtime_languages", frozenset()))
    if other:
        return f"{oid}: interfaces bound to {other} need an executor for that language (phase 1 runs Python only)"
    return None


def _interfaces(obligation: Mapping, compilation: Mapping) -> list[Mapping]:
    """The design interfaces an obligation names (by id, or by name as some compilations write them)."""
    want = set(obligation.get("interfaces") or ())
    return [i for i in compilation.get("interfaces") or () if isinstance(i, Mapping)
            and (i.get("id") in want or i.get("name") in want)]


# CP21-02: interface kinds whose behaviour needs a capability no phase 1 route has (a device or simulator, an event or
# message bus, a protocol harness, the candidate's clock), whatever binding they declare: an HTTP binding on them is
# not the hardware, the bus or the schedule an obligation naming them needs
INTRINSIC_KINDS = frozenset({"HARDWARE_INTERFACE", "EVENT_MESSAGE", "PROTOCOL_MESSAGE", "JOB"})


def _norm(text: Any) -> str:
    """A reference as written (case of an HTTP verb ignored, whitespace collapsed)."""
    w = str(text or "").split()
    if w and w[0].upper() in HTTP_VERBS:
        w[0] = w[0].upper()
    return " ".join(w)


def _verbs(interface: Mapping) -> set[str]:
    sig = interface.get("signature") if isinstance(interface.get("signature"), Mapping) else {}
    sem = interface.get("semantics") if isinstance(interface.get("semantics"), Mapping) else {}
    out = {str(sig.get("method") or "").upper()} - {""}
    for op in (sig.get("operation"), sem.get("operation"), interface.get("name")):
        w = str(op or "").split()
        if w and w[0].upper() in HTTP_VERBS:
            out.add(w[0].upper())
    return out


def _ref_names(interface: Mapping) -> set[str]:
    """Every way a trigger ref may name a design interface: its id and name, the operation of its signature and
    semantics, its function, command or argv (whole and first word), and "VERB /path" of its HTTP binding."""
    sig = interface.get("signature") if isinstance(interface.get("signature"), Mapping) else {}
    sem = interface.get("semantics") if isinstance(interface.get("semantics"), Mapping) else {}
    names = [interface.get("id"), interface.get("name"), sig.get("operation"), sem.get("operation"),
             sig.get("function"), sig.get("command"), sig.get("name")]
    argv = sig.get("argv")
    argv = " ".join(map(str, argv)) if isinstance(argv, (list, tuple)) else argv
    if isinstance(argv, str) and argv.split():
        names += [argv, *(w for w in argv.split()[:2] if not w.startswith("-"))]
    paths = http_paths(interface) if served_over_network(interface) else []
    names += [f"{v} {p}" for v in _verbs(interface) for p in paths]
    return {_norm(n) for n in names if isinstance(n, str) and n.strip()}


def _ref_matches(ref: str, interface: Mapping) -> bool:
    if _norm(ref) in _ref_names(interface):
        return True
    path = _path_of(ref)                       # "/readings", "POST /readings/{id}" or a URL: by its fixed HTTP path
    if path is None or not served_over_network(interface) or path not in http_paths(interface):
        return False
    w = str(ref).split()
    verb = w[0].upper() if len(w) >= 2 and w[0].upper() in HTTP_VERBS else None
    return verb is None or not _verbs(interface) or verb in _verbs(interface)


def _trigger_targets(ref: Any, obligation: Mapping, compilation: Mapping) -> tuple[list[Mapping], list[Mapping]]:
    """(the obligation's own interfaces the trigger ref names, the other design interfaces it names)."""
    if not isinstance(ref, str) or not ref.strip():
        return [], []
    own = _interfaces(obligation, compilation)
    mine = [i for i in own if _ref_matches(ref, i)]
    if mine:
        return mine, []
    ids = {id(i) for i in own}
    return [], [i for i in compilation.get("interfaces") or () if isinstance(i, Mapping) and id(i) not in ids
                and _ref_matches(ref, i)]


def _reaches(route: str, interface: Mapping) -> bool:
    """Whether ``route`` can exercise or observe this interface (the register's interface kinds; a BLACK_BOX test also
    reaches any interface the candidate serves over its network interface, whatever kind it is labelled, CR-0018)."""
    kind = interface.get("kind")
    if kind in INTRINSIC_KINDS:
        return False
    if route == BLACK_BOX_TEST and served_over_network(interface):
        return True
    return kind in CAPABILITIES[route].get("interface_kinds", frozenset())


def _can_trigger(route: str, interface: Mapping) -> str | None:
    """Why the trigger of ``route`` cannot be aimed at this interface (None: it can)."""
    kind = interface.get("kind")
    if kind in INTRINSIC_KINDS:
        return f"it is a {kind} interface, which needs {MISSING_FOR_KIND.get(kind)}"
    if route == BLACK_BOX_TEST and not served_over_network(interface):
        return (f"it is a {kind} interface not served over the candidate's network interface, so a controller-observed "
                "test cannot call it")
    if route == PRODUCT_JOURNEY and kind != "CLI_COMMAND":
        return f"it is a {kind} interface, and a product-validation journey triggers only CLI_COMMAND interfaces"
    if route == IN_PROCESS_TEST and kind not in CAPABILITIES[route]["interface_kinds"]:
        return f"it is a {kind} interface, which an in-process test cannot call"
    return None


def coverage_problem(route: str, obligation: Mapping, compilation: Mapping) -> str | None:
    """CP21-02: why ``route`` does not cover every interface and the trigger of this obligation (None: it does). Every
    interface the obligation names must resolve in the design (else the obligation is a design defect, UNRESOLVED) and
    be one the route can exercise or observe; a supported interface never hides an unsupported one. The trigger's kind
    must be one the route has, and its ref must name exactly the interface(s) of the obligation the route triggers:
    a ref naming nothing, or naming only interfaces the obligation does not list, is refused (fail closed)."""
    oid = obligation.get("id")
    cap = CAPABILITIES[route]
    if obligation.get("tier") == 2 and cap.get("channel") != "CONTROLLER_OBSERVED":
        return (f"{oid}: a tier-2 obligation needs controller observation; the {route} route's results are "
                f"{cap.get('channel')}")
    refs = list(obligation.get("interfaces") or ())
    design = [i for i in compilation.get("interfaces") or () if isinstance(i, Mapping)]
    missing = [r for r in refs if not any(i.get("id") == r or i.get("name") == r for i in design)]
    ifs = _interfaces(obligation, compilation)
    if missing or not ifs:
        return f"{oid}: {UNRESOLVED} ({missing or refs})"
    if cap.get("requires_network_interface") and not any(served_over_network(i) for i in ifs):
        return (f"{oid}: no interface it names is served over the candidate's network interface, so no "
                f"controller-observed test can reach it")
    unreached = [i for i in ifs if not _reaches(route, i)]
    if unreached:
        needs = sorted({MISSING_FOR_KIND.get(i.get("kind"), f"an observation route for {i.get('kind')} interfaces")
                        for i in unreached})
        named = [f"{i.get('id')} ({i.get('kind')})" for i in unreached]
        return f"{oid}: the {route} route cannot exercise or observe interface(s) {named} it names; needs {needs}"
    contract = obligation.get("contract") if isinstance(obligation.get("contract"), Mapping) else {}
    trigger = contract.get("trigger") if isinstance(contract.get("trigger"), Mapping) else {}
    kind, ref = trigger.get("kind"), trigger.get("ref")
    if kind not in cap.get("trigger_kinds", frozenset()):
        how = {BLACK_BOX_TEST: "calls the candidate over its network interface (CALL)",
               IN_PROCESS_TEST: "calls the candidate's code in its process (CALL)",
               PRODUCT_JOURNEY: "runs CLI commands (CLI)"}.get(route, "has no trigger")
        return (f"{oid}: trigger {kind or 'missing'} cannot be performed by the {route} route, which only {how}; "
                "write the trigger as the route performs it, or the obligation needs another verification route")
    mine, foreign = _trigger_targets(ref, obligation, compilation)
    if not mine:
        if foreign:
            return (f"{oid}: trigger ref {ref!r} names interface(s) {sorted(str(i.get('id')) for i in foreign)}, "
                    f"which the obligation does not list; an obligation lists every interface it exercises")
        return (f"{oid}: trigger ref {ref!r} names no interface of the obligation (by id, name, operation or HTTP "
                f"path); name the interface the {kind} trigger acts on, one of {[str(i.get('id')) for i in ifs]}")
    bad = [(i, why) for i in mine if (why := _can_trigger(route, i))]
    if bad:
        return (f"{oid}: trigger {kind} {ref!r} acts on " +
                "; ".join(f"{i.get('id')}: {why}" for i, why in bad))
    return None


RESTART_NEEDS = ("restart", "reboot", "after a crash", "relaunch", "re-launch", "power cycle", "power-cycle",
                 "after the service stops", "after the process stops", "after the process exits", "cold start")
# cold review N2-13: whole words only ("restarts", "rebooted" match; "prerestart" or a substring of another word does not)
_RESTART_RE = re.compile(r"\b(?:restart(?:s|ed|ing)?|reboot(?:s|ed|ing)?|re-?launch(?:es|ed|ing)?|power[- ]cycl\w*|"
                         r"cold start\w*|after a crash|after the (?:service|process) (?:stops|exits|is stopped))\b")


def _all_text(value: Any) -> str:
    """Every string in a contract (keys and values, nested), lower-cased: a need is found wherever it is written."""
    if isinstance(value, Mapping):
        return " ".join(f"{k} {_all_text(v)}" for k, v in value.items()).lower()
    if isinstance(value, (list, tuple, set, frozenset)):
        return " ".join(_all_text(v) for v in value).lower()
    return str(value).lower() if value is not None else ""


# CP20-03: what each route can observe of an obligation's expected results (K5 contract.expected keys). A journey
# observes the CLI's exit status and the files it wrote (CR-0017/CR-0018), never its output text or an error it raises.
OBSERVES = {BLACK_BOX_TEST: frozenset({"outputs", "state_changes", "side_effects", "errors"}),
            IN_PROCESS_TEST: frozenset({"outputs", "state_changes", "errors"}),
            PRODUCT_JOURNEY: frozenset({"state_changes", "side_effects"})}
# cold review N2-13: what a journey (named files exist with the expected content) cannot verify, matched as whole words.
# A removal verb counts only with a file-system object near it ("moves on to step 2" and "clearly" do not count, "moves
# export.csv to archive/" does); an absence claim (nothing else, unchanged, no new file ...) always counts.
_REMOVAL_VERB = (r"(?:delet(?:e|es|ed|ing)|remov(?:e|es|ed|ing)|eras(?:e|es|ed|ing)|truncat(?:e|es|ed|ing)|"
                 r"overwrit(?:e|es|ing|ten)|overwrote|wip(?:e|es|ed|ing)|clear(?:s|ed|ing)?|empt(?:y|ies|ied|ying)|"
                 r"purg(?:e|es|ed|ing)|renam(?:e|es|ed|ing)|mov(?:e|es|ed|ing)|replac(?:e|es|ed|ing))")
_FS_OBJECT = (r"(?:files?|director(?:y|ies)|dirs?|folders?|paths?|[\w*<>{}-]+\.[a-z0-9]{1,5}\b|"
              r"[\w*<>{}.-]*/[\w*<>{}./-]*|its contents|the contents)")
_REMOVAL_RE = re.compile(rf"(?<![\w-]){_REMOVAL_VERB}(?![\w-])(?:\W+\w+){{0,4}}?\W+{_FS_OBJECT}|"
                         rf"\b{_FS_OBJECT}\W+(?:is|are|gets?|was|were|be)\W+(?:\w+\W+)?{_REMOVAL_VERB}(?![\w-])|"
                         r"\b(?:no (?:other |new |extra )?files?|nothing else|unchanged|not (?:modified|changed)|"
                         r"only (?:file|files|the file)|untouched)\b")


def removal_effect(text: str) -> bool:
    """True when a side-effect text claims a removal, rewrite or absence a journey cannot observe (N2-13)."""
    return bool(_REMOVAL_RE.search(" ".join(str(text).lower().split())))


def restart_need(text: str) -> bool:
    """True when the text needs a restart of the candidate (whole words, N2-13)."""
    return bool(_RESTART_RE.search(" ".join(str(text).lower().split())))


def _require_texts(criteria_texts: Any) -> None:
    """Cold review 4 N4-04: every routing call names the approved criteria texts it routes with (one rule on every
    branch); None ("not passed") is refused rather than read as "no restart needed"."""
    if not isinstance(criteria_texts, Mapping):
        raise TypeError("criteria_texts is required: the approved criteria's given/when/then "
                        "(asmh.verify.api.criteria_texts(view, project_id)); pass {} only when there are none")


def _criteria_text(obligation: Mapping, criteria_texts: Mapping) -> str:
    """The covered criteria's own given/when/then (``criteria_texts``: id -> mapping or string), for needs a design
    obligation may leave implicit (cold review N2-13: a restart written only in the criterion)."""
    if not criteria_texts:
        return ""
    out = []
    for c in obligation.get("criteria") or ():
        t = criteria_texts.get(c)
        if isinstance(t, Mapping):
            out.append(" ".join(str(t.get(k) or "") for k in ("given", "when", "then", "text")))
        elif t is not None:
            out.append(str(t))
    return " ".join(out)


def route_needs(route: str, obligation: Mapping, compilation: Mapping, *, criteria_texts: Mapping) -> str | None:
    """CP20-03: why ``route`` cannot verify everything this obligation needs (None: it can). Every route is checked
    against every need, whatever chose it: the trigger, each assertion operator, each expected-result kind (outputs,
    state changes, events, errors), each declared side effect, a restart of the candidate, and the register's own
    limits. A supported interface type never hides an unsupported observation. ``criteria_texts`` (required, cold
    review 4 N4-04): the approved criteria's given/when/then (asmh.verify.api.criteria_texts); an empty mapping says
    there are none, None is refused. CP21-02: also every interface the obligation names, the trigger's kind and the
    interface its ref names (coverage_problem), the needs written in any step, effect or covered criterion text
    (register_limit), and a covered criterion with no approved text when texts are given (its needs are unknown)."""
    _require_texts(criteria_texts)
    oid = obligation.get("id")
    cap = CAPABILITIES[route]
    contract = obligation.get("contract") if isinstance(obligation.get("contract"), Mapping) else {}
    # CP21-02: with approved texts given, a covered criterion without one has needs nobody can derive (fail closed)
    untexted = sorted(str(c) for c in obligation.get("criteria") or () if criteria_texts and c not in criteria_texts)
    if untexted:
        return (f"{oid}: criterion {', '.join(untexted)} has no approved text (given/when/then) among the approved "
                "criteria, so its verification needs cannot be derived; the obligation must cover APPROVED, current "
                "criteria only")
    trig = (contract.get("trigger") or {}).get("kind") if isinstance(contract.get("trigger"), Mapping) else None
    if trig in MISSING_FOR_TRIGGER:
        return f"{oid}: trigger {trig} needs {MISSING_FOR_TRIGGER[trig]}"
    if trig == "CLI" and route == BLACK_BOX_TEST:
        return (f"{oid}: a CLI-triggered obligation is verified by a product-validation journey only when every "
                "criterion it covers is realised only by CLI_COMMAND interfaces (CR-0018)")
    ops = {a.get("operator") for a in contract.get("assertions") or () if isinstance(a, Mapping)} - {None}
    bad_ops = sorted(ops - cap["operators"])
    if bad_ops:
        where = {BLACK_BOX_TEST: "over the network interface", IN_PROCESS_TEST: "by an in-process test",
                 PRODUCT_JOURNEY: "by a product-validation journey (CLI exit status and written files)"}[route]
        return f"{oid}: assertion operators {bad_ops} cannot be observed {where}"
    expected = contract.get("expected") if isinstance(contract.get("expected"), Mapping) else {}
    if expected.get("events_emitted"):
        return f"{oid}: expected events_emitted needs an event bus the verifier can observe"
    unseen = sorted(k for k in ("outputs", "state_changes", "errors", "side_effects")
                    if expected.get(k) and k not in OBSERVES[route])
    if unseen:
        return f"{oid}: the {route} route cannot observe the expected {unseen}"
    se = side_effect_problems(obligation)
    if se:
        return f"{oid}: " + "; ".join(se)
    if route == PRODUCT_JOURNEY:
        gone = [e for e in side_effects(obligation) if removal_effect(e)]
        if gone:
            return (f"{oid}: side effects {[e[:80] for e in gone]} need the controller's before/after view of the "
                    "working directory; a journey only checks that named files exist with the expected content")
    # cold review P2-4/N2-13: a restart need anywhere in the contract (steps, fixtures, expected results, assertions,
    # inputs) or in the text of a criterion the obligation covers
    if not cap.get("restart"):
        if restart_need(_all_text(contract)):
            return f"{oid}: the contract needs a restart of the candidate, which the {route} route cannot request"
        if restart_need(_criteria_text(obligation, criteria_texts)):
            return (f"{oid}: a criterion it covers needs a restart of the candidate, which the {route} route cannot "
                    "request")
    return (register_limit(obligation, compilation, route, criteria_texts=criteria_texts)
            or coverage_problem(route, obligation, compilation))


def _choose(obligation: Mapping, compilation: Mapping) -> tuple[str | None, str | None]:
    """The route the obligation's interfaces and tier select, before its needs are checked (route_needs)."""
    oid = obligation.get("id")
    tier = obligation.get("tier")
    crit = list(obligation.get("criteria") or ())
    ifs = _interfaces(obligation, compilation)
    kinds = {i.get("kind") for i in ifs}
    if crit and set(crit) <= cli_only_criteria(compilation.get("interfaces")):
        return PRODUCT_JOURNEY, None                                     # CR-0018
    if tier == 1 and side_effects(obligation):
        if not any(served_over_network(i) for i in ifs):
            return None, (f"{oid}: its side effects are observed only by the controller's disk view of a BLACK_BOX "
                          "test, and no interface it names is served over the candidate's network interface")
        return BLACK_BOX_TEST, None                                      # an in-process test cannot observe the disk
    if tier == 1:
        return IN_PROCESS_TEST, None
    contract = obligation.get("contract") if isinstance(obligation.get("contract"), Mapping) else {}
    trig = (contract.get("trigger") or {}).get("kind") if isinstance(contract.get("trigger"), Mapping) else None
    if trig in MISSING_FOR_TRIGGER:
        return None, f"{oid}: trigger {trig} needs {MISSING_FOR_TRIGGER[trig]}"
    if not ifs:
        return None, f"{oid}: {UNRESOLVED} ({list(obligation.get('interfaces') or ())})"
    if not any(served_over_network(i) for i in ifs):
        missing = sorted({MISSING_FOR_KIND.get(k, f"an observation route for {k} interfaces") for k in kinds - {None}})
        return None, (f"{oid}: no interface it names is served over the candidate's network interface, so no "
                      f"controller-observed test can reach it; needs {missing or ['an HTTP/TCP interface']}")
    return BLACK_BOX_TEST, None


def obligation_route(obligation: Mapping, compilation: Mapping, *,
                     criteria_texts: Mapping) -> tuple[str | None, str | None]:
    """(route, None) for the route that verifies this test obligation of the approved design, or (None, reason) naming
    the capability no phase 1 route has. Tier-2 obligations need a CONTROLLER_OBSERVED route. CP20-03: the chosen route
    is then checked against every need of the obligation (route_needs); no route returns early."""
    _require_texts(criteria_texts)
    route, why = _choose(obligation, compilation)
    if route is None:
        return None, why
    why = route_needs(route, obligation, compilation, criteria_texts=criteria_texts)
    return (None, why) if why else (route, None)


def design_routes(compilation: Mapping, *, criteria_texts: Mapping) -> dict[str, tuple[str | None, str | None]]:
    """{obligation id: obligation_route(...)} for every test obligation of a design compilation (``criteria_texts``:
    the approved criteria's given/when/then, asmh.verify.api.criteria_texts(view, project))."""
    return {o["id"]: obligation_route(o, compilation, criteria_texts=criteria_texts) for o in compilation.get("test_obligations") or ()
            if isinstance(o, Mapping) and o.get("id")}


def unroutable(compilation: Mapping, *, criteria_texts: Mapping) -> list[str]:
    """The reasons of every obligation no route can verify (empty: every obligation has a route)."""
    return [why for _, (r, why) in sorted(design_routes(compilation, criteria_texts=criteria_texts).items()) if r is None and why]


def route_problem_for_test(test: Mapping, obligation: Mapping, compilation: Mapping, *,
                           criteria_texts: Mapping) -> str | None:
    """For protected_test.submit and the TEST_REVIEW binding: why this test cannot be the obligation's verification
    (None: it can). A BLACK_BOX test for an obligation routed elsewhere, or for one no route verifies, is refused."""
    route, why = obligation_route(obligation, compilation, criteria_texts=criteria_texts)
    if route is None and UNRESOLVED in (why or ""):
        return None                  # a design defect, refused by the design checks; the test is judged by its mode
    if route is None:
        return f"no verification route can observe obligation {obligation.get('id')}: {why}"
    mode = test.get("mode")
    if route == PRODUCT_JOURNEY:
        return (f"obligation {obligation.get('id')} is verified by the product-validation journey (CR-0018); no "
                "protected test is admitted for it")
    if route == BLACK_BOX_TEST and mode != "BLACK_BOX":
        return f"obligation {obligation.get('id')} needs a BLACK_BOX test (controller-observed)"
    if route == BLACK_BOX_TEST and side_effects(obligation) and test.get("disk") is None:
        return (f"obligation {obligation.get('id')} expects side effects {side_effects(obligation)[:3]}: its BLACK_BOX "
                "test must declare the disk expectation the controller observes (CR-0022)")
    return None


def register() -> dict[str, dict[str, Any]]:
    """The register as data (sets as sorted lists), for reports and A's checks."""
    return {r: {k: sorted(v) if isinstance(v, (set, frozenset)) else v for k, v in c.items()}
            for r, c in CAPABILITIES.items()}


__all__ = ["UNRESOLVED", "BLACK_BOX_TEST", "CAPABILITIES", "HUMAN_REVIEW", "IN_PROCESS_TEST", "MISSING_FOR_KIND",
           "MISSING_FOR_TRIGGER", "PRODUCT_JOURNEY", "coverage_problem", "design_routes", "obligation_route", "register",
           "register_limit", "removal_effect", "restart_need", "route_needs", "route_problem_for_test", "unroutable"]
