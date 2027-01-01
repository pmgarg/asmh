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

CP22 cold review 1 (C1-04, C1-08): needs written in text are recognised by CLASS (any time bound, any simultaneity or
several actors, any named infrastructure or external product the design does not define), not by a word list, and a
false refusal (escalation to the owner) is preferred to a false PASS; every routing reason carries a structured code
(Reason.code, ROUTE_REASON_KINDS) and the decisions (route_problem_for_test, design_stage.capability_gaps) read the code,
never the wording, which may embed design-authored text.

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
* ``TEST_HOST_CHECK`` (phase 2, S2.7.4; CONTROLLER_OBSERVED, tier 1 or 2): a protected test whose body is data (declared
  library API, calls and oracles, asmh.verify.testhost_tests), run by the controller's generated test host against the
  INSTALLED library of a C or C++ ``LIBRARY_API`` interface. Every call runs in a fresh process without network, with
  the objects it is made on constructed there from declared data (a member function of a class is a call like any other), so it
  observes results and exceptions, never state kept between calls, side effects or timing. ``phase`` (the control
  plane's deployed phase) opens it; every router defaults to phase 1, where it does not exist (fail closed). From phase
  2 a journey also runs a C or C++ command (the native CLI sandbox).
  Its interfaces are LIBRARY_API and NUMERIC_ROUTINE (S2.4.4) interfaces bound to C or C++.
* ``PROTOCOL_TEST`` (phase 2, S2.4.4; CONTROLLER_OBSERVED, tier 1 or 2): the BLACK_BOX harness (the same driver, candidate
  and network) with a protected pytest file that speaks the product's own wire protocol over a TCP connection to
  ASMH_TARGET_HOST:ASMH_TARGET_PORT. It reaches a ``PROTOCOL_MESSAGE`` interface whose signature declares
  ``transport: "TCP"`` and a ``STATE_MACHINE`` whose every transition is taken on such a message, and it observes what the
  product answers on the wire. A message without that declaration keeps the gap, and so does a design that also serves an
  HTTP operation (the verifier starts the product on ONE port, so one of the two would be tested on the wrong one).
* ``HUMAN_REVIEW`` (CR-0017): prohibitions and properties a person judges from the source; not a test obligation route.
"""
from __future__ import annotations

import builtins
import re
import threading
from collections import OrderedDict
from typing import Any, Callable, Mapping

from asmh.core.api import record_digest, says_none, thaw
from asmh.verify.behaviour import concurrent_steps, expectations, other_steps
from asmh.verify.disk import FILE_EFFECT_FORM, OTHER_EFFECTS, file_effect, side_effect_problems, side_effects, unsaid_effects
from asmh.verify.reason import Reason
from asmh.verify.obligations import HTTP_VERBS, _path_of, cli_only_criteria, http_paths, served_over_network, is_tested_command
from asmh.verify.quality_route import unseen

BLACK_BOX_TEST, IN_PROCESS_TEST, PRODUCT_JOURNEY, HUMAN_REVIEW, TEST_HOST_CHECK, PROTOCOL_TEST = (
    "BLACK_BOX_TEST", "IN_PROCESS_TEST", "PRODUCT_JOURNEY", "HUMAN_REVIEW", "TEST_HOST_CHECK", "PROTOCOL_TEST")
NATIVE_LANGUAGES = frozenset({"c", "cpp"})          # interface binding languages the C++ toolchain sandboxes build
NATIVE_PHASE = 2                                    # the phase whose control plane composes those sandboxes
NATIVE_LIBRARY_KINDS = frozenset({"LIBRARY_API", "NUMERIC_ROUTINE"})      # kinds the test host calls (S2.7.4, S2.4.4)
PROTOCOL_PHASE, PROTOCOL_TRANSPORT = 2, "TCP"       # S2.4.4: from this phase, and the transport the driver can speak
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
    TEST_HOST_CHECK: {
        "channel": "CONTROLLER_OBSERVED", "tiers": (1, 2), "from_phase": NATIVE_PHASE,
        "interface_kinds": NATIVE_LIBRARY_KINDS | {"CLI_COMMAND"},      # a command: is_tested_command only (_reaches)
        "requires_network_interface": False,
        "trigger_kinds": frozenset({"CALL", "CLI"}),
        # what the test body's oracles can state: an exact value, a value within a tolerance, a thrown type
        "operators": frozenset({"EQUALS", "WITHIN_TOLERANCE", "RAISES"}),
        "launch_settings": False, "restart": False, "stored_files": False, "dependency_services": False,
        "events": False, "concurrency": False, "runtime_languages": NATIVE_LANGUAGES,
    },
    PROTOCOL_TEST: {
        "channel": "CONTROLLER_OBSERVED", "tiers": (1, 2), "from_phase": PROTOCOL_PHASE,
        # beside a served message; a message and a machine count only when protocol_served says so
        "interface_kinds": frozenset({"DATA_ENTITY", "CONFIG_SCHEMA"}),
        "requires_network_interface": False,
        "trigger_kinds": frozenset({"CALL", "MESSAGE"}),
        "operators": ALL_OPERATORS,                       # EMITS: a message the product sends on the test's connection
        "levels": frozenset({"PROTOCOL_CONFORMANCE"}),
        "launch_settings": True, "restart": False, "stored_files": False, "dependency_services": False,
        # the product is a Python service; a wire message itself has no language (binding language OTHER)
        "events": False, "concurrency": False, "runtime_languages": frozenset({"python", "other"}),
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


def unreachable_kind(kind: str) -> str | None:
    """What is missing to observe an interface of this kind in a protected test (None: some route reaches the kind)."""
    return MISSING_FOR_KIND.get(kind)


RESTART_WORDS = ("restart", "reboot", "after a crash", "survives", "persist")


UNRESOLVED = "names no interface of the design"        # the reason TEXT of a design defect; decisions read its CODE


# CP22 cold review C1-08: every routing reason is a Reason (asmh.verify.reason, as the integration controller's
# REASON_KINDS, cold review 4 N4-03): its text plus a stable code that decisions read. Reasons embed design-authored
# text (a trigger ref, an interface id), so wording never decides anything: a ref quoting "names no interface of the
# design" stays a capability gap.

DESIGN_DEFECT, CAPABILITY_GAP = "DESIGN_DEFECT", "CAPABILITY_GAP"
# E2E-05: a contract the design agent wrote in a form the obligation's route does not take, although the route can observe what
# it is about: the wrong trigger kind for the route, a trigger ref that names none of the obligation's interfaces, no assertion,
# interfaces of two routes (a served one and a CLI command) in one obligation.
# The design submit refuses it (design_stage.contract_slips), so the agent corrects it in the same run; it stays "no route"
# at every other gate, and a design recorded with one is still escalated (capability_gaps reads everything but DESIGN_DEFECT)
CONTRACT_SLIP = "CONTRACT_SLIP"
ROUTE_UNRESOLVED = "ROUTE_UNRESOLVED"       # an interface the obligation names is not in the design (SR-01's to refuse)
# every code a routing reason carries -> what it is. Only ROUTE_UNRESOLVED is a design defect the design checks refuse; a
# CONTRACT_SLIP is refused at the design submit;
# every other code, a code not named here and a reason without a code are capability gaps (fail closed: escalated to
# the owner, a test for the obligation refused, never admitted)
ROUTE_REASON_KINDS: Mapping[str, str] = {
    ROUTE_UNRESOLVED: DESIGN_DEFECT,
    **{c: CAPABILITY_GAP for c in (
        "NEED_CRITERION_TEXT", "NEED_TRIGGER", "NEED_JOURNEY", "NEED_OPERATOR", "NEED_EVENTS", "NEED_OBSERVATION",
        "NEED_SIDE_EFFECT", "NEED_DISK_VIEW", "NEED_RESTART", "NEED_LEVEL", "NEED_TIMING", "NEED_CONCURRENCY",
        "NEED_DEPENDENCY", "NEED_LANGUAGE", "NEED_CONTROLLER_OBSERVATION", "NEED_NETWORK_INTERFACE", "NEED_INTERFACE",
        "NEED_TRIGGER_TARGET",
        # CP22-05 (checkpoint 23): an obligation mapping no current approved criterion, a criterion of another
        # requirement version than the design was compiled from, no assertion, a hardware need written in text, and
        # text whose meaning for a need class is unresolved (clarification needed: never routed as covered)
        "NEED_CRITERION_MAPPING", "NEED_CRITERION_CURRENT", "NEED_HARDWARE",
        "NEED_CLARIFICATION",
        # checkpoint 23 full review Fverify-01: a NON_FUNCTIONAL requirement (or any requirement with an ISO/IEC 25010
        # quality characteristic or a measurable target) needs a measurable-acceptance harness no phase 1 route has
        "NEED_NFR_ACCEPTANCE")},
    # V-P1B-03: an effect or event whose words do not say for certain what it is: said again by the design's author; the owner is asked
    # only when the author was asked twice (V-RCA-01, design_stage.unsaid_too_often)
    **{c: CONTRACT_SLIP for c in ("NEED_TRIGGER_KIND", "NEED_TRIGGER_REF", "NEED_ASSERTION", "NEED_SPLIT", "NEED_EFFECT_SAID",
                                  "NEED_EVENT_SAID", "NEED_NAME_SAID", "NEED_WORDS_SAID")},
}
# E07 (31 Dec 2026): what a reader of free text only guesses is a question to the author, never a verdict (avoid list, kind 1). NEED_NAME_SAID: a
# name of ordinary words in capitals stands where another program could stand ("read from RATES") and the design does not say that it is its own.
# Any other name there is another program, NEED_DEPENDENCY, whatever the design declares (E07-IR01).
# NEED_WORDS_SAID (asmh.sched.design_stage): the design's own steps read as a need that none of its criteria states. Both stay "no route" at
# every gate until they are answered; the author answers in the run, and the owner is asked when the author was asked twice (V-RCA-01)


def route_reason_kind(reason: Any) -> str:
    """DESIGN_DEFECT, CONTRACT_SLIP or CAPABILITY_GAP, by the reason's CODE (ROUTE_REASON_KINDS), never by its wording; a reason
    without a code (a plain string) is a CAPABILITY_GAP."""
    return ROUTE_REASON_KINDS.get(getattr(reason, "code", None) or "", CAPABILITY_GAP)


def design_defect(reason: Any) -> bool:
    """True only for a reason coded ROUTE_UNRESOLVED (an obligation naming an interface the design does not have)."""
    return route_reason_kind(reason) == DESIGN_DEFECT


def _r(code: str, text: str, *said: str) -> Reason:
    assert code in ROUTE_REASON_KINDS, code
    return Reason(code, text, said)

# A's capability inventory G4 (2026-12-17): the register's own limits, enforced by the router (a test route that cannot
# honour them is never chosen; the obligation escalates as a verifier capability gap)
UNSUPPORTED_LEVELS = {"PROTOCOL_CONFORMANCE": "a protocol conformance harness",
                      "HIL_SIMULATION": "a hardware-in-the-loop simulator"}
CONCURRENCY_WORDS = ("concurrent", "concurrently", "concurrency", "in parallel", "parallel requests", "simultaneous",
                     "simultaneously", "at the same time", "race condition")
DEPENDENCY_WORDS = ("postgres", "postgresql", "mysql", "mariadb", "mongodb", "redis", "memcached", "kafka", "rabbitmq",
                    "nats", "elasticsearch", "message bus", "message queue", "database server", "external service",
                    "external api", "third-party service", "third party service", "smtp", "s3 bucket", "dynamodb",
                    "sqs", "sns", "kinesis", "cassandra", "opensearch", "solr", "zookeeper", "etcd", "consul",
                    "minio", "firestore", "firebase", "bigquery", "snowflake", "stripe", "twilio", "sendgrid",
                    "mailgun", "pubsub", "pub/sub", "celery", "sidekiq")


def _phrases(words) -> re.Pattern:
    """CP21-02: whole words or phrases (an optional plural s), so "redistribute" is not Redis and "kafkaesque" not
    Kafka, while REDIS_URL or kafka.topic still are; whitespace inside a phrase is any whitespace."""
    alt = "|".join(r"\s+".join(map(re.escape, w.split())) for w in sorted(words, key=len, reverse=True))
    return re.compile(rf"(?<![a-z0-9-])(?:{alt})s?(?![a-z0-9-])")


_CONCURRENCY_RE = _phrases(CONCURRENCY_WORDS)
_DEPENDENCY_RE = _phrases(DEPENDENCY_WORDS)
# CP21-02: an event or message the product publishes (the register: events False on every route)
_EVENT_RE = re.compile(r"(?<![\w-])(?:publish(?:es|ed|ing)?|emit(?:s|ted|ting)?|broadcast(?:s|ed|ing)?)(?![\w-])"
                       r"(?:\W+[\w.-]+){0,3}?\W+(?:events?|messages?|notifications?|topics?|queues?|channels?|"
                       r"subscribers?|listeners?)(?![\w-])|"
                       r"(?<![\w-])(?:events?|messages?|notifications?)\W+(?:is|are|gets?|was|were|be)\W+"
                       r"(?:published|emitted|broadcast)(?![\w-])|(?<![\w-])(?:event|message) (?:bus|broker)(?![\w-])")
# CP21-02: a latency bound written in a step or criterion (the contract's own `timing` is checked as before)
_TIMING_RE = re.compile(r"(?<![\w-])(?:within|under|in (?:less|no more) than|at most|no more than|faster than|"
                        r"less than)\s+\d+(?:\.\d+)?\s*(?:ms|milliseconds?|s|secs?|seconds?)(?![\w-])|"
                        r"(?<![\w-])(?:latency|p9[59]|p99\.9|response time)(?![\w-])")

# ---------------------------------------------------------------------------------------------------------------------
# CP22 cold review C1-04: needs written in text are recognised by CLASS, not by the word lists above (which stay as a
# floor). A word list always misses a phrasing ("at once", "a DynamoDB table", "within two seconds" ...), and a missed
# need is a route that PASSes what it cannot observe. So, for a route without the capability, ANY of these is the need
# and the obligation has no route (UNVERIFIABLE: P07 escalates it to the owner, submit and CR-0024 refuse its test);
# a false refusal (the owner decides) is preferred to a false PASS:
#   timing      any number (digits or words) with a time unit; a bound or rate word with a time unit ("within seconds",
#               "under a second", "per minute", "older than 30 days"); latency/timeout/throughput/rate limit/expiry/
#               schedule/real-time/"quickly"-style words.
#   concurrency any simultaneity word ("at once", "at the same time", "in parallel", "in flight", "overlapping
#               requests", "race", "contention", "under load", "meanwhile" ...); several actors (N >= 2, "both",
#               "multiple" ... clients/callers/sessions/threads/workers/writers/connections, or users doing something);
#               "while another request ..." / "while ... is still being processed".
#   dependency  an infrastructure noun (database, queue, bucket, broker, cache, webhook, upstream, SMTP/SMS/payment/
#               identity provider ...); an external/third-party/remote/vendor service, API or system; a URL to any host
#               but the candidate's loopback; a message verb (enqueue, notify, send an email/SMS/notification, emails
#               the ...); and a product-like name the design does not itself define (its interfaces' ids, names,
#               operations and signatures are the route's own vocabulary): an UpperCamelCase name with a product
#               ending ("DynamoDB", "ScyllaDB", "RabbitMQ"), or an UpperCamelCase, ACRONYM or Capitalised name in an
#               infrastructure position (before table/queue/topic/stream/bucket/cluster/service/API/server/...; an
#               UpperCamelCase or acronym name after in/to/from/via/using/...; a Capitalised name after "stored in",
#               "sent to", "fetched from" ...). Format, protocol, unit, currency, hash and Python names the tests speak
#               (JSON, HTTP, UUID, EUR, Celsius, SHA256, ValueError ...) are benign.
# SW1-06 (Dec 2026) added other wordings of a restart, of another program and well-known services by name.
# The remaining limit, stated plainly: this is still a heuristic over free text. A need written with none of these
# shapes (a lower-case unknown product in a non-infrastructure position, "immediately" as a latency bound, simultaneity
# phrased as an ordinary sequence) is not recognised; the CR-0024 analysis, TEST_REVIEW and the owner's review of the
# design remain the backstop, and the declared-needs alternative (a per-criterion `needs` field) is a schema change for
# the owner, outside the frozen design.
# ---------------------------------------------------------------------------------------------------------------------
_NUMWORD = (r"(?:zero|one|two|three|four|five|six|seven|eight|nine|ten|eleven|twelve|thirteen|fourteen|fifteen|"
            r"sixteen|seventeen|eighteen|nineteen|twenty|thirty|forty|fifty|sixty|seventy|eighty|ninety|hundreds?|"
            r"thousands?|millions?|dozens?|half|quarter|several|few|couple|a|an)")
_NUM = rf"(?:\d+(?:[.,]\d+)?|{_NUMWORD})"
_NUMS = rf"{_NUM}(?:(?:[\s-]+|\s+(?:and|of)\s+){_NUM}){{0,7}}"
_NUMS1 = rf"(?:\d+(?:[.,]\d+)?|(?!(?:a|an)(?![\w-])){_NUMWORD})(?:(?:[\s-]+|\s+(?:and|of)\s+){_NUM}){{0,7}}"  # not "a second"
# "second" is also an ordinal ("a second client"): the singular unit only before an end, a stop or a function word
_SECOND = (r"(?:seconds|second(?=\s*(?:$|[^\w\s]|(?:later|ago|of|and|or|then|after|before|the|a|an|to|in|for|from|is|"
           r"are|was|were|it|its|each|every|per|max|maximum|at|on|when|while|since|until)(?![\w-]))))")
_UNIT = rf"(?:nanoseconds?|microseconds?|milliseconds?|msecs?|secs?|{_SECOND}|minutes?|mins|hours?|hrs)"
_UNIT_DAY = r"(?:days?|nights?|weeks?|months?|years?)"
_BOUND = (r"(?:within|under|in\s+under|in\s+less\s+than|less\s+than|no\s+later\s+than|no\s+more\s+than|not\s+more\s+"
          r"than|at\s+most|at\s+least|faster\s+than|quicker\s+than|slower\s+than|longer\s+than|shorter\s+than|more\s+"
          r"than|after|before|every|per|older\s+than|newer\s+than|up\s+to|inside(?:\s+of)?|last|past|next|previous)")
# a period that has to go by (V-RC-02): "a week has passed", "30 days go by", "two months later"
# ("the trip ends 3 days later" and "the days passed since the start" are data)
_PASSED = (rf"(?:(?:{_NUMS}|some)\s+(?:[\w-]+\s+)?(?:{_UNIT}|{_UNIT_DAY})\s+later,?(?=\s+(?:the|a|an|it|no|each|every)\s)|"
           rf"(?:{_NUMS}|the|another|some)\s+(?:[\w-]+\s+)?(?:{_UNIT}|{_UNIT_DAY})\s+(?:(?:has|have|had|must|are|is|were)\s+(?:fully\s+)?)?"
           r"(?:pass(?:es|ed)?|elapsed?|elapses|go(?:es|ne)?\s+by|went\s+by|over|up)(?![\w-])(?!\s+(?:since|\d|due|the\s+limit)))")
# E07-IR02: time is read the other way round: what is left of a text after the amounts and the product's own data are set aside (_as_data) may hold no
# time at all. A length ("14 days", "an hour", "after 14 free days"), what comes again ("each night", "twice an hour", "every other day"), a point of
# the clock or the calendar that something waits for ("at midnight", "from 22:00 on", "on day 15", "at the end of the month"), a word that is a time
# itself ("overnight", "tomorrow"). None needs a second word beside it that says "limit": that list always missed the next sentence.
_SPAN = rf"(?:{_UNIT}|{_UNIT_DAY}|fortnights?|quarters?|mornings?|evenings?|afternoons?|midnights?|noons?|weekends?|weekdays?|\w+days?)"
_POINT = (r"(?:midnight|noon|midday|dawn|dusk|sunrise|sunset|night|weekends?|once\s+a\s+time|\d{1,2}(?::\d{2}){1,2}(?!\s*(?:-|–|to|until|till)\s*\d)|\d{1,2}\s*(?:am|pm|o'?clock)|"
          rf"(?:the\s+)?(?:(?:very\s+)?(?:end|start|beginning|turn|close|first|last|middle|same)\s+(?:(?:day|hour|minute|moment)\s+)?of\s+)(?:the|a|an|each|every|this|next)\s+(?:[\w-]+\s+)?{_UNIT_DAY}|"
          r"(?:the|that|this|each|every)\s+(?:very\s+|same\s+)?(?:moment|instant))")
_TIME_LEFT = (
    rf"(?<![\w.-]){_NUMS1}(?:\s+of)?[\s-]*(?:[a-z][\w-]*\s+)?{_UNIT_DAY}(?![\w-])|"
    rf"(?<!per )(?<!in )(?<!of )(?<![\w-])(?:an?|one|another|half\s+an?)\s+(?:(?:whole|full|further|single|free|started)\s+)?(?:minute|hour|day|night|week|month|year|fortnight)(?![\w-])(?!\s+(?:view|page|list|plan|number|name|is\s+an?|has|of\s+\d))|"
    rf"(?<![\w-])the\s+first\s+{_UNIT_DAY}(?![\w-])(?!\s+of)|"
    rf"(?<!for )(?<!of )(?<![\w-])(?:each|every)\s+(?:(?:other|second|third|single|working|business|new|started|begun|full|whole|further|additional|extra|calendar)\s+)?{_SPAN}(?![\w-])(?!'s\s+(?:hours|total|sum|entries|bookings|list|average)(?![\w-]))(?!\s+(?:has|have|is\s+(?:shown|listed|returned))(?![\w-]))|"
    rf"(?<![\w-])per\s+(?:(?:started|begun|full|whole|further|additional|extra|working|calendar)\s+)?{_SPAN}(?![\w-])|"
    rf"(?<![\w-])(?:once|twice|thrice|{_NUMS1}\s+times)\s+(?:an?|each|every|per)\s+{_SPAN}(?![\w-])|"
    rf"(?<![\w-])(?:at|by|until|till|from|since|before|after|past|around|on|come)\s+{_POINT}(?![\w-])|"
    r"(?<![\w-])between\s+\d{1,2}:\d{2}\s+and\s+\d{1,2}:\d{2}|(?<![\w-])(?:in|during)\s+the\s+(?:morning|afternoon|evening|night|daytime)(?![\w-])|(?<![\w-])after\s+dark(?![\w-])|"
    r"(?<![\w-])(?:by|until|till|from|since|after|before|come)\s+(?:next\s+)?(?:mon|tues|wednes|thurs|fri|satur|sun)day(?![\w-])(?!\s+(?:to|until|till|through)\s)|"
    rf"(?<![\w-])(?:in|within|during|on)\s+the\s+same\s+{_SPAN}(?![\w-])|(?<![\w-])(?:after|before|from|until|by|on|since)\s+the\s+(?:\w+(?:st|nd|rd|th)|first|second|third)\s+{_SPAN}(?![\w-])|"
    r"(?<![\w-])on\s+(?:the\s+)?(?:day\s+\d+|\d+(?:st|nd|rd|th)\s+day|(?:mon|tues|wednes|thurs|fri|satur|sun)days)(?![\w-])|"
    r"(?<![\w-])(?:overnight|tomorrow|tonight|annually|fortnightly|dormant|countdown|(?:today|yesterday)(?:'s)?(?!=))(?![\w-])|"
    r"(?<![\w-])(?:counts?\s+down|renews?\s+(?:itself|automatically)|on\s+its\s+own|by\s+itself|(?:has|have|had|is)\s+run\s+out|runs?\s+out|for\s+now|the\s+day\s+(?:before|after)|(?:the|on\s+the)\s+following\s+(?:hour|day|night|week|month|year)|(?:mon|tues|wednes|thurs|fri|satur|sun)day\s+(?:night|morning|evening|afternoon|noon)|(?<!day )through\s+(?:mon|tues|wednes|thurs|fri|satur|sun)day|(?:offer|sale|voucher|discount|coupon|trial|code|link|token|quote|campaign|price|rate|subscription|plan|licen[cs]e|membership|access)s?\s+(?:ends?|starts?|stops?|closes?|opens?|begins?)\s+on\s+(?:\d{4}-\d\d-\d\d|(?:the\s+)?\d{1,2}(?:st|nd|rd|th)?\s+[a-z]+|[a-z]+\s+\d{1,2})|by\s+then|all\s+the\s+time|now\s+and\s+(?:then|again)|from\s+time\s+to\s+time|(?:has|have|had|is)\s+gone\s+by|waits?\s+a\s+(?:bit|moment|while|little)|(?:when|once|after|before)\s+(?:january|february|march|april|may|june|july|august|september|october|november|december)\s+(?:ends|starts|begins|comes|is\s+over)|before\s+(?:lunch|dinner|breakfast)|"
    r"(?:when|while|if)\s+(?:[\w-]+\s+)?idle|(?:current|present)\s+(?:time|date|day|hour|month|year)|the\s+clock|time\s+of\s+day|day\s+it\s+is\s+\w+ed|day\s+it\s+is\s+made|keeps?\s+(?:[\w-]+\s+){0,3}waiting|"
    rf"(?:shuts?|opens?|closes?|starts?|ends?|begins?|stops?)\s+at\s+(?:half\s+past\s+)?{_NUMWORD}|(?<!week )(?:over|ends?|starts?|begins?|closes?|opens?|runs?\s+from)\s+(?:on\s+)?(?:mon|tues|wednes|thurs|fri|satur|sun)day|"
    r"(?:daily|weekly|monthly|quarterly|yearly|annual|nightly)\s+[\w-]+\s+(?:is|are|gets?)\s+(?:automatically\s+)?(?:made|sent|taken|created|written|run|drawn|due|generated|produced|charged|collected|printed|emptied|deleted))(?![\w-])|"
    r"(?<![\w-])(?:daily|weekly|monthly|yearly)(?=\s*(?:$|[.,;:]|(?:at|on|in|by|and|from|until|when|while)(?![\w-])))")
_PASSED_RE = re.compile(rf"(?<![\w-]){_PASSED}")
_TIMING_CLASS_RE = re.compile(
    rf"{_TIME_LEFT}|"
    rf"(?<![\w-]){_PASSED}|"
    rf"(?<![\w-]){_NUMS1}(?:\s+of)?[\s-]*{_UNIT}(?![\w-])|"
    r"(?<![\w-])each\s+(?:millisecond|second(?=\s*(?:$|[^\w\s]|(?:the|a|an|it|and|or|in|to|of|by|on|at)(?![\w-])))|minute)(?![\w-])|\w+ed\s+each\s+hour(?![\w-])|"
    # E07-IR02: what comes again ("the price goes up each hour", "is made each day at midnight"), what comes a time after or before something
    # else ("flagged 30 days past the due date"), what holds for a time ("is free for 14 days") or comes at its end ("dies in an hour").
    # "for each day" and "60 minutes in an hour" count; a date that is computed is an amount by its own form (_AMOUNT_RULES)
    rf"(?<!for )(?<!of )(?<!on )(?<!per )(?<!than )(?<!to )(?<!and )(?<=\w )each\s+(?:hour|{_UNIT_DAY})(?=\s*(?:$|[.,;:]|(?:at|on|in|until|by|and|when|while|from|after|before)(?![\w-])))|"
    rf"(?<![\w-])(?:{_NUMS}\s+)(?:[\w-]+\s+)?{_UNIT_DAY}\s+(?:after|past|before|following|from|beyond|ahead\s+of|prior\s+to|later\s+than|earlier\s+than)(?![\w-])|"
    rf"(?:^|(?<=[.;,:]\s))each\s+(?:hour|{_UNIT_DAY})\s+(?:at|the|a|an|it)(?![\w-])|"
    r"(?<![\w-])(?:each|every)\s+(?:started|begun|full|whole|further|additional|extra)\s+(?:minute|hour)\s+(?:is|are)\s+\w+|"
    r"(?<![\w-])(?:(?:stays?|remains?|keeps?|holds?|held|lasts?|stands?|appl(?:y|ies)|counts?|works?|(?<!loan )(?<!lease )(?<!contract )(?<!course )(?<!rental )runs?)(?:\s+[\w-]+)?|"
    r"free|valid|open|closed|active|available|blocked|locked|good|reserved|visible|hidden|suspended|disabled|banned|cached|stored|saved|kept)\s+"
    rf"for\s+{_NUMS}\s+(?:[\w-]+\s+)?{_UNIT_DAY}(?![\w-])|"
    rf"(?<![\w-])(?!(?:{_UNIT}|{_UNIT_DAY}|many|number|units?)(?![\w-]))\w+\s+in\s+(?:an?|half\s+an?|the\s+next)\s+(?:{_UNIT}|{_UNIT_DAY})(?![\w-])|"
    rf"(?<![\w-]){_BOUND}\s+(?:{_NUMS}(?:\s+of)?[\s-]*)?(?:{_UNIT}|{_UNIT_DAY})(?![\w-])|"
    r"(?<![\w.-])\d+(?:\.\d+)?\s?(?:ns|µs|us|ms|s|h|hr|min)(?![\w-])|"
    r"(?<![\w-])in\s+(?:a|an|the)\s+(?:blink|flash|snap|heartbeat|jiffy|split\s+second|instant)(?![\w-])|"
    r"(?<![\w-])before\s+(?:a\s+person|the\s+user|anyone|anybody|people|users?|they|he|she)\s+(?:can\s+|even\s+)?notic\w*|"
    r"(?<![\w-])(?:latenc(?:y|ies)|response[- ]times?|time[- ]?outs?|times?\s+out|timed\s+out|p\d{2}(?:\.\d+)?|"
    r"percentiles?|throughput|rps|qps|real[- ]?time|quickly|promptly|instantly|without\s+(?:any\s+|noticeable\s+)?"
    r"delay|debounc\w*|throttl\w*|rate[- ]limit\w*|expir(?:e|es|ed|ing|y|ation)|ttl|cron|periodic(?:ally)?|"
    r"scheduled?\s+(?:jobs?|tasks?|runs?)|eventually|asynchronous(?:ly)?|in\s+the\s+background|"
    r"wait(?:s|ed|ing)?\s+(?:for|until)|fast(?:er|est)?|slow(?:ly|er|est)?|nightly|hourly|"
    r"(?:background|scheduled|cron|batch|nightly|periodic|recurring)\s+(?:jobs?|tasks?|runs?|workers?)|"
    r"(?:runs?|ran|executes?|executed|fires?|fired|repeats?|repeated|happens?|occurs?)\s+(?:[\w-]+\s+)?"
    r"(?:daily|weekly|monthly|nightly|hourly|at\s+\d{1,2}(?::\d{2})?|every))(?![\w-])")
_NUMS2 = (r"(?:[2-9]|[1-9]\d+|two|three|four|five|six|seven|eight|nine|ten|eleven|twelve|twenty|thirty|forty|fifty|"
          r"hundreds?|thousands?|dozens?|a\s+(?:few|couple\s+of|dozen|hundred|thousand)|few|both|many|multiple|several|"
          r"numerous|concurrent|parallel|simultaneous)(?:[\s-]+(?:hundred|thousand))?")
_ACTORS = r"(?:clients|callers|sessions|threads|processes|workers|connections|requesters|writers|browsers|tabs)"
_JOBS = (r"(?:requests?|calls?|clients?|users?|writes?|uploads?|submissions?|operations?|transactions?|jobs?|"
         r"updates?|edits?)")
_CONCURRENCY_CLASS_RE = re.compile(
    r"(?<![\w-])(?:concurren\w*|simultaneous\w*|in\s+parallel|parallel(?:ly|ism|ized|ised)?|at\s+the\s+same\s+"
    r"(?:time|moment|instant)|at\s+once|at\s+one\s+time|same\s+(?:instant|moment)|in[- ]flight|races?|raced|racing|"
    r"contention|contend\w*|interleav\w*|multi[- ]?thread\w*|thread[- ]?safe\w*|under\s+(?:heavy\s+|high\s+)?load|"
    r"load[- ]test\w*|stress[- ]test\w*|bursts?|meanwhile|in\s+the\s+meantime|lost\s+updates?|deadlock\w*|"
    r"mutual(?:ly)?\s+exclusi\w*)(?![\w-])|"
    rf"(?<![\w-])overlap\w*\s+(?:\S+\s+){{0,3}}?{_JOBS}(?![\w-])|(?<![\w-]){_JOBS}\s+(?:\S+\s+){{0,2}}?overlap\w*|"
    rf"(?<![\w-]){_NUMS2}\s+(?:[\w-]+\s+)?{_ACTORS}(?![\w-])|"
    rf"(?<![\w-]){_NUMS2}\s+(?:[\w-]+\s+)?users?\s+(?:\S+\s+){{0,2}}?(?:send|submit|post|put|call|request|access|edit|"
    r"updat|writ|upload|tr(?:y|ies)|attempt|hit|open|log|sign|connect|make|perform|creat|delet|register|book|buy|"
    r"order|approv|claim|reserv|modif|chang|sav)\w*|"
    rf"(?<![\w-])while\s+(?:another|a\s+second|the\s+other|an\s+earlier|a\s+previous|the\s+first|other)\s+"
    rf"(?:[\w-]+\s+)?{_JOBS}(?![\w-])|"
    r"(?<![\w-])while\s+(?:\S+\s+){1,6}?(?:is|are)\s+(?:still\s+)?(?:in\s+progress|running|pending|being\s+"
    r"(?:processed|handled|written|uploaded|saved))(?![\w-])")
_SVC_STRICT = (r"(?:services?|apis?|systems?|servers?|providers?|endpoints?|hosts?|platforms?|backends?|databases?|"
               r"microservices?|vendors?|suppliers?|integrations?|gateways?)")
_SVC_NOUNS = rf"(?:{_SVC_STRICT[3:-1]}|apps?|applications?|partners?|accounts?|stores?|storage|feeds?)"
_DEPENDENCY_CLASS_RE = re.compile(
    r"(?<![a-z0-9-])(?:databases?|dbs?|datastores?|data\s+stores?|data[\s_]+warehouses?|data[\s_]+lakes?|sql\s+server|nosql|"
    r"key[- ]value\s+stores?|object\s+stor(?:e|es|age)|blob\s+stor(?:e|es|age)|buckets?|queues?|brokers?|"
    r"message\s+bus|event\s+bus|service\s+bus|webhooks?|web\s+hooks?|callback\s+urls?|upstream|smtp|imap|pop3|"
    r"mail\s+servers?|(?:e-?mail|mail|sms|push|payment|identity|oauth|auth|sso|storage|cloud|hosting|dns|cdn)\s+"
    r"(?:servers?|providers?|gateways?|services?|processors?)|oauth2?|openid|ldap|saml|single\s+sign[- ]on|"
    r"load\s+balancers?|caches|(?:the|a|an|its|shared|distributed|external|remote)\s+cache|cache\s+(?:servers?|"
    r"clusters?|layer))(?![a-z0-9-])|"
    rf"(?<![\w-])(?:external|third[- ]party|3rd[- ]party|remote|upstream)\s+(?:[\w-]+\s+){{0,2}}?{_SVC_NOUNS}"
    r"(?![\w-])|"
    rf"(?<![\w-])(?:partner|vendor|outside|cloud|hosted|managed|downstream|another|other|separate)\s+{_SVC_STRICT}"
    r"(?![\w-])|"
    r"(?<![\w-])(?:https?|wss?|s?ftp|amqps?|mqtts?|redis|postgres(?:ql)?|mysql|mongodb(?:\+srv)?|kafka|s3|gs)://"
    r"(?!(?:localhost|127(?:\.\d+){3}|0\.0\.0\.0|\[::1\])(?:[:/\s]|$))\S+|"
    r"(?<![\w-])(?:enqueu\w*|dequeu\w*|notif(?:y|ies|ied|ying)|subscrib(?:e|es|ed|ing)\s+to)(?![\w-])|"
    r"(?<![\w-])(?:sends?|sent|sending|texts?|texted|pages?|paged|alerts?|alerted|push(?:es|ed)?|delivers?|delivered|"
    r"dispatch(?:es|ed)?)\s+(?:\S+\s+){0,3}?(?:e-?mails?|mails?|sms|text\s+messages?|push(?:\s+notifications?)?|"
    r"notifications?|webhooks?|slack\s+messages?|alerts?)(?![\w-])|"
    r"(?<![\w-])(?:is|are|was|were|be|gets?|got)\s+(?:e-?mailed|texted|paged|alerted)(?![\w-])|"
    r"(?<![\w-])(?:emails|e-mails|emailed|e-mailed)\s+(?:the|to|a|an|them|him|her|it)(?![\w-])|"
    # a message channel the candidate would deliver over (e-mail, SMS, push, chat), however the sentence runs
    r"(?<![\w-])(?:receives?|received|receiving|gets?|got)\s+(?:an?\s+|the\s+|[\w-]+\s+)?(?:e-?mails?|sms|"
    r"text\s+messages?|push\s+notifications?|notifications?|slack\s+messages?|letters?)(?![\w-])|"
    r"(?<![\w-])(?:by|via|through|over)\s+(?:e-?mail|sms|text\s+message|slack|push(?:\s+notification)?|"
    r"webhooks?)(?![\w-])|"
    r"(?<![\w-])(?:e-?mails?|mails?|sms|text\s+messages?|newsletters?|notifications?)\s+(?:is|are|was|were|gets?|"
    r"goes?|went)\s+(?:[\w-]+\s+)?(?:sent|delivered|dispatched|posted|pushed|out)(?![\w-])|"
    r"(?<![\w-])(?:e-?mails?|sms|text\s+messages?)\s+(?:goes|go|went)\s+to(?![\w-])|"
    # E07-IR01: somebody else's office or system, said without a name: "made by the bank", "the tax office receives", "the old system gets a copy"
    r"(?<![\w-])(?:made|done|handled|checked|approved|confirmed|processed|paid|sent|charged|refunded|transferred|reported|given)\s+(?:by|to|with|at)\s+(?:the|a|an|their|our|its)\s+"
    r"(?:[\w']+\s+)?(?:banks?|tax\s+office|couriers?|carriers?|insurers?|post\s+office|card\s+issuers?)(?![\w-])|"
    r"(?<![\w-])(?:the|a|an|their|our|its)\s+(?:[\w]+'s\s+)?(?:supplier|bank|tax\s+office|courier|carrier|insurer|post\s+office|card\s+issuer)\s+(?:receives?|gets?|sends?|confirms?|answers?|pays?|refunds?|approves?|rejects?|says|tells)(?![\w-])|"
    r"(?<![\w-])(?:police|warehouse|supplier|authorit(?:y|ies)|accountant|insurer|courier|bank)\s+(?:is|are|gets?)\s+(?:told|informed|asked|notified)(?![\w-])|"
    r"(?<![\w-])(?:phone|telephone|pager)(?:\s+of\s+the\s+[\w-]+)?\s+(?:rings?|buzzes|shows?)(?![\w-])|(?<![\w-])s/4\s?hana(?![\w-])|(?<![\w-])push\s+messages?(?![\w-])|(?<![\w-])(?:the|an|our)\s+intranet(?![\w-])|"
    r"(?<![\w-])(?:gets?|receives?|sent|sends?|goes|go|told|informed|delivered)\s+(?:[\w-]+\s+){0,3}by\s+(?:e-?mail|mail|post|letter|phone|telephone|fax)(?![\w-])|"
    r"(?<![\w-])(?:neighbour(?:ing)?|accounting|payroll|billing)\s+(?:system|program|software|application)s?(?![\w-])|"
    rf"(?<![\w-])(?:other\s+teams?'?s?'?|another\s+team's|(?:the|an|our|their)\s+(?:old|legacy|former|previous|central|national))\s+{_SVC_STRICT}(?![\w-])|"
    r"(?<![\w-])(?:(?:company|corporate|staff|employee)'s|active)\s+directory(?![\w-])|(?<![\w-])(?:network|shared)\s+(?:drives?|shares?)(?![\w-])|"
    r"(?<![\w-])(?:price|data|news|rates?|rss|live|stock)\s+feeds?(?![\w-])|"
    # infrastructure the candidate would hand data to: replication, a pipeline, a topic, a chat channel
    r"(?<![\w-])(?:replicat\w*|standby|fail[- ]?over|replicas?)(?![\w-])|"
    r"(?<![\w-])(?:produced|consumed|streamed|relayed|shipped)\s+(?:on\s*)?(?:to|from|on|onto|into)\s|"
    r"(?<![\w-])(?:sent|forwarded|posted|pushed|delivered|published|exported|uploaded|streamed|written|synced|"
    r"mirrored|logged)\s+(?:on\s*)?(?:to|into|onto)\s+(?:the\s+|an?\s+)?(?:[\w-]+\s+)?(?:pipelines?|topics?|"
    r"channels?|warehouse|lake|sinks?|analytics|crm|erp|siem|monitoring|metrics|telemetry|#[\w-]+)(?![\w-])|"
    # an identity provider: signing in with something other than the user's own credentials
    r"(?<![\w-])(?:sign|log)(?:s|ged|ing)?[- ]?(?:in|on|up)\s+(?:with|using|via|through)\s+(?!(?:(?:a|an|the|their|"
    r"his|her|its|my|your|valid|correct|wrong|invalid|same|new|old)\s+)*(?:password|passphrase|passcode|username|"
    r"user\s*name|name|nickname|(?:user|member|customer)\s+(?:id|number)|e-?mail|credentials?|tokens?|keys?|pin|otp|code|account|secret)(?![\w-]))[a-z]")

# Another program or a company's own service, whatever its name (SW1-06): "handed to the warehouse program", "taken from the
# European Central Bank site", "tells the billing program", "the login uses the company directory", "a program on port 9001".
# V-RC-01: the product is itself a board, a portal, an app or a system, and its texts say what a person does with it ("a user
# opens a ticket in the support system"). So the words alone are no sign. The program is another one when the PRODUCT hands
# over to it or fetches from it (the product is the subject, or the sentence is passive: "each sum is handed to ..."), or when
# the text says whose it is ("another program", "the supplier's website"), whoever acts.
# LIMIT: a person's step at another program that carries no such sign is read as a step at the product.
# LIMIT: "sums are booked in the ledger program" and "the tax service on port 9001 runs" do not say who does it or whose it is; both are
# read as the product. The approved design has to name such a program as an interface.
_PROGRAMS = r"(?:programs?|sites?|websites?|servers?|services?|systems?|applications?|apps?|apis?|portals?|boards?)"
_ANOTHER = r"(?:the|a|an|another|our|their|his|her)\s+(?!(?:same|new|running|web|http|own|whole)\s+(?:service|server|api|program|app\w*|site|system))(?!(?:file|operating)\s+system)"
_FOREIGN_NAME = (r"(?:(?:[\w'-]+\s+){1,4}?(?:programs?|sites?|websites?|servers?|services?|systems?|apis?|portals?)|"
                 r"(?:company|corporate|staff|employee|active)\s+directory)(?![\w-])")
_FOREIGN_APP = r"(?:[\w'-]+\s+){1,4}?(?:applications?|apps?)(?![\w-])"
_HANDS = (r"(?:hand|pass|give|take|fetch|read|cop(?:y|ie)|load|pull|download|look|import|export|transfer|send|forward|write|save|report|"
          r"create|open|file|push|post|deliver|submit|get|upload|publish|sync|store|book|register)(?:e?s)?")
_HANDED = (r"(?:handed|passed|given|taken|fetched|read|copied|loaded|pulled|downloaded|looked\s+up|imported|exported|transferred|sent|"
           r"forwarded|written|saved|reported|pushed|delivered|submitted|uploaded|synced|checked)")
_OTHER_PROGRAM_RE = re.compile(
    rf"(?<![\w-])(?P<asks>(?:tell|ask|call|inform|contact|quer(?:y|ie)|use|notif(?:y|ie))(?:e?s)?)\s+{_ANOTHER}(?:{_FOREIGN_NAME}|{_FOREIGN_APP})|"
    rf"(?<![\w-])(?P<gives>{_HANDS})\s+(?:(?!and\s|to\s|from\s)[\w'-]+\s+){{0,5}}?(?:(?:to|from)\s+{_ANOTHER}(?:{_FOREIGN_NAME}|{_FOREIGN_APP})|"
    rf"(?:at|in|by|on|with)\s+{_ANOTHER}{_FOREIGN_NAME})|"
    rf"(?<![\w-])(?:(?:is|are|was|were|be|been|being|gets?)\s+(?:[\w-]+\s+)?{_HANDED}(?:\s+(?!to\s|from\s|by\s)[\w'-]+){{0,3}}|comes?|came)"
    rf"\s+(?:to|from|against)\s+{_ANOTHER}(?:{_FOREIGN_NAME}|{_FOREIGN_APP})(?!\s+by\s+(?:the|a|an|each)\s+(?!service|server|app|system|product))|"
    rf"(?<![\w-])(?:to|from|by|with|at|in|on|tells?|asks?|calls?|uses?|using)\s+(?:another|(?:an?|the|some)\s+(?:other|different|foreign|external|third[- ]party))\s+"
    r"(?:[\w'-]+\s+)?(?:programs?|websites?|sites?|apps?|applications?|process)(?![\w-])|"
    rf"(?<![\w-])(?:to|from|at|in|on|by|with)\s+(?:the|a|an|each|our|their)\s+(?:suppliers?|vendors?|partners?|manufacturers?|carriers?|"
    rf"wholesalers?|company|authority)(?:'s?|’s?)\s+(?:[\w'-]+\s+)?{_PROGRAMS}(?![\w-])|"
    r"(?<![\w-])(?P<port>(?!(?:the|this|a|its|http|web|own|candidate|and|or|when|while|if|that|running|new|our)\s)[a-z][\w-]*\s+(?:program|service|"
    r"server|process|system|application|app)\s+(?:on|at|listening\s+on)\s+port\s+\d+)|"
    # V-SAA-04: the short form of the passive: "prices taken from the supplier portal"
    r"(?<![\w-])(?<!client )(?<!user )(?<!member )(?<!customer )(?<!caller )(?:read|fetched|taken|loaded|pulled|downloaded|imported|copied|retrieved|obtained)"
    rf"\s+from\s+{_ANOTHER}{_FOREIGN_NAME}(?!\s+by\s+(?:the|a|an|each)\s+(?!service|server|app|system|product))|"
    r"(?<![\w-])active\s+directory(?![\w-])")
# V-SAA-04: the product keeps a thing in the system that is named after that thing or after the product's own people ("stores a
# new booking in the booking system", "creates an account in the member portal"): that system is the product itself, unless
# the text says whose it is. Handing over ("sends the order to the order system") and any other name ("opens a ticket in the
# support system") still mean another program. LIMIT: a foreign program that a text names only in this way is read as the product.
_KEPT_IN = re.compile(
    r"(?<![\w-])(?:store|save|create|register|submit|record|book|write|open|file|keep)(?:e?s)?\s+(?P<thing>(?:(?!(?:to|from|in|on|at|with|by|and)\s)[\w'-]+\s+){1,5}?)"
    r"(?:in|on|at|(?<=\s)to)\s+(?:the|(?:the\s+)?company(?:'s|\u2019s))\s+(?P<name>(?:[\w-]+\s+){1,2}?)(?:systems?|portals?|apps?|applications?|boards?|services?|sites?|websites?)$")
_OWN_PEOPLE = frozenset(("member", "customer", "user", "visitor", "guest", "student", "patient", "reader"))
_ONE_THING = {"reservation": "booking", "purchase": "order", "client": "customer"}


def _stem(word: str) -> str:
    word = word[:-3] + "y" if word.endswith("ies") else word[:-1] if word.endswith("s") and not word.endswith("ss") else word
    return _ONE_THING.get(word, word)


def _keeps_its_own(clause: str) -> bool:
    """Whether `clause` (up to the end of the program's name) keeps a thing in the system named after it, see _KEPT_IN."""
    m = _KEPT_IN.search(clause)
    if not m:
        return False
    named = [_stem(w) for w in m["name"].split()]
    things = {_stem(w) for w in m["thing"].split()} | (_OWN_PEOPLE if "account" in m["thing"] or "profile" in m["thing"] else set())
    return all(w in things for w in named)


_HANDED_TO = re.compile(r"(?<![\w-])(?:to|from|by|with|at|calls?|asks?|tells?|uses?|needs?)\s+(?:the|a|an|another|our|their)\s+(?:[\w-]+\s+){0,2}$")
# who acts in the clause: the product or a part of it, by what it is called in ordinary requests
_PRODUCT_ACTOR = re.compile(
    r"\s*(?:it|(?:(?:the|this|our|each|every|an?)\s+)?(?:(?!(?:of|in|on|at|for|with|from|to|by|and)\s)[\w'-]+\s+){0,3}?(?:service|server|app|application|system|"
    r"program|api|backend|product|site|website|page|portal|platform|shop|store|software|tool|module|login|sign[- ]?in|log[- ]?in|checkout|"
    r"import|export|sync|search|job|script|worker|scheduler|handler|command|calculator|converter|bot|report|function|candidate|endpoint)s?)(?![\w'-])"
    r"(?!\s+(?:user|member|admin|owner|customer|client|visitor|operator|manager|clerk|editor)s?(?![\w-]))")
_CLAUSE_CUT = re.compile(r"[.;:,!?\n]\s|(?<![\w-])(?:when|if|then|after|before|while|once|and|but|that|which|who|so|because)(?![\w-])")
_ONLY_ADVERBS = re.compile(r"\s*(?:(?:then|also|first|later|automatically|always|must|shall|should|can|may|will|to|directly|afterwards|now|"
                           r"immediately|finally)\s*)*")


def _product_acts(before: str) -> bool:
    """Whether the subject of the verb that follows `before` is the product: the nearest part that is more than adverbs
    ("the service adds the numbers and then" hands ...) starts with one of the product's names."""
    for part in reversed(_CLAUSE_CUT.split(before)):
        if not _ONLY_ADVERBS.fullmatch(part):
            return _PRODUCT_ACTOR.match(part) is not None
    return False


def _other_program(text: str, own: frozenset[str] = frozenset()) -> re.Match | None:
    """The first other program `text` (lower-cased, own surface set aside) names. One whose name is the design's own
    vocabulary (`own`: "calls the readings api" beside the interface Readings API) is the candidate itself."""
    at = 0
    while m := _OTHER_PROGRAM_RE.search(text, at):
        at = m.start() + 1
        before = text[:m.start()]
        if (m.group("asks") or m.group("gives")) and not _product_acts(before):
            continue                            # a person (a client, a member, ann) at the product
        if _keeps_its_own(re.split(r"[.;\n]", before)[-1][-200:] + m.group(0)):
            continue
        if m.group("port") and (not _HANDED_TO.search(before) or re.search(r"(?<![\w-])(?:clients?|users?|tests?|callers?)\s+\w+\s[^.;]*$", before)):
            continue                            # the candidate's own name and port, or the call a client makes to it
        name = [w for w in re.findall(r"[a-z0-9][\w-]*", re.split(r"(?:^|\s)(?:the|a|an|another|our|their|his|her)\s+",
                                                                  re.sub(r"\s(?:on|at|listening\s+on)\s+port\s+\d+", "", m.group(0)))[-1])
                if not re.fullmatch(_PROGRAMS, w)]
        if not name or not all(w in own for w in name):
            return m
    return None


# products people keep their work in, named as such: a capitalised word that is one of these is that product where something is
# handed to it, fetched from it or asked of it (V-RC-01: "in Box 7", "the river Amazon", "the word Signal" are data)
_SERVICE_NAMES = frozenset((
    "Jira Trello Asana Notion Confluence Zendesk Freshdesk Salesforce Hubspot HubSpot Pipedrive Shopify Magento Airtable Zapier Slack Discord "
    "Telegram Whatsapp WhatsApp Signal Zoom Outlook Gmail Google Dropbox OneDrive Sharepoint SharePoint Box Github GitHub Gitlab GitLab Bitbucket "
    "Nominatim Openstreetmap OpenStreetMap Mapbox Paypal PayPal Klarna Adyen Mollie Braintree Xero Datev Lexoffice Quickbooks QuickBooks "
    "Mailchimp Intercom Calendly Eventbrite Datadog Sentry Splunk Grafana Pagerduty PagerDuty Okta Keycloak Entra Azure Facebook Instagram "
    "Microsoft Algolia DeepL Bloomberg Reuters FedEx DHL UPS SAP ECB HANA DATEV Jenkins BankID Oracle ServiceNow DocuSign Navision MuleSoft Workday "
    "Linkedin LinkedIn Twitter Youtube YouTube Spotify Amazon Ebay eBay Wikipedia Openai OpenAI Anthropic").split())
# names that are ordinary words, persons' employers or subjects of a text too: these need a verb that hands over or fetches
_WORD_NAMES = frozenset("Asana Notion Confluence Slack Discord Telegram Signal Zoom Outlook Google Box Sentry Entra Facebook Instagram "
                        "Twitter Youtube YouTube Spotify Amazon Wikipedia Oracle Workday".split())
_WORD_NAMES_LOWER = frozenset(n.lower() for n in _WORD_NAMES)
_KNOWN_SERVICES = frozenset(n.lower() for n in _SERVICE_NAMES)
_AT_NAME = re.compile(r"(?<![\w-])(?:in|into|to|from|via|at|with|by|on|through|using|over|against|of)\s+(?:(?:the|a|an|our|their|its)\s+)?"
                      r"(?:[\w-]+'s\s+)?$", re.I)
_THING_AT_SERVICE = re.compile(r"\s+(?:tickets?|issues?|channels?|calendars?|boards?|sheets?|events?|logins?|contacts?|invoices?|payments?|"
                               r"projects?|repositor(?:y|ies)|webhooks?|dashboards?|bases?)(?![\w-])", re.I)
_AT_SERVICE = re.compile(
    r"(?:(?<![\w-])(?:sav|stor|keep|kept|tak|took|fetch|load|import|export|cop(?:y|i)|send|sent|post|publish|push|pull|sync|look|open|creat|writ|"
    r"wrote|read|book|pay|paid|sign|log|upload|download|shar|forward|deliver|pass|hand|mirror|back|regist|connect|link|submit|search|get|got|gets|"
    r"com(?:e|ing)|charg|giv|wait|approv|add|updat|enter|report|record|collect|receiv|list|show|appear|find|found|seen|told|translat)\w*(?![\w-])[^.;!?]*?"
    r"\s(?:in|into|to|from|via|at|with|by|on|through|using|over|against)\s+(?:(?:the|a|an|our|their|its)\s+)?(?:[\w-]+'s\s+)?|"
    r"(?<![\w-])(?:calls?|uses?|using|asks?|quer(?:y|ies)|contacts?|tells?|notif(?:y|ies)|updates?|opens?|informs?)\s+(?:the\s+|an?\s+)?)$", re.I)
_DATA_AFTER = re.compile(r"\s+(?:no\.?\s*)?(?:#?\d|[A-Z]\d*(?![\w-]))")


_ITS_ADDRESS = re.compile(r"(?:_(?:URL|URI|HOST|ADDRESS|ENDPOINT|SERVER|TOKEN|API|KEY|USER|PASSWORD|REALM|CLIENT)\w*)?(?![\w-])", re.I)
_SAID_TO_BE = re.compile(r"(?<![\w-])(?:constant|setting|state|value|variable|option)\s+$", re.I)


def _at_named_service(name: str, before: str, after: str) -> bool:
    """Whether a product name stands where something is handed to it, fetched from it or asked of it, not as a label with a
    number ("Box 7") or a value ("the river Amazon", "the name is Signal")."""
    if name not in _WORD_NAMES and _SAID_TO_BE.search(before) and _ITS_ADDRESS.match(after):                            # "the constant KEYCLOAK": a known program stays one
        return True
    if name not in _WORD_NAMES and (_AT_NAME.search(before) or _THING_AT_SERVICE.match(after) or _PROGRAM_ACTS.match(after)):
        return True
    return _AT_SERVICE.search(before) is not None and _DATA_AFTER.match(after) is None


# E07-IR01: the same places for a name that is no ordinary word (_ordinary) and on no list: "checked with ECB", "the system PostNord", "SAP
# receives the order". A Capitalised one may be a person or a town, so it needs a fetch or the product itself calling it.
_KIND_OF_PROGRAM = re.compile(r"(?<![\w-])(?:the|an?|our|their|its|external|other)\s+(?:system|program|application|platform|provider|supplier|vendor|tool|software|service|server|api)\s+$", re.I)
_FETCHED_FROM = re.compile(r"(?<![\w-])(?:comes?|came|coming|tak(?:en|es?)|obtain\w*|provid\w*|suppl(?:y|ied)|look(?:ed|s)?\s+up|done|made|handled|runs?)\s+(?:[\w-]+\s+)?"
                           r"(?:from|via|through|in)\s+(?:(?:the|a|an)\s+)?$", re.I)
# what only a program does: a Capitalised name after it is no person ("scanned by Cloudinary", "hosted at Vimeo"); "the user Carol" says who it is
_TECHNICAL = re.compile(r"(?<![\w-])(?:(?:scan(?:s|ned)?|host(?:s|ed)?|synchroni[sz]e[sd]?|sync(?:s|ed)?|announced?|comput\w*|calculat\w*|suppl(?:y|ied|ies)|provid\w*|unwrap\w*|(?:de|en)crypt\w*|translat\w*|render\w*|"
                        r"process(?:es|ed)?|validat\w*|verif\w*|deliver(?:s|ed)?|prove[nd]?|authenticat\w*|stream(?:s|ed)?|index(?:es|ed)?|transcod\w*|convert\w*|deploy\w*|trac(?:k|ked|ed)|back(?:s|ed)\s+up|monitor\w*|integrat\w*|connect(?:s|ed)?)\s+"
                        r"(?:[\w-]+\s+){0,2}?(?:by|at|with|on|in|over|through|via|to)|(?:lands?|ends?\s+up|landed)\s+(?:in|at|on)|(?:goes|runs?|works?)\s+(?:over|through|via)|(?:asked|requested|demanded)\s+of)\s+(?:the\s+)?$", re.I)
_DOMAIN = re.compile(r"\.(?:com|net|org|io|ai|co|app|dev|cloud|eu|de|uk|in|ae)(?![\w-])")
_DONE_BY = re.compile(r"(?<![\w-])(?:giv\w*|translat\w*|synchroni[sz]\w*|comput\w*|calculat\w*|convert\w*|process\w*|charg\w*|deliver\w*|provid\w*|suppl\w*|host\w*|issu\w*|handl\w*|done|made|sent|sign\w*)\s+"
                      r"(?:by|with|via|through)\s+(?:the\s+)?$", re.I)
_CALLED = re.compile(r"(?<![\w-])(?:calls?|asks?|quer(?:y|ies)|contacts?|notif(?:y|ies)|informs?)\s+(?:the\s+|an?\s+)?$", re.I)
_CHECKED_WITH = re.compile(r"(?<![\w-])(?:check|validat|verif|authenticat|authori[sz])\w*\s+(?:[\w-]+\s+)?(?:with|against|by)\s+(?:the\s+)?$", re.I)
_PROGRAM_ACTS = re.compile(r"\s+(?:(?:receives?|provides?|delivers?|supplies|sends?|confirms?|approves?|forwards?|stores?|rejects?)|(?:is|gets)\s+(?:notified|informed|called|asked|told))(?![\w-])")
_SORTED_BY = re.compile(r"(?<![\w-])(?:find|found|sort|order|group|filter|identif|key|search|look)\w*\s+(?:up\s+)?by\s+(?:the\s+)?$", re.I)
_MODALS = frozenset("MUST SHALL SHOULD WILL CAN CANNOT MAY".split())


def _at_unknown_program(name: str, before: str, after: str, titled: bool) -> bool:
    """Whether a name of no ordinary word stands where another program is handed something, asked, or named as one."""
    if name in _MODALS or _SORTED_BY.search(before):
        return False
    if _KIND_OF_PROGRAM.search(before) or _DOMAIN.match(after) or _TECHNICAL.search(before):
        return True
    if titled:
        return _FETCHED_FROM.search(before) is not None or (m := _CALLED.search(before)) is not None and _product_acts(before[:m.start()].lower())
    return _DATA_AFTER.match(after) is None and ((_AT_SERVICE.search(before) or _CHECKED_WITH.search(before) or _DONE_BY.search(before)) is not None or _PROGRAM_ACTS.match(after) is not None)


# a store inside the candidate's own process or working directory (an SQLite file, an in-memory cache) is not a
# dependency service: such phrases are set aside before the dependency classes are read
_LOCAL_STORE_RE = re.compile(
    r"(?<![\w-])(?:sqlite3?|in[- ]memory|in[- ]process|embedded|local|on[- ]disk|file[- ]based)\s+(?:[\w-]+\s+)?"
    r"(?:databases?|dbs?|stores?|caches?|queues?|tables?)(?![\w-])|(?<![\w-])(?:databases?|dbs?)\s+files?(?![\w-])")

# the product's own surface denied ("no other endpoints", "shall not expose any other endpoints", as an owner's request says it):
# a prohibition on the candidate, which the test observes by calling it, never another service it needs (phase 2's paid run
# 51946599942). Independent review CP33-IR05: only that is set aside. The sentence must deny what the candidate SERVES (the
# denial starts it or a comma-separated item, or follows a serving verb; no word before it makes the candidate call, use or
# depend on something), and what follows must end the sentence or list plain paths ("than GET /add and GET /health"): "calls
# no other endpoints", "no other endpoints except /billing on port 9001 of a different process" stay the need they state.
# The verifier of that fix found the reading still wider than the candidate's own surface: the words before the denial are now
# read by what they must BE (nothing, a denial of something else, or a serving clause), never by a list of outbound verbs, and
# after the path list the sentence ends; what a further clause of it says must be about the candidate's own answers too.
_SERVED = r"(?:serv\w*|expos\w*|offer\w*|provid\w*|defin\w*|implement\w*|publish\w*|ha(?:s|ve|d|ving)|includ\w*|add(?:s|ed)?)"
_OWN_SURFACE_RE = re.compile(
    r"(?<![\w-])(?:(?P<plain>no|not\s+any)|without(?:\s+any)?|(?:not|never)\s+(?:serve|expose|offer|provide|define|"
    r"implement|publish|have|include|add)(?:\s+any)?)\s+other\s+(?:http\s+|api\s+|public\s+)?endpoints?(?![\w-])")
_OUTBOUND_RE = re.compile(
    r"(?<![\w-])(?:call(?:s|ed|ing)?|us(?:e|es|ed|ing)|queries|quer(?:y|ied|ying)|rel(?:y|ies|ied|ying)|(?:reach|contact|send|"
    r"forward|connect|depend|fetch|consult|talk|invok|consum|poll|redirect|prox|relay|delegat|push|pull|subscrib)\w*)(?![\w-])")
_OWN_SUBJECT = (r"(?:(?:the|this|a|an|its|our)\s+)?(?:[\w.`]+\s+){0,1}?(?:service|server|api|product|candidate|program|application|"
                r"app|system|it|`?server\.py`?)")
# what may stand before the denial in its own sentence: other clauses that deny something or say what the candidate serves
_SERVING_RE = re.compile(
    rf"(?:{_OWN_SUBJECT}\s+|there\s+)?(?:(?:shall|must|will|may|should|does|do)\s+(?:not\s+|never\s+)?)?(?:only\s+)?"
    rf"(?:{_SERVED}|is|are|be|exists?)(?![\w-])(?P<what>.*)", re.S)
_DENIAL_RE = re.compile(r"(?:no|not\s+any|without(?:\s+any)?)\s+[\w-]+(?:\s+[\w-]+){0,2}\s*")
_REACHES_OUT_RE = re.compile(
    r"(?<![\w-])(?:port\s+\d+|(?:another|other|different|separate|external|remote|outside|third[- ]party)\s+(?:\w+\s+)?(?:process|"
    r"program|service|server|system|machine|host)(?:es|s)?|which|whose|it\s+(?:reaches|calls|asks|reads|gets|uses))(?![\w-])")
_PATHS = (r"(?:(?:get|head|post|put|patch|delete|options)\s+)?/[\w{}/.-]*(?<!\.)"
          r"(?:(?:\s*,\s*(?:and\s+|or\s+)?|\s+(?:and|or)\s+)(?:(?:get|head|post|put|patch|delete|options)\s+)?"
          r"/[\w{}/.-]*(?<!\.))*")
_OWN_VERB = rf"(?:(?:is|are|be|was|were)\s+(?:{_SERVED}|available|present|allowed)|exists?)"
_EXCEPT = r"(?:other\s+than|than|except(?:\s+for)?|besides|beyond|apart\s+from|but|save(?:\s+for)?|unless|only)"
_AFTER_SURFACE_RE = re.compile(
    rf"\s*(?:(?:shall\s+|may\s+|must\s+|will\s+|can\s+)?{_OWN_VERB}\s*)?"
    r"(?:(?:on|in|by)\s+(?:the|this)\s+(?:service|product|candidate|server|program|application)\s*)?"
    rf"(?:{_EXCEPT}\s+(?:{_PATHS}|(?:these|those)(?:\s+(?:two|three|four|five|\d+))?)\s*(?:{_OWN_VERB}\s*)?)?"
    rf"(?:$|[.;:)\]\"'`]|(?:,|[–—-]+)(?!\s*{_EXCEPT}(?![\w-]))|(?:and|or)\s+(?:no|not|nothing)(?![\w-]))")
# a client asking the candidate's health path again until it answers: the wait for readiness every black-box test does before it
# starts. The controller's driver does it, bounded (asmh.verify.service.DRIVER_READY_S: a candidate not ready by then FAILs).
# Only that is set aside: the actor is the test's client, the path is a health path, the end is its first answer and the clause
# ends there. A poll by the product, or of anything else, is behaviour the text leaves open (CP33-IR05).
_READY_POLL_RE = re.compile(
    r"(?:(?<=^)|(?<=[.;:,]\s)|(?<=\ba\s)|(?<=\bthe\s)|(?<=\band\s))"
    r"(?:(?:http|test)\s+)?(?:client|caller|tester|(?:test\s+)?(?:harness|driver))\s+polls?\s+(?:get\s+)?"
    r"/(?:health|healthz|healthcheck|ready|readyz|live|livez|ping)\s+until\s+it\s+(?:answers|responds)"
    r"(?=\s*(?:$|[.;:,)]))")

# infrastructure the owner rules out ("There is no login, database, outside service, or web page", the wording of the independent
# reviewer's rehearsal task, CP33-IR04): the opposite of a need. Only a WHOLE clause that denies the candidate a plain list of such
# things is set aside. A condition ("when no database is reachable"), a qualified denial ("no database other than the billing one",
# "no database connection") and whatever another clause says stay the need they state.
_CANDIDATE = r"(?:(?:the|this)\s+(?:http\s+|web\s+)?(?:service|product|server|application|program|system|candidate)|it|`?server\.py`?)"
_ITEM = (r"(?:(?:no|an?|any)\s+)?(?:(?:external|outside|third[- ]party|remote|other|separate|user|persistent|message|web|html|data)\s+)"
         r"{0,2}(?:databases?|data\s*stores?|stores?|storage|persistence|services?|apis?|systems?|servers?|caches?|queues?|brokers?|"
         r"logins?|authentication|authorization|credentials|accounts?|sessions?|pages?|ui|user\s+interface|front[- ]?end|files?|dependency|"
         r"dependencies)")
_USE = (r"(?:us(?:e|es|ing)|ha(?:s|ve)|needs?|requires?|calls?|contacts?|access(?:es)?|includes?|provides?|serves?|offers?|"
        r"(?:connects?|talks?)\s+to|(?:depends?|relies|rely)\s+(?:up)?on)")
_ITEMS = rf"{_ITEM}(?:(?:\s*,\s*(?:(?:and|or|nor)\s+)?|\s+(?:and|or|nor)\s+)(?:{_USE}\s+)?{_ITEM})*"
_DENIED_RE = re.compile(
    rf"(?:there\s+(?:is|are|(?:shall|must|will)\s+be)\s+no\s+{_ITEMS}|"
    rf"(?:{_CANDIDATE}\s+(?:(?:shall|must|will|may)\s+)?{_USE}\s+)?no\s+{_ITEMS}|"
    rf"no\s+{_ITEMS}\s+(?:is|are)\s+(?:used|needed|required|involved)|"
    rf"{_CANDIDATE}\s+(?:shall|must|will|may|does|do)\s+(?:not|never)\s+{_USE}\s+{_ITEMS}|"
    rf"{_CANDIDATE}\s+(?:(?:shall|must|will)\s+)?(?:works?|runs?|operates?|functions?)\s+without\s+{_ITEMS})\Z")
_CLAUSE_RE = re.compile(rf"([.;](?=\s|\Z)|,\s+and\s+(?={_CANDIDATE}\s|there\s)|(?<=\w),?\s+and\s+(?=nothing\s))")


def _without_denied(text: str) -> str:
    """`text` (one text of its own, lower-cased) without the clauses that only rule infrastructure out."""
    return "".join(x if n % 2 or not _DENIED_RE.match(x.strip()) else " ruled-out " for n, x in enumerate(_CLAUSE_RE.split(text)))


def _serves(before: str) -> bool:
    """Whether the words before a denial, in its own sentence, only say what the candidate itself serves or lacks. A
    dash or a colon starts a new statement ("the calculator: no other endpoints")."""
    before = re.split(r"[:(\[\"'`–—]|\s-\s", before)[-1]
    parts = [x.strip() for x in re.split(r"\s*,\s*(?:and\s+|but\s+)?|\s+(?:and|but|with)\s*$", before) if x.strip()]
    for n, part in enumerate(parts):
        part = re.sub(r"^(?:and|but|with)(?:\s+|$)", "", part)
        if not part or _DENIAL_RE.fullmatch(part) or n and re.fullmatch(_PATHS, part) or \
                re.fullmatch(rf"{_OWN_SUBJECT}(?:\s+(?:shall|must|will|may|should|does|do))?", part):
            continue
        m = _SERVING_RE.fullmatch(part)
        if m is None or _OUTBOUND_RE.search(m["what"]) or _REACHES_OUT_RE.search(m["what"]):
            return False
    return True


def _own_surface(text: str) -> str:
    """`text` (one text of its own, lower-cased) with each denial of further served endpoints replaced by a neutral word."""
    def neutral(m: re.Match) -> str:
        before = re.split(r"[.;]\s", text[:m.start()])[-1]
        after = _AFTER_SURFACE_RE.match(text, m.end())
        rest = re.split(r"[.;](?:\s|\Z)", text[after.end():])[0] if after and text[after.end() - 1:after.end()] not in (".", ";") \
            else ""
        ok = (after and not _OUTBOUND_RE.search(before + " " + rest) and not _REACHES_OUT_RE.search(rest) and _serves(before))
        return "own-surface" if ok else m.group(0)
    return _OWN_SURFACE_RE.sub(neutral, text)


_FILE_NAME_RE = re.compile(r"(?<![\w./:-])[\w-]+\.(?:py|js|ts|sh|json|md|txt|html|css|toml|ya?ml|csv|ini|cfg)(?![\w./-]*\w)")


def _foreign(text: str) -> str:
    """`text` (lower-cased) without the phrases that name a store, a surface or a file of the candidate itself (`server.py` is no server)."""
    return _own_surface(_LOCAL_STORE_RE.sub(" local-store ", _FILE_NAME_RE.sub("own-file", text)))


# ---------------------------------------------------------------------------------------------------------------------
# SW1-06: a word of a need class is a need when it says what the candidate must DO or what the test must observe, and data when
# it is a value or a thing of the product's own domain: a sum "is 105 minutes", a "camera" costs 900 EUR, "the queue of the
# ticket desk", "vote once per poll", bookings that "must not overlap". Each rule below names one such place by the words around
# it and replaces only that phrase by a neutral word; the same word anywhere else in the text is read as before, and a phrase no
# rule describes stays a need (a false refusal is still preferred to a false PASS).
# ---------------------------------------------------------------------------------------------------------------------
# a duration that IS a value: the predicate or object of a statement, not how long something takes ("in 3 s", "after 5 minutes")
_DURATION = rf"{_NUMS1}[\s-]*(?:{_UNIT}|{_UNIT_DAY}|ns|µs|us|ms|s|h|hr|min)(?![\w-])"
_DURATION_RE = re.compile(rf"(?<![\w.-]){_DURATION}")
_VALUE_BEFORE_RE = re.compile(
    r"(?:(?<![\w-])(?:(?:sum|total|result|answer|duration|length|value|difference|average|running\s+time|playing\s+time|field\s+\w+)\s+"
    r"(?:is|was|=|equals?|shows?|reads?|of)|equals?|shows?|returns?|contains?|lists?|adds?|with|plus|minus|sum\s+of|total\s+of|into|"
    r"convert\w*|"
    r"(?:films?|movies?|songs?|videos?|recordings?|courses?|lessons?|class|classes|events?|meetings?|trips?|tours?|flights?|matches|match|shifts?|"
    r"appointments?|talks?|episodes?|tracks?)(?:\s+[\w-]+){0,2}\s+(?:runs?|lasts?|is|has))|=|:)\s*(?:(?:exactly|a|an|the|total|value|of)\s+)*$")
_MEASURES_RE = re.compile(      # words that make the duration of a clause something that passes, in the same clause
    r"(?<![\w-])(?:response\s+times?|respon(?:ds?|ded)|latenc\w+|delay\w*|takes?|took|elapsed|time[- ]?outs?|times?\s+out|wait\w*|sleep\w*|"
    r"expir\w*|valid|cached?|ttl|deadline|arriv\w*|paus\w*|intervals?|refresh\w*|retr\w*|every|each\s+time|within|budget|limit\w*|"
    r"(?:total|whole|full|complete)\s+(?:response|request|call|reply)|response\s+(?:is|was|of)|"
    r"(?:of|for)\s+(?:the|a|an|each|every)\s+(?:call|request|response|answer|reply|import|export|job|upload|download)|late|lag\w*|"
    r"maximum|minimum|at\s+(?:most|least)|bound\w*|window|polls?|polling|idle|inactiv\w*|quick\w*|fast\w*|slow\w*)(?![\w-])")
_PASSES_AFTER_RE = re.compile(r"\s*(?:to\s+(?!\d)[a-z]+|later|ago|after|before|earlier|old|apart|elapsed|long|or\s+(?:less|faster|more)|at\s+(?:most|least)|"
                              r"time[- ]?outs?|delay|window|limit|interval|deadline|pause|wait|expiry|period)(?![\w-])")
# "the step reads wait for 40 minutes": what a text of the product says is its content
_SAYS_RE = re.compile(
    r"(?<![\w-])((?:recipe|step|text|note|page|message|instruction|label|title|sign|description|heading|comment|entry|post|"
    r"answer|field|body|quote|hint|tooltip|caption)s?\s+(?:(?:\d+|[a-z]\d*)\s+)?(?:says?|reads?|tells?|states?)\s+)"
    r"(?:(?!\s\d+\s*[a-z]+\s+(?:after|later|before)\s)(?!\s(?:after|before|when|once|while|until|if|as|then|because|(?:and|but|or)\s+(?:the|a|an|then|it|its|each|every|all|is|are))\s)[^.;,])+")
_QUOTED_RE = re.compile(r"((?<![\w-])(?:says?|reads?|shows?|titled|named|called|text|message|title|heading|label|contains?)\s+)"
                        r"(?:\"(?![^\"]*://)[^\"]*\"|“(?![^”]*://)[^”]*”|'(?![^']*://)[^']*'(?![a-z]))")
_REQUEST_LINE_RE = re.compile(r"(?<![\w-])((?:get|head|post|put|patch|delete|options)\s+)/[^\s,;]*")
_PRODUCT_THING = (r"(?:bookings?|appointments?|events?|meetings?|reservations?|shifts?|intervals?|ranges?|periods?|dates?|slots?|leaves?|"
                  r"holidays?|courses?|lessons?|classes|stays?|rentals?|trips?|rectangles?|shapes?|areas?|zones?|sessions?\s+of\s+a\s+course)")
_DEVICE = (r"(?:cameras?|webcams?|microphones?|printers?|motors?|thermostats?|thermometers?|robots?|drones?|keypads?|"
           r"touch\s*screens?|dongles?|hardware)")
_PEOPLE = (r"(?:user|person|customer|visitor|admin(?:istrator)?|player|opponent|owner|member|editor|author|reader|guest|patient|student|teacher|"
           r"driver|clerk|manager|participant)")
# a device that does something, or that something is done with: no record of a device then, in the whole text
_OPERATED_RE = re.compile(
    rf"(?<![\w-]){_DEVICE}(?:\s+(?=[a-z-]*\d)[\w-]+)?(?:\s+(?:in|of|at|on)\s+(?:the|a|its|this)\s+[\w-]+)?\s+(?:(?:is|are)\s+[\w-]+\s+and\s+)?(?:(?:then|also|must|shall|can|will|"
    r"should|may|automatically)\s+)*(?:prints?|records?\s+(?:a|an|the|each|every|all|its|what|who|\w+ing)|captures?|takes?|shoots?|films?|"
    r"opens?|closes?|moves?|turns?|beeps?|sends?|scans?|measures?|starts?|stops?|heats?|cools?|flies|fly|drives?|lifts?|carries|rolls?|spins?|detects?|streams?|sees|reports?|"
    r"(?:is|are)\s+(?:turned|switched|started|stopped|moved|attached|connected|triggered|told|asked|driven|controlled|opened|closed))(?![\w-])|"
    r"(?<![\w-])(?:printed|recorded|captured|taken|filmed|scanned|measured|detected|sent|streamed|read|reads|prints?|moved)\s+(?:[\w-]+\s+){0,3}?"
    rf"(?:by|on|with|from|to|at)\s+(?:(?:the|a|an|its|each|every)\s+)?(?:[\w-]+\s+)?{_DEVICE}(?![\w-])")
# a text that tells of work going on (a worker, calls beside each other, a fetch, a reminder, a release) is about what the
# candidate does: only quoted content and request lines are set aside in it
_WORK_RE = re.compile(
    r"(?<![\w-])(?:(?:by|to|for)\s+(?:a|the|its|each)\s+workers?|workers?\s+(?:takes?|pulls?|picks?|process\w*|handles?|reads?|sends?|runs?|starts?)|background|parallel|concurren\w*|simultaneous\w*|transactions?|threads?|(?:requests|calls|clients|callers|writers|"
    r"readers|writes)|two\s+(?:buyers|users)|(?:and|,)\s+then|afterwards|remind\w*|notif(?:y|ies|ied)|e?mails|fetch\w*|pull(?:s|ed)|refresh\w*|"
    r"re-?load\w*|released?|releases|updated\s+(?:each|every)|redis|rabbitmq|kafka|brokers?|consum\w*|dequeue\w*|enqueue\w*|"
    r"processed\s+by|from\s+(?:the|a|an)\s+(?:supplier|exchange|provider|vendor|partner))(?![\w-])")
_CONTENT_RULES: tuple[tuple[re.Pattern, str], ...] = (
    (_QUOTED_RE, r"\1its text"), (_SAYS_RE, r"\1its text"), (_REQUEST_LINE_RE, r"\1/path"))
_DATA_RULES: tuple[tuple[re.Pattern, str], ...] = (
    # today as a value that the caller sends
    (re.compile(r"(?<![\w-])((?:field|parameter|argument|option|variable|setting)s?\s+)today(?![\w-])|(?<![\w-])(the\s+)today(?=\s+(?:field|parameter|argument|option|value))|(?<![\w-])()today(?=\s+(?:(?:is|are)\s+)?(?:in|given\s+in|sent\s+with|part\s+of)\s+the\s+request(?![\w-]))"), r"\1\2value"),
    (re.compile(r"(?<![\w-])((?:due_date|date|\w+_date)\s+and\s+)today(?=\s+are\s+(?:in|given\s+in|sent\s+with|part\s+of)\s+the\s+request(?![\w-]))"), r"\1value"),
    # one word as the value of a field: "the label is fresh", "marked as pending"
    (re.compile(r"(?<![\w-])((?:label|status|state|flag|tag|badge|category|type|field\s+\w+|column\s+\w+)\s+(?:is|reads|shows|equals|=)\s+|"
                r"marked\s+(?:as\s+)?)(?:fresh|stale|pending|running|delayed|expired|scheduled|overlapping|queued|cached|remote|"
                r"instant|fast|slow|urgent|racing|normal|sent|paged)(?![\w-])"), r"\1value"),
    (re.compile(r"(?<![\w-])fresh\s+(?=(?:bread|food|fruits?|vegetables?|fish|milk|meat|flowers?|produce|goods|eggs?|herbs?|pasta|coffee|juice|"
                r"salads?|cheese|bakery|products?|ingredients?)(?![\w-]))"), "new "),
    # a delay or a race as a thing with a value or a result
    (re.compile(r"(?<![\w-])delays?\s+(?:is|are|of|=)\s+(?=(?:\d+|each|every|the|all|a|an)(?![\w-]))(?!\d+(?:\.\d+)?\s*(?:ms|s|h|min|\w*sec|"
                r"minute|hour))(?!(?:the|each|every|all|an?)\s+(?:\w+\s+)?(?:respon|request|answer|call|repl|service|server|api|\d))"),
     "lateness is "),
    (re.compile(r"(?<![\w-])(?:the|a|an|each|every|this|per|of|in)\s+races?(?=\s*(?:$|[.,;:]|(?:is|are|has|have|was|were|with|and|in|starts?|"
                r"ends?|results?|dates?|names?|number|list|calendar|entr(?:y|ies)|track|\d+)(?![\w-])))"), "the contest"),
    (re.compile(r"(?<![\w-])(?:fastest|slowest|fast|slow)\s+(?=(?:runner|swimmer|driver|rider|car|lap|player|train|track|lane|food|route|team|"
                r"time\s+of\s+(?:each|every|the|a)\s+(?:runner|race|lap|player))s?(?![\w-]))"), "best "),
    # a price, a wage or a speed per unit of time
    (re.compile(rf"(?<![\w-])(?<!\d\s(?=prices))((?:eur|usd|gbp|chf|euros?|dollars?|km|kilomet\w+|miles?|metres?|meters?|prices?|cost|fee|wage|salary|rent)"
                rf"(?:\s+(?:is|of)\s+[\d.,]+(?:\s+\w+)?)?\s+)per\s+(?:{_UNIT}|{_UNIT_DAY})(?![\w-])"), r"\1each"),
    (re.compile(rf"(?<![\w-])((?:percent|%)\s+|(?<!most )(?<!than )(?<!only )(?:one|a)\s+(?:total|sum|figure|amount|row|line|entry|payment|instal+ment|column)\s+)per\s+{_UNIT_DAY}"
                r"(?![\w-])"), r"\1each"),
    (re.compile(r"(?<![\w-])(?:hourly|nightly)\s+(?=(?:rates?|wages?|prices?|fees?|costs?|forecasts?|pay)(?![\w-]))"), "own "),
    # a queue of people or things, and a place in it
    (re.compile(r"(?<![\w-])(?:(?:ticket|waiting|checkout|play|patient|customer|visitor|song|service\s+desk)\s+queues?|"
                r"queues?\s+(?:of|at|for)\s+(?:(?:the|a|an|its|all|waiting)\s+)?(?:tickets?|desks?|people|persons|customers?|patients?|"
                r"visitors?|players?|songs?|cars?|tills?|counters?|shops?|offices?|doctors?|rides?)(?:\s+desks?)?)(?![\w-])"), "waiting-line"),
    (re.compile(r"(?<![\w-])((?:next|first|last|second|third|place|position|number\s+\d+|\d+(?:st|nd|rd|th))\s+)in\s+(?:the|a|its|their)"
                r"\s+queue(?![\w-])"), r"\1in the waiting-line"),
    # a poll people vote in, a person who is waited for, things of a calendar that overlap, an optional value
    (re.compile(r"(?<![\w-])(?:(?:per|a|an|the|each|every|this|that|in|open|closed|new|which|one|same)\s+)polls?"
                r"(?!\s+(?:of|on|every|interval|until|for|the|get|its|/|again|to\s+the)(?![\w-]))(?![\w-])|(?<![\w-])poll\s+(?:\d+|#\d+)(?![\w-])"),
     "the vote"),
    (re.compile(rf"(?<![\w-])wait(?:s|ed|ing)?\s+for\s+(?=(?:(?:a|an|another|the|its|one|\d+)\s+)?(?:(?:second|next|other|more|new|first)\s+)?"
                rf"(?:{_PEOPLE}s?|approval|payment|review|delivery|pickup)(?![\w-]))"), "lacks "),
    (re.compile(rf"(?<![\w-])({_PRODUCT_THING}\s+(?:[\w:.-]+\s+){{0,8}}?)overlap\w*(?![\w-])(?!\s+(?:[\w-]+\s+){{0,3}}(?:requests?|calls?|clients?|sessions?|submissions?|together))"), r"\1collide"),
    (re.compile(rf"(?<![\w-])overlap\w*(?=\s+(?:[\w-]+\s+){{0,3}}?{_PRODUCT_THING}(?![\w-])(?!\s+(?:[\w-]+\s+){{0,3}}together(?![\w-])))"), "colliding"),
    (re.compile(r",\s*if\s+any\s*(?=[,.;)]|$)"), ""),
    # a device the product keeps a record of (a shop's cameras, an office's printers), not one it operates
    (re.compile(rf"(?<![\w-])(?<!attached )(?<!connected )(?<!physical ){_DEVICE}(?:\s+(?=[a-z-]*\d)[\w-]+)?"
                r"(?=\s+(?:lists?|catalog\w*|inventor\w+|names?|ids?|records?|entry|entries|tables?|pages?|models?|brands?|prices?|costs?)(?![\w-])|"
                r"\s+(?:in|of)\s+(?:the|a|its|this)\s+(?:shop|store|catalog\w*|list|inventory|cart|order)(?![\w-])|"
                r"\s+(?:has|have)\s+(?:a|an|the|no|its|one|\d+)\s+(?:prices?|names?|rooms?|owners?|ids?|numbers?|labels?|photos?|descriptions?)"
                r"(?![\w-])|\s+(?:is|are|was|were)\s+(?:in\s+(?:room|stock|the\s+(?:list|cart|shop))|listed|named|booked|reserved|available|"
                r"added|shown|deleted|assigned|sold|rented|out\s+of\s+stock)(?![\w-]))"), "article"),
    (re.compile(rf"(?<=/path with ){_DEVICE}\s+(?=[a-z-]*\d)[\w-]+"), "article"),
    # a course or an event of the product's calendar that recurs (not a job of the candidate)
    (re.compile(rf"(?<![\w-])({_PRODUCT_THING}(?:\s+[\w-]+){{0,2}}\s+)(?:takes?\s+place|is\s+held|are\s+held|meets?)\s+(?:every|each|once\s+an?)\s+"
                r"[\w-]+"), r"\1is listed"),
    (re.compile(rf"(?<![\w-])((?:lists?|adds?|books?|reserves?|deletes?|registers?|sells?|rents?|buys?|orders?|searches)\s+(?:(?:the|a|an|all|"
                rf"each|every|new|one|\d+)\s+)*){_DEVICE}(?=\s*(?:$|[.,;]|and\s|by\s|with\s+(?:a|its|the)\s+(?:price|name|room)))"), r"\1article"),
)
# in the STATEMENT of a requirement, beside a criterion that already fixes the case: who ends a state, and an "and/or" the
# criterion's own Then decides
_STATEMENT_RULES: tuple[tuple[re.Pattern, str], ...] = (
    (re.compile(rf"(?<![\w-])((?:keeps?|kept|stays?|remains?|shows?|shown|holds?|held|visible|hidden)(?:\s+[\w-]+){{0,8}}?\s+)"
                rf"(?:until|till|as\s+long\s+as)\s+(?:the|a|an|this|that)\s+{_PEOPLE}\s+(?=\w)"), r"\1and then the person "),
    (re.compile(r"(?<![\w-])and/or(?![\w-])"), "or"))
_DATE = r"\d{4}-(?:\d\d-\d\d|w\d\d|\d\d)(?!\d)"
_DATED_RE = re.compile(rf"(?<!\d){_DATE}", re.I)
_DATED = r"\d{4}-\d\d-\d\d"
# a date the request itself carries ("/calendar?week=2026-W19", "/days/2026-05-01"), not the day on which it is sent
_DATE_ASKED_RE = re.compile(rf"/\S*[=/]{_DATE}", re.I)
# a When that moves the clock, in place of a call: "a week has passed" (also _PASSED), "the date is 2027-02-05", "on 2026-01-16"
_CLOCK_MOVES_RE = re.compile(r"(?<![\w-])(?:the\s+)?(?:date|day|clock|time|calendar|today)\s+(?:is|becomes|reaches|moves|turns|changes|has)(?![\w-])|"
                             r"(?<![\w-])(?:days?|weeks?|months?|years?|hours?|minutes?)\s+later(?![\w-])|"
                             r"(?<![\w-])(?:has|have|had)\s+(?:passed|elapsed|gone\s+by|run|come)(?![\w-])|"
                             r"(?<![\w-])(?:the\s+)?(?:\w+day|midnight|night|deadline|month|week|year)\s+(?:comes|passes|begins|starts|ends|arrives)(?![\w-])", re.I)
_CALENDAR_RE = re.compile(rf"(?<![\w-])(?:(?:expir(?:e|es|ed|y)|{_BOUND})\s+)*(?:{_BOUND}\s+)(?:{_NUMS}\s+)?{_UNIT_DAY}(?![\w-])|(?<![\w.-]){_NUMS1}\s+{_UNIT_DAY}(?![\w-])|"
                          r"(?<![\w-])expir(?:e|es|y)\s+on(?![\w-])")


def _durations_as_data(text: str) -> str:
    """`text` (lower-cased) with each duration that is a value of the product replaced: "the sum is 105 minutes"."""
    out, last, value = [], 0, False
    for m in _DURATION_RE.finditer(text):
        clause = max(text.rfind(x, 0, m.start()) for x in (". ", "; ")) + 1
        end = re.compile(r"[.;](?:\s|$)").search(text, m.end())
        before = text[clause:m.start()]
        joined = value and re.fullmatch(r"\s*(?:,|and|or|to|from|plus|minus|\+|-)\s*", text[last:m.start()]) is not None
        value = (joined or _VALUE_BEFORE_RE.search(before) is not None) and not _PASSES_AFTER_RE.match(text, m.end()) \
            and not _MEASURES_RE.search(text[clause:end.start() if end else len(text)])
        out += [text[last:m.start()], "value" if value else m.group(0)]
        last = m.end()
    return "".join(out) + text[last:]


# an amount of time by its OWN form (E07's first run: a price for time was read as a time limit of the service): a price per unit of time, a time
# that is free or costs something, an equation of two times. Nothing else about the sentence is judged, so a time limit beside a price stays one
# ("the fee is computed in less than 2 seconds"); any other time stays a need, and its author is asked for one of these forms. A second or less is
# an amount in an equation only.
_LONG = r"(?:minutes?|mins|hours?|hrs|days?|nights?|weeks?|months?|years?)"
_PART = r"(?:started|begun|full|whole|further|additional|extra|single)"
_MONEY = r"(?:(?:at\s+(?:most|least)|exactly|up\s+to)\s+)?(?:\d+(?:\.\d+)?|nothing)(?:\s+(?:eur|usd|gbp|chf|inr|aed|euros?|dollars?|cents?|percent))?"
_PRICE = r"(?:interest|payments?|instal+ments?|maximum|minimum|prices?|costs?|fees?|charges?|tariffs?|rents?|wages?|surcharges?|discounts?)"
_TIMES = rf"{_NUMS1}\s*(?:{_UNIT}|{_UNIT_DAY})(?:\s*(?:,|and|,\s*and|)\s+{_NUMS1}\s*(?:{_UNIT}|{_UNIT_DAY}))*"
_LONGS = rf"{_NUMS1}\s+(?:{_PART}\s+)*{_LONG}(?:\s+(?:and\s+)?{_NUMS1}\s+{_LONG})?"
_START = r"((?:^|[.;:,]\s+|(?<![\w-])(?:and|but|then|that)\s+)(?:(?:the|a|an)\s+)?(?:(?:stay|parking|rental|ticket|trip|booking|loan|visit|course|tour|hire|pass|flight)\s+(?:of|for)\s+)?)"
_THING = r"(?:parking\s+time|stay|parking|rental|ticket|trip|booking|loan|visit|course|tour|hire|pass|flight|shift|lesson|lease|contract|meeting|film|movie|song|track|recording)"
_TAKEN_AS = (rf"(?=\s+(?:costs?|ha(?:s|ve)|earns?|answers?|returns?|gives?|takes?\s+(?:one|\d+)\s+(?!{_LONG})|(?:is|are)\s+(?:refused|rejected|free|charged(?!\s+(?:as|like|for))|allowed|accepted|priced|invalid|too\s+(?:long|short)|"
             rf"value))(?![\w-]))")
_AMOUNT_RULES: tuple[tuple[re.Pattern, str], ...] = (
    # "after the free 30 minutes each started hour costs 2.00": the clause after it is read on its own
    (re.compile(rf"((?:^|[.;:,]\s+))after\s+the\s+(?:free|first)\s+(?:{_LONGS}|{_LONG}),?\s+(?=(?:each|every)\s+(?:{_PART}\s+)*{_LONG}\s+costs?\s)"), r"\1"),
    # "a loan of 21 days is 7 days late", "a stay of 0 minutes is refused with HTTP 400", "a stay longer than 24 hours costs 18.00", "the longest stay is 24 hours"
    (re.compile(rf"(?<![\w-])({_THING}\s+of)\s+{_LONGS}\s+is\s+{_LONGS}\s+(?:late|long|short)(?![\w-])"), r"\1 value is value"),
    (re.compile(rf"(?<![\w-])({_THING}s?)\s+(?:of|over|above|under|up\s+to|(?:longer|shorter|more|less)\s+than)\s+{_LONGS}(?:\s+or\s+(?:longer|more|less|shorter))?{_TAKEN_AS}"), r"\1 of value"),
    (re.compile(rf"(?<![\w-])((?:longest|shortest|maximum|minimum)\s+{_THING}\s+is)\s+{_LONGS}(?=\s*(?:$|[.,;]))"), r"\1 value"),
    (re.compile(rf"{_START}{_LONGS}(?=\s+(?:is|are)\s+(?:refused|rejected)\s+with\s+(?:http|a\s+\d|\d)|\s+answers?\s+http)"), r"\1value"),
    (re.compile(rf"((?:^|[.;:,]\s+)for\s+)(?:a\s+{_THING}\s+of\s+)?{_LONGS}(?=,?\s+the\s+(?:{_PRICE}|totals?|quotes?|sums?|amounts?)\s+(?:is|=)\s+{_MONEY}\s*(?:$|[.,;]|and\s))"), r"\1value"),
    (re.compile(rf"(?<![\w-])((?:loan|mortgage|lease|contract)\s+runs)\s+(?:for|over)\s+{_LONGS}(?=\s*(?:$|[.,;]|and\s))"), r"\1 value"),
    (re.compile(rf"(?<![\w-])(if\s+the\s+{_THING}\s+is)\s+{_LONGS}(?:\s+or\s+(?:longer|more|less|shorter))?(?=\s*,)"), r"\1 value"),
    (re.compile(rf"(?<![\w-])({_THING}\s+(?:is|has))\s+{_LONGS}\s+long(?=\s*(?:$|[.,;]))"), r"\1 value"),
    (re.compile(rf"(?<![\w-])(overtime\s+(?:is\s+)?)(?:above|beyond|over|after)\s+{_LONGS}(?=\s+(?:is|costs)\s)"), r"\1of value"),
    (re.compile(rf"(?<![\w-])((?:costs?|prices?|fees?|quotes?)\s+(?:for|of)|){_LONGS}\s+(?:costs?\s+the\s+same\s+as|equals?\s+the\s+(?:price|cost|fee|quote)\s+(?:for|of))\s+{_LONGS}(?=\s*(?:$|[.,;]))"), r"\1value"),
    (re.compile(rf"(?<![\w-])((?:price|cost|fee|quote)\s+for)\s+{_LONGS}\s+(?:equals|is)\s+(?:the\s+same\s+as\s+)?(?:the\s+)?(?:price|cost|fee|quote)\s+for\s+{_LONGS}(?=\s*(?:$|[.,;]))"), r"\1 value"),
    # "the night rate is 1.00 per hour", "the most that is charged for a day is 18.00"
    (re.compile(rf"(?<![\w-])(rate\s+is\s+\d+\.\d\d(?:\s+\w+)?)\s+per\s+(?:{_PART}\s+)*{_LONG}(?=\s*(?:$|[.,;]|and\s))"), r"\1 each"),
    (re.compile(rf"(?<![\w-])((?:charged|paid|billed))\s+for\s+(?:a|an|one|each|every)\s+(?:{_PART}\s+)*{_LONG}(?=\s+is\s+{_MONEY})"), r"\1"),
    # "the shift from 22:00 to 06:00 is 8 hours long", "the duration 1:30 is read as 90 minutes", "61 seconds is shown as 1:01"
    (re.compile(rf"(?<![\w-])(from\s+\d{{1,2}}:\d\d\s+to\s+\d{{1,2}}:\d\d\s+(?:is|are|has|counts?|makes?))\s+{_LONGS}(?:\s+long)?(?=\s*(?:$|[.,;]))"), r"\1 value"),
    (re.compile(rf"(?<![\w-])(\d+:\d\d(?::\d\d)?)\s+(?:is|=|equals|means|is\s+(?:read|shown|counted|taken)\s+as)\s+{_TIMES}(?=\s*(?:$|[.,;]))"), r"\1 is value"),
    (re.compile(rf"(?<![\w.-]){_TIMES}\s+(?:is|are)\s+(?:shown|written|printed|displayed|read)\s+as\s+(?:\d+:\d\d(?::\d\d)?|{_TIMES})(?=\s*(?:$|[.,;]))"), "value is shown"),
    # "the price per hour", "the price is 2.00 per started hour", "costs 2.00 EUR per day", "18.00 EUR per day"
    (re.compile(rf"(?<![\w-])(?<!\d\s)((?:{_PRICE}|billing)(?:\s+(?:is|are|of|at))?(?:\s+{_MONEY})?|\d+(?:\.\d+)?\s+(?:eur|usd|gbp|chf|inr|aed|euros?|dollars?|cents?))\s+"
                rf"(?:per|for\s+(?:each|every))\s+(?:{_PART}\s+)*(?:{_NUMS1}\s+)?{_LONG}(?![\w-])"), r"\1 each"),
    # "each started hour costs 2.00", "every further hour is charged in full"
    (re.compile(rf"{_START}(?:each|every)\s+(?:{_PART}\s+)*{_LONG}(?:\s+after\s+that)?(?=\s+(?:costs?\s+{_MONEY}|(?:is|are)\s+(?:free|(?:charged|billed)\s+(?:in\s+full|(?:at\s+)?{_MONEY}|as)))"
                r"\s*(?:$|[.,;]|and\s))"), r"\1value"),
    # "the first 30 minutes are free", "2 hours cost 4.00", "a stay of 95 minutes costs 4.00"
    (re.compile(rf"{_START}(?:(?:first|next|last|free|further)\s+)*(?:{_LONGS}|(?:{_PART}\s+)*{_LONG})(?:\s+of\s+(?:parking|a\s+stay))?"
                rf"(?=\s+(?:costs?\s+{_MONEY}|(?:is|are)\s+free(?:\s+of\s+charge)?)\s*(?:$|[.;]|,(?!\s*then\s)|and\s(?!then\s)))"), r"\1value"),
    # "the price for 2 hours is 4.00"
    (re.compile(rf"(?<![\w-])({_PRICE}|quotes?|totals?)\s+(?:for|of)\s+(?:a\s+(?:stay|rental|booking|visit|trip)\s+of\s+)?(?:the\s+first\s+)?{_LONGS}"
                rf"(?=\s+(?:is|are|=)\s+{_MONEY}\s*(?:$|[.,;]|and\s))"), r"\1 for value"),
    # "the interest for the first month is principal times rate"
    (re.compile(rf"(?<![\w-])(interest|prices?|costs?|fees?|payments?)\s+for\s+the\s+(?:first|last)\s+{_LONG}(?=\s+(?:is|are|=)\s+(?:{_MONEY}|[\w-]+\s+(?:times|plus|minus|divided))(?![\w-]))"), r"\1 for value"),
    # "the due date is 30 days after the invoice date", "the end date is 2026-01-10, 9 days after the start date"
    (re.compile(rf"(?<![\w-])(dates?|days?)\s+(is|are|=)\s+(?:{_DATED},\s*)?{_NUMS1}\s+(?:[\w-]+\s+)?{_UNIT_DAY}\s+(?:after|before|from|past)\s+"
                rf"(?=(?:(?:the|a|an|its)\s+)?(?:(?!(?:is|was|has)\s)[\w-]+\s+){{0,2}}?(?:dates?|days?|{_DATED})(?![\w-]))"), r"\1 \2 value from "),
    (re.compile(rf"((?:^|[.;:,]\s+|(?<![\w-])and\s+)(?:at\s+(?:most|least)\s+)?\d+\.\d\d)\s+per\s+(?:{_PART}\s+)*{_LONG}(?=\s*(?:$|[.,;]|and\s))"), r"\1 each"),
    (re.compile(rf"{_START}(?:up\s+to|more\s+than|less\s+than|over)\s+{_LONGS}(?=\s+(?:costs?\s+{_MONEY}|(?:is|are)\s+(?:free|refused|rejected)))"), r"\1value"),
    (re.compile(rf"(?<![\w-])(rate)\s+per\s+(?:{_PART}\s+)*{_LONG}(?=\s+is\s+\d+\.\d\d)"), r"\1 each"),
    # "18.00 is charged per day", "a month has 30 days", "February 2024 has 29 days"
    (re.compile(rf"(?<![\w-])({_MONEY}\s+(?:is|are)\s+(?:charged|billed|paid|due|added))\s+(?:(?:per|for\s+(?:each|every))\s+(?:{_PART}\s+)*{_LONG}|for\s+{_LONGS})(?![\w-])"), r"\1 each"),
    (re.compile(rf"(?<![\w-])((?:months?|years?|weeks?|days?|january|february|march|april|may|june|july|august|september|october|november|december)(?:\s+\d{{4}})?\s+(?:has|have))\s+"
                rf"{_NUMS1}\s+(?:{_UNIT}|{_UNIT_DAY})(?![\w-])(?!\s+(?:left|to|until|before|after|from))"), r"\1 value"),
    # "2.00 per started hour", "hours are charged per started hour", "a loan of 12 months has a rate of 5 percent", "the term is between 1 and 360 months"
    (re.compile(rf"((?:^|[.;:]\s+){_MONEY}|(?<![\w-])(?:hours|minutes|days|nights|weeks|months)\s+(?:are|is)\s+(?:charged|billed|paid))\s+per\s+(?:{_PART}\s+)*{_LONG}(?=\s*(?:$|[.,;]))"), r"\1 each"),
    (re.compile(rf"(?<![\w-])((?:loan|stay|course|rental|contract|lease|booking)s?\s+(?:of|over))\s+{_LONGS}(?=\s+(?:has|have)\s+(?:a|an|\d+)\s)"), r"\1 value"),
    (re.compile(rf"(?<![\w-])((?:term|age)\s+(?:is|must\s+be))\s+(?:between|from)\s+\d+\s+(?:and|to)\s+\d+\s+{_LONG}(?=\s*(?:$|[.,;]))"), r"\1 value"),
    # "the due date is 14 days later", "the trip ends 3 days later"
    (re.compile(rf"(?<![\w-])(dates?\s+(?:is|are)|{_THING}\s+ends?)\s+{_NUMS1}\s+{_UNIT_DAY}\s+(?:later|earlier)(?=\s*[.;]?\s*$)"), r"\1 value"),
    # "60 seconds are 1 minute", "3661 seconds = 1 hour, 1 minute and 1 second", "95 minutes are rounded up to 2 hours"
    (re.compile(rf"{_START}{_TIMES}\s*(?:=|(?:is|are|equals?|makes?)(?:\s+(?:exactly|the\s+same\s+as))?\s|(?:is|are|count|counts)\s+(?:(?:rounded|round)\s+(?:up\s+|down\s+)?to|"
                rf"(?:counted|charged|billed|converted)\s+(?:as|to|into)|as)\s)\s*{_TIMES}(?=\s*(?:$|[.;]))"), r"\1value"),
)


def _amounts_of_time(text: str) -> str:
    """`text` (lower-cased) with the times replaced that are an amount by their own form (see above)."""
    for pattern, neutral in _AMOUNT_RULES:
        text = pattern.sub(neutral, text)
    return text


# "the response is HTTP 200 and says 10 years": a time that the answer says, as the last words of the text; true beside any other work too
_SAID_RE = re.compile(rf"(?<![\w-])((?:response|answer|body|page)\s+(?:is\s+http\s+\d{{3}}\s+and\s+)?(?:says|states|reads))\s+{_LONGS}(?=\s*\.?\s*$)")


def _as_data(text: str) -> str:
    """`text` (one text of its own, lower-cased) with the phrases that are the product's own data replaced (see above)."""
    text = _SAID_RE.sub(r"\1 value", text)
    for pattern, neutral in _CONTENT_RULES:
        text = pattern.sub(neutral, text)
    if _WORK_RE.search(text):
        return text
    text = _amounts_of_time(text)
    operated = _OPERATED_RE.search(text) is not None
    for pattern, neutral in _DATA_RULES:
        if not (operated and neutral in ("article", r"\1article")):
            text = pattern.sub(neutral, text)
    return _durations_as_data(text)


def _statement(text: str, criterion: Mapping) -> str:
    """A requirement's statement, read beside the criterion it belongs to. A calendar rule ("expires after 30 days", "the next
    week") is data when the test compares dates: the Then states one, or the request carries it. V-RC-02: a date in the Given
    alone, or a When that lets time pass, is a wait nobody can test from outside, so the rule stays in the text."""
    text = " ".join(text.lower().split())
    for pattern, neutral in _STATEMENT_RULES:
        text = pattern.sub(neutral, text)
    when, then = str(criterion.get("when") or ""), str(criterion.get("then") or "")
    if (_DATED_RE.search(then) or _DATE_ASKED_RE.search(when)) and not _CLOCK_MOVES_RE.search(when) and not _PASSED_RE.search(when.lower()):
        text = _CALENDAR_RE.sub("by its date", text)
    return text


def _settled(text: str) -> str:
    """One text, lower-cased, its own-surface denials and readiness polls set aside: read before texts are joined, so that
    neither the start nor the end of another text decides what this one says."""
    return _as_data(_READY_POLL_RE.sub("client calls it", _own_surface(_without_denied(" ".join(text.lower().split())))))


# the names a black-box or in-process test speaks or reads as data: formats, protocols, encodings, units, currencies,
# time zones, hashes (upper-cased; a trailing plural s is ignored for acronyms)
BENIGN_NAMES = frozenset((
    "GET POST PUT PATCH DELETE HEAD OPTIONS HTTP HTTPS URL URI URN API REST RPC JSON NDJSON JSONL XML CSV TSV YAML YML "
    "TOML INI HTML CSS SVG PDF PNG JPEG JPG GIF WEBP TXT MD UTF UTF8 UTF16 ASCII UNICODE UTC GMT ISO RFC ID UUID ULID "
    "GUID BCRYPT SCRYPT ARGON2 PBKDF2 ED25519 OK CLI CRUD NULL NONE TRUE FALSE NAN AND OR NOT NA EOF MIME TCP IP IPV4 IPV6 CORS ETAG CSRF XSS ACL RBAC PII "
    "SKU VAT PIN FAQ KB MB GB TB KIB MIB GIB MD5 SHA SHA1 SHA256 SHA512 HMAC AES RSA BASE64 JWT CRC CRC32 GZIP ZIP TAR "
    "KM CM MM MI FT YD KG LB LBS OZ EUR USD GBP JPY CHF CAD AUD CNY INR SEK NOK DKK PLN BRL MXN NZD ZAR SGD HKD KRW "
    "DOM PYTHON PYTEST ASMH TARGET ENV PATH HOME LANG STDIN STDOUT STDERR CELSIUS FAHRENHEIT KELVIN "
    "MONDAY TUESDAY WEDNESDAY THURSDAY FRIDAY SATURDAY SUNDAY JANUARY FEBRUARY MARCH APRIL MAY JUNE JULY AUGUST "
    "SEPTEMBER OCTOBER NOVEMBER DECEMBER JAVASCRIPT TYPESCRIPT OPENAPI GRAPHQL WEBSOCKET WEBSOCKETS MARKDOWN SQLITE "
    "SQLITE3").split())
# E07-IR01: the ordinary words that products use as settings, states, constants, columns, units and roles. Only a name made of these alone (OPEN,
# LOG_LEVEL, TaskStore) leaves open whether it is the product's own, so only for such a name does the design's word count. Any other name where
# something is handed over or fetched (SAP, Keycloak, ECB) is another program, whatever the design declares; only the approved text itself can
# say otherwise ("the setting SAPLING", "the status WIP"). A missing word costs a question to the requirement's author, never a false PASS.
_ORDINARY_WORDS = frozenset((
    "able accept accepted access account action active actual add added address admin after age all allow allowed amount and answer app append "
    "approved archive archived area arg args argument array article assigned at attempt attempts author auto available average back backlog bad "
    "balance bank bar base basic batch before begin below bin bits blank block blocked board body book booked booking books border both bottom box "
    "bool boolean boundary buffer build busy button buy byte bytes calc calculator cancelled canceled capacity car card cart case cat categories "
    "category cell cells change changed char chars check checked child choice cities city class clean clear cleared client close closed code codes "
    "color colors colour colours column columns command comment comments common company complete completed condition config configuration "
    "confirmed connect connected console constant constants contact contacts content context conversion convert converted converter copy cost costs "
    "count counter countries country course courses create created credit currency currencies current customer customers daily data dataset date "
    "dates day days dead debit debug decimal decimals deck declined default defaults delete deleted delivered delivery depth desc description detail "
    "details device digit digits dir directory disabled discount discounts distance doc docs document documents done double down draft drafts due "
    "duration edit edited editor element elements empty enabled encoding end ended ending entries entry enum env error errors even event events "
    "example exit expected expense expenses expired export express extra factor factors fail failed failure fallback false fee fees field fields file "
    "filename files filter final finished first fixed flag flags float floor folder food font foot footer for format formula found fraction free "
    "friend from front full function game gift good grade grades gram grams green grid group groups guest half hash head header headers health heavy "
    "height help hidden high history hold holiday home host hour hours house icon ids image in inactive inbox income index info initial inner input "
    "inputs insert inside int integer interest international interval invalid invoice invoices is item items job jobs join journal key keys kind "
    "label labels language large last layout lead leader leap left length lesson letter letters level levels library light limit limits line linear "
    "lines link links list listing lists literal loan local locale location lock locked log logged login logout logs long loss lost low lower mail "
    "main major manager manual map margin mark marked match matched matrix max maximum measure medium meeting member members memo memory menu "
    "message messages meta method methods middle min minimum minor minute minutes missing mode model moderator month monthly months move moved "
    "movie multiplier name names national new next night no node nodes none norm normal not note notes null num number numbers object odd of off "
    "offer office offset old on one only open opened opening operation operator option optional options or order ordered orders origin other out "
    "outbox outer output over overdue owner package packages page pages paid pair panel paper parameter parameters params parent park parking "
    "parser part partial parts pass passed password past path paths pattern payment payments peak pending percent period person phase phone pipe "
    "place plain plan planned player players playing point pointer points policy pool port ports position positive precision premium previous price "
    "prices primary print priority private product products profile program progress project projects property public purchase put quantity queue "
    "queued question quick quiet quiz quota quote quotes random range rank rate rates ratio raw reader reading readings ready reason received "
    "recipe recipes record records red region register regular rejected release released remaining reminder removed rent repeat report reports "
    "request requested requests required reserved reset resolved response result results retry return returned returns review right role roles room "
    "rooms root rotation round row rows rule rules run running salary sale sales same sample saved scale schedule schema school score scores screen "
    "season seat seats second seconds secret section seed selected sender sent sequence serial series server session set sets setting settings "
    "setup shape share shared sheet shelf shift shipped shipping shop short show side signed simple single size sizes skipped slot slots slug small "
    "sold solution sort sorted source space special speed stage stages standard start started starting state states station status step steps stock "
    "stop stopped storage store stored story string student students style subject submitted success sum summary supplier supported surcharge "
    "suspended symbol syntax system table tables tag tags target task tasks tax taxes teacher team temp temperature template term terms test text "
    "theme theta third threshold ticket tickets tier tiers time times timestamp title titles to today todo token top topic total totals trash tree "
    "trial trip true type types under unit units unknown unlocked up update updated upload upper urgent usage use used user username users valid "
    "value values variable version versions view viewer visible visit visitor waiting wallet warning week weekly weeks weight weights width window "
    "wing wish wishlist won word words work worker working write writer wrong yard year yearly years yellow yes zero zone zones quit "
    "pro plus lite mini tariff tariffs grace vehicle plate garage lot bay hourly nightly cap entrance barrier payer payee principal installment instalment accrued compound amortized deposit withdrawal transfer closing membership isbn borrower genre ingredient serving kitchen cook workout rep habit streak mood budget saving goal birthday poll ballot candidate vote flashcard swimlane sprint epic bug feature "
    "artifact target directory path folder archive repository "
    "array basket builder cache catalog catalogue controller dictionary engine exception factory formatter handler heap inventory iterator ledger "
    "overflow padding registry repository stack tokenizer tokeniser validator vector "
    "sub multi non pre post get api url uri json csv xml html http sql id uuid io std ascii utf alpha beta gamma delta epsilon sigma lambda pi"
    "abort absent administrator adult afternoon aisle alive amber approver april asset august autumn away bag battery bed beer best better bicycle bidder "
    "big bike black blue boat bond bonus bottle bread breakfast broken bronze brown building bus business buyer can cancel cash cashier center centre chair "
    "cheese cheque clerk coach coal coat coffee cold conflict container cooked cool cotton coupon crate crew critical damaged debt december deluxe desk "
    "diesel different dinner dirty dock doctor door draw dress drink driver drop dry east economy egg eight electric emergency employee employer energy "
    "equal evening exam farm fatal february film fine finish fish five flat forest four fresh friday frozen fruit fuel fully garden gas gate give glass go "
    "gold gray grey gross hat healthy held hot hotel huge hundred hybrid idle incomplete infant island january july june junior kept lake land landlord "
    "leave licence license lose loser lunch magazine maintenance march may maybe meal mean meat median merge metal milk misc moderate monday morning "
    "motorcycle mountain music narrow net nine north notice november nurse october oil ok orange oval pallet parcel partially partly passenger patient "
    "pause permanent permit petrol pilot pin pink plane plastic platinum power prepaid present province purple quarantine quarter rack rebate receive redo "
    "referee refund remove repair requester rest resume reviewer rider river road routine saturday scooter scrap sea seller send senior september seven "
    "severe shirt shoe shut sick silver six skip solar song south spring square staff steel stone street stuck summer sunday supervisor swap take tall tea "
    "technician teen temporary ten tenant thick thin thousand three thursday tie tiny tip toll town toy trace train travel triple trivial truck tuesday "
    "twin two undo unpaid unwell vacant vacation van vegan vegetarian village void voucher wage warehouse warm warn water wednesday weekday weekend west "
    "wet white whole wide win wind wine winner winter wood worse worst "
).split())
_SERIES_RE = re.compile(r"(?<![\w-])(?:from\s+|between\s+)?(?!S3|R2)[A-Z]\d{1,2}\s+(?:to|and)\s+(?!S3|R2)[A-Z]\d{1,2}(?![\w-])|"
                        r"(?<![\w-])(?:from\s+|between\s+)?([A-Z]+)\d+\s+(?:to|and|through|until)\s+\1\d+(?![\w-])")          # "from A1 to A9", "from V1 to V2"
_ARGUMENTS = re.compile(r"(?<![\w-])[\w./-]+\.(?:sh|py)((?:\s+[A-Z][A-Z0-9_]+)+)(?![\w-])")
_WORD_FORM = re.compile(r"[a-z]{4,}(?:ed|ing|tions?|able|ments?)")          # AUTHENTICATED, PROCESSING, CONFIRMATION
_NAME_PART = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+")


def _ordinary(name: str) -> bool:
    """Whether `name` is made of ordinary words alone, so that it may be the product's own name as well as another program's (E07-IR01)."""
    parts = [x.lower() for x in _NAME_PART.findall(name)]
    return bool(parts) and name.lower() not in _KNOWN_SERVICES and all(x in _ORDINARY_WORDS or x.endswith("s") and x[:-1] in _ORDINARY_WORDS or
                                                                       _WORD_FORM.fullmatch(x) is not None for x in parts)


_INFRA_NOUNS = frozenset((
    "table tables queue queues topic topics bucket buckets cache caches database databases db cluster clusters "
    "instance instances broker brokers bus stream streams index indexes indices collection collections service "
    "services api apis server servers endpoint endpoints account accounts function functions webhook webhooks "
    "channel channels store stores storage container containers blob blobs vault vaults registry repo repos "
    "repository repositories feed feeds integration integrations gateway gateways provider providers backend "
    "backends sink sinks lake lakes warehouse warehouses pipeline pipelines lambda lambdas workspace workspaces "
    "mailbox mailboxes inbox inboxes keyspace keyspaces sdk client clients grid grids bot bots app message messages "
    "notification notifications dataset datasets alert alerts email emails mail sms drive").split())
_PREPS = frozenset("in into on onto to from via through using behind inside at over across against".split())
_DETERMINERS = frozenset("the a an its their our your this that each every some".split())
_STORE_VERBS = re.compile(
    r"(?:stor|sav|writ|written|wrote|persist|kept|keep|cach|index|logg|log|publish|sen[dt]|forward|upload|push|post|"
    r"replicat|sync|export|stream|queu|deliver|fetch|load|read|retriev|pull|download|import|quer|look|call|mirror|"
    r"back|archiv|append|insert|put|emit|dispatch|notif|report)\w*")
_TOKEN = re.compile(r"(?<![A-Za-z0-9])[A-Za-z][A-Za-z0-9]*")
_CAMEL = re.compile(r"[A-Z][a-z0-9]+(?:[A-Z][A-Za-z0-9]*)+|[A-Z]{2,}[a-z][A-Za-z0-9]*")
_ACRONYM = re.compile(r"[A-Z][A-Z0-9]{1,15}")
_TITLED = re.compile(r"[A-Z][a-z]{2,}")


def _strings(value: Any) -> list[str]:
    """Every string in a value (keys and leaves, nested), case kept: one segment each."""
    if isinstance(value, Mapping):
        return [s for k, v in value.items() for s in ((str(k), *_strings(v)) if isinstance(v, (Mapping, list, tuple, set, frozenset))
                                                      else (str(k) if v is None else f"{k} {v}",))]
    if isinstance(value, (list, tuple, set, frozenset)):
        return [s for v in value for s in _strings(v)]
    return [str(value)] if value is not None else []


# checkpoint 23 full review Fverify-01: the approved requirement record, not only its criteria, states what must be
# verified (K5 requirement.schema.json: statement, kind; for NON_FUNCTIONAL also quality_characteristic and target).
# Every criterion text carries its requirement's binding with those fields, read from the same committed APPROVED
# record as its version (criterion_text_entry, the one builder), and routing scans them like criterion text.
REQUIREMENT_KINDS = ("BUSINESS", "FUNCTIONAL", "NON_FUNCTIONAL")
REQUIREMENT_TEXT_FIELDS = ("statement", "quality_characteristic", "target")


def criterion_text_entry(criterion: Mapping, requirement_id: str, version: Any, requirement: Mapping,
                         measured: str | None = None) -> dict:
    """One approved criterion text as routing reads it: the criterion's id and given/when/then, and the binding of the
    requirement it belongs to {id, version, kind, statement, quality_characteristic, target}, every field taken from
    the same committed requirement record (``requirement``: its data) as the version (no field from anywhere else).
    ``measured``: how the project's QUALITY gate measures the target (asmh.verify.quality_route measured_by)."""
    return {**{k: criterion.get(k) for k in ("id", "given", "when", "then")},
            "requirement": {"id": requirement_id, "version": int(version), "kind": requirement.get("kind"),
                            **{k: requirement.get(k) for k in REQUIREMENT_TEXT_FIELDS},
                            **({"measured": measured} if measured else {})}}


def _requirement_strings(t: Any) -> list[str]:
    """The requirement-level texts (statement, quality characteristic, target) of a criterion text's binding."""
    req = t.get("requirement") if isinstance(t, Mapping) else None
    if not isinstance(req, Mapping):
        return []
    return [str(req.get(k)) for k in REQUIREMENT_TEXT_FIELDS if isinstance(req.get(k), str) and req.get(k).strip()
            and not (k == "target" and req.get("measured"))]       # S2.2.3: the QUALITY gate's to measure, not a test's need


def _nfr(t: Any) -> str | None:
    """Why the criterion's requirement is a non-functional one (None: it is not)."""
    req = t.get("requirement") if isinstance(t, Mapping) else None
    if not isinstance(req, Mapping):
        return None
    if req.get("measured"):        # S2.2.3: measured by the QUALITY gate on the merge tree, which the merge decision needs
        return None
    if req.get("kind") == "NON_FUNCTIONAL":
        return f"NON_FUNCTIONAL requirement {req.get('id')} v{req.get('version')}"
    extra = [k for k in ("quality_characteristic", "target") if str(req.get(k) or "").strip()]
    return f"requirement {req.get('id')} v{req.get('version')} with a {' and a '.join(extra)}" if extra else None


def _joined(texts: Any) -> str:
    """Several texts as one, each a sentence of its own, so that no phrase is read across the end of one text and the start of
    the next ("HTTP 201" + "The user can register" is not 201 users; SW1-02)."""
    return " ".join(x if x[-1] in ".;:!?" else x + " ." for x in (t.strip() for t in texts if t) if x)


def _need_segments(obligation: Mapping, criteria_texts: Mapping | None, statement: Any = None) -> list[str]:
    """C1-04: the texts _need_text reads, one segment per string and case kept (a segment starts a sentence)."""
    contract = obligation.get("contract") if isinstance(obligation.get("contract"), Mapping) else {}
    steps = ("preconditions", "fixtures", "sequence", "expected", "cleanup")
    segs = _strings([obligation.get("scenario_step")] + [contract.get(k) for k in steps])
    for c in obligation.get("criteria") or () if criteria_texts else ():
        t = criteria_texts.get(c)
        if isinstance(t, Mapping):
            segs += [str(t.get(k) or "") for k in ("given", "when", "then", "text")]
            segs += [statement(x, t) if statement else x for x in _requirement_strings(t)]
        elif t is not None:
            segs.append(str(t))
    return [" ".join(s.split()) for s in segs if s and s.strip()]


def design_vocabulary(compilation: Mapping) -> frozenset[str]:
    """C1-04: the names the design itself defines (lower-cased words of every interface's id, name, kind, location,
    signature and semantics.operation, and of its declared startup setting names): what the routes exercise, never an
    external product. Semantic prose
    (postconditions, effects) is not vocabulary: a design saying "writes to DynamoDB" does not make DynamoDB its own."""
    out: set[str] = set()
    for c in compilation.get("configuration") or ():       # CR-0020: the design's declared startup settings
        if isinstance(c, Mapping):
            out.update(t.lower() for t in _TOKEN.findall(str(c.get("name") or "")))
    for i in compilation.get("interfaces") or ():
        if not isinstance(i, Mapping):
            continue
        sem = i.get("semantics") if isinstance(i.get("semantics"), Mapping) else {}
        for s in _strings([i.get("id"), i.get("name"), i.get("kind"), i.get("location"), i.get("signature"),
                           sem.get("operation")]):
            out.update(t.lower() for t in _TOKEN.findall(s))
    return frozenset(out)


def _own_programs(compilation: Mapping) -> frozenset[str]:
    """The ordinary words by which the design's interfaces themselves are called (not the values, columns or settings it declares): "calls the
    readings api" beside the interface Readings API. "The ECB service" stays another program, whatever an interface is called (E07-IR01)."""
    out: set[str] = set()
    for i in compilation.get("interfaces") or ():
        if isinstance(i, Mapping):
            sem, sig = (i.get(k) if isinstance(i.get(k), Mapping) else {} for k in ("semantics", "signature"))
            for s in _strings([i.get("id"), i.get("name"), i.get("kind"), i.get("location"), sem.get("operation"),
                               *(sig.get(k) for k in ("operation", "method", "path", "function", "command", "argv", "name"))]):
                out.update(t.lower() for t in _TOKEN.findall(s) if _ordinary(t))
    return frozenset(out)


# Python's own capitalised names (ValueError, KeyError, True, None ...) are what an in-process test observes
_PY_NAMES = frozenset(n.upper() for n in dir(builtins) if n[:1].isupper())
# an UpperCamelCase name with one of these endings is a product wherever it stands (DynamoDB, RabbitMQ, PostgreSQL)
_PRODUCT_SUFFIX = re.compile(r".*(?:DB|Db|MQ|SQL|Sql|Cache|Queue|Bus|Store|Search|Base|Cloud|Grid|Lake|Stream|Hub|Mail|"
                             r"Storage|Bucket|Kafka|Redis|Broker|Pay|SMS|Auth|Identity|Analytics|Insights|Watch)s?")
_STOP = frozenset("which what whose whom who how why where whether both the a an each every any this that its our their your no all some given when then only one another "
                  "other both if after before and or but while once as on in at for with by to from".split())


def _in_vocabulary(word: str, vocabulary: frozenset[str]) -> bool:
    w = word.lower()
    return w in vocabulary or f"{w}s" in vocabulary or (w.endswith("s") and w[:-1] in vocabulary)


def _benign_name(tok: str, vocabulary: frozenset[str]) -> bool:
    bare = tok[:-1] if len(tok) > 2 and tok.endswith("s") and tok[:-1].isupper() else tok
    return (bare.upper() in BENIGN_NAMES or tok.upper() in _PY_NAMES or _in_vocabulary(tok, vocabulary)
            or _in_vocabulary(bare, vocabulary)
            or re.fullmatch(r"(?:RFC|ISO|UTF|SHA|CRC|HTTP|TLS|IPV)\d*", bare.upper()) is not None)


_ONE_VALUE = re.compile(r"[A-Za-z][\w-]{0,39}(?:[|,/][A-Za-z][\w-]{0,39})*")


def design_values(compilation: Mapping) -> frozenset[str]:
    """The names that the design's test contracts use as DATA: the keys and one-word values of inputs, trigger payloads and assertions (lower-cased
    words). Prose is not read. ``{"status": "DONE"}`` shows that DONE is a value of the product."""
    out: set[str] = set()

    def read(v: Any) -> None:
        if isinstance(v, Mapping):
            read([*v, *v.values()])
        elif isinstance(v, (list, tuple)):
            for x in v:
                read(x)
        elif isinstance(v, str):
            for x in (v,) if _ONE_VALUE.fullmatch(v) else re.findall(r'"([A-Za-z][\w-]{0,39})"', v):
                out.update(t.lower() for t in _TOKEN.findall(x))
    for o in compilation.get("test_obligations") or ():
        c = o.get("contract") if isinstance(o, Mapping) else None
        if isinstance(c, Mapping):
            read([c.get("inputs"), (c.get("trigger") or {}).get("payload") if isinstance(c.get("trigger"), Mapping) else None,
                  [a.get("expected") for a in c.get("assertions") or () if isinstance(a, Mapping)]])
    return frozenset(out)


def _product_dependency(segments: list[str], vocabulary: frozenset[str], values: frozenset[str] = frozenset(),
                        guesses: list[str] | None = None, cited: frozenset[str] = frozenset()) -> str | None:
    """C1-04: a product-like name in an infrastructure position (see the comment above). E07-IR01: what the design says about a name
    (``vocabulary``: its interfaces and settings; ``values``: its data, where nothing is handed over or fetched) counts only for a name of ordinary
    words, which may be either; with ``guesses`` such a name goes there, for the author to say what it is. Any other name is returned: the design
    cannot declare another program away. ``cited``: the ids of criteria and requirements."""
    def told(name: str, ordinary: bool) -> bool:
        """Whether this name is the answer; else it is kept as a guess."""
        if guesses is None or not ordinary:
            return True
        if name not in guesses:
            guesses.append(name)
        return False
    arguments = {a for seg in segments for m in _ARGUMENTS.finditer(seg) for a in m.group(1).split()}        # `install.sh ARTIFACT TARGET`
    for seg in segments:
        toks = [(m.group(0), m.start(), m.end()) for m in _TOKEN.finditer(seg)]
        series = [m.span() for m in _SERIES_RE.finditer(seg)]
        word = iter(re.finditer(r"\w+", seg))                          # the whole name each token stands in: SAP_ORDERS for SAP and for ORDERS
        at, whole, begin = next(word, None), {}, {}
        for _, start, _ in toks:
            while at is not None and at.end() <= start:
                at = next(word, None)
            whole[start], begin[start] = at.group(0), at.start()
        for n, (tok, start, end) in enumerate(toks):
            ordinary = _ordinary(whole[start])                          # all of SAP_ORDERS, not its second part alone
            if tok[0].isupper() and _DOMAIN.match(seg, end):            # "Booking.com"
                return tok
            if _benign_name(tok, (vocabulary if ordinary else frozenset()) | cited) or seg[max(0, start - 2):start].endswith(("$", "${", "%")) or \
                    any(a <= start < b for a, b in series):
                continue                        # a format, unit or design name, a launch setting ($PORT, ${PORT}) or a row of labels (A1 to A9)
            if (tok in _SERVICE_NAMES or tok.isupper() and tok.lower() in _KNOWN_SERVICES and tok.capitalize() not in _WORD_NAMES) and _at_named_service(tok, seg[:start], seg[end:]):
                return tok
            if ordinary and whole[start] in arguments:
                continue
            near = seg[:start] if start < 400 else seg[start - 400:start].partition(" ")[2]              # the words before it; a text may be very long
            if tok.islower() and (len(tok) > 3 or tok == "sap") and tok in _KNOWN_SERVICES and tok not in _WORD_NAMES_LOWER and _AT_NAME.search(near):       # "read from hubspot"
                return tok
            camel = _CAMEL.fullmatch(tok) is not None
            bare = tok[:-1] if len(tok) > 2 and tok.endswith("s") and tok[:-1].isupper() else tok
            acronym = not camel and _ACRONYM.fullmatch(bare) is not None
            # HEAD_OFFICE: HEAD alone is an HTTP method, the name begins there all the same
            lead = begin[start] if all(_benign_name(t, frozenset()) for t in _TOKEN.findall(seg[begin[start]:start].replace("_", " "))) else start
            before = near[:len(near) - (start - lead)].rstrip()
            sentence_start = not before or before[-1] in ".!?:;"
            titled = (not camel and not acronym and _TITLED.fullmatch(tok) is not None
                      and not (sentence_start and tok.lower() in _STOP))
            numbered = re.fullmatch(r"[A-Z][a-z]+\d+", tok) is not None and not ordinary                     # "Auth0"
            titled = titled or numbered
            if not (camel or acronym or titled):
                continue
            if camel and not ordinary and not tok.startswith(("Mc", "Mac")) and re.search(r"(?<![\w-])(?:by|through|via|over)\s+(?:the\s+)?$", near, re.I) and not _SORTED_BY.search(near):
                return tok
            if camel and _PRODUCT_SUFFIX.fullmatch(tok) or not ordinary and _at_unknown_program(whole[start], near, seg[end:end + 400], titled):
                return tok
            after = [t.lower() for t, *_ in toks[n + 1:n + 3]]
            if after and (after[0] in _INFRA_NOUNS or (len(after) > 1 and after[1] in _INFRA_NOUNS
                                                       and not _benign_name(toks[n + 1][0], frozenset()))):
                if told(f"{tok} {after[0]}", ordinary):
                    return f"{tok} {after[0]}"
                continue
            prev = [w.lower() for w in re.findall(r"[A-Za-z][\w'-]*", before)[-4:]]
            while prev and prev[-1] in _DETERMINERS:
                prev.pop()
            if prev and prev[-1] in _PREPS and (acronym or camel or (len(prev) > 1
                                                                   and _STORE_VERBS.fullmatch(prev[-2]))):
                if ordinary and _in_vocabulary(tok, values) and not any(_STORE_VERBS.fullmatch(w) for w in prev):
                    continue
                if told(f"{prev[-1]} {tok}", ordinary):
                    return f"{prev[-1]} {tok}"
    return None


def _need_text(obligation: Mapping, criteria_texts: Mapping | None) -> str:
    """CP21-02: every place a need can be written: the obligation's scenario step, the contract's preconditions,
    fixtures, sequence, expected effects (outputs, state changes, events, side effects, errors) and cleanup, and the
    given/when/then of every criterion the obligation covers. Inputs and assertion values are data, not needs."""
    return " ".join(" ".join(_need_segments(obligation, criteria_texts)).lower().split())


def runtime_languages(route: str, phase: int = 1) -> frozenset[str]:
    """The interface binding languages ``route`` runs on a control plane of ``phase``: the register's, and from phase 2 C and
    C++ commands behind a product journey (asmh.verify.cli_runtime)."""
    own = CAPABILITIES[route].get("runtime_languages", frozenset())
    return own | NATIVE_LANGUAGES if route == PRODUCT_JOURNEY and phase >= NATIVE_PHASE else own


# owner decision 9 (CR-0022): (obligation, criteria texts) -> why no current calibration covers the obligation's time bound (None: one
# does; asmh.verify.performance_calibration.PerformanceCalibrations.timing_problem). Every router defaults to none: refused
Timing = Callable[[Mapping, Mapping], "str | None"]


def timing_covered(route: str, obligation: Mapping, criteria_texts: Mapping | None, phase: int, timing: Timing | None) -> bool:
    """Whether the obligation's time bound is judged by a calibrated check, from phase 2 only: on the test host route the performance
    check of the call a CURRENT calibration names for it; on the black-box route the answers of one HTTP message, with a CURRENT
    calibration of the HTTP harness (``timing.http``, asmh.verify.http_timing). Neither counts on the other's route. Everything else keeps
    the NEED_TIMING refusal."""
    contract = obligation.get("contract")
    port = {TEST_HOST_CHECK: timing, BLACK_BOX_TEST: getattr(timing, "http", None)}.get(route)
    return (phase >= NATIVE_PHASE and port is not None and isinstance(contract, Mapping)
            and bool(contract.get("timing")) and port(obligation, criteria_texts or {}) is None)


# the one phrase an HTTP time limit covers: the clause speaks of the answer, and nothing after the limit narrows it ("on average", "for 95 %
# of the requests", "after the first call" stay needs of their own)
_WITHIN_RE = re.compile(r"\s*\bwithin\s+(\d+(?:\.\d+)?)\s*(ms|milliseconds?|s|seconds?)\b"
                        r"(?:\s+of\s+(?:the|a|an|each|every|its|receiving\s+(?:the|a|an|each|every))\s+(?:request|call))?"
                        r"(?=\s*(?:$|[.,;)]|and\s))", re.I)
_ANSWERS_RE = re.compile(r"\b(?:answer\w*|respon[ds]\w*|repl(?:y|ies|ied)|return\w*)\b", re.I)


def without_time_limit(text: Any, max_ms: float) -> Any:
    """``text`` without the "within N ms" of an answer that a limit of ``max_ms`` shows (N is not smaller); other wording stays."""
    if isinstance(text, Mapping):
        return {k: without_time_limit(v, max_ms) for k, v in text.items()}
    if isinstance(text, (list, tuple)):
        return [without_time_limit(v, max_ms) for v in text]
    if not isinstance(text, str):
        return text

    def shown(m: re.Match) -> str:
        clause = re.split(r"[,;.]\s|\band\b", text[:m.start()])[-1]
        stated = float(m[1]) * (1 if m[2].lower().startswith("m") else 1000)
        return "" if stated >= max_ms and _ANSWERS_RE.search(clause) else m[0]
    return _WITHIN_RE.sub(shown, text)


def judged_apart(obligation: Mapping, compilation: Mapping, criteria_texts: Mapping, phase: int, timing: Timing | None
                 ) -> tuple[Mapping, Mapping]:
    """(obligation, criteria texts) without the time limit the controller judges itself on the black-box route; both unchanged when it
    judges none, as when the message the limit is for is no operation of the obligation's own interfaces. Only what states the outcome is read this way: a time in a given, a when, an input or a step stays a need."""
    if not timing_covered(BLACK_BOX_TEST, obligation, criteria_texts, phase, timing):
        return obligation, criteria_texts
    contract = dict(obligation["contract"])
    path = expectations(contract)["TIMING_BOUND"]["on"]["path"]
    if not any(path == p or path.startswith(p.rstrip("/") + "/") for i in _interfaces(obligation, compilation) for p in http_paths(i)):
        return obligation, criteria_texts
    n = contract.pop("timing")["max_ms"]
    contract.update({k: without_time_limit(contract[k], n) for k in ("assertions", "expected") if k in contract})
    out = {**obligation, "contract": contract}
    if "scenario_step" in out:                                   # the given, when and then in one line; the first two are also read alone
        out["scenario_step"] = without_time_limit(out["scenario_step"], n)
    covered, texts = set(map(str, obligation.get("criteria") or ())), dict(criteria_texts)
    for c in covered & set(texts):
        t = texts[c]
        if isinstance(t, Mapping):
            t = {**t, **{k: without_time_limit(t[k], n) for k in ("then", "text") if k in t}}
            if isinstance(t.get("requirement"), Mapping) and "statement" in t["requirement"]:
                t["requirement"] = {**t["requirement"], "statement": without_time_limit(t["requirement"]["statement"], n)}
            texts[c] = t
    return out, texts


def overlap_stated(route: str, obligation: Mapping, phase: int) -> bool:
    """Whether the obligation states its overlapping requests in the form the controller observes (S2.7.5: the exchange recorder of the
    black-box driver sees which requests overlapped and how each was answered). Without the statement the NEED_CONCURRENCY
    refusal stands: a text that asks for concurrency is never covered by requests sent one after the other."""
    contract = obligation.get("contract")
    return phase >= NATIVE_PHASE and route == BLACK_BOX_TEST and isinstance(contract, Mapping) and bool(
        concurrent_steps(contract.get("sequence")))


def _prose(obligation: Mapping, phase: int) -> Mapping:
    """The obligation without the FLOW and CONCURRENT steps the controller checks itself (from phase 2): they are no text whose
    needs are still to be read."""
    contract = obligation.get("contract")
    if phase < NATIVE_PHASE or not isinstance(contract, Mapping) or not isinstance(contract.get("sequence"), (list, tuple)):
        return obligation
    return {**obligation, "contract": {**contract, "sequence": other_steps(contract["sequence"])}}


def register_limit(obligation: Mapping, compilation: Mapping, route: str, *,
                   criteria_texts: Mapping | None = None, phase: int = 1, calibrated: bool = False) -> str | None:
    """Why ``route`` cannot honour this obligation under its register entry (None: it can): a timing bound, concurrent
    requests, dependency services, published events, a non-Python interface binding, or a test level no executor runs.
    CP21-02: the needs are read from every step, effect and covered criterion text (``criteria_texts``), as whole
    words, not only from the preconditions, sequence and fixtures. CP22 C1-04: by CLASS (any time bound, any
    simultaneity or several actors, any named infrastructure or product the design does not define), not a word list."""
    oid = obligation.get("id")
    cap = CAPABILITIES[route]
    contract = obligation.get("contract") if isinstance(obligation.get("contract"), Mapping) else {}
    level = obligation.get("level")
    if level in UNSUPPORTED_LEVELS and level not in cap.get("levels", ()):
        return _r("NEED_LEVEL", f"{oid}: level {level} needs {UNSUPPORTED_LEVELS[level]}")
    if isinstance(contract.get("timing"), Mapping) and contract["timing"] and not calibrated:      # calibrated: _timing_covered
        return _r("NEED_TIMING", f"{oid}: a timing bound ({dict(contract['timing'])}) needs a latency-qualified "
                                 "harness; the verifier's test traffic crosses a container network or vsock relay "
                                 "whose timing is not calibrated")
    together, obligation = overlap_stated(route, obligation, phase), _prose(obligation, phase)
    segments = _need_segments(obligation, criteria_texts)
    text = _joined(_settled(x) for x in _need_segments(obligation, criteria_texts, statement=_statement))
    if not together and not cap.get("concurrency") and (m := _CONCURRENCY_RE.search(text) or _CONCURRENCY_CLASS_RE.search(text)
                                                        or _OVERLAP_RE.search(text)):      # CP22-05: overlap phrased as an order
        return _r("NEED_CONCURRENCY", f"{oid}: concurrent requests ({m.group(0)!r} in its steps, effects or criterion "
                                      f"text) need a concurrency harness the {route} route does not have" + (
                                          "; state them as the contract.sequence step \"CONCURRENT <n> <VERB> <path> -> <k>x<status> "
                                          "...\" on an HTTP operation of the criterion" if phase >= NATIVE_PHASE else ""), m.group(0))
    if not cap.get("dependency_services"):
        local = _foreign(text)
        m = _DEPENDENCY_RE.search(text) or _DEPENDENCY_CLASS_RE.search(local) or _other_program(local, _own_programs(compilation))
        # the design's own names, and the ids of the criteria and requirements a text may cite ("as in AC2")
        ids = [*(obligation.get("criteria") or ()), *(criteria_texts or {})]
        cited = frozenset(t.lower() for i in ids for t in _TOKEN.findall(str(i)))
        guesses: list[str] = []
        found = m.group(0) if m else _product_dependency(segments, design_vocabulary(compilation), design_values(compilation), guesses, cited)
        if found:
            return _r("NEED_DEPENDENCY", f"{oid}: its steps, effects or criterion text need a dependency service "
                                         f"({found!r}: database, cache, queue, bus, message or notification channel, "
                                         f"or external service), which the {route} route never starts", found)
        if guesses:
            return _r("NEED_NAME_SAID", f"{oid}: its steps, effects or criterion text name {', '.join(map(repr, guesses[:8]))} where a dependency "
                                        f"service could stand (another program, which the {route} route never starts), and the design does not say what "
                                        "that is. If it is the product's own, say so where the design defines it: a startup setting in "
                                        "`configuration`, a state, value, constant or column in the `signature` of the interface that uses it (for "
                                        "example `\"values\": [\"OPEN\", \"DONE\"]`); the words of a criterion stay as they are. If it is another "
                                        "program, submit the design as it is; the owner is then asked", *guesses)
    if not cap.get("events") and (m := _EVENT_RE.search(text)):
        return _r("NEED_EVENTS", f"{oid}: a published event or message ({m.group(0)!r} in its steps, effects or "
                                 "criterion text) needs an event/message bus the verifier can observe", m.group(0))
    if not calibrated and (m := _TIMING_RE.search(text) or _TIMING_CLASS_RE.search(text)):
        return _r("NEED_TIMING", f"{oid}: a timing bound ({m.group(0)!r} in its steps, effects or criterion text) "
                                 "needs a latency-qualified harness; the verifier's test traffic timing is not "
                                 "calibrated", m.group(0))
    # from phase 2 an operation the design took from the project's OpenAPI file names no language (binding OTHER), as a wire
    # message names none (PROTOCOL_TEST): the product that serves it is still the Python service the route starts
    langs = {str((i.get("binding") or {}).get("language")) for i in _interfaces(obligation, compilation)
             if isinstance(i.get("binding"), Mapping) and (i.get("binding") or {}).get("language")
             and not (phase >= NATIVE_PHASE and i["binding"]["language"] == "OTHER" and served_over_network(i))}
    other = sorted(l for l in langs if l.lower() not in runtime_languages(route, phase))
    if other:
        return _r("NEED_LANGUAGE", f"{oid}: interfaces bound to {other} need an executor for that language (phase 1 "
                                   "runs Python only)" if phase < NATIVE_PHASE else
                  f"{oid}: interfaces bound to {other} need an executor for that language; the {route} route runs "
                  f"{sorted(runtime_languages(route, phase))}")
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


def protocol_messages(compilation: Mapping) -> set[str]:
    """Every name (id, name, signature message) of a wire message the design serves over TCP."""
    out: set[str] = set()
    for i in compilation.get("interfaces") or ():
        sig = i.get("signature") if isinstance(i, Mapping) and isinstance(i.get("signature"), Mapping) else {}
        if sig and i.get("kind") == "PROTOCOL_MESSAGE" and sig.get("transport") == PROTOCOL_TRANSPORT:
            out |= {str(n) for n in (i.get("id"), i.get("name"), sig.get("message")) if n}
    return out


def protocol_served(interface: Mapping, compilation: Mapping) -> bool:
    """S2.4.4: whether a test can drive this interface over the product's own TCP protocol: a PROTOCOL_MESSAGE declaring
    ``signature.transport: "TCP"``, or a STATE_MACHINE whose every transition ({from, on, to}) is taken ``on`` such a
    message. A machine with another transition, or none, has behaviour the wire does not show (fail closed)."""
    sig = interface.get("signature") if isinstance(interface.get("signature"), Mapping) else {}
    if interface.get("kind") == "PROTOCOL_MESSAGE":
        return sig.get("transport") == PROTOCOL_TRANSPORT
    if interface.get("kind") != "STATE_MACHINE" or not isinstance(sig.get("transitions"), (list, tuple)):
        return False
    known = protocol_messages(compilation)
    return bool(sig["transitions"]) and all(isinstance(t, Mapping) and str(t.get("on")) in known for t in sig["transitions"])


def _speaks_protocol(ifs: list[Mapping], compilation: Mapping) -> bool:
    return any(protocol_served(i, compilation) for i in ifs) and not any(
        served_over_network(i) for i in compilation.get("interfaces") or () if isinstance(i, Mapping))


def _reaches(route: str, interface: Mapping, compilation: Mapping) -> bool:
    """Whether ``route`` can exercise or observe this interface (the register's interface kinds; a BLACK_BOX test also
    reaches any interface the candidate serves over its network interface, whatever kind it is labelled, CR-0018)."""
    kind = interface.get("kind")
    if route == PROTOCOL_TEST and protocol_served(interface, compilation):
        return True
    if kind in INTRINSIC_KINDS:
        return False
    if route == BLACK_BOX_TEST and served_over_network(interface):
        return True
    if route == TEST_HOST_CHECK and kind == "CLI_COMMAND":
        return is_tested_command(interface, phase=NATIVE_PHASE)                # only that phase has the route
    return kind in CAPABILITIES[route].get("interface_kinds", frozenset())


def _can_trigger(route: str, interface: Mapping, compilation: Mapping) -> str | None:
    """Why the trigger of ``route`` cannot be aimed at this interface (None: it can)."""
    kind = interface.get("kind")
    if route == PROTOCOL_TEST:
        return None if protocol_served(interface, compilation) else (
            f"it is a {kind} interface no message of the product's TCP protocol reaches")
    if kind in INTRINSIC_KINDS:
        return f"it is a {kind} interface, which needs {MISSING_FOR_KIND.get(kind)}"
    if route == BLACK_BOX_TEST and not served_over_network(interface):
        return (f"it is a {kind} interface not served over the candidate's network interface, so a controller-observed "
                "test cannot call it")
    if route == TEST_HOST_CHECK and kind == "CLI_COMMAND" and not is_tested_command(interface, phase=NATIVE_PHASE):
        return "it is a CLI_COMMAND the design does not declare pure and without state effects, in C or C++"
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
        return _r("NEED_CONTROLLER_OBSERVATION", f"{oid}: a tier-2 obligation needs controller observation; the "
                                                 f"{route} route's results are {cap.get('channel')}")
    refs = list(obligation.get("interfaces") or ())
    design = [i for i in compilation.get("interfaces") or () if isinstance(i, Mapping)]
    missing = [r for r in refs if not any(i.get("id") == r or i.get("name") == r for i in design)]
    ifs = _interfaces(obligation, compilation)
    if missing or not ifs:
        return _r(ROUTE_UNRESOLVED, f"{oid}: {UNRESOLVED} ({missing or refs})")
    if cap.get("requires_network_interface") and not any(served_over_network(i) for i in ifs):
        return _r("NEED_NETWORK_INTERFACE", f"{oid}: no interface it names is served over the candidate's network "
                                            "interface, so no controller-observed test can reach it")
    unreached = [i for i in ifs if not _reaches(route, i, compilation)]
    if unreached:
        needs = sorted({MISSING_FOR_KIND.get(i.get("kind"), f"an observation route for {i.get('kind')} interfaces")
                        for i in unreached})
        named = [f"{i.get('id')} ({i.get('kind')})" for i in unreached]
        if len(unreached) < len(ifs) and all(i.get("kind") == "CLI_COMMAND" for i in unreached):
            return _r("NEED_SPLIT", f"{oid}: one obligation is verified by one route: the {route} route cannot exercise interface(s) "
                                    f"{named}; list in it only the interface(s) it exercises, "
                                    f"{[str(i.get('id')) for i in ifs if i not in unreached]}, and give each command an obligation of its "
                                    "own, triggered by CLI, for the criteria that only commands realise")
        return _r("NEED_INTERFACE", f"{oid}: the {route} route cannot exercise or observe interface(s) {named} it "
                                    f"names; needs {needs}")
    contract = obligation.get("contract") if isinstance(obligation.get("contract"), Mapping) else {}
    trigger = contract.get("trigger") if isinstance(contract.get("trigger"), Mapping) else {}
    kind, ref = trigger.get("kind"), trigger.get("ref")
    if kind not in cap.get("trigger_kinds", frozenset()):
        how = {BLACK_BOX_TEST: "calls the candidate over its network interface (CALL)",
               IN_PROCESS_TEST: "calls the candidate's code in its process (CALL)",
               PRODUCT_JOURNEY: "runs CLI commands (CLI)",
               TEST_HOST_CHECK: "calls the installed library or runs the installed command from the controller's test host (CALL or CLI)",
               PROTOCOL_TEST: "sends the product a message of its TCP protocol (MESSAGE or CALL)"}.get(route, "has no trigger")
        return _r("NEED_TRIGGER_KIND", f"{oid}: trigger {kind or 'missing'} cannot be performed by the {route} "
                                       f"route, which only {how}; write the trigger as the route performs it, or the "
                                       "obligation needs another verification route")
    mine, foreign = _trigger_targets(ref, obligation, compilation)
    if not mine:
        if foreign:
            return _r("NEED_TRIGGER_REF", f"{oid}: trigger ref {ref!r} names interface(s) "
                                             f"{sorted(str(i.get('id')) for i in foreign)}, which the obligation does "
                                             "not list; an obligation lists every interface it exercises")
        # C1-08: the ref is design-authored text inside the reason; the CODE says this is not an unresolved interface
        return _r("NEED_TRIGGER_REF", f"{oid}: trigger ref {ref!r} names no interface of the obligation (by id, "
                                         f"name, operation or HTTP path); name the interface the {kind} trigger acts "
                                         f"on, one of {[str(i.get('id')) for i in ifs]}")
    bad = [(i, why) for i in mine if (why := _can_trigger(route, i, compilation))]
    if bad:
        return _r("NEED_TRIGGER_TARGET", f"{oid}: trigger {kind} {ref!r} acts on " +
                  "; ".join(f"{i.get('id')}: {why}" for i, why in bad))
    return None


RESTART_NEEDS = ("restart", "reboot", "after a crash", "relaunch", "re-launch", "power cycle", "power-cycle",
                 "after the service stops", "after the process stops", "after the process exits", "cold start")
_PROGRAM = (r"(?:(?:the|a|this|its)\s+)?(?:server|service|program|app|application|process|system|candidate|container|"
            r"host|computer|api|`?server\.py`?)")
# cold review N2-13: whole words only ("restarts", "rebooted" match; "prerestart" or a substring of another word does not)
_RESTART_RE = re.compile(r"\b(?:restart(?:s|ed|ing)?|reboot(?:s|ed|ing)?|re-?launch(?:es|ed|ing)?|power[- ]cycl\w*|"
                         r"cold start\w*|after a crash|after the (?:service|process) (?:stops|exits|is stopped))\b"
                         # the same need in other words (SW1-06): the program goes away and is there again, or a cause that
                         # only a new start of it shows
                         rf"|\b{_PROGRAM}\s+(?:(?:is|was|has been|gets?|got)\s+)?(?:stop(?:s|ped)?|shut(?:s)?\s+down|clos(?:es|ed)|kill(?:s|ed)|"
                         r"terminat(?:es|ed)|end(?:s|ed)|quits?|exit(?:s|ed)|crash(?:es|ed)|goes\s+down|went\s+down|fail(?:s|ed))\b"
                         r"(?:\s+\w+){0,3}?[\s,]+(?:and|then)\s+(?:(?:is|was|gets?|then|later|it|it\s+is)\s+)*"
                         r"(?:start\w*|run(?:s)?|open\w*|re-?open\w*|launch\w*|comes?|came|brought|boot\w*|up|back)\b"
                         rf"|\b(?:when|if|after|once|although|even\s+if)\s+{_PROGRAM}\s+(?:is|was|gets?|has\s+been)\s+(?:killed|terminated|"
                         r"redeployed|started\s+again|stopped)\b"
                         rf"|\b{_PROGRAM}\s+(?:is|was|gets?)\s+(?:redeployed|started\s+again)\b|\bcomes?\s+back\s+up\b|\bcomes?\s+up\s+again\b"
                         r"|\b(?:power|current)\s+(?:fails|failed|failures?|cuts?|outages?|loss|is\s+lost|goes\s+(?:out|off))\b"
                         r"|\b(?:survives?|surviving|after|across|between|through|despite)\s+(?:(?:a|an|the|each|every|any|new|next|later)\s+)*"
                         r"(?:re-?deploy\w*|deployments?|upgrades?\s+of\s+the\s+\w+|(?:program|process|server|service)\s+(?:starts?|stops?|crash\w*))\b"
                         r"|\bredeploy\w*\b"
                         rf"|\b(?:when|if|after|once|even\s+if)\s+{_PROGRAM}\s+(?:dies|died|crashes|crashed)\b"
                         r"|\b(?:machine|computer|host|server|device|laptop|pc)\s+(?:is|was|gets?)\s+(?:switched|turned|powered)\s+off\b"
                         rf"|\b{_PROGRAM}\s+(?:is|was|gets?)\s+(?:updated|upgraded|replaced)\b(?:\s+\w+){{0,3}}?\s+(?:without\s+los\w+|and\s+(?:keeps?|no|all|the))\b"
                         r"|\bagain\b[^.;]{0,40}\b(?:at|on|during)\s+(?:each\s+|every\s+|the\s+next\s+)?start(?:[- ]?up)?\b")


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
            PRODUCT_JOURNEY: frozenset({"state_changes", "side_effects"}),
            TEST_HOST_CHECK: frozenset({"outputs", "errors"}),
            PROTOCOL_TEST: frozenset({"outputs", "state_changes", "errors"})}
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
                        "(asmh.verify.api.criteria_texts(view, project_id)); {} routes nothing (CP22-05: every "
                        "mapped criterion must be a current approved one)")


def _criteria_text(obligation: Mapping, criteria_texts: Mapping) -> str:
    """The covered criteria's own given/when/then (``criteria_texts``: id -> mapping or string), for needs a design
    obligation may leave implicit (cold review N2-13: a restart written only in the criterion)."""
    if not criteria_texts:
        return ""
    out = []
    for c in obligation.get("criteria") or ():
        t = criteria_texts.get(c)
        if isinstance(t, Mapping):
            out.append(" ".join([str(t.get(k) or "") for k in ("given", "when", "then", "text")]
                                + _requirement_strings(t)))
        elif t is not None:
            out.append(str(t))
    return " ".join(out)


def route_needs(route: str, obligation: Mapping, compilation: Mapping, *, criteria_texts: Mapping,
                phase: int = 1, timing: Timing | None = None) -> str | None:
    """CP20-03: why ``route`` cannot verify everything this obligation needs (None: it can). Every route is checked
    against every need, whatever chose it: the trigger, each assertion operator, each expected-result kind (outputs,
    state changes, events, errors), each declared side effect, a restart of the candidate, and the register's own
    limits. A supported interface type never hides an unsupported observation. ``criteria_texts`` (required, cold
    review 4 N4-04): the approved criteria's given/when/then (asmh.verify.api.criteria_texts); None is refused, and
    (CP22-05) an empty mapping, or one missing any criterion the obligation maps, proves nothing and is refused too
    (criteria_mapping_problem); every need class of NEED_CLASSES must be covered (route_coverage). CP21-02: also every interface the obligation names, the trigger's kind and the
    interface its ref names (coverage_problem), the needs written in any step, effect or covered criterion text
    (register_limit), and a covered criterion with no approved text when texts are given (its needs are unknown)."""
    _require_texts(criteria_texts)
    return next((why for _cls, why in _coverage(route, obligation, compilation, criteria_texts, phase, timing) if why), None)


# ---------------------------------------------------------------------------------------------------------------------
# CP22-05 (checkpoint 23, independent review): a route is accepted only when EVERY need class of the obligation is
# positively shown covered by the route's register entry. The classes and what shows each one covered:
#   criteria     the obligation maps >= 1 criterion; each is a CURRENT APPROVED criterion (in ``criteria_texts``, with
#                given/when/then text, of the requirement version the design compilation pins); an empty texts map,
#                a missing, empty, partial, unknown or stale mapping is refused (NEED_CRITERION_MAPPING/_TEXT/_CURRENT)
#   interface    every interface resolves and the route reaches it (coverage_problem), its language runs, its level has
#                an executor, and no hardware is named in any text (NEED_HARDWARE)
#   trigger      the trigger kind is one the route performs, its ref names an interface of the obligation it can act on
#   assertion    >= 1 assertion, each operator observable by the route (NEED_ASSERTION / NEED_OPERATOR); assertion
#                subjects and values are scanned for needs like any text (an elapsed-time subject is a timing need)
#   observation  every expected-result kind is one the route observes, tier 2 is controller-observed
#   input        contract.inputs and the trigger payload (keys and values) carry no unsupported or unresolved need
#   scenario     scenario_step, preconditions, fixtures; sequence: contract.sequence; cleanup: contract.cleanup;
#                each scanned on its own for every need class below and for unresolved semantics
#   event        no events_emitted, EMITS, EVENT/MESSAGE trigger or event text (the register has no bus)
#   timing       no timing contract and no time bound in any text; vague timing ("immediately", "soon") is UNRESOLVED
#   concurrency  no simultaneity in any text, including overlap phrased as order ("before the preceding response
#                arrives", "without waiting for", "back-to-back")
#   dependency   no dependency service in any text
#   state        no restart/persistence need, state observations only through operators/kinds the route observes
#   side effect  CR-0022 disk expectations the route can observe
# Text that is ambiguous for a need class ("while", "until", "immediately", "eventually", "appropriate", "and/or" ...)
# is NOT routed: it is a NEED_CLARIFICATION capability gap, escalated by the existing bounded route (P07 escalates it
# to the owner as a verifier capability gap; submit, TEST_REVIEW analysis, task/system verification and product
# qualification refuse). The recognisers remain heuristics over free text: they establish refusals, never proof of
# completeness. Positive proof of completeness needs typed, independently reviewed need declarations, a K5 change
# (cp23-CR-DRAFT-typed-verification-needs.md); until the owner decides it, CP19-03/CP20-03 stay OPEN.
# ---------------------------------------------------------------------------------------------------------------------
NEED_CLASSES = ("criteria", "interface", "trigger", "assertion", "observation", "input", "scenario", "event",
                "sequence", "timing", "concurrency", "dependency", "state", "side_effect", "cleanup")

# overlap written as an order of requests and responses, without the word "concurrent"
_OVERLAP_RE = re.compile(
    r"(?<![\w-])before\s+(?:\S+\s+){0,5}?(?:responses?|repl(?:y|ies)|results?|requests?|calls?|operations?|"
    r"submissions?|ones?|acknowledg\w*|answers?)\s+(?:\S+\s+){0,3}?(?:arriv\w*|return\w*|complet\w*|finish\w*|"
    r"ends?|ended|comes?\s+back|came\s+back|(?:is|are|was|were)\s+(?:received|sent|returned|answered|done|over|"
    r"processed|handled)|(?:has|have|had)\s+(?:been\s+)?(?:received|returned|answered|sent|completed|finished|"
    r"processed))(?![\w-])|"
    r"(?<![\w-])without\s+(?:first\s+)?waiting\s+(?:for|on)(?![\w-])|"
    r"(?<![\w-])(?:preceding|previous|prior|earlier|first|other|outstanding|pending|unanswered|unfinished|ongoing)\s+"
    r"(?:[\w-]+\s+)?(?:requests?|calls?|operations?|submissions?|jobs?|transactions?|responses?|uploads?|writes?)\s+"
    r"(?:is|are|has|have|was|were)\s+(?:still\s+)?(?:not\s+(?:yet\s+)?)?(?:pending|outstanding|open|unanswered|"
    r"in\s+progress|running|unfinished|incomplete|returned|answered|completed?|finished|arrived|processing)(?![\w-])|"
    r"(?<![\w-])(?:has|have|had)\s+not\s+yet\s+(?:been\s+)?(?:returned|answered|completed|finished|responded|"
    r"received|arrived|ended|processed)(?![\w-])|"
    r"(?<![\w-])(?:back[- ]to[- ]back|(?:quick|rapid|fast|immediate)\s+succession|pipelin(?:e|ed|ing)\s+"
    r"(?:requests?|calls?)|fire[- ]and[- ]forget|outstanding\s+requests?|overlap\w*|same\s+(?:second|millisecond))"
    r"(?![\w-])|"
    r"(?<![\w-])(?:during|amid|amidst)\s+(?:another|a\s+second|the\s+other|an\s+earlier|a\s+previous|the\s+first|"
    r"other|a\s+concurrent|an\s+ongoing|ongoing|a\s+pending)\s+|"
    r"(?<![\w-])(?:block\w*|stall\w*|starv\w*|wait\w*\s+for|delay\w*|serializ\w*|serialis\w*)\s+(?:\S+\s+){0,2}?"
    r"(?:other|another|concurrent|subsequent|parallel|later)\s+(?:[\w-]+\s+)?(?:requests?|calls?|clients?|callers?|"
    r"sessions?|users?|connections?|operations?|writers?|readers?)(?![\w-])")

# a need class whose meaning the text leaves unresolved: never routed as covered, clarification needed
_UNRESOLVED_RE: tuple[tuple[str, re.Pattern], ...] = (
    ("timing", re.compile(
        r"(?<![\w-])(?:immediate(?:ly)?|right\s+away|straight\s+away|as\s+soon\s+as(?:\s+possible)?|asap|soon|"
        r"shortly|timely|in\s+time|on\s+time|without\s+(?:undue\s+|any\s+)?(?:delay|lag|waiting)|rapid(?:ly)?|"
        r"swift(?:ly)?|responsive(?:ly|ness)?|eventual(?:ly)?|real[- ]?time|instant(?:ly|aneous(?:ly)?)?|"
        r"(?:after|for|in)\s+(?:a\s+(?:short\s+|brief\s+|little\s+)?)(?:while|moment|delay|pause|bit)|momentarily|"
        r"delay(?:s|ed|ing)?|lag(?:s|ged|ging)?|stale|fresh|up[- ]to[- ]date|in\s+due\s+course|at\s+(?:some|a\s+later)"
        r"\s+(?:point|time))(?![\w-])")),
    ("sequence", re.compile(
        r"(?<![\w-])(?:while|whilst|until|till|as\s+long\s+as|whenever|in\s+between|from\s+time\s+to\s+time|"
        r"occasionally|sometimes|intermittent(?:ly)?|repeatedly|retr(?:y|ies|ied|ying)|keeps?\s+(?:trying|polling|"
        r"checking)|poll(?:s|ed|ing)?)(?![\w-])")),
    ("assertion", re.compile(
        r"(?<![\w-])(?:appropriate(?:ly)?|reasonabl[ey]|user[- ]friendly|intuitive(?:ly)?|seamless(?:ly)?|graceful(?:ly)?|"
        r"robust(?:ly)?|efficient(?:ly)?|as\s+(?:needed|necessary|required|appropriate|expected)|if\s+(?:possible|"
        r"needed|necessary|appropriate|applicable)|where\s+(?:possible|appropriate|applicable)|etc\.?|and/or|tbd|tbc|"
        r"to\s+be\s+(?:decided|determined|confirmed|defined)|usually|typically|normally|generally|mostly|in\s+most\s+"
        r"cases|most\s+of\s+the\s+time|almost|nearly|roughly|approximately|more\s+or\s+less|may\s+or\s+may\s+not|"
        r"not\s+necessarily|not\s+always|if\s+any|sufficient(?:ly)?|adequate(?:ly)?|some\s+(?:kind|sort)\s+of|"
        r"or\s+(?:similar|equivalent)|and\s+so\s+on)(?![\w-])")),
)

# a device, sensor or other hardware the text needs, whatever interface kind the design gave it (no phase 1 route has
# hardware, a device or a simulator)
_HARDWARE_RE = re.compile(
    r"(?<![\w-])(?:sensors?|actuators?|gpio|usb|bluetooth|serial\s+ports?|uart|i2c|spi\s+bus|can\s+bus|modbus|"
    r"firmware|microcontrollers?|embedded\s+(?:devices?|boards?|systems?|controllers?)|(?:physical|connected|"
    r"attached|hardware|iot|peripheral|external|medical|wearable|edge)\s+devices?|peripherals?|cameras?|webcams?|"
    r"microphones?|printers?|barcode\s+(?:readers?|scanners?)|card\s+readers?|nfc|rfid|gps\s+(?:receivers?|"
    r"modules?|devices?|sensors?|fix)|accelerometers?|gyroscopes?|thermostats?|thermometers?|motors?|servos?|"
    r"hardware|robots?|robotic|drones?|plcs?|scada|oscilloscopes?|smart\s+(?:meters?|plugs?|locks?|lights?|bulbs?)|"
    r"raspberry\s+pi|arduino|dongles?|keypads?|touch\s*screens?|led\s+(?:lights?|strips?|indicators?))(?![\w-])")

# an assertion subject that observes time (what the test reads is elapsed time, a duration or a delay)
_SUBJECT_TIMING_RE = re.compile(
    r"(?<![\w-])(?:elapsed|duration|latenc(?:y|ies)|delay|wait(?:ed|ing)?|time\s+taken|response\s+time|took|ms|"
    r"millis(?:econds?)?|secs?|seconds?|minutes?|time\s*outs?|timeout|deadline|ttl|throughput|rps|qps)(?![\w-])")


def _answered_value(assertion: Mapping) -> bool:
    """A field of the response body compared for equality with one fixed value ("body.minutes" EQUALS 1): data the candidate computed,
    whatever the field is called. A bound (LESS_THAN, WITHIN ...) or any other subject still reads as elapsed time."""
    return bool(re.fullmatch(r"body(?:\.[A-Za-z_]\w*)+", str(assertion.get("subject") or ""))) \
        and assertion.get("operator") == "EQUALS" and isinstance(assertion.get("expected"), (int, str))


def _data_text(value: Any) -> str:
    """Keys and leaves of a data value as words: snake_case, dotted.names and camelCase split, lower-cased."""
    out = []
    for s in _strings(value):
        s = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", " ", s)
        out.append(_SAID_RE.sub(r"\1 value", " ".join(re.sub(r"[_.]+", " ", s).lower().split())))
    return " ".join(" ".join(out).split())


def _has_text(t: Any) -> bool:
    if isinstance(t, Mapping):
        return any(str(t.get(k) or "").strip() for k in ("given", "when", "then", "text"))
    return t is not None and bool(str(t).strip())


def criteria_mapping_problem(obligation: Mapping, compilation: Mapping, criteria_texts: Mapping) -> Reason | None:
    """CP22-05: why the obligation's criterion mapping is not complete and current (None: it is). The obligation must
    map at least one criterion; each must be an APPROVED, current criterion with given/when/then text in
    ``criteria_texts`` (an EMPTY map proves nothing: every mapped criterion is then unknown); when the text carries its
    requirement binding ({id, version}, as asmh.verify.api.criteria_texts and design_stage.approved_criterion_texts
    give it), that requirement version must be the one the design compilation pins in ``requirement_versions`` (an
    older or newer requirement version is stale), and the criterion id must belong to that requirement. A compilation
    that pins versions with a text that carries no binding cannot be shown current (refused); a binding with no pin is
    refused likewise."""
    oid = obligation.get("id")
    crit = obligation.get("criteria")
    if not isinstance(crit, (list, tuple)) or not crit or not all(isinstance(c, str) and c.strip() for c in crit):
        return _r("NEED_CRITERION_MAPPING", f"{oid}: it maps no current approved criterion (criteria {crit!r}); a "
                                            "route covers the needs of the criteria an obligation verifies, so an "
                                            "obligation without them has needs nobody can check")
    unknown = sorted({c for c in crit if c not in criteria_texts})
    if unknown:
        return _r("NEED_CRITERION_TEXT", f"{oid}: criteria {unknown} are not current APPROVED criteria "
                                         f"({len(criteria_texts)} approved criterion texts given), so their "
                                         "verification needs cannot be derived or checked")
    blank = sorted({c for c in crit if not _has_text(criteria_texts.get(c))})
    if blank:
        return _r("NEED_CRITERION_TEXT", f"{oid}: criteria {blank} have no given/when/then text, so their "
                                         "verification needs cannot be checked")
    pinned = compilation.get("requirement_versions")
    pins = {str(x.get("id")): x.get("version") for x in pinned or () if isinstance(x, Mapping)}
    stale = []
    for c in crit:
        t = criteria_texts.get(c)
        req = t.get("requirement") if isinstance(t, Mapping) else None
        if not isinstance(req, Mapping):
            if pins:
                stale.append(f"{c} (no requirement version binding to compare with the design's)")
            continue
        rid, ver = str(req.get("id")), req.get("version")
        owner, dot, _ac = c.partition(".")
        if req.get("kind") not in REQUIREMENT_KINDS or not str(req.get("statement") or "").strip():
            # Fverify-01: a binding without its requirement's kind and statement hides the requirement-level needs
            stale.append(f"{c} (its requirement binding carries no requirement kind/statement "
                         f"(kind {req.get('kind')!r}), so the requirement's own needs cannot be checked)")
        elif dot and owner.startswith("req_") and owner != rid:
            stale.append(f"{c} (text bound to another requirement {rid})")
        elif rid not in pins:
            stale.append(f"{c} (requirement {rid} v{ver} is not a requirement version the design compiled from)")
        elif pins[rid] != ver:
            stale.append(f"{c} (requirement {rid} is v{ver}; the design compiled v{pins[rid]})")
    if stale:
        return _r("NEED_CRITERION_CURRENT", f"{oid}: criterion mapping is not current: {'; '.join(stale)}; the "
                                            "design must be recompiled against the current approved requirements")
    return None


def _clarify(oid: Any, where: str, cls: str, m: re.Match) -> Reason:
    return _r("NEED_CLARIFICATION", f"{oid}: {where} says {m.group(0)!r}, which leaves its {cls} need unresolved "
                                    "(is it a measurable bound, a simultaneity, an order, a condition?): it is not "
                                    "routed; the owner clarifies the criterion or the design re-expresses it "
                                    "measurably (bounded escalation as a verifier capability gap)", m.group(0))


def _text_need(route: str, oid: Any, where: str, text: str, own: frozenset[str] = frozenset(), calibrated: bool = False,
               together: bool = False) -> Reason | None:
    """The first unsupported or unresolved need in one field's text (lower-cased, whitespace collapsed)."""
    cap = CAPABILITIES[route]
    if not text:
        return None
    if not together and not cap.get("concurrency") and (m := _CONCURRENCY_RE.search(text) or _CONCURRENCY_CLASS_RE.search(text)
                                       or _OVERLAP_RE.search(text)):
        return _r("NEED_CONCURRENCY", f"{oid}: {where} needs overlapping or concurrent requests ({m.group(0)!r}), "
                                      f"which the {route} route cannot issue or observe", m.group(0))
    if not cap.get("dependency_services"):
        local = _foreign(text)
        if m := _DEPENDENCY_RE.search(text) or _DEPENDENCY_CLASS_RE.search(local) or _other_program(local, own):
            return _r("NEED_DEPENDENCY", f"{oid}: {where} needs a dependency service ({m.group(0)!r}), which the "
                                         f"{route} route never starts", m.group(0))
    if not cap.get("events") and (m := _EVENT_RE.search(text)):
        return _r("NEED_EVENTS", f"{oid}: {where} needs a published event or message ({m.group(0)!r})", m.group(0))
    if not calibrated and (m := _TIMING_RE.search(text) or _TIMING_CLASS_RE.search(text)):
        return _r("NEED_TIMING", f"{oid}: {where} needs a timing bound ({m.group(0)!r}); the verifier's test traffic "
                                 "timing is not calibrated", m.group(0))
    if not cap.get("restart") and (m := _RESTART_RE.search(text)):
        return _r("NEED_RESTART", f"{oid}: {where} needs a restart of the candidate ({m.group(0)!r})", m.group(0))
    if m := _HARDWARE_RE.search(text):
        return _r("NEED_HARDWARE", f"{oid}: {where} needs hardware ({m.group(0)!r}): "
                                   f"{MISSING_FOR_KIND['HARDWARE_INTERFACE']}, which no phase 1 route has", m.group(0))
    settled = _settled(text)
    for cls, rx in _UNRESOLVED_RE:
        if m := rx.search(settled):
            return _clarify(oid, where, cls, m)
    return None


def _norm_text(parts: Any) -> str:
    return _joined(_settled(s) for s in _strings(parts))


def _field_needs(route: str, obligation: Mapping, criteria_texts: Mapping, own: frozenset[str] = frozenset(),
                 calibrated: bool = False, together: bool = False) -> list[tuple[str, Reason | None]]:
    """(need class, problem) per field: every text an obligation or its criteria can state a need in, each on its
    own, including the data fields (inputs, trigger payload, assertions) earlier rounds treated as needless data."""
    oid = obligation.get("id")
    contract = obligation.get("contract") if isinstance(obligation.get("contract"), Mapping) else {}
    trigger = contract.get("trigger") if isinstance(contract.get("trigger"), Mapping) else {}
    assertions = [a for a in contract.get("assertions") or () if isinstance(a, Mapping)]
    crit_text, req_text, nfr = [], [], []
    for c in obligation.get("criteria") or () if isinstance(obligation.get("criteria"), (list, tuple)) else ():
        t = criteria_texts.get(c) if isinstance(c, str) else None
        if isinstance(t, Mapping):
            crit_text += [str(t.get(k) or "") for k in ("given", "when", "then", "text")]
            req_text += [_statement(x, t) for x in _requirement_strings(t)]
            if why := _nfr(t):
                nfr.append(f"{c} ({why})")
            elif isinstance(r := t.get("requirement"), Mapping) and unseen(route, r.get("measured")):      # S2.2.3: this route never observes it
                nfr.append(f"{c} (a {r['measured']} target of requirement {r.get('id')})")
        elif t is not None:
            crit_text.append(str(t))
    fields = [
        ("criteria", "the text of a criterion it covers", _norm_text(crit_text)),
        # Fverify-01: the statement / quality characteristic / target of the requirement a covered criterion belongs to
        ("criteria", "the statement or target of a requirement it verifies", _norm_text(req_text)),
        ("scenario", "its scenario step, preconditions or fixtures",
         _norm_text([obligation.get("scenario_step"), contract.get("preconditions"), contract.get("fixtures")])),
        ("input", "its inputs or trigger payload", _data_text([contract.get("inputs"), trigger.get("payload")])),
        ("sequence", "its sequence", _norm_text(contract.get("sequence"))),
        ("observation", "its expected results", _norm_text(contract.get("expected"))),
        ("assertion", "its assertions", _data_text([[a.get("subject"), a.get("expected")] for a in assertions])),
        ("cleanup", "its cleanup", _norm_text(contract.get("cleanup"))),
    ]
    out = [(cls, _text_need(route, oid, where, text, own, calibrated, together)) for cls, where, text in fields]
    # Fverify-01 (FR-VR-29): an NFR's acceptance is a measurable bound (latency, load, availability, ...); no phase 1
    # route measures one, so it is never routed as covered: a capability gap (P07 escalates it to the owner)
    out.append(("criteria", _r("NEED_NFR_ACCEPTANCE", f"{oid}: it verifies {'; '.join(nfr)}, whose measurable "
                                                      "acceptance (quality characteristic and target) needs a "
                                                      f"measurement harness the {route} route does not have")
                if nfr else None))
    timed = [a.get("subject") for a in assertions if _SUBJECT_TIMING_RE.search(_data_text(a.get("subject")))
             and not _answered_value(a)]
    out.append(("timing", _r("NEED_TIMING", f"{oid}: assertion subject(s) {timed} observe elapsed time, which needs a "
                                            "latency-qualified harness") if timed and not calibrated else None))
    return out


NO_FILE = re.compile(r"no (?:other )?file is written to the working directory\.?")


def _said(obligation: Mapping) -> Mapping:
    """The obligation without the entries of `contract.expected` that only say "none" (V-P1B-03)."""
    c = obligation.get("contract")
    e = c.get("expected") if isinstance(c, Mapping) else None
    if not isinstance(e, Mapping):
        return obligation
    kept = {k: [x for x in v if not says_none(x)] if isinstance(v, (list, tuple)) else v for k, v in e.items()}
    return {**obligation, "contract": {**c, "expected": kept}}


def _removals(obligation: Mapping) -> tuple[list[str], list[str]]:
    """The effects that something goes or stays away: (said for certain, only read as that)."""
    gone = [e for e in side_effects(obligation) if removal_effect(e)]
    sure = [e for e in gone if file_effect(e) or NO_FILE.fullmatch(" ".join(e.lower().split()))]
    return sure, [e for e in gone if e not in sure]


def unsaid_entries(obligation: Mapping, code: str) -> list[tuple[str, str]]:
    """(field of `contract.expected`, the design's words) of every entry that a NEED_EFFECT_SAID or NEED_EVENT_SAID of the obligation is about."""
    if code == "NEED_EVENT_SAID":
        return [("events_emitted", e) for e in _strings((((_said(obligation).get("contract") or {}).get("expected")) or {}).get("events_emitted"))]
    trigger = (obligation.get("contract") or {}).get("trigger")
    journey = isinstance(trigger, Mapping) and trigger.get("kind") == "CLI"
    return [("side_effects", e) for e in dict.fromkeys([*unsaid_effects(obligation), *(_removals(obligation)[1] if journey else ())])]


def _effect_needs(route: str, oid: Any, obligation: Mapping) -> list[Reason | None]:
    """The problems of the expected side effects. What the entry says for certain and the route cannot see is a capability gap for the
    owner; what only its words suggest goes back to the design's author with the words to use."""
    unsaid, gaps = (side_effect_problems(obligation, declared=x) for x in (False, True))
    out = [_r("NEED_EFFECT_SAID", f"{oid}: " + "; ".join(unsaid) + f". Say it for certain: a file as {FILE_EFFECT_FORM}; an effect that "
              f"really happens elsewhere with its class in front, one of {', '.join(OTHER_EFFECTS)} (`DATABASE: one row is added`; no "
              "phase 1 verifier sees it, so the owner is then asked). Nothing happens: [], or `no file is written to the working directory` when "
              "a criterion says so. What the product only does while it runs (it "
              "starts, answers, prints a log line) is no side effect: leave it out") if unsaid else None,
           _r("NEED_SIDE_EFFECT", f"{oid}: " + "; ".join(gaps)) if gaps else None]
    sure, unsure_gone = _removals(obligation) if route == PRODUCT_JOURNEY else ([], [])
    view = "the controller's before/after view of the working directory; a journey only checks that named files exist with the expected content"
    if unsure := [e[:80] for e in unsure_gone]:
        out.append(_r("NEED_EFFECT_SAID", f"{oid}: side effects {unsure} read as if they need {view}. Name each file it must find as "
                                          f"{FILE_EFFECT_FORM}, and leave out what no criterion asks for. If a criterion does ask that a "
                                          "file goes or that no other file appears, write exactly `removes PATH in the working directory` "
                                          "or `no other file is written to the working directory`, and a database, lock or temporary file with its class in "
                                          "front (`TRANSIENT: app.lock goes when it ends`); the owner is then asked"))
    out.append(_r("NEED_DISK_VIEW", f"{oid}: side effects {[e[:80] for e in sure]} need {view}") if sure else None)
    return out


def _coverage(route: str, obligation: Mapping, compilation: Mapping,
              criteria_texts: Mapping, phase: int = 1, timing: Timing | None = None) -> list[tuple[str, Reason | None]]:
    """(need class, problem or None) for every check of every need class, in the order route_needs reports them."""
    if route == BLACK_BOX_TEST:
        obligation, criteria_texts = judged_apart(obligation, compilation, criteria_texts, phase, timing)
    oid = obligation.get("id")
    obligation = _said(obligation)
    cap = CAPABILITIES[route]
    contract = obligation.get("contract") if isinstance(obligation.get("contract"), Mapping) else {}
    out: list[tuple[str, Reason | None]] = []
    # CP21-02: with approved texts given, a covered criterion without one has needs nobody can derive (fail closed)
    untexted = sorted(str(c) for c in obligation.get("criteria") or () if criteria_texts and c not in criteria_texts)
    out.append(("criteria", _r("NEED_CRITERION_TEXT", f"{oid}: criterion {', '.join(untexted)} has no approved text "
                               "(given/when/then) among the approved criteria, so its verification needs cannot be "
                               "derived; the obligation must cover APPROVED, current criteria only")
                if untexted else None))
    trig = (contract.get("trigger") or {}).get("kind") if isinstance(contract.get("trigger"), Mapping) else None
    out.append(("trigger", _r("NEED_TRIGGER", f"{oid}: trigger {trig} needs {MISSING_FOR_TRIGGER[trig]}")
                if trig in MISSING_FOR_TRIGGER and trig not in cap["trigger_kinds"] else None))
    if trig == "CLI" and route == BLACK_BOX_TEST:
        served = [str(i.get("id")) for i in _interfaces(obligation, compilation) if served_over_network(i)]
        # E2E-05: the trigger of a served operation written as a command is the design author's slip, not a missing route
        out.append(("trigger", _r("NEED_TRIGGER_KIND", f"{oid}: a CLI-triggered obligation covers commands only (CR-0018); trigger "
                                  f"CLI cannot be performed on {served}, which is served over the network interface; write the trigger "
                                  "CALL with that interface as its ref") if served else
                    _r("NEED_JOURNEY", f"{oid}: a CLI-triggered obligation is verified by a product-validation journey only when every "
                       "criterion it covers is realised only by CLI_COMMAND interfaces (CR-0018)")))
    ops = {a.get("operator") for a in contract.get("assertions") or () if isinstance(a, Mapping)} - {None}
    bad_ops = sorted(ops - cap["operators"])
    where = {BLACK_BOX_TEST: "over the network interface", IN_PROCESS_TEST: "by an in-process test",
             PRODUCT_JOURNEY: "by a product-validation journey (CLI exit status and written files)",
             TEST_HOST_CHECK: "by the controller's test host (returned value, thrown type; a command's output and exit status)",
             PROTOCOL_TEST: "on the product's TCP connection"}.get(route, "")
    out.append(("assertion", _r("NEED_OPERATOR", f"{oid}: assertion operators {bad_ops} cannot be observed {where}")
                if bad_ops else None))
    expected = contract.get("expected") if isinstance(contract.get("expected"), Mapping) else {}
    # an event is certain when the design has an interface that carries events; without one the entry may be a log line or an answer
    bus = any(isinstance(i, Mapping) and i.get("kind") == "EVENT_MESSAGE" for i in compilation.get("interfaces") or ())
    out.append(("event", None if not expected.get("events_emitted") else
                _r("NEED_EVENTS", f"{oid}: expected events_emitted needs an event bus the verifier can observe") if bus else
                _r("NEED_EVENT_SAID", f"{oid}: expected events_emitted {_strings(expected['events_emitted'])[:3]} would need an event bus "
                   "the verifier can observe, but the design has no interface of kind EVENT_MESSAGE. If the product publishes no event for "
                   "other programs, write []; answers and log lines are no events. If it does, add that interface (the owner is then "
                   "asked, because no phase 1 verifier observes it)")))
    unseen = sorted(k for k in ("outputs", "state_changes", "errors", "side_effects")
                    if expected.get(k) and k not in OBSERVES[route])
    out.append(("observation", _r("NEED_OBSERVATION", f"{oid}: the {route} route cannot observe the expected "
                                  f"{unseen}") if unseen else None))
    out += [("side_effect", why) for why in _effect_needs(route, oid, obligation)]
    # cold review P2-4/N2-13: a restart need anywhere in the contract (steps, fixtures, expected results, assertions,
    # inputs) or in the text of a criterion the obligation covers
    if not cap.get("restart"):
        out.append(("state", _r("NEED_RESTART", f"{oid}: the contract needs a restart of the candidate, which the "
                                f"{route} route cannot request") if restart_need(_all_text(contract)) else None))
        out.append(("state", _r("NEED_RESTART", f"{oid}: a criterion it covers needs a restart of the candidate, "
                                f"which the {route} route cannot request")
                    if restart_need(_criteria_text(obligation, criteria_texts)) else None))
    calibrated = route != BLACK_BOX_TEST and timing_covered(route, obligation, criteria_texts, phase, timing)     # judged_apart above
    lim = register_limit(obligation, compilation, route, criteria_texts=criteria_texts, phase=phase, calibrated=calibrated)
    out.append(({"NEED_LEVEL": "interface", "NEED_LANGUAGE": "interface", "NEED_CONCURRENCY": "concurrency",
                 "NEED_DEPENDENCY": "dependency", "NEED_EVENTS": "event"}.get(getattr(lim, "code", ""), "timing"),
                lim))
    cov = coverage_problem(route, obligation, compilation)
    out.append(({"NEED_CONTROLLER_OBSERVATION": "observation", "NEED_TRIGGER_KIND": "trigger",
                 "NEED_TRIGGER_REF": "trigger", "NEED_TRIGGER_TARGET": "trigger"}.get(getattr(cov, "code", ""), "interface"), cov))
    # CP22-05: the mapping is complete and current, there is something to assert, and every field's own text
    out.append(("criteria", criteria_mapping_problem(obligation, compilation, criteria_texts)))
    asserted = [a for a in contract.get("assertions") or () if isinstance(a, Mapping) and a.get("operator")]
    out.append(("assertion", None if asserted else _r("NEED_ASSERTION", f"{oid}: it states no assertion, so nothing "
                                                       "shows what the route must observe")))
    out += _field_needs(route, _prose(obligation, phase), criteria_texts, _own_programs(compilation), calibrated,
                        overlap_stated(route, obligation, phase))
    return out


def route_coverage(route: str, obligation: Mapping, compilation: Mapping, *,
                   criteria_texts: Mapping, phase: int = 1, timing: Timing | None = None) -> dict[str, list[Reason]]:
    """CP22-05: {need class: the problems found for it} for EVERY class in NEED_CLASSES; a class is covered only when
    its list is empty. route_needs refuses unless every class is covered (it reports the first problem)."""
    _require_texts(criteria_texts)
    out: dict[str, list[Reason]] = {c: [] for c in NEED_CLASSES}
    for cls, why in _coverage(route, obligation, compilation, criteria_texts, phase, timing):
        if why:
            out.setdefault(cls, []).append(why)
    return out


def native_library(interface: Mapping) -> bool:
    binding = interface.get("binding") if isinstance(interface.get("binding"), Mapping) else {}
    return interface.get("kind") in NATIVE_LIBRARY_KINDS and str(binding.get("language")).lower() in NATIVE_LANGUAGES


def protocol_obligation(obligation: Mapping, compilation: Mapping) -> bool:
    """Whether the obligation's test speaks the product's TCP protocol (what its author must be told)."""
    return _speaks_protocol(_interfaces(obligation, compilation), compilation)


def _choose(obligation: Mapping, compilation: Mapping, phase: int = 1) -> tuple[str | None, str | None]:
    """The route the obligation's interfaces and tier select, before its needs are checked (route_needs)."""
    oid = obligation.get("id")
    tier = obligation.get("tier")
    crit = list(obligation.get("criteria") or ())
    ifs = _interfaces(obligation, compilation)
    kinds = {i.get("kind") for i in ifs}
    if crit and set(crit) <= cli_only_criteria(compilation.get("interfaces"), phase=phase):
        return PRODUCT_JOURNEY, None                                     # CR-0018
    if phase >= NATIVE_PHASE and ifs and (all(native_library(i) for i in ifs) or all(
            is_tested_command(i, phase=phase) and not served_over_network(i) for i in ifs)):
        return TEST_HOST_CHECK, None                                     # S2.7.4; its needs are checked like any route's
    if phase >= PROTOCOL_PHASE and _speaks_protocol(ifs, compilation) and (tier != 1 or any(
            i.get("kind") == "PROTOCOL_MESSAGE" for i in ifs)):
        return PROTOCOL_TEST, None                                       # S2.4.4; a machine alone in tier 1 runs in process
    if tier == 1 and side_effects(obligation):
        if not any(served_over_network(i) for i in ifs):
            return None, _r("NEED_NETWORK_INTERFACE", f"{oid}: its side effects are observed only by the controller's "
                                                      "disk view of a BLACK_BOX test, and no interface it names is "
                                                      "served over the candidate's network interface")
        return BLACK_BOX_TEST, None                                      # an in-process test cannot observe the disk
    if tier == 1:
        return IN_PROCESS_TEST, None
    contract = obligation.get("contract") if isinstance(obligation.get("contract"), Mapping) else {}
    trig = (contract.get("trigger") or {}).get("kind") if isinstance(contract.get("trigger"), Mapping) else None
    if trig in MISSING_FOR_TRIGGER:
        return None, _r("NEED_TRIGGER", f"{oid}: trigger {trig} needs {MISSING_FOR_TRIGGER[trig]}")
    if not ifs:
        return None, _r(ROUTE_UNRESOLVED, f"{oid}: {UNRESOLVED} ({list(obligation.get('interfaces') or ())})")
    if not any(served_over_network(i) for i in ifs):
        missing = sorted({MISSING_FOR_KIND.get(k, f"an observation route for {k} interfaces") for k in kinds - {None}})
        return None, _r("NEED_NETWORK_INTERFACE", f"{oid}: no interface it names is served over the candidate's "
                                                  "network interface, so no controller-observed test can reach it; "
                                                  f"needs {missing or ['an HTTP/TCP interface']}")
    return BLACK_BOX_TEST, None


def obligation_route(obligation: Mapping, compilation: Mapping, *,
                     criteria_texts: Mapping, phase: int = 1, timing: Timing | None = None) -> tuple[str | None, str | None]:
    """(route, None) for the route that verifies this test obligation of the approved design, or (None, reason) naming
    the capability no phase 1 route has. Tier-2 obligations need a CONTROLLER_OBSERVED route. CP20-03: the chosen route
    is then checked against every need of the obligation (route_needs); no route returns early. ``phase``: the control
    plane's deployed phase (a caller that does not say gets the phase 1 routes)."""
    _require_texts(criteria_texts)
    route, why = _choose(obligation, compilation, phase)
    if route is None:
        return None, why
    why = route_needs(route, obligation, compilation, criteria_texts=criteria_texts, phase=phase, timing=timing)
    return (None, why) if why else (route, None)


def criterion_states(why: Any, obligation: Mapping, compilation: Mapping, *, criteria_texts: Mapping, phase: int = 1, timing: Timing | None = None) -> bool:
    """Whether a criterion (or requirement) that the obligation covers states this need itself, not only the design's own words around it:
    the need is still there for the obligation without its steps, data and expected results."""
    c = obligation.get("contract") if isinstance(obligation.get("contract"), Mapping) else {}
    t = c.get("trigger") if isinstance(c.get("trigger"), Mapping) else {}
    bare = {**{k: v for k, v in obligation.items() if k != "scenario_step"}, "contract": {"trigger": {k: v for k, v in t.items() if k != "payload"}}}
    route, _ = _choose(obligation, compilation, phase)
    return route is None or any(r and getattr(r, "code", None) == getattr(why, "code", None)
                                for _, r in _coverage(route, bare, compilation, criteria_texts, phase, timing))


def requirement_needs(requirement: Mapping, *, phase: int = 1, timing: Timing | None = None) -> list[Reason]:
    """The needs that a requirement's own words state and no route of this phase has, read the way routing reads them once it is approved. A name
    whose meaning only the design tells (NEED_NAME_SAID) is none yet, and a NON_FUNCTIONAL requirement has its own rule. From phase 2
    the design can state overlapping requests as a step the controller observes, and a calibrated check judges a time bound: neither is one here."""
    has = {"NEED_NAME_SAID"} | ({"NEED_CONCURRENCY"} if phase >= NATIVE_PHASE else set()) | ({"NEED_TIMING"} if phase >= NATIVE_PHASE and timing is not None else set())
    out: list[Reason] = []
    for c in requirement.get("acceptance_criteria") or ():
        if not isinstance(c, Mapping):
            continue
        cid = str(c.get("id") or "criterion")
        o, texts = {"id": cid, "criteria": [cid]}, {cid: criterion_text_entry(c, "this requirement", 1, {"statement": requirement.get("statement")})}
        found = [register_limit(o, {}, BLACK_BOX_TEST, criteria_texts=texts, phase=phase), *(w for _, w in _field_needs(BLACK_BOX_TEST, o, texts))]
        out += [w for w in found if w and w.said and w.code not in has and not any(w.said == x.said for x in out)]
    return out


_KEPT: OrderedDict[str, dict[str, tuple[str | None, str | None]]] = OrderedDict()     # design_routes' last answers, by the digest of all they rest on
_KEPT_LOCK = threading.Lock()


def design_routes(compilation: Mapping, *, criteria_texts: Mapping, phase: int = 1, timing: Timing | None = None
                  ) -> dict[str, tuple[str | None, str | None]]:
    """{obligation id: obligation_route(...)} for every test obligation of a design compilation (``criteria_texts``:
    the approved criteria's given/when/then, asmh.verify.api.criteria_texts(view, project))."""
    # a time limit that a calibration covers is judged now and never from what was kept: the calibration may have ended since
    obligations = [o for o in compilation.get("test_obligations") or () if isinstance(o, Mapping) and o.get("id")]
    by_time = timing is not None and any(isinstance(o.get("contract"), Mapping) and o["contract"].get("timing") for o in obligations)
    try:            # all that the answer is read from: every gate asks again from the committed state, inside the store's read, where others wait
        key = None if by_time else record_digest({"design": thaw(compilation), "criteria": thaw(criteria_texts), "register": register(), "phase": phase})
    except Exception:  # noqa: BLE001 - what has no digest is read each time
        key = None
    with _KEPT_LOCK:
        kept = _KEPT.get(key) if key else None
    if kept is None:
        kept = {o["id"]: obligation_route(o, compilation, criteria_texts=criteria_texts, phase=phase, timing=timing) for o in obligations}
        if key:
            with _KEPT_LOCK:
                _KEPT[key] = kept
                while len(_KEPT) > 8:
                    _KEPT.popitem(last=False)
    return dict(kept)


def unroutable(compilation: Mapping, *, criteria_texts: Mapping, phase: int = 1) -> list[str]:
    """The reasons of every obligation no route can verify (empty: every obligation has a route)."""
    return [why for _, (r, why) in sorted(design_routes(compilation, criteria_texts=criteria_texts, phase=phase).items())
            if r is None and why]


def unrouted_obligations(compilation: Mapping, obligation_ids: Any, *, criteria_texts: Mapping, phase: int = 1,
                         timing: Timing | None = None) -> list[str]:
    """CP22-05: the routing reason of every listed obligation (by id) of the CURRENT compilation that has no route
    (empty: each has one), for the gates that do not admit tests but rely on them (task verification/merge, system
    verification): a route accepted when a test was admitted is re-checked against the current approved criteria,
    so a criterion re-approved with a need no route covers, or a stale design, cannot PASS through evidence of an
    older routing. An id the compilation does not list is a reason too (fail closed); a design defect is a reason as
    well (there is no route, whatever its kind)."""
    _require_texts(criteria_texts)
    by_id = {o.get("id"): o for o in compilation.get("test_obligations") or () if isinstance(o, Mapping)}
    routes = design_routes(compilation, criteria_texts=criteria_texts, phase=phase, timing=timing)
    out = []
    for oid in sorted(set(obligation_ids)):
        if oid not in by_id or oid not in routes:
            out.append(f"{oid}: not an obligation of the current design compilation")
            continue
        route, why = routes[oid]
        if route is None:
            out.append(str(why))
    return out


def route_problem_for_test(test: Mapping, obligation: Mapping, compilation: Mapping, *,
                           criteria_texts: Mapping, phase: int = 1, timing: Timing | None = None) -> str | None:
    """For protected_test.submit and the TEST_REVIEW binding: why this test cannot be the obligation's verification
    (None: it can). A BLACK_BOX test for an obligation routed elsewhere, or for one no route verifies, is refused."""
    route, why = obligation_route(obligation, compilation, criteria_texts=criteria_texts, phase=phase, timing=timing)
    if route is None and design_defect(why):
        # a design defect (by the reason's CODE, C1-08: never its wording), refused by the design checks; the test is
        # judged by its mode
        return None
    if route is None:
        return f"no verification route can observe obligation {obligation.get('id')}: {why}"
    mode = test.get("mode")
    if route == PRODUCT_JOURNEY:
        return (f"obligation {obligation.get('id')} is verified by the product-validation journey (CR-0018); no "
                "protected test is admitted for it")
    from asmh.verify.testhost_tests import LANGUAGE, is_testhost
    if (route == TEST_HOST_CHECK) != is_testhost(test):
        return (f"obligation {obligation.get('id')} is verified by the controller's test host: its test is a BLACK_BOX "
                f"test whose body language is {LANGUAGE!r}" if route == TEST_HOST_CHECK else
                f"obligation {obligation.get('id')} is not a library or command obligation the test host verifies; a test of body "
                f"language {LANGUAGE!r} cannot verify it")
    if route in (BLACK_BOX_TEST, TEST_HOST_CHECK, PROTOCOL_TEST) and mode != "BLACK_BOX":
        return f"obligation {obligation.get('id')} needs a BLACK_BOX test (controller-observed)"
    if route == BLACK_BOX_TEST and side_effects(obligation) and test.get("disk") is None:
        return (f"obligation {obligation.get('id')} expects side effects {side_effects(obligation)[:3]}: its BLACK_BOX "
                "test must declare the disk expectation the controller observes (CR-0022)")
    return None


def register() -> dict[str, dict[str, Any]]:
    """The register as data (sets as sorted lists), for reports and A's checks."""
    return {r: {k: sorted(v) if isinstance(v, (set, frozenset)) else v for k, v in c.items()}
            for r, c in CAPABILITIES.items()}


__all__ = ["CAPABILITY_GAP", "DESIGN_DEFECT", "ROUTE_REASON_KINDS", "ROUTE_UNRESOLVED", "Reason", "design_defect",
           "design_vocabulary", "route_reason_kind", "UNRESOLVED", "BLACK_BOX_TEST", "CAPABILITIES", "HUMAN_REVIEW",
           "IN_PROCESS_TEST", "MISSING_FOR_KIND", "MISSING_FOR_TRIGGER", "PRODUCT_JOURNEY", "coverage_problem", "design_routes", "obligation_route", "register",
           "register_limit", "criterion_states", "requirement_needs", "removal_effect", "unsaid_entries", "restart_need", "route_needs", "NEED_CLASSES", "route_coverage",
           "TEST_HOST_CHECK", "native_library", "runtime_languages",
           "PROTOCOL_TEST", "protocol_messages", "protocol_served", "protocol_obligation",
           "criteria_mapping_problem", "unrouted_obligations", "route_problem_for_test", "unreachable_kind", "unroutable"]
