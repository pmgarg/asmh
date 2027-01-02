"""CR-0020 (APPROVED 2026-12-16 12:27 UTC): test-specific product launch configuration for black-box verification.

A design may declare startup settings (``configuration``); a test obligation names the settings its tests launch the
candidate with (``launch_settings``); a protected BLACK_BOX test may carry ``launch: {"settings": {NAME: "value"}}``. The
trusted verification controller checks the test against the APPROVED design when it is submitted, when its TEST_REVIEW
is bound and again when it launches the candidate, and starts a fresh, isolated candidate instance with exactly those
settings as environment variables for that test (each black-box test already gets its own container and network). The
executable, command line, user, mounts, network, image and policies come only from the controller's sandbox profile.

Contract shapes (K5 overlays derived here from the frozen schemas; a document without the new fields validates against
both):

* design-compilation ``configuration``: ``[{name, channel: "ENV", type: "string"|"integer"|"boolean", pattern?, enum?,
  range? {min, max} (integer), default (string) XOR required: true, criteria [criterion ids, >= 1], interfaces?,
  sensitive: false}]``; test obligation ``launch_settings``: ``[names]``.
* protected-test ``launch``: ``{"settings": {NAME: "value"}}`` (values are strings; BLACK_BOX only).
* The declared constraint bounds the values a TEST may pass; a specification that needs an invalid-value case declares
  the setting so that the value is in its constraint (for example type string with an enum).

Rules (refusals name the reason):

* Every name in a test's settings is declared by the design, is not reserved (:func:`reserved_launch_name`, also when the
  design declares it) and its value meets the declared constraint; the test's criterion is one the setting names.
* The test's setting NAMES are exactly its obligation's ``launch_settings``: every test of an obligation launches the same
  way, so one observation and its signed records bind one configuration (B's ``obligation_launch_problem``); positive,
  default and invalid cases are separate obligations.
* ``launch_configuration_digest`` = ``record_digest(settings)`` (``{}`` for the default launch), the same value as B's
  ``asmh.thread.api.launch_configuration_digest``; the observation and each signed CRITERION record carry it.
"""
from __future__ import annotations

import copy
import json
import re
from functools import lru_cache
from typing import Any, Iterable, Mapping

from asmh.core.api import ValidationError, canonical_json, patterns, record_digest, thaw
from asmh.schemas import k5, validator_for
from asmh.verify.disk import DISK_SCHEMA

CR = "CR-0020"
NAME_PATTERN = "^[A-Z][A-Z0-9_]{0,63}$"          # as a JSON Schema writes it (there `$` is the end of the value)
NAME_RE = re.compile(r"^[A-Z][A-Z0-9_]{0,63}\Z")
CHANNELS = ("ENV",)
TYPES = ("string", "integer", "boolean")
RESERVED_LAUNCH_NAMES = frozenset({"PATH", "HOME", "USER", "LOGNAME", "SHELL", "PWD", "OLDPWD", "TMPDIR", "HOSTNAME",
                                   "HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "ALL_PROXY", "FTP_PROXY", "TZ", "TERM"})
RESERVED_LAUNCH_PREFIXES = ("LD_", "PYTHON", "ASMH_", "DOCKER_", "SSL_", "REQUESTS_CA", "CURL_CA", "GIT_", "PIP_")
RESERVED_LAUNCH_MARKERS = ("KEY", "TOKEN", "SECRET", "PASSWORD", "PASSWD", "CREDENTIAL")
# SW1-08: a name is read by its parts. A tool's own variables (closed lists, the documented names of git and Python) and a part
# that is a credential are reserved; "GIT_REPO_NAME", "MONKEY_COUNT", "SORT_KEY" and "MAX_TOKENS" are the product's. TZ stays
# reserved: the sandbox sets it, in the guest image too, and a setting never replaces a variable of the sandbox.
_TOOL_VARIABLES = {
    "GIT_": re.compile(r"GIT_(DIR|WORK_TREE|INDEX\w*|OBJECT\w*|ALTERNATE\w*|CONFIG\w*|EXEC_PATH|TEMPLATE_DIR|SSH\w*|ASKPASS|EDITOR|SEQUENCE_EDITOR|"
                       r"PAGER\w*|PROXY\w*|SSL\w*|CURL\w*|HTTP\w*|TRACE\w*|TERMINAL\w*|ALLOW\w*|PROTOCOL\w*|NO_\w+|CEILING\w*|DISCOVERY\w*|COMMON\w*|"
                       r"NAMESPACE|DEFAULT\w*|EXTERNAL\w*|DIFF\w*|MERGE\w*|ATTR\w*|REPLACE\w*|GRAFT\w*|SHALLOW\w*|LITERAL\w*|GLOB\w*|NOGLOB\w*|"
                       r"ICASE\w*|REFLOG\w*|REF_\w+|OPTIONAL\w*|REDIRECT\w*|PRINT\w*|ADVICE|FLUSH|AUTHOR\w*|COMMITTER\w*|LFS\w*|HOOKS?\w*)"),
    "PYTHON": re.compile(r"PYTHON([A-Z0-9]\w*|_(COLORS|HISTORY|GIL|JIT|BASIC_REPL|CPU_COUNT|FROZEN_MODULES|PERF\w*|PRESITE|DISABLE\w*|THREAD\w*|"
                         r"CONTEXT\w*|STDLIB\w*|TLBC|UOPS\w*|PATH|HOME)|)$")}
_CREDENTIAL_PARTS = frozenset(("SECRET", "SECRETS", "PASSWORD", "PASSWORDS", "PASSWD", "PWD", "PASSPHRASE", "PASSCODE", "CREDENTIAL", "CREDENTIALS",
                               "CREDS", "APIKEY", "ACCESSKEY", "PRIVATEKEY", "SECRETKEY", "AUTHTOKEN"))
# a word after a credential part that makes the name a rule about it, not the thing (PASSWORD_MIN_LENGTH, TOKEN_TTL)
_ABOUT = re.compile(r"(?:_(?:MIN|MAX|LENGTH|LEN|SIZE|TTL|LIFETIME|EXPIRY|EXPIRES|COUNT|LIMIT|POLICY|REQUIRED|ENABLED|DAYS|HOURS|MINUTES|SECONDS|"
                    r"ROUNDS|HINT|LABEL|ATTEMPTS|RETRIES|FORMAT|TYPE|COLUMN|FIELD|HEADER))+$")
# a KEY or a TOKEN is a credential unless the word before it says what else it is
_DATA_KEY = re.compile(r"^(?:SORT|PRIMARY|FOREIGN|PARTITION|GROUP|INDEX|LOOKUP|CACHE|ROW|MAP|HOT|SHORTCUT|MENU|ORDER|DEFAULT_SORT|SEARCH)$")
_DATA_TOKEN = re.compile(r"^(?:MAX|MIN|NUM|TOTAL|STOP|CONTEXT|OUTPUT|INPUT|LIMIT|COUNT)$")
MAX_VALUE = 1024
DEFAULT_LAUNCH = record_digest({})


def reserved_launch_name(name: str, sandbox_names: Iterable[str] = ()) -> str | None:
    """Why `name` may never be a test launch setting (None: it may). Case-insensitive; always refused whatever the
    design declares. `sandbox_names`: the variables the controller's sandbox profile sets for the launch."""
    if not isinstance(name, str) or not NAME_RE.match(name):
        return f"setting name {name!r} is not an upper-case environment name (^[A-Z][A-Z0-9_]{{0,63}}$)"
    up = name.upper()
    if up in RESERVED_LAUNCH_NAMES:
        return f"{name} is reserved (process, user or network environment)"
    p = next((x for x in RESERVED_LAUNCH_PREFIXES if up.startswith(x) and (x not in _TOOL_VARIABLES or _TOOL_VARIABLES[x].match(up))), None)
    if p:
        return f"{name} is reserved (prefix {p}: loader, interpreter, harness or tool environment)"
    m = _credential_part(up)
    if m:
        return f"{name} is reserved (credential-like name, contains {m}): secrets are never test launch settings"
    if up in {str(s).upper() for s in sandbox_names}:
        return f"{name} is set by the controller's sandbox profile"
    return None


def _credential_part(up: str) -> str | None:
    """The part of an upper-case name that makes it a credential (API_KEY, SESSION_SECRET, GITHUBTOKEN), or None."""
    if _ABOUT.search(up) and _ABOUT.sub("", up):
        return None
    parts = [x for x in up.split("_") if x]
    for i, x in enumerate(parts):
        before = parts[i - 1] if i else ""
        one = x[:-1] if x.endswith("S") and x[:-1] in ("KEY", "TOKEN") else x
        if x in _CREDENTIAL_PARTS or one == "KEY" and not _DATA_KEY.match(before) or one == "TOKEN" and not _DATA_TOKEN.match(before):
            return one
        # written together: GITHUBTOKEN, MYAPIKEY, DBPASSWORD (a word that only begins or ends alike is not one: KEYBOARD, MONKEY)
        if m := re.fullmatch(r"\w+?(TOKEN|SECRET|PASSWORD|PASSWD|CREDENTIALS?|(?:API|ACCESS|PRIVATE|SIGNING|AUTH|SSH|ENCRYPTION|MASTER)KEY)", x):
            return m[1]
    return None


def launch_configuration_digest(settings: Mapping[str, str] | None) -> str:
    return record_digest(dict(settings or {}))


# ------------------------------------------------------------------ K5 overlays
_SETTING = {
    "type": "object", "additionalProperties": False,
    "required": ["name", "channel", "type", "criteria", "sensitive"],
    "properties": {
        "name": {"type": "string", "pattern": NAME_PATTERN},
        "channel": {"type": "string", "enum": list(CHANNELS)},
        "type": {"type": "string", "enum": list(TYPES)},
        "pattern": {"type": "string", "minLength": 1, "maxLength": 512},
        "enum": {"type": "array", "items": {"type": "string", "maxLength": MAX_VALUE}, "minItems": 1, "uniqueItems": True},
        "range": {"type": "object", "additionalProperties": False, "required": ["min", "max"],
                  "properties": {"min": {"type": "integer"}, "max": {"type": "integer"}}},
        "default": {"type": "string", "maxLength": MAX_VALUE},
        "required": {"const": True},
        "criteria": {"type": "array", "items": {"$ref": "../common.schema.json#/$defs/criterionId"}, "minItems": 1},
        "interfaces": {"type": "array", "items": {"type": "string"}},
        "sensitive": {"const": False},
        "description": {"type": "string", "maxLength": 2000},
    },
    "oneOf": [{"required": ["default"], "not": {"required": ["required"]}},
              {"required": ["required"], "not": {"required": ["default"]}}],
}
_LAUNCH = {"type": "object", "additionalProperties": False, "required": ["settings"],
           "properties": {"settings": {"type": "object", "minProperties": 1, "maxProperties": 16,
                                       "propertyNames": {"pattern": NAME_PATTERN},
                                       "additionalProperties": {"type": "string", "maxLength": MAX_VALUE}}}}


@lru_cache(maxsize=1)
def overlay_schemas() -> dict[str, dict]:
    """{overlay key: schema} derived from the frozen K5 schemas (never edited)."""
    dc = copy.deepcopy(k5().schema("artifacts/design-compilation.schema.json"))
    dc["$id"] = dc["$id"].replace("design-compilation.schema.json", "design-compilation.cr-0020.schema.json")
    dc["title"] = f"{dc.get('title', '')} ({CR} overlay)"
    dc["properties"]["configuration"] = {"type": "array", "items": _SETTING}
    item = dc["properties"]["test_obligations"]["items"]
    item["properties"]["launch_settings"] = {"type": "array", "items": {"type": "string", "pattern": NAME_PATTERN},
                                             "uniqueItems": True}
    pt = copy.deepcopy(k5().schema("artifacts/protected-test.schema.json"))
    pt["$id"] = pt["$id"].replace("protected-test.schema.json", "protected-test.cr-0020.schema.json")
    pt["title"] = f"{pt.get('title', '')} ({CR} + CR-0022 overlay)"
    pt["properties"]["launch"] = _LAUNCH
    pt["properties"]["disk"] = copy.deepcopy(DISK_SCHEMA)          # CR-0022: controller view of the candidate's disk
    pt["allOf"] = list(pt.get("allOf", [])) + [{"if": {"required": ["launch"]},
                                                "then": {"properties": {"mode": {"const": "BLACK_BOX"}}}},
                                               {"if": {"required": ["disk"]},
                                                "then": {"properties": {"mode": {"const": "BLACK_BOX"}}}}]
    digest = {"type": "string", "pattern": "^sha256:[0-9a-f]{64}$"}
    os_ = copy.deepcopy(k5().schema("artifacts/obligation-set.schema.json"))
    os_["$id"] = os_["$id"].replace("obligation-set.schema.json", "obligation-set.cr-0020.schema.json")
    os_["title"] = f"{os_.get('title', '')} ({CR} overlay)"
    os_["properties"]["expected"]["items"]["properties"]["launch_settings"] = copy.deepcopy(
        item["properties"]["launch_settings"])
    os_["properties"]["observed"]["items"]["properties"]["launch_configuration_digest"] = dict(digest)
    os_["properties"]["observed"]["items"]["properties"]["launch_settings"] = copy.deepcopy(
        _LAUNCH["properties"]["settings"])
    os_["properties"]["expected"]["items"]["properties"]["side_effects"] = {                           # CR-0022
        "type": "array", "items": {"type": "string"}, "uniqueItems": True}
    os_["properties"]["observed"]["items"]["properties"]["disk_expectation_digest"] = dict(digest)     # CR-0022
    os_["properties"]["observed"]["items"]["properties"]["disk_observation_digest"] = dict(digest)
    os_["properties"]["observed"]["items"]["properties"]["disk_observation"] = {"type": "object"}
    ve = copy.deepcopy(k5().schema("entities/verification-evidence.schema.json"))
    ve["$id"] = ve["$id"].replace("verification-evidence.schema.json", "verification-evidence.cr-0020.schema.json")
    ve["title"] = f"{ve.get('title', '')} ({CR} overlay)"
    ve["properties"]["launch_configuration_digest"] = dict(digest)
    ve["properties"]["disk_expectation_digest"] = dict(digest)                                        # CR-0022
    ve["properties"]["disk_observation_digest"] = dict(digest)
    ve["properties"]["disk_snapshots"] = {"type": "array", "items": {
        "type": "object", "additionalProperties": False, "required": ["test_digest", "start_digest", "end_digest"],
        "properties": {"test_digest": dict(digest), "start_digest": dict(digest), "end_digest": dict(digest)}}}
    return {"artifacts/design-compilation.cr-0020.schema.json": dc, "artifacts/protected-test.cr-0020.schema.json": pt,
            "artifacts/obligation-set.cr-0020.schema.json": os_,
            "entities/verification-evidence.cr-0020.schema.json": ve}


@lru_cache(maxsize=4)
def _cached(key: str):
    from jsonschema import Draft202012Validator
    s = overlay_schemas()[key]
    Draft202012Validator.check_schema(s)
    return validator_for(s, registry=k5().registry)


OVERLAY_KEYS = {"design-compilation": "artifacts/design-compilation.cr-0020.schema.json",
                "protected-test": "artifacts/protected-test.cr-0020.schema.json",
                "obligation-set": "artifacts/obligation-set.cr-0020.schema.json",
                "verification-evidence": "entities/verification-evidence.cr-0020.schema.json"}


def schema_errors(kind: str, doc: Mapping) -> list[str]:
    """Errors of `doc` against the CR-0020 overlay of the K5 schema `kind` (design-compilation, protected-test,
    obligation-set, verification-evidence). A document without the CR-0020 fields gets the frozen schema's errors."""
    key = OVERLAY_KEYS[kind]
    return sorted(f"{'/'.join(map(str, e.absolute_path)) or '(root)'}: {e.message}"
                  for e in _cached(key).iter_errors(dict(doc)))


def validate_protected_test(rec: Mapping) -> None:
    errs = schema_errors("protected-test", rec)
    if errs:
        raise ValidationError(f"protected test is not a valid K5 protected-test ({CR} overlay): {errs[:3]}")


# ------------------------------------------------------------------ design side
def value_problem(setting: Mapping, value: Any) -> str | None:
    """Why `value` is outside the declared constraint of `setting` (None: inside)."""
    n = setting.get("name")
    if not isinstance(value, str) or len(value) > MAX_VALUE or "\x00" in value or "\n" in value:
        return f"{n}: value must be a single-line string of at most {MAX_VALUE} characters"
    t = setting.get("type")
    if t == "integer":
        if not re.fullmatch(r"-?[0-9]{1,18}", value):
            return f"{n}: {value!r} is not a decimal integer"
        r = setting.get("range")
        if isinstance(r, Mapping) and not (int(r["min"]) <= int(value) <= int(r["max"])):
            return f"{n}: {value} is outside the declared range {r['min']}..{r['max']}"
    elif t == "boolean":
        if value not in ("true", "false"):
            return f"{n}: {value!r} is not true or false"
    elif t != "string":
        return f"{n}: unknown declared type {t!r}"
    enum = setting.get("enum")
    if enum is not None and value not in enum:
        return f"{n}: {value!r} is not one of the declared values {list(enum)}"
    pat = setting.get("pattern")
    if pat is not None:
        try:
            if not patterns.matches(pat, [value], whole=True)[0]:
                return f"{n}: {value!r} does not match the declared pattern"
        except patterns.PatternTooSlow as e:
            return f"{n}: {e}"
        except ValidationError:
            return f"{n}: the declared pattern is not a valid regular expression"
    return None


def declaration_problems(configuration: Iterable[Mapping] | None) -> list[str]:
    """Semantic checks of a design's declared startup settings beyond the schema: reserved names (refused even if
    declared), secrets, a default that meets its own constraint, a range only on integers."""
    out = []
    for s in configuration or ():
        if not isinstance(s, Mapping):
            out.append("configuration entry is not an object")
            continue
        n = s.get("name")
        why = reserved_launch_name(n) if isinstance(n, str) else "configuration entry has no name"
        if why:
            out.append(f"configuration: {why}")
        if s.get("sensitive") is not False:
            out.append(f"configuration: {n} must be sensitive: false (secrets are never test launch settings)")
        if s.get("channel") not in CHANNELS:
            out.append(f"configuration: {n} channel {s.get('channel')!r} is not supported (phase 1: ENV)")
        if s.get("range") is not None and s.get("type") != "integer":
            out.append(f"configuration: {n} declares a range but is not an integer")
        if "default" in s:
            v = value_problem(s, s["default"])
            if v:
                out.append(f"configuration: default of {v}")
    return out


def validate_design_compilation(content: Mapping) -> list[str]:
    """K5 design-compilation (with the CR-0020 overlay) + the declaration checks. Empty: valid.

    The same design is asked about in every guard and by every worker of every round, partly under the store's lock, where the
    permission answers of a live run wait for it (five late ones in a row end the run: CI 51743478241). The answer is a pure function
    of the content, so it is kept per CONTENT (its whole canonical JSON is the key: another content is another question)."""
    try:
        key = canonical_json(content if isinstance(content, dict) else thaw(content))
    except (ValueError, TypeError, RecursionError):             # what JCS cannot represent is judged as it is
        return _design_errors(content)
    return list(_kept_design_errors(key))


def _design_errors(content: Mapping) -> list[str]:
    return schema_errors("design-compilation", content) + declaration_problems(content.get("configuration"))


@lru_cache(maxsize=64)
def _kept_design_errors(canonical: bytes) -> tuple[str, ...]:
    return tuple(_design_errors(json.loads(canonical)))


# ------------------------------------------------------------------ test side
def launch_settings(rec: Mapping) -> dict[str, str]:
    """The settings a protected test asks its candidate to be launched with ({} = the default launch)."""
    launch = rec.get("launch")
    if launch is None:
        return {}
    if not isinstance(launch, Mapping) or not isinstance(launch.get("settings"), Mapping):
        raise ValidationError("launch must be {\"settings\": {NAME: \"value\"}}")
    return {str(k): v for k, v in launch["settings"].items()}


def launch_problems(rec: Mapping, obligation: Mapping | None, configuration: Iterable[Mapping] | None, *,
                    sandbox_names: Iterable[str] = ()) -> list[str]:
    """Why a protected test may not launch the candidate the way it asks (empty: it may). `configuration` is the
    APPROVED design's declaration list; `obligation` the test's obligation in that design (None: only the setting
    checks, as at launch time)."""
    try:
        settings = launch_settings(rec)
    except ValidationError as e:
        return [str(e)]
    out = []
    decl = {s.get("name"): s for s in configuration or () if isinstance(s, Mapping)}
    if settings and rec.get("mode") != "BLACK_BOX":
        out.append("only a BLACK_BOX test may set launch settings (the controller launches the candidate for it)")
    for n, v in sorted(settings.items()):
        why = reserved_launch_name(n, sandbox_names)
        if why:
            out.append(why)
            continue
        s = decl.get(n)
        if s is None:
            out.append(f"{n} is not a startup setting the approved design declares")
            continue
        if s.get("sensitive") is not False or s.get("channel") not in CHANNELS:
            out.append(f"{n} is not a declared non-sensitive ENV setting")
            continue
        vp = value_problem(s, v)
        if vp:
            out.append(vp)
        if rec.get("criterion") not in (s.get("criteria") or ()):
            out.append(f"{n} is declared for criteria {list(s.get('criteria') or ())}, not the test's criterion "
                       f"{rec.get('criterion')}")
    if obligation is not None:
        want = sorted(set(obligation.get("launch_settings") or ()))
        if sorted(settings) != want:
            out.append(f"obligation {obligation.get('id')} launches with settings {want or 'none (default launch)'}; "
                       f"the test sets {sorted(settings) or 'none'}")
    return out


def launch_env(rec: Mapping, configuration: Iterable[Mapping] | None, *, sandbox_names: Iterable[str]) -> dict[str, str]:
    """The controller's launch-time check: the validated settings to apply, or ValidationError (never applied)."""
    problems = launch_problems(rec, None, configuration, sandbox_names=sandbox_names)
    if problems:
        raise ValidationError("launch configuration refused: " + "; ".join(problems))
    return launch_settings(rec)


def port_setting(configuration: Iterable[Mapping] | None, service_port: int, explicit: str | None = None) -> str | None:
    """Run 38: the declared startup setting that moves the service's listening port, so the controller points the
    black-box driver (ASMH_TARGET, ASMH_TARGET_PORT) at the port the launched instance was told to use. ``explicit`` is
    the controller's trusted product configuration (``port_setting``); otherwise the one ENV integer setting the approved
    design declares with the service port as its default (PORT default "8080" with service port 8080). Only a declared
    integer ENV setting qualifies; none, or more than one candidate, means the port never moves (the default target)."""
    ints = [c for c in configuration or () if isinstance(c, Mapping) and c.get("channel") == "ENV"
            and c.get("type") == "integer" and isinstance(c.get("name"), str)]
    if explicit is not None:
        return explicit if any(c["name"] == explicit for c in ints) else None
    hits = [c["name"] for c in ints if str(c.get("default", "")).strip() == str(int(service_port))]
    return hits[0] if len(hits) == 1 else None


def launch_port(env: Mapping[str, str] | None, configuration: Iterable[Mapping] | None, service_port: int,
                explicit: str | None = None) -> int:
    """The port the launched instance serves its test interface on: the applied value of the port setting (validated
    against its declaration before this is called), else the configured service port."""
    name = port_setting(configuration, service_port, explicit)
    v = (env or {}).get(name) if name else None
    return int(v) if v is not None and str(v).isdigit() and 1 <= int(v) <= 65535 else int(service_port)


def run_launch(obligation_id: str, digests: set) -> str:
    """The one launch configuration an obligation's results were observed under; mixed configurations never count as
    either (ValidationError: the controller records no evidence for it, fail closed)."""
    if len(digests) != 1:
        raise ValidationError(f"obligation {obligation_id}: results under {len(digests)} launch configurations; "
                              "every test of an obligation launches the same way (CR-0020)")
    return next(iter(digests))


__all__ = ["run_launch", "CR", "DEFAULT_LAUNCH", "OVERLAY_KEYS", "RESERVED_LAUNCH_MARKERS", "RESERVED_LAUNCH_NAMES", "RESERVED_LAUNCH_PREFIXES",
           "declaration_problems", "launch_configuration_digest", "launch_env", "launch_port", "launch_problems", "launch_settings", "port_setting",
           "overlay_schemas", "reserved_launch_name", "schema_errors", "validate_design_compilation",
           "validate_protected_test", "value_problem"]
