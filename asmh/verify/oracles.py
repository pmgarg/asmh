"""Product validation oracles (LLD C13.24, FR-VR-33; P01 §3.4.3, P06 §3.2, P07 §2.4, P10 §3.3).

Every oracle reads recorded observations only and never calls the product. Each returns PASS, FAIL or UNVERIFIABLE; anything it
cannot evaluate (unknown type, malformed specification, missing observation, non-finite number) is UNVERIFIABLE, never PASS.

Semantics follow the reference kernel module ``design/baseline/tools/asmh_ref/oracles.py`` exactly (the tests compare both on
random inputs). The STATE_MODEL oracle (the expected-state model of a record-keeping product) is evaluated by journeys and the
exploratory session (S1.18.3), not here; JUDGED checks are decided by :func:`judged_verdict` over a qualified judge's item verdicts.
"""
from __future__ import annotations

import json
import math
import re
from typing import Any, Callable, Iterable, Mapping

ORACLE_TYPES = ("EXPECTED_OUTPUT", "NUMERICAL", "PROPERTY", "STATE_MACHINE", "PROTOCOL", "TEMPORAL", "PERFORMANCE", "VISUAL",
                "SECURITY", "STATE_MODEL", "JUDGED", "DIFFERENTIAL")
SOURCES = ("QA_AUTHORED", "CANDIDATE_SUITE")
CHANNELS = ("BROWSER", "DESKTOP", "MOBILE", "API", "CLI", "TEST_HOST", "SIMULATOR", "HARDWARE")
# the actions a check may take through each adapter channel (P01 App. A.2: traces must be reproducible through the public interface)
PUBLIC_OPS = {"BROWSER": ("page", "click", "restart"), "DESKTOP": ("page", "click", "restart"), "MOBILE": ("page", "click", "restart"),
              "API": ("api", "restart"), "CLI": ("cli", "restart"), "TEST_HOST": ("call",), "SIMULATOR": ("sim", "restart"),
              "HARDWARE": ("device",)}
# read-only white-box inspections: they may turn a PASS into FAIL (a contradiction), never make a criterion verified
WHITE_BOX_OPS = ("logs", "db", "probe", "sitemap", "config", "source")
NO_DATABASE = "no database at this path"               # what the look into the store answers when the manifest's file is not there
NORMALISERS: dict[str, Callable] = {
    "strip": lambda v: v.strip() if isinstance(v, str) else v,
    "upper": lambda v: v.upper() if isinstance(v, str) else v,
    "lower": lambda v: v.lower() if isinstance(v, str) else v,
    "collapse_ws": lambda v: " ".join(v.split()) if isinstance(v, str) else v,
}
LIMIT_KEYS = {"time_ms": "TIME_LIMIT", "memory_mb": "MEMORY_LIMIT"}
UNDECIDED = ("MISSING", "UNKNOWN", "NOT_RUN", "UNVERIFIABLE")            # the verdicts and phase states that are no definite failure
FAILURE_CLASSES = ("WRONG_ANSWER", "RUNTIME_ERROR", "TIME_LIMIT", "MEMORY_LIMIT", "BUILD_ERROR", "NOT_RUN")


class Unverifiable(Exception):
    """The oracle cannot decide on these observations."""


class NotShown(Unverifiable):
    """An observation without the value the oracle reads."""

    def __init__(self, why, observation, path):
        super().__init__(why)
        self.observation, self.path = observation, str(path or "")


def _same(a, b) -> bool:
    """JSON equality; a non-finite number is not JSON and is never equal to anything (ValueError -> UNVERIFIABLE)."""
    return json.dumps(a, sort_keys=True, allow_nan=False) == json.dumps(b, sort_keys=True, allow_nan=False)


def normalise(value, ops):
    """Apply the declared normalisations (approved data contract) in order; an unknown normaliser is UNVERIFIABLE."""
    for op in ops or []:
        if isinstance(op, str) and op.startswith("round:") and op[6:].isdigit():
            if isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value):
                value = round(value, int(op[6:]))
            continue
        if op not in NORMALISERS:
            raise Unverifiable(f"unknown normaliser {op!r}")
        value = NORMALISERS[op](value)
    return value


def _get(obs, path):
    cur = obs
    for p in str(path).split(".") if path else []:
        if isinstance(cur, dict) and p in cur:
            cur = cur[p]
        elif isinstance(cur, list) and p.isdigit() and int(p) < len(cur):
            cur = cur[int(p)]
        else:
            raise NotShown(f"observation has no {path!r}", obs, path)
    return cur


def _num(x, what) -> float:
    if isinstance(x, bool) or not isinstance(x, (int, float)) or not math.isfinite(x):
        raise Unverifiable(f"{what} is not a finite number: {x!r}")
    return float(x)


def _number(obs, path) -> float:
    try:
        return _num(_get(obs, path), "observed value")
    except NotShown:
        raise
    except Unverifiable as e:
        raise NotShown(str(e), obs, path) from None


def _pick(observations, spec, key="observe"):
    i = spec.get(key, -1)
    if not isinstance(i, int) or not observations or not (-len(observations) <= i < len(observations)):
        raise Unverifiable(f"no observation {i!r}")
    return observations[i]["observation"]


def _expected_output(obs, spec):
    o = _pick(obs, spec)
    got = normalise(_get(o, spec.get("field")), spec.get("normalise"))
    if "expected" not in spec:
        raise Unverifiable("no expected value in the oracle")          # registers STR-13: a missing expectation never passes
    if o is None:
        raise Unverifiable("no observation")
    exp = normalise(spec.get("expected"), spec.get("normalise"))
    return ("PASS", "") if _same(got, exp) else ("FAIL", f"{spec.get('field')}: expected {exp!r}, observed {got!r}")


def _numerical(obs, spec):
    o = _pick(obs, spec)
    got, ref = _number(o, spec.get("field")), _num(spec.get("reference"), "reference")
    at, rt = _num(spec.get("abs_tol", 0.0), "abs_tol"), _num(spec.get("rel_tol", 0.0), "rel_tol")
    if at < 0 or rt < 0:
        raise Unverifiable("negative tolerance")
    ok = abs(got - ref) <= at + rt * abs(ref)
    return ("PASS", "") if ok else ("FAIL", f"{spec.get('field')}: {got} differs from {ref} beyond tolerance (abs {at}, rel {rt})")


def _vals(obs, spec):
    idx = spec.get("observations")
    if not isinstance(idx, list) or len(idx) < 2:
        raise Unverifiable("a property needs at least two observation indexes")
    return [_get(_pick(obs, {"observe": i}), spec.get("field")) for i in idx]


PROPERTIES: dict[str, Callable] = {
    "equal": lambda v: all(_same(x, v[0]) for x in v),
    "non_decreasing": lambda v: all(_num(a, "value") <= _num(b, "value") for a, b in zip(v, v[1:])),
    "strictly_increasing": lambda v: all(_num(a, "value") < _num(b, "value") for a, b in zip(v, v[1:])),
    "all_distinct": lambda v: len({json.dumps(x, sort_keys=True) for x in v}) == len(v),
}


def _property(obs, spec):
    name = spec.get("property")
    if name not in PROPERTIES:
        raise Unverifiable(f"unknown property {name!r}")
    values = _vals(obs, spec)
    try:
        holds = PROPERTIES[name](values)
    except Unverifiable as e:                                          # the first value that is no number has no order
        for i, x in zip(spec["observations"], values):
            if isinstance(x, bool) or not isinstance(x, (int, float)) or not math.isfinite(x):
                raise NotShown(str(e), _pick(obs, {"observe": i}), spec.get("field")) from None
        raise
    return ("PASS", "") if holds else ("FAIL", f"property {name} does not hold for {spec.get('field')}")


def _sequence(obs, field):
    seq = []
    for o in obs:
        v = o["observation"].get(field)
        if isinstance(v, list):
            seq += v
        elif v is not None:
            seq.append(v)
    return seq


def _state_machine(obs, spec, field="state"):
    allowed = {tuple(t) for t in spec.get("transitions") or [] if isinstance(t, (list, tuple)) and len(t) == 2}
    if not allowed or "initial" not in spec:
        raise Unverifiable("state machine oracle needs transitions and an initial state")
    seq = _sequence(obs, spec.get("field", field))
    if not seq:
        raise Unverifiable("no observed states")
    if seq[0] != spec["initial"]:
        return "FAIL", f"started in {seq[0]!r}, expected {spec['initial']!r}"
    bad = [(a, b) for a, b in zip(seq, seq[1:]) if a != b and (a, b) not in allowed]
    if bad:
        return "FAIL", f"disallowed transitions {bad[:3]}"
    final = spec.get("final")
    if final is not None and seq[-1] not in (final if isinstance(final, list) else [final]):
        return "FAIL", f"ended in {seq[-1]!r}"
    return "PASS", ""


def _protocol(obs, spec):
    v, why = _state_machine(obs, dict(spec, field=spec.get("field", "message")), "message")
    if v != "PASS":
        return v, why
    seq = _sequence(obs, spec.get("field", "message"))
    miss = [m for m in spec.get("required") or [] if m not in seq]
    return ("FAIL", f"required messages not observed: {miss}") if miss else ("PASS", "")


def _temporal(obs, spec):
    a, b, mx = spec.get("after"), spec.get("event"), _num(spec.get("max_ms"), "max_ms")
    ts = [(o["observation"].get("event"), o.get("t_ms")) for o in obs]
    ta = next((t for e, t in ts if e == a and t is not None), None)
    tb = next((t for e, t in ts if e == b and t is not None and ta is not None and t >= ta), None)
    if ta is None:
        raise Unverifiable(f"event {a!r} not observed")
    if tb is None:
        return "FAIL", f"{b!r} not observed after {a!r}"
    return ("PASS", "") if tb - ta <= mx else ("FAIL", f"{b!r} after {tb - ta} ms > {mx} ms")


def _said(o) -> tuple:
    """(status, HTTP code or 0) of what one action got back."""
    a = o.get("observation") if isinstance(o.get("observation"), dict) else {}
    r = a.get("response") if isinstance(a.get("response"), dict) else a
    return a.get("status"), r["code"] if isinstance(r.get("code"), int) else 0


def _performance(obs, spec):
    """VER-05: how fast the product answers, not how fast it fails or refuses. An action it did not answer, or answered with a server
    error, is a FAIL. Unverifiable: a request without an answer code or a measured time, a request refused every time, and fewer
    than min_samples accepted answers. The bound holds for the accepted answers and for all of them: nothing is dropped."""
    requests = [(o.get("action") or {}, o.get("observation") if isinstance(o.get("observation"), dict) else {}, o.get("latency_ms"))
                for o in obs if (o.get("action") or {}).get("op") != "restart"]

    def code(a):
        c = next((r["code"] for r in (a.get("response"), a) if isinstance(r, dict) and r.get("code") is not None), None)
        return c if isinstance(c, int) and not isinstance(c, bool) else None

    def answered(action, a):
        """True: accepted; False: refused; None: the observation does not say."""
        c, ended = code(a), a.get("exit_code", a.get("exit"))
        if a.get("status") not in (None, "PASS") or (c is None and action and (action.get("op") == "api" or a.get("status") is None)):
            return None                                    # run_checks names the action of every observation; a bare timing has none
        return (c is None or 100 <= c < 400) and ended in (None, 0)
    failed = [(i, a.get("status") or code(a)) for i, a in enumerate(o.get("observation") or {} for o in obs)
              if a.get("status") in ("DOWN", "FAIL", "TIMEOUT") or (code(a) or 0) >= 500]
    if failed:
        return "FAIL", f"{len(failed)} of {len(obs)} actions not answered or answered with a server error: {failed[:3]}"
    n = int(spec.get("min_samples", 20))
    q, bound = _num(spec.get("quantile", 0.95), "quantile"), _num(spec.get("max_ms"), "max_ms")
    seen = [ms for _, _, ms in requests if isinstance(ms, (int, float))]
    if len(seen) < n:
        raise Unverifiable(f"{len(seen)} latency samples < {n}")
    timed = [isinstance(ms, (int, float)) and not isinstance(ms, bool) and math.isfinite(ms) and ms >= 0 for _, _, ms in requests]
    said = [answered(action, a) for action, a, _ in requests]
    lost = [i for i, (t, v) in enumerate(zip(timed, said)) if not t or v is None]
    if lost:
        raise Unverifiable(f"no answer code or no latency measured for request(s) {lost[:5]}")
    names = [tuple(str(action.get(k)) for k in ("op", "name", "method", "path", "page", "control")) for action, _, _ in requests]
    never = sorted(set(names) - {n for n, v in zip(names, said) if v})
    if never:
        raise Unverifiable(f"the product refused every {' '.join(x for x in never[0] if x != 'None')}: that request was not measured")
    every, accepted = sorted(ms for _, _, ms in requests), sorted(ms for (_, _, ms), v in zip(requests, said) if v)
    if len(accepted) < max(n, 1):
        raise Unverifiable(f"{len(accepted)} latency samples of accepted requests < {n}")
    worst = max(lat[min(len(lat) - 1, max(0, math.ceil(q * len(lat)) - 1))] for lat in (every, accepted))
    return ("PASS", "") if worst <= bound else ("FAIL", f"p{int(q * 100)} {worst} ms > {bound} ms")


def _visual(obs, spec):
    shown = _get(_pick(obs, spec), spec.get("field", "rendered"))
    exp = spec.get("expected_elements")
    if not isinstance(exp, list) or not exp:
        raise Unverifiable("visual oracle needs expected_elements")
    text = json.dumps(shown, sort_keys=True)
    miss = [e for e in exp if json.dumps(e)[1:-1] not in text]
    return ("FAIL", f"not rendered: {miss[:3]}") if miss else ("PASS", "")


def _security(obs, spec):
    codes = [o["observation"].get("code") for o in obs if o.get("unauthenticated")]
    if not codes:
        raise Unverifiable("no unauthenticated action observed")
    if any(c not in (401, 403) for c in codes):
        return "FAIL", f"unauthenticated action answered {codes}"
    leak = [m for m in spec.get("forbidden_markers") or [] for o in obs if m in json.dumps(o["observation"])]
    return ("FAIL", f"forbidden marker in an answer: {leak[:2]}") if leak else ("PASS", "")


def _differential(obs, spec):
    rec, field, changes = spec.get("recording"), spec.get("field"), spec.get("documented_changes") or {}
    if not isinstance(rec, list) or not rec:
        raise Unverifiable("differential oracle needs a recorded reference")
    if len(obs) != len(rec):
        raise Unverifiable(f"{len(obs)} observations for {len(rec)} recorded reference observations")
    if not isinstance(changes, dict):
        raise Unverifiable("documented_changes must map an observation index to its documented new value")
    diff = []
    for i, (o, r) in enumerate(zip(obs, rec)):
        got = normalise(_get(o["observation"], field), spec.get("normalise"))
        exp = normalise(changes.get(str(i), r), spec.get("normalise"))
        if not _same(got, exp):
            diff.append((i, exp, got))
    return ("FAIL", f"differs from the recorded reference at {diff[:3]}") if diff else ("PASS", "")


EVALUATORS: dict[str, Callable] = {
    "DIFFERENTIAL": _differential, "EXPECTED_OUTPUT": _expected_output, "NUMERICAL": _numerical, "PROPERTY": _property,
    "STATE_MACHINE": _state_machine, "PROTOCOL": _protocol, "TEMPORAL": _temporal, "PERFORMANCE": _performance,
    "VISUAL": _visual, "SECURITY": _security,
}


def evaluate(oracle, observations) -> tuple[str, str]:
    """(verdict, reason). Fail closed: an unknown type, a malformed spec or a missing observation is UNVERIFIABLE."""
    if not isinstance(oracle, dict) or oracle.get("type") not in EVALUATORS:
        t = oracle.get("type") if isinstance(oracle, dict) else oracle
        return "UNVERIFIABLE", f"oracle type {t!r} cannot be evaluated here"
    try:
        return EVALUATORS[oracle["type"]](observations, oracle)
    except Unverifiable as e:
        return "UNVERIFIABLE", str(e)
    except (TypeError, ValueError, KeyError, AttributeError, IndexError, OverflowError) as e:
        return "UNVERIFIABLE", f"oracle could not be evaluated: {type(e).__name__}"


# the oracles that read several answers as one sequence: what an answer does not show would silently shorten it
SEQUENCE_FIELD = {"STATE_MACHINE": "state", "PROTOCOL": "message", "TEMPORAL": "event", "PROPERTY": None}


# the parts of an observation that hold what the product said; the adapter itself writes the others (code, status, exit, latency_ms ...)
SAID_BY_PRODUCT = ("body", "controls", "id", "items", "json", "record", "records", "network", "response", "rows", "result", "text")


def _left_out(o, path) -> bool:
    """FR-06-1: whether the product itself left out the value at ``path`` of the observation ``o``: it answered (or went down) and
    this part is the product's to give. False: no answer was observed, this kind of action never shows such a part, or the look was
    the verifier's own into the store or the logs, where a wrong name in the oracle is no answer of the product (V-F1-4)."""
    a, action, root = o["observation"], o.get("action") or {}, str(path or "").split(".")[0]
    if root not in SAID_BY_PRODUCT or not isinstance(a, dict) or action.get("op") in WHITE_BOX_OPS:
        return False
    status, code = _said(o)
    if root in a or status in ("DOWN", "TIMEOUT") or a.get("crash"):
        return True
    if action.get("op") == "page":
        return root == "rows" and (status == "PASS" or bool(code)) or code >= 400    # a page that shows no record has no such part
    if action.get("op") == "click":
        return root == "response" and not a.get("network")                     # the control is dead: it asked the product nothing
    if not code:
        return False
    if root in ("text", "controls"):
        return code >= 400                                     # a refusal in another form; an accepted JSON answer just has no text part
    if action.get("op") == "api" and action.get("name") is None:
        return root == "body"
    return "error" in a or root == "id" and not any(k in a for k in ("items", "records", "record"))


def _word(text: str) -> str:
    return re.sub(r"[^a-z0-9]", "", text.lower())


def words_of(value: Any) -> set[str]:
    """Every name in a JSON value or a text, as fields are compared here: without case, `-` and `_`; also each two words that stand side by side
    ("created at" names `createdAt`)."""
    out: set[str] = set()
    stack = [value]
    while stack:
        v = stack.pop()
        if isinstance(v, Mapping):
            stack += [*v.keys(), *v.values()]
        elif isinstance(v, (list, tuple, set, frozenset)):
            stack += v
        elif isinstance(v, str):
            said = [_word(w) for w in re.findall(r"[A-Za-z0-9_-]+", v)]
            out.update(said, map("".join, zip(said, said[1:])))
    return out - {""}


def known_names(manifest: Mapping, approved: Iterable[str]) -> set[str]:
    """What a field of an answer may be called (DEC28-C2): the names in the approved criteria (``approved``), in the manifest's interfaces and in
    the requests of its obligations. Never the oracles' own fields: a check does not vouch for its own spelling."""
    sent = [a for c in manifest.get("checks") or [] if isinstance(c, Mapping) for a in c.get("actions") or ()]
    for j in manifest.get("journeys") or []:
        for st in (j.get("steps") or () if isinstance(j, Mapping) else ()):
            sent += [st.get("action"), {k: st.get(k) for k in ("body", "op")}] if isinstance(st, Mapping) else []
    return set(approved) | words_of(manifest.get("interfaces")) | words_of([{k: v for k, v in a.items() if k != "path"} for a in sent if isinstance(a, Mapping)])


def _unnamed(o, path, known: set[str] | None, observations) -> tuple[str, list] | None:
    """DEC28-C2: the product accepted the request and gave an answer with something in it, but not the field ``path`` names, and no approved
    criterion, no interface, no request and no answer of this check knows a field of that name. Whether the product or the check is wrong, nobody
    can say from that: (the unknown name, what stands there instead). None: the field is a known one, and the answer lacks it."""
    status, code = _said(o)
    if known is None or code >= 400 or status in ("DOWN", "TIMEOUT") or o["observation"].get("crash"):
        return None
    cur = o["observation"]
    for n, p in enumerate(str(path or "").split(".")):
        if isinstance(cur, Mapping) and p in cur:
            cur = cur[p]
        elif isinstance(cur, list) and p.isdigit() and int(p) < len(cur):
            cur = cur[int(p)]
        else:
            break
    else:
        return None                                                  # it is there, and its value has another form
    if n == 0 or p.isdigit() or cur is None or cur in ("", [], {}) or _word(p) in known | words_of([keys_of(x["observation"]) for x in observations]):
        return None
    return p, (sorted(map(str, cur))[:8] if isinstance(cur, Mapping) else [type(cur).__name__])


def keys_of(value: Any) -> list[str]:
    out, stack = [], [value]
    while stack:
        v = stack.pop()
        if isinstance(v, Mapping):
            out += [str(k) for k in v]
            stack += v.values()
        elif isinstance(v, (list, tuple)):
            stack += v
    return out


def _readable(oracle) -> bool:
    """Whether the oracle itself says all it needs; the evaluators read the observation first, in the order of the reference kernel."""
    try:
        normalise(None, oracle.get("normalise"))
        if oracle["type"] == "NUMERICAL":
            return _num(oracle.get("reference"), "reference") is not None and all(_num(oracle.get(k, 0.0), k) >= 0 for k in ("abs_tol", "rel_tol"))
        if oracle["type"] == "VISUAL":
            return isinstance(oracle.get("expected_elements"), list) and bool(oracle["expected_elements"])
    except (Unverifiable, TypeError):
        return False
    return "expected" in oracle or oracle["type"] != "EXPECTED_OUTPUT"


def _decided(oracle, observations, known: set[str] | None = None) -> tuple[str, str]:
    """:func:`evaluate`; an answer of the product without the value the oracle reads is a wrong answer, not a missing observation, unless the
    name of that value is known to nobody but the check (:func:`_unnamed`)."""
    v, why = evaluate(oracle, observations)
    if v == "UNVERIFIABLE" and isinstance(oracle, dict) and oracle.get("type") in EVALUATORS and _readable(oracle):
        try:
            EVALUATORS[oracle["type"]](observations, oracle)
        except NotShown as e:
            o = next(o for o in observations if o["observation"] is e.observation)
            if _left_out(o, e.path):
                status, code = _said(o)
                if (other := _unnamed(o, e.path, known, observations)) is not None:
                    return "UNVERIFIABLE", (f"the product answered {code or status} and the {e}: no approved criterion, interface or request names "
                                            f"{other[0]!r}, and there stands {other[1]}; a person says whether the check or the product is wrong")
                return "FAIL", f"the product answered {code or status} and the {e}"
        except Exception:  # noqa: BLE001 - undecided for another reason, which `why` names
            pass
    return v, why


def decide(oracle, observations, known: set[str] | None = None) -> tuple[str, str]:
    """SW4-01: :func:`evaluate` of a check or journey, where no observation is dropped. For an oracle over a sequence, an action
    the product did not answer, or answered with a server error, is a FAIL (unless the state machine names that very code). A state
    machine or protocol reads every action but a restart: one that does not show the field makes it UNVERIFIABLE. An oracle whose
    actions do not all show it lists those that do in ``observations``; the others must still be answered. ``known``: :func:`known_names`; None:
    the caller stands for the field's name itself."""
    kind = oracle.get("type") if isinstance(oracle, dict) else None
    if kind not in SEQUENCE_FIELD:
        return _decided(oracle, observations, known)
    field = oracle.get("field", SEQUENCE_FIELD[kind])
    named = [oracle.get("initial"), *(s for t in oracle.get("transitions") or [] if isinstance(t, (list, tuple)) for s in t)] \
        if field == "code" and kind != "PROPERTY" else []
    failed = [(i, s if s in ("DOWN", "TIMEOUT") else c or s) for i, (s, c) in enumerate(map(_said, observations))
              if s in ("DOWN", "TIMEOUT") or observations[i]["observation"].get("crash") or (c >= 500 and c not in named)
              or (s == "FAIL" and not c and (observations[i].get("action") or {}).get("op") not in WHITE_BOX_OPS)]
    if failed:
        return "FAIL", f"{len(failed)} of {len(observations)} actions not answered or answered with a server error: {failed[:3]}"
    if kind in ("STATE_MACHINE", "PROTOCOL"):
        listed = oracle.get("observations")
        if listed is None:
            listed = [i for i, o in enumerate(observations) if (o.get("action") or {}).get("op") != "restart"]
        elif not isinstance(listed, list) or not listed or any(type(i) is not int or not 0 <= i < len(observations) for i in listed) \
                or listed != sorted(set(listed)):
            return "UNVERIFIABLE", "observations must list the indexes of the actions that show the state, in order"
        blind = [i for i in listed if observations[i]["observation"].get(field) is None]
        if blind:
            return "UNVERIFIABLE", f"action(s) {blind[:5]} show no {field!r}: list the ones that do in the oracle's observations"
        observations = [observations[i] for i in listed]
    return _decided(oracle, observations, known)


def limit_errors(limits, where: str) -> list[str]:
    if limits is None:
        return []
    if not isinstance(limits, dict) or not limits or any(k not in LIMIT_KEYS for k in limits):
        return [f"{where}: limits {limits!r} may name only {sorted(LIMIT_KEYS)}"]
    return [f"{where}: limit {k}={v!r} must be a positive number" for k, v in limits.items()
            if isinstance(v, bool) or not isinstance(v, (int, float)) or v <= 0]


def check_spec_errors(check, profile_oracles) -> list[str]:
    """Registration-time checks of one non-journey obligation (FR-VR-33)."""
    if not isinstance(check, dict):
        return ["a check must be an object"]
    E: list[str] = []
    o = check.get("oracle") if isinstance(check.get("oracle"), dict) else {}
    cid = check.get("id")
    if check.get("source", "QA_AUTHORED") not in SOURCES:
        E.append(f"check {cid}: unknown obligation source {check.get('source')!r}")
    if o.get("type") == "JUDGED":
        cl = o.get("checklist")
        if not o.get("family") or not isinstance(cl, list) or not cl or not all(isinstance(i, dict) and i.get("item") for i in cl) \
                or not any(i.get("critical") for i in cl):
            E.append(f"check {cid}: a JUDGED oracle names a rubric family and a checklist with at least one critical item")
    if o.get("type") not in ORACLE_TYPES or o.get("type") == "STATE_MODEL":
        E.append(f"check {cid}: oracle type {o.get('type')!r} is not a check oracle")
    elif o.get("type") not in (profile_oracles or ()):
        E.append(f"check {cid}: oracle {o.get('type')} is not declared in the product profile")
    if check.get("channel") not in CHANNELS:
        E.append(f"check {cid}: unknown adapter channel {check.get('channel')!r}")
    code_review = o.get("type") == "JUDGED" and any(isinstance(a, dict) and a.get("op") == "source" for a in check.get("corroborate") or [])
    if not isinstance(check.get("actions"), list) or (not check["actions"] and not code_review):
        E.append(f"check {cid}: no action on the product (only a JUDGED code review that inspects the source may have none)")
    w = check.get("weight", 1)
    if isinstance(w, bool) or not isinstance(w, (int, float)) or not 0 < w <= 100:
        E.append(f"check {cid}: weight {w!r} must be a number in (0, 100]")
    E += limit_errors(check.get("limits"), f"check {cid}")
    pub = PUBLIC_OPS.get(check.get("channel"), ())
    for a in check.get("actions") or [] if isinstance(check.get("actions"), list) else []:
        if not isinstance(a, dict) or a.get("op") not in pub:
            E.append(f"check {cid}: action {(a.get('op') if isinstance(a, dict) else a)!r} is not a public operation of channel "
                     f"{check.get('channel')}")
    for a in check.get("corroborate") or []:
        if not isinstance(a, dict) or a.get("op") not in WHITE_BOX_OPS:
            E.append(f"check {cid}: corroboration {a!r} is not a read-only white-box inspection {WHITE_BOX_OPS}")
    co = check.get("corroboration_oracle")
    if co is not None and (not isinstance(co, dict) or co.get("type") not in EVALUATORS):
        E.append(f"check {cid}: corroboration oracle {co!r} cannot be evaluated")
    for op in o.get("normalise") or []:
        if op not in NORMALISERS and not (isinstance(op, str) and op.startswith("round:") and op[6:].isdigit()):
            E.append(f"check {cid}: unknown normaliser {op!r}")
    return E


AWAITING_REVIEW = "awaiting_review"


def awaiting_review_of(result) -> str | None:
    """The approval id of the open human REVIEW request a JUDGED check waits on, from the judge port's own answer
    (HumanJudgedReview: unqualified, with the REVIEW approval it asked for), else None. Only the controller-composed judge
    answers here; nothing the product returns reaches it."""
    if isinstance(result, dict) and not result.get("qualified") and isinstance(result.get("approval"), str) \
            and result["approval"]:
        return result["approval"]
    return None


def pending_review_reasons(checks, reasons) -> list[str]:
    """cp30 (V06): the verdict reasons that come ONLY from a mandatory check that is UNVERIFIABLE because its human review is
    still requested (AWAITING_REVIEW). Such a session is not yet decided; it is not a regression (compare_sessions)."""
    out = []
    for c in checks or []:
        if isinstance(c, dict) and c.get("mandatory", True) and c.get("verdict") == "UNVERIFIABLE" and c.get(AWAITING_REVIEW):
            r = f"check {c.get('id')}: NOT_RUN (UNVERIFIABLE) {c.get('reason', '')}"
            if r in reasons:
                out.append(r)
    return out


def judged_verdict(oracle: Mapping, result) -> tuple[str, str]:
    """Deterministic decision over a judge's item verdicts (P06 §3.2): no qualified judge -> UNVERIFIABLE; a critical item FAIL ->
    FAIL; a critical item not PASS -> UNVERIFIABLE; detail items never decide."""
    if not isinstance(result, dict) or not result.get("qualified"):
        why = result.get("reason", "none") if isinstance(result, dict) else "none"
        return "UNVERIFIABLE", f"no judge qualified for rubric family {oracle.get('family')!r}: {why}"
    got = result.get("items") if isinstance(result.get("items"), dict) else {}
    crit = [i["item"] for i in oracle.get("checklist") or [] if i.get("critical")]
    fail = [c for c in crit if got.get(c) == "FAIL"]
    if fail:
        return "FAIL", f"critical checklist items failed: {fail[:5]}"
    unv = [c for c in crit if got.get(c) != "PASS"]
    if unv:
        return "UNVERIFIABLE", f"critical checklist items not verified: {unv[:5]}"
    return "PASS", ""


def resource_verdict(limits, observations):
    """P10 Table 3: limits are product failures; a declared limit the adapter did not measure is UNVERIFIABLE."""
    for key, cls in LIMIT_KEYS.items():
        if key not in (limits or {}):
            continue
        vals = [x["observation"].get({"time_ms": "cost_ms", "memory_mb": "mem_mb"}[key]) for x in observations]
        if not vals or any(not isinstance(v, (int, float)) or isinstance(v, bool) or not math.isfinite(v) for v in vals):
            return "UNVERIFIABLE", None, f"{key} limit declared but not measured on every action"
        if max(vals) > limits[key]:
            return "FAIL", cls, f"{cls}: {key} {max(vals)} > {limits[key]}"
    return None, None, ""


def failure_class(verdict, observations):
    if verdict != "FAIL":
        return None
    for x in observations:
        o = x["observation"]
        if o.get("status") == "DOWN" or o.get("crash") or (o.get("code") or 0) >= 500 \
                or ((o.get("response") or {}).get("code") or 0) >= 500:
            return "RUNTIME_ERROR"
    return "WRONG_ANSWER"


def run_checks(act: Callable[[dict], dict], manifest: Mapping, judge=None, names: Iterable[str] | None = None,
               timing: Callable[..., tuple[str, str | None, str]] | None = None) -> list[dict]:
    """Execute every check of the manifest through the adapter and evaluate its oracle on the recorded observations. Black-box
    observations through public operations decide; white-box corroboration can only turn PASS into FAIL; resource limits turn PASS into
    FAIL (or UNVERIFIABLE when not measured). ``names``: the words of the approved criteria (:func:`words_of`), None when the caller has none.
    ``timing(check, observations, act)``: (verdict, failure class, why) of a PERFORMANCE check by a calibrated measurement
    (asmh.verify.product_timing), which every session of a control plane from phase 2 has (CR-0105)."""
    out, known = [], None if names is None else known_names(manifest, names)
    env = manifest.get("environment") if isinstance(manifest.get("environment"), dict) else {}
    env_limits = env.get("limits") or {}
    for c in manifest.get("checks") or []:
        observations, pub, nonpublic = [], PUBLIC_OPS.get(c.get("channel"), ()), []
        lim = dict(env_limits, **(c.get("limits") or {})) if isinstance(c.get("limits") or {}, dict) else env_limits
        timed = {"timed": True} if lim or (c.get("oracle") or {}).get("type") == "PERFORMANCE" else {}
        for a in c.get("actions") or []:
            a = dict(a) if isinstance(a, dict) else {"op": "invalid"}
            if a.get("op") not in pub:
                nonpublic.append(a.get("op"))
                continue
            o = act({**a, **timed})
            observations.append({"action": a, "observation": o, "t_ms": o.get("t_ms"), "latency_ms": o.get("latency_ms"),
                                 "unauthenticated": bool(a.get("unauthenticated"))})
        wb = []
        for a in c.get("corroborate") or []:
            if isinstance(a, dict) and a.get("op") in WHITE_BOX_OPS:
                wb.append({"action": dict(a), "observation": act(dict(a)), "t_ms": None, "latency_ms": None, "unauthenticated": False})
        cls, awaiting = None, None
        if nonpublic:
            v, why = "UNVERIFIABLE", f"trace has non-public actions {nonpublic} and is not reproducible through the public interface"
        elif (c.get("oracle") or {}).get("type") == "JUDGED":
            res = judge(c, observations + wb) if judge is not None else None
            v, why = judged_verdict(c["oracle"], res)
            awaiting = awaiting_review_of(res) if v == "UNVERIFIABLE" else None
        elif (c.get("oracle") or {}).get("type") == "PERFORMANCE" and timing is not None:
            v, cls, why = timing(c, observations, act)
        else:
            v, why = decide(c.get("oracle"), observations, known)
            ended = next((o for o in (x["observation"] for x in observations) if o.get("timed_out") is True or o.get("crash") is True), None)
            if v != "PASS" and ended is not None:                    # the product, not the adapter, left the oracle nothing (right) to read
                cls = "TIME_LIMIT" if ended.get("timed_out") is True else "RUNTIME_ERROR"
                v, why = "FAIL", f"{cls}: the command {'reached its timeout' if cls == 'TIME_LIMIT' else 'crashed'} ({why})"
        if v in ("PASS", "FAIL") and lim and observations:
            rv, rcls, rwhy = resource_verdict(lim, observations)
            if rv == "FAIL" and cls is None:
                v, why, cls = "FAIL", rwhy, rcls
            elif rv == "UNVERIFIABLE" and v == "PASS":
                v, why = "UNVERIFIABLE", rwhy
        wv = None
        if c.get("corroboration_oracle") is not None and wb:
            wv, wwhy = decide(c["corroboration_oracle"], wb)
            if v == "PASS" and wv == "FAIL":
                v, why = "FAIL", f"white-box inspection contradicts the observed behaviour: {wwhy}"
        out.append({"id": c.get("id"), "criteria": list(c.get("criteria") or []), "mandatory": c.get("mandatory", True),
                    "oracle": (c.get("oracle") or {}).get("type"), "verdict": v, "reason": why,
                    # cp30 (V06): the open human REVIEW request this UNVERIFIABLE check waits on (None: not waiting on one)
                    **({AWAITING_REVIEW: awaiting} if awaiting and v == "UNVERIFIABLE" else {}),
                    "white_box": {"inspections": len(wb), "verdict": wv}, "source": c.get("source", "QA_AUTHORED"),
                    "weight": c.get("weight", 1), "failure_class": cls or failure_class(v, observations),
                    "trace": [{"action": x["action"], "code": x["observation"].get("code"), "status": x["observation"].get("status")}
                              for x in observations]})
    return out


def execution_score(checks) -> float | None:
    """P10 §3.3: weighted pass fraction in [0, 1]; diagnostic only (the gate needs every mandatory obligation)."""
    ws = [c.get("weight", 1) for c in checks or []]
    if any(isinstance(w, bool) or not isinstance(w, (int, float)) or not math.isfinite(w) or w < 0 for w in ws):
        return None                                                       # registers STR-13: no score from weights it cannot read
    tot = sum(float(c.get("weight", 1)) for c in checks or [])
    return round(sum(float(c.get("weight", 1)) for c in checks or [] if c.get("verdict") == "PASS") / tot, 4) if tot else None


def criteria_partition(obs, manifest) -> dict:
    """P01 §3.4.3 / App. A.4: disjoint partition of the covered mandatory criteria into VERIFIED (every covering obligation ran in this
    session and PASSED) and GAP (with reasons); the planner hand-off lists them as preservation constraints and update targets."""
    res = {}
    for items in ((obs or {}).get("journeys") or [], (obs or {}).get("checks") or []):
        for r in items:
            if isinstance(r, dict):
                res[r.get("id")] = r
    claims: dict[str, list] = {}
    for items in (manifest.get("journeys") or [], manifest.get("checks") or []):
        for j in items:
            if not isinstance(j, dict) or not j.get("mandatory", True):
                continue
            for c in j.get("criteria") or []:
                claims.setdefault(c, []).append(j.get("id"))
    ver, gaps = [], []
    for c, ids in sorted(claims.items()):
        why = [f"{i}: {(res.get(i) or {}).get('verdict', 'MISSING')}" for i in ids if (res.get(i) or {}).get("verdict") != "PASS"]
        (gaps.append({"criterion": c, "reasons": why}) if why else ver.append(c))
    return {"verified": ver, "gaps": gaps, "planner_handoff": {"preservation_constraints": ver, "update_targets": [g["criterion"] for g in gaps]}}
