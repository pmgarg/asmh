#!/usr/bin/env python3
"""Generate K5 positive and negative examples (S0.1.2).

Writes asmh/schemas/examples/<schema-key>/{valid-min.json, valid-full.json, invalid-*.json} and
asmh/schemas/examples/manifest.json (expected outcome and, for generic negatives, the keyword that must fail).

Positive examples: a minimal instance (required members only) and a full instance (every declared property), each
built from the schema and then repaired against the real validator until it conforms; generation fails loudly if
an instance cannot be made valid. Negative examples: generic mutations per schema (missing required member, wrong
top-level type, undeclared member where additionalProperties is false, out-of-enum value, pattern and format
violations), one value with a final newline per pattern that ends the value and per format (P0C-06: Python's own `$` accepts
it, ECMA 262 and ajv do not), plus the baseline's conditional-rule audit counterexamples N01-N30 (validate_contracts.py cases()),
re-expressed as data. Output is deterministic; CI regenerates and fails on any diff.
"""
from __future__ import annotations

import argparse
import copy
import json
import os
import shutil
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from asmh.schemas.registry import k5  # noqa: E402

S = k5()
OUT = os.path.join(ROOT, "asmh", "schemas", "examples")
DG = "sha256:" + "0" * 64
TS = "2026-12-08T00:00:00.000Z"
ID = "tsk_01J00000000000000000000000"
PAT = {"^(sha256|sha384|sha512)[-:].+": "sha256:" + "0" * 64, "^ASM-[0-9]+$": "ASM-1", "^CAP-[0-9]+$": "CAP-1",
       "^CLM-[0-9]+$": "CLM-1", "^C[0-2][0-9]$": "C09", "^IF-[A-Z0-9_-]+$": "IF-LOGIN", "^RB-[A-Z0-9_-]+$": "RB-1",
       "^RN-[0-9]+$": "RN-1", "^ST-[0-9]+$": "ST-1", "^TO-[A-Z0-9_-]+$": "TO-1", "^[0-9]+-[0-9]+$": "1-10",
       "^[0-9a-f]{40}$": "a" * 40, "^[PTRGAWQIL][0-9]{2}$": "T01",
       "^[a-z]{3}_[0-9A-HJKMNP-TV-Z]{26}$": ID, "^req_[0-9A-HJKMNP-TV-Z]{26}\\.AC[0-9]+$": "req_01J00000000000000000000000.AC1",
       "^sha256:[0-9a-f]{64}$": DG, "^t_[0-9a-f]{12}$": "t_0123456789ab", "^unit_[0-9]{3,}$": "unit_001",
       "^wp_[a-z0-9_]+$": "wp_core", "^[0-9]+\\.[0-9]+$": "1.0"}
DEL = "__DEL__"


def _lookup(res, ref):
    """Resolve ref against the current base; a subschema taken out of its document (validator error context)
    may carry document-relative refs ('#/$defs/x') of common.schema.json, so fall back to that document."""
    from referencing.exceptions import Unresolvable
    try:
        return res.lookup(ref)
    except Unresolvable:
        if ref.startswith("#"):
            return S.registry.resolver(base_uri=S.schema_id("common.schema.json")).lookup(ref)
        raise


class Gen:
    def __init__(self, full: bool):
        self.full = full

    def gen(self, sch, res, d=0):
        if d > 30 or not isinstance(sch, dict):
            return None
        if "$ref" in sch:
            r = _lookup(res, sch["$ref"])
            base = self.gen(r.contents, r.resolver, d + 1)
            rest = {k: v for k, v in sch.items() if k not in ("$ref", "description", "title", "$comment")}
            if rest and isinstance(base, dict):
                ex = self.gen(rest, res, d + 1)
                if isinstance(ex, dict):
                    base.update(ex)
            return base
        if "const" in sch:
            return copy.deepcopy(sch["const"])
        if "enum" in sch:
            return copy.deepcopy(sch["enum"][0])
        sch = dict(sch)
        for sub in sch.get("allOf", []):
            if "if" in sub:
                continue
            if "properties" in sub:
                sch["properties"] = {**sch.get("properties", {}), **sub["properties"]}
            if "required" in sub:
                sch["required"] = list(sch.get("required", [])) + sub["required"]
            if "$ref" in sub and "type" not in sch:
                r = res.lookup(sub["$ref"])
                return self.gen(r.contents, r.resolver, d + 1)
        for alt in ("oneOf", "anyOf"):
            if alt in sch and "type" not in sch and "properties" not in sch:
                return self.gen(sch[alt][0], res, d + 1)
        t = sch.get("type")
        if isinstance(t, list):
            t = next((x for x in t if x != "null"), t[0])
        if t is None and "properties" in sch:
            t = "object"
        if t == "object":
            props = sch.get("properties", {})
            keys = list(sch.get("required", []))
            if self.full and d < 12:
                keys += [k for k in props if k not in keys]
            o = {}
            for k in keys:
                v = self.gen(props.get(k, {}), res, d + 1)
                o[k] = v
            ap = sch.get("additionalProperties")
            i = 0
            while len(o) < sch.get("minProperties", 0):
                o[f"key{i}"] = self.gen(ap, res, d + 1) if isinstance(ap, dict) else "x"
                i += 1
            return o
        if t == "array":
            n = max(sch.get("minItems", 0), 1 if self.full and d < 12 else 0)
            items = [self.gen(sch.get("items", {}), res, d + 1) for _ in range(n)]
            if sch.get("uniqueItems") and len(items) > 1:
                items = items[:1]
            return items
        if t == "string":
            if "pattern" in sch:
                return PAT.get(sch["pattern"], "x")
            f = sch.get("format")
            if f == "date-time":
                return TS
            if f == "uri":
                return "https://example.invalid/x"
            return "x" * max(1, sch.get("minLength", 1))
        if t == "integer":
            if "exclusiveMinimum" in sch:
                return int(sch["exclusiveMinimum"]) + 1
            return max(sch.get("minimum", 1), 0)
        if t == "number":
            if "exclusiveMinimum" in sch:
                return sch["exclusiveMinimum"] + 1
            return sch.get("minimum", 0)
        if t == "boolean":
            return False
        if t == "null":
            return None
        return {}

    def instance(self, key):
        s = S.schema(key)
        return self.gen(s, S.registry.resolver(base_uri=s["$id"]))


def declared_props(key, ptr):
    """Merged `properties` declared for the object at instance pointer ptr (following $ref, allOf and items)."""
    res = S.registry.resolver(base_uri=S.schema_id(key))
    nodes = [(S.schema(key), res)]
    for part in [x for x in ptr.split("/") if x]:
        nxt = []
        for sch, r in _expand(nodes):
            if part.isdigit() and isinstance(sch.get("items"), dict):
                nxt.append((sch["items"], r))
            elif part in sch.get("properties", {}):
                nxt.append((sch["properties"][part], r))
        nodes = nxt
    props = {}
    for sch, r in _expand(nodes):
        for k, v in sch.get("properties", {}).items():
            if k not in props or not props[k]:
                props[k] = (v, r)
    return props


def _expand(nodes):
    out = []
    for sch, r in nodes:
        if not isinstance(sch, dict):
            continue
        if "$ref" in sch:
            rr = _lookup(r, sch["$ref"])
            out += _expand([(rr.contents, rr.resolver)])
        out.append((sch, r))
        for sub in sch.get("allOf", []):
            out += _expand([(sub, r)])
    return out


def satisfy_anyof(key, node, ptr, alts):
    """Try to satisfy one anyOf/oneOf branch by adding the members it requires to the existing object."""
    from jsonschema import Draft202012Validator as V
    if not isinstance(node, dict):
        return None
    props = declared_props(key, ptr)
    g = Gen(False)
    for alt in alts:
        if not isinstance(alt, dict):
            continue
        cand = copy.deepcopy(node)
        for name in alt.get("required", []):
            if name not in cand and name in props:
                cand[name] = g.gen(props[name][0], props[name][1])
        for name, sub in alt.get("properties", {}).items():
            if isinstance(sub, dict) and sub.get("minItems") and name in props:
                decl, r = props[name]
                while "$ref" in decl and "items" not in decl:
                    rr = _lookup(r, decl["$ref"]); decl, r = rr.contents, rr.resolver
                cur = cand.get(name) if isinstance(cand.get(name), list) else []
                while len(cur) < sub["minItems"]:
                    cur.append(g.gen(decl.get("items", {}), r))
                cand[name] = cur
        if V(alt, registry=S.registry).is_valid(cand):
            return cand
    return None


def merge(a, b):
    a = copy.deepcopy(a)
    for k, v in b.items():
        if v == DEL:
            a.pop(k, None)
        elif isinstance(v, dict) and isinstance(a.get(k), dict):
            a[k] = merge(a[k], v)
        else:
            a[k] = copy.deepcopy(v)
    return a


def _get(o, ptr):
    for p in [x for x in ptr.split("/") if x]:
        o = o[int(p)] if isinstance(o, list) else o[p]
    return o


def _set(o, ptr, v):
    parts = [x for x in ptr.split("/") if x]
    if not parts:
        return v
    parent = _get(o, "/".join(parts[:-1]))
    last = parts[-1]
    if isinstance(parent, list):
        parent[int(last)] = v
    else:
        parent[last] = v
    return o


def _del(o, ptr):
    parts = [x for x in ptr.split("/") if x]
    parent = _get(o, "/".join(parts[:-1]))
    if isinstance(parent, list):
        parent.pop(int(parts[-1]))
    else:
        parent.pop(parts[-1], None)
    return o


def repair(key, inst, budget=200, pinned=()):
    """Error-driven repair against the real validator: fill missing required members, take an allowed value for
    enum/const/type errors, drop members a conditional forbids. Every step is re-validated; nothing is accepted
    without a clean validation."""
    v = S.validator(key)
    seen = set()
    for _ in range(budget):
        errs = list(v.iter_errors(inst))
        if not errs:
            return inst
        free = [x for x in errs if "/" + "/".join(str(p) for p in x.absolute_path) not in pinned]
        if not free:
            break
        e = min(free, key=lambda x: len(list(x.absolute_path)))
        ptr = "/" + "/".join(str(p) for p in e.absolute_path)
        sig = (ptr, e.validator, json.dumps(e.validator_value, sort_keys=True, default=str)[:200], json.dumps(inst, sort_keys=True)[:4000])
        if sig in seen:
            break
        seen.add(sig)
        res = S.registry.resolver(base_uri=S.schema_id(key))
        g = Gen(False)
        if e.validator == "required":
            missing = e.message.split("'")[1]
            sub = e.schema.get("properties", {}).get(missing, {})
            if not sub:
                # property declared elsewhere (allOf/then branch); find a declaration in the parent schema
                for part in e.schema.get("allOf", []) + [e.schema.get("then", {})]:
                    sub = part.get("properties", {}).get(missing, sub) if isinstance(part, dict) else sub
            target = _get(inst, ptr)
            target[missing] = g.gen(sub, res)
        elif e.validator == "enum":
            inst = _set(inst, ptr, copy.deepcopy(e.validator_value[0]))
        elif e.validator == "const":
            inst = _set(inst, ptr, copy.deepcopy(e.validator_value))
        elif e.validator in ("additionalProperties", "unevaluatedProperties", "not", "false"):
            if ptr == "/" or e.validator in ("additionalProperties", "unevaluatedProperties"):
                extra = [k for k in _get(inst, ptr) if k not in e.schema.get("properties", {})]
                for k in extra:
                    _get(inst, ptr).pop(k)
            else:
                inst = _del(inst, ptr)
        elif e.validator == "minProperties":
            obj = _get(inst, ptr); ap = e.schema.get("additionalProperties"); i = 0
            while len(obj) < e.validator_value:
                obj[f"key{i}"] = g.gen(ap, res) if isinstance(ap, dict) else "x"; i += 1
        elif e.validator == "minItems":
            arr = _get(inst, ptr)
            item = g.gen(e.schema.get("items", {}), res)
            arr.extend(copy.deepcopy(item) for _ in range(e.validator_value - len(arr)))
        elif e.validator == "maxItems":
            del _get(inst, ptr)[e.validator_value:]
        elif e.validator in ("type", "pattern", "format", "minLength", "maxLength", "minimum", "maximum",
                             "exclusiveMinimum", "exclusiveMaximum", "oneOf", "anyOf", "contains", "uniqueItems"):
            if e.validator == "contains":
                _get(inst, ptr).append(g.gen(e.validator_value, res))
            elif e.validator == "uniqueItems":
                del _get(inst, ptr)[1:]
            elif e.validator in ("maximum", "minimum"):
                inst = _set(inst, ptr, e.validator_value)
            elif e.validator == "exclusiveMinimum":
                inst = _set(inst, ptr, e.validator_value + 1)
            elif e.validator == "exclusiveMaximum":
                inst = _set(inst, ptr, e.validator_value - 1)
            elif e.validator in ("anyOf", "oneOf") and isinstance(_get(inst, ptr), dict) and \
                    satisfy_anyof(key, _get(inst, ptr), ptr, e.validator_value) is not None:
                inst = _set(inst, ptr, satisfy_anyof(key, _get(inst, ptr), ptr, e.validator_value))
            else:
                alt = e.schema.get("oneOf") or e.schema.get("anyOf")
                new = g.gen(alt[min(1, len(alt) - 1)] if alt and e.validator in ("oneOf", "anyOf") and _get(inst, ptr) == g.gen(alt[0], res) else (alt[0] if alt else e.schema), res)
                if new == _get(inst, ptr) and ptr != "/":
                    inst = _del(inst, ptr)
                else:
                    inst = _set(inst, ptr, new)
        else:
            break
    return inst if S.is_valid(key, inst) else None


# Conditional-rule negatives from the baseline (design/baseline/tools/validate_contracts.py cases()) as data:
# (id, schema key, merge applied to the minimal valid example). FIXUPS give the valid base where a rule needs more
# than the minimum.
FIXUPS = {
    "artifacts/harness-optimization-candidate.schema.json": {"decision": "ABSTAIN", "abstain_route": "HUMAN", "promotion": "REJECT"},
    "artifacts/impact-analysis-report.schema.json": {"completeness": "APPROXIMATE", "verification_scope": "FULL_SUITE"},
    "artifacts/repro-validation-report.schema.json": {"report_type": "RUNTIME_VALIDATION", "runtime_checks": [{"check": "INSTALL", "outcome": "PASS", "log_digest": DG}]},
    "artifacts/rubric-score.schema.json": {"verdict": "FAIL"},
    "artifacts/judge-calibration-report.schema.json": {"status": "INVALID_RUN", "invalid_reasons": ["calibration set below the required size"], "submitted": {}},
    "artifacts/scientific-replay-record.schema.json": {"verdict": "NOT_REPRODUCED"},
    "entities/approval.schema.json": {"record_type": "APPROVAL", "state": "REQUESTED"},
    "entities/constraint.schema.json": {"check_kind": "MANUAL"},
    "entities/task.schema.json": {"kind": "DISCOVERY", "role": "planner", "authorization_basis": {"kind": "PROJECT_REQUEST", "request_ref": {"artifact_id": "art_01J00000000000000000000000", "digest": DG}}},
    "entities/verification-evidence.schema.json": {"scope": "CONSTRAINTS"},
    "events/event.schema.json": {"transition_id": "T01"},
    "events/proposal.schema.json": {"kind": "memory.propose", "body": {"entry_kind": "LESSON", "text": "x", "origin_run": ID, "data_class": "SPEC"}},
    "policy/decision-input.schema.json": {"subject": {"kind": "human"}},
    "proposals/requirement-draft.schema.json": {"source_refs": [{"source_id": "s1", "kind": "SECTION", "value": "1"}]},
    "proposals/rubric-score-submit.schema.json": {"score": {"verdict": "FAIL"}},
    "runtime/heartbeat-ack.schema.json": {"expires_at": TS},
    "runtime/proposal-ack.schema.json": {"committed": {"entity": "Task", "id": ID, "version": 1}},
    "runtime/run-result.schema.json": {"commit": "a" * 40},
}
D = "policy/decision.schema.json"
DI = "policy/decision-input.schema.json"
ASK = {"approval_kind": "ASK", "required_role": "owner", "expires_in_s": 60}
CONDITIONAL = [
    ("N01-allow-with-ask", D, {"ask": ASK}),
    ("N02-modify-without-action", D, {"decision": "MODIFY"}),
    ("N03-ask-with-defer", D, {"decision": "ASK", "ask": ASK, "defer": {"until_condition": "x", "recheck_after_s": 5}}),
    ("N04-decision-without-params-digest", D, {"params_digest": DEL}),
    ("N05-agent-subject-without-fencing", DI, {"subject": {"kind": "agent_role", "run_id": ID, "task_id": ID, "task_kind": "IMPLEMENTATION"}}),
    ("N06-cancel-result-forced-string", "runtime/cancel-result.schema.json", {"terminated": "forced"}),
    ("N07-run-result-failed-without-failure", "runtime/run-result.schema.json", {"status": "FAILED", "failure": DEL}),
    ("N08-run-result-completed-without-commit", "runtime/run-result.schema.json", {"commit": DEL}),
    ("N09-heartbeat-without-lease", "runtime/heartbeat.schema.json", {"lease_id": DEL}),
    ("N10-heartbeat-ack-ok-without-expiry", "runtime/heartbeat-ack.schema.json", {"expires_at": DEL}),
    ("N11-claim-supported-without-checker", "artifacts/claim-ledger.schema.json", {"claims": [{"id": "CLM-1", "statement": "s", "materiality": "DECISIVE", "supporting": [], "contradicting": [], "applicability": {"match": "MATCH"}, "status": "SUPPORTED"}]}),
    ("N12-approximate-impact-selected-scope", "artifacts/impact-analysis-report.schema.json", {"verification_scope": "SELECTED"}),
    ("N13-trace-link-validated-by-agent", "artifacts/trace-link.schema.json", {"validation": {"status": "VALIDATED", "by": {"kind": "agent_role", "id": "builder"}}}),
    ("N14-optimiser-proceeds-on-model-capability", "artifacts/harness-optimization-candidate.schema.json", {"root_cause": "MODEL_CAPABILITY", "decision": "PROCEED"}),
    ("N15-unknown-diagnosis-repairs", "artifacts/diagnosis.schema.json", {"recovery_class": "UNKNOWN", "recovery_action": "REPAIR"}),
    ("N16-pre-spec-task-rw-workspace", "runtime/start-request.schema.json", {"task_kind": "DISCOVERY", "workspace": {"mode": "rw"}}),
    ("N17-rubric-score-without-evidence", "artifacts/rubric-score.schema.json", {"items": [{"item": "RB-1", "score": 7, "verdict": "PASS", "evidence": [], "rationale": "r"}]}),
    ("N18-complete-coverage-with-gaps", "artifacts/design-coverage-report.schema.json", {"verdict": "COMPLETE", "criteria_without_interface": ["req_01J00000000000000000000000.AC1"]}),
    ("N19-reproduced-without-expert", "artifacts/scientific-replay-record.schema.json", {"verdict": "REPRODUCED", "expert_review": DEL}),
    ("N20-implementation-on-project-request", "entities/task.schema.json", {"kind": "IMPLEMENTATION", "role": "builder", "acceptance_criteria_refs": ["req_01J00000000000000000000000.AC1"], "requirement_refs": [{"id": ID, "version": 1}]}),
    ("N21-approval-with-waiver-state", "entities/approval.schema.json", {"state": "ACTIVE", "approver": {"id": "u1", "kind": "human"}, "decided_at": TS}),
    ("N22-criterion-evidence-without-criterion", "entities/verification-evidence.schema.json", {"scope": "CRITERION", "subject": {"requirement": {"id": ID, "version": 1}}}),
    ("N23-restart-without-restart-of", "entities/execution-run.schema.json", {"mode": "RESTART", "restart_of": DEL}),
    ("N24-trace-complete-with-blocking", "artifacts/trace-validation-report.schema.json", {"verdict": "COMPLETE", "blocking_findings": 1}),
    ("N25-proposal-body-of-other-kind", "events/proposal.schema.json", {"kind": "merge.request"}),
    ("N26-research-outcome-without-reason", "artifacts/research-plan.schema.json", {"outcome": "SUFFICIENT", "stopping_reason": DEL}),
    ("N27-requirement-draft-unsourced", "proposals/requirement-draft.schema.json", {"source_refs": [], "assumption_ids": []}),
    ("N28-promotion-with-failed-security-suite", "artifacts/harness-optimization-candidate.schema.json", {"decision": "PROCEED", "root_cause": "HARNESS_DEFECT", "change": {}, "predicted_fixes": [], "predicted_regressions": [], "promotion": "PROMOTE", "approval_id": ID, "model_specific": False, "min_meaningful_improvement": 0.03, "results": {"security_regression_suite": "FAIL"}}),
    ("N29-usage-without-cache-split", "artifacts/usage-record.schema.json", {"tokens": {"input_cache_read": DEL}}),
    ("N30-eval-scoring-without-cumulative", "artifacts/eval-manifest.schema.json", {"scoring": {"cumulative_regression": DEL}}),
]


def base_example(key):
    inst = Gen(False).instance(key)
    if key in FIXUPS and isinstance(inst, dict):
        inst = merge(inst, FIXUPS[key])
    return repair(key, inst)


def resolved_top(key):
    s = S.schema(key)
    while "$ref" in s and "properties" not in s:
        s = S.registry.resolver(base_uri=S.schema_id(key)).lookup(s["$ref"]).contents
    return s


def generic_negatives(key, base):
    s = resolved_top(key)
    out = []
    if isinstance(base, dict) and (s.get("type") == "object" or "properties" in s):
        out.append(("wrong-top-level-type", [base], "type"))
        req = list(s.get("required", []))
        if req:
            out.append((f"missing-required-{req[0]}", merge(base, {req[0]: DEL}), "required"))
        if s.get("additionalProperties") is False:
            out.append(("undeclared-member", merge(base, {"zz_undeclared": 1}), "additionalProperties"))
        for name, sub in s.get("properties", {}).items():
            if name in base and isinstance(sub, dict) and "enum" in sub:
                out.append((f"out-of-enum-{name}", merge(base, {name: "__NOT_IN_ENUM__"}), "enum"))
                break
        for name, sub in s.get("properties", {}).items():
            if name in base and isinstance(sub, dict) and "pattern" in sub and sub.get("type") == "string":
                out.append((f"pattern-{name}", merge(base, {name: "!!not matching!!"}), "pattern"))
                break
        for name in base:
            sub = s.get("properties", {}).get(name, {})
            if "$ref" in sub and sub["$ref"].endswith("/timestamp"):
                out.append((f"format-date-time-{name}", merge(base, {name: "11 Dec 2026"}), "format"))
                break
    return out


def _strings(o, ptr=""):
    items = o.items() if isinstance(o, dict) else enumerate(o) if isinstance(o, list) else ()
    for k, v in sorted(items, key=lambda kv: str(kv[0])):
        if isinstance(v, str):
            yield f"{ptr}/{k}"
        else:
            yield from _strings(v, f"{ptr}/{k}")


def newline_negatives(key, inst, seen):
    """The instance with one string ended by a newline, for each pattern or format not in `seen` that this breaks."""
    out = []
    for ptr in _strings(inst):
        bad = _set(copy.deepcopy(inst), ptr, _get(inst, ptr) + "\n")
        errs = list(S.validator(key).iter_errors(bad))
        rules = {(e.validator, e.validator_value) for e in errs if e.validator in ("pattern", "format")}
        if len(errs) == 1 and rules and not rules & seen:
            seen |= rules
            out.append((f"newline-{ptr.strip('/').replace('/', '-')}", bad, errs[0].validator))
    return out


def rules_that_end_a_value(sch):
    """Every pattern ending in `$` and both formats, as the schemas state them."""
    if isinstance(sch, dict):
        if isinstance(sch.get("pattern"), str) and sch["pattern"].endswith("$"):
            yield "pattern", sch["pattern"]
        if sch.get("format") in ("date-time", "uri"):
            yield "format", sch["format"]
    for v in sch.values() if isinstance(sch, dict) else sch if isinstance(sch, list) else ():
        yield from rules_that_end_a_value(v)


def main():
    # V-IA-03: an unknown argument is refused, never a rewrite
    argparse.ArgumentParser(description="Write the K5 examples (the folder is made anew)").parse_args()
    if os.path.isdir(OUT):
        shutil.rmtree(OUT)
    manifest = {"generator": "tools/gen_k5_examples.py", "schemas": {}}
    failures = []
    bases = {}
    ended = set()
    for key in S.keys():
        stem = key[: -len(".schema.json")]
        d = os.path.join(OUT, stem)
        os.makedirs(d, exist_ok=True)
        entry = {"valid": [], "invalid": []}
        base = base_example(key)
        full = repair(key, Gen(True).instance(key))
        if base is None:
            failures.append(f"{key}: no valid minimal example")
            continue
        bases[key] = base
        for name, inst in (("valid-min", base), ("valid-full", full)):
            if inst is None:
                continue
            json.dump(inst, open(os.path.join(d, name + ".json"), "w"), indent=1, sort_keys=True)
            entry["valid"].append(name + ".json")
        for name, inst, kw in generic_negatives(key, base):
            json.dump(inst, open(os.path.join(d, f"invalid-{name}.json"), "w"), indent=1, sort_keys=True)
            entry["invalid"].append({"file": f"invalid-{name}.json", "keyword": kw})
        for name, inst, kw in newline_negatives(key, full or base, ended):
            json.dump(inst, open(os.path.join(d, f"invalid-{name}.json"), "w"), indent=1, sort_keys=True)
            entry["invalid"].append({"file": f"invalid-{name}.json", "keyword": kw})
        manifest["schemas"][key] = entry
    for cid, key, patch in CONDITIONAL:
        inst = merge(bases[key], patch)
        stem = key[: -len(".schema.json")]
        fn = f"invalid-{cid}.json"
        json.dump(inst, open(os.path.join(OUT, stem, fn), "w"), indent=1, sort_keys=True)
        manifest["schemas"][key]["invalid"].append({"file": fn, "keyword": None, "audit_case": cid.split("-")[0]})
    import k5_conditional_cases as C
    rules_total, uncovered = 0, []
    for key in S.keys():
        stem = key[: -len(".schema.json")]
        cases, unc = C.build(S, key, bases[key], Gen, repair)
        rules_total += len(list(C.rules(S.schema(key))))
        uncovered += [{"schema": key, "rule": r, "reason": why} for r, why in unc]
        manifest["schemas"][key]["conditional"] = []
        for cid, inst, expect, rule in cases:
            fn = f"cond-{cid}.json"
            json.dump(inst, open(os.path.join(OUT, stem, fn), "w"), indent=1, sort_keys=True)
            manifest["schemas"][key]["conditional"].append({"file": fn, "expect_valid": expect, "rule": rule})
    without = sorted({r for k in S.keys() for r in rules_that_end_a_value(S.schema(k))} - ended)
    failures += [f"no newline example for {kind} {value}" for kind, value in without]
    manifest["conditional_rules"] = {"total": rules_total, "uncovered": uncovered}
    print(f"conditional rules {rules_total}, uncovered {len(uncovered)}")
    json.dump(manifest, open(os.path.join(OUT, "manifest.json"), "w"), indent=1, sort_keys=True)
    nv = sum(len(e["valid"]) for e in manifest["schemas"].values())
    ni = sum(len(e["invalid"]) for e in manifest["schemas"].values())
    print(f"schemas {len(manifest['schemas'])}/{len(S.keys())}, valid examples {nv}, invalid examples {ni}")
    nofull = [k for k, e in manifest["schemas"].items() if "valid-full.json" not in e["valid"]]
    print("no full example:", len(nofull), nofull[:10])
    for f in failures:
        print("FAIL", f)
    return 1 if failures or uncovered else 0


if __name__ == "__main__":
    sys.exit(main())
