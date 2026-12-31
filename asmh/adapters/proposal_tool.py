"""Proposal tools for agent runtimes (S1.6.2, S1.6.6; FR-RT-12, FR-RT-14; A-PRN-1; LLD C02.9, C11.2).

A proposal is the only way an agent asks for a state change. The runtime offers the model one harness tool,
`propose` (FR-RT-12: with the five file/shell tools, six in all):

* `propose(kind, schema_only=true)`: the K5 body schema of one kind, self-contained (every `$ref` copied into
  `$defs`), so the model sees exactly what the control plane will validate; nothing is sent;
* `propose(kind, body, target?, rationale?)`: the runtime fills the envelope (proposal id, run, lease, fencing token,
  task, idempotency key), posts it to the run's B2 proposals endpoint and returns the K1 proposal-ack. A refusal for
  the body's schema (NOT_SENT by the shim's K5 check, or REJECTED with `schema:` errors) carries the kind's schema.

Only the kinds proposal-kinds.yaml lists for the run's (role, task kind) are offered (`kinds_for`). This module
decides nothing: the control plane's proposal pipeline validates the envelope and body, the run and its lease, the
(role, task kind) pair, the K6 `proposal.commit` decision and the owner's semantic checks (C02.9), so a kind offered
here can still be refused there. The envelope's identifiers are a function of (run, kind, target, body,
rationale): the same
proposal sent twice in one run is one proposal (the endpoint answers DUPLICATE), never two commits."""
from __future__ import annotations

from collections.abc import Collection

import copy
import hashlib
import json
import posixpath
import re
from functools import lru_cache
from importlib import resources
from typing import Any, Mapping

from asmh.core.api import RUNTIME_PHASE, added_body_schema, changed_body_key, proposal_kinds
from asmh.core.interfaces import ValidationError, new_id
from asmh.schemas import k5, overlays, validator_for

DIALECT = "https://json-schema.org/draft/2020-12/schema"
# FR-RT-12 (owner, 2026-12-24; CR-0049): a builder is offered at most six tools, so the body schema of a kind is a
# request of `propose` itself (`schema_only: true`), and a schema-invalid proposal's refusal carries that schema.
TOOL_NAMES = ("propose",)


def _contract(phase: int = RUNTIME_PHASE) -> dict[str, Any]:
    return proposal_kinds(phase)


def kinds_for(role: str, task_kind: str, composed: Collection[str] | None = None, *, phase: int = RUNTIME_PHASE) -> list[str]:
    """The proposal kinds a run of (role, task kind) may submit, in contract order. With `composed` (the kinds the
    plane's proposal pipeline has a committer for), only those: a kind nobody commits in this phase is refused at run
    time (fail closed), so it is never offered (real-model run 5: research_evidence.add)."""
    return [k for k, v in _contract(phase).items() if role in v.get("roles", ()) and task_kind in v.get("task_kinds", ())
            and (composed is None or k in composed)]


def schema_key(kind: str) -> str:
    if not isinstance(kind, str) or (kind not in _contract() and added_body_schema(kind) is None):
        raise ValidationError(f"unknown proposal kind {kind!r}")
    return "proposals/" + kind.replace(".", "-").replace("_", "-") + ".schema.json"


def _def_name(key: str, pointer: str) -> str:
    stem = key.removesuffix(".schema.json")
    return re.sub(r"[^A-Za-z0-9]+", "_", f"{stem}{pointer}").strip("_")


# Approved-in-flight body overlays the control plane validates instead of the frozen K5 body (workstream A's
# split_planning_proposal): kind -> (package, resource). The overlay's relative references resolve as if it sat next
# to the frozen body schema.
OVERLAYS = {"task_graph.update": ("asmh.sched", "contracts/task-graph-update.cr-0013.schema.json")}


def _overlay(kind: str) -> dict[str, Any] | None:
    spec = OVERLAYS.get(kind)
    if spec is None:
        return added_body_schema(kind)
    try:
        src = resources.files(spec[0]).joinpath(*spec[1].split("/"))
        return json.loads(src.read_text(encoding="utf-8"))
    except (FileNotFoundError, ModuleNotFoundError):
        return None


# Approved-in-flight overlays of a referenced K5 artifact (CR-0020, workstream D's asmh.verify.api.overlay_schemas):
# frozen key -> overlay key. A body schema that references the frozen artifact shows the overlay instead, so the
# agent's schema (`propose` with `schema_only: true`) lists the startup-setting fields the control plane accepts.
REF_OVERLAYS = {"artifacts/design-compilation.schema.json": "artifacts/design-compilation.cr-0020.schema.json",
                "artifacts/protected-test.schema.json": "artifacts/protected-test.cr-0020.schema.json"}


def _ref_overlay(key: str) -> dict[str, Any] | None:
    """The overlay in force for the referenced K5 artifact `key`, or None (no overlay, or D's module not importable,
    as in the Pi sandbox; run configs are built on the host)."""
    if key not in REF_OVERLAYS:
        return None
    try:
        from asmh.verify.api import overlay_schemas
    except ImportError:
        return None
    return overlay_schemas().get(REF_OVERLAYS[key])


@lru_cache(maxsize=None)
def overlay_validator(kind: str):
    """Validator of the overlay in force for `kind` (resolving its references in K5), or None."""
    ov = _overlay(kind)
    return None if ov is None else validator_for(ov, registry=k5().registry)


def _controller_only(schema: Any) -> bool:
    der = schema.get("x-asmh-derived") if isinstance(schema, dict) else None
    return isinstance(der, dict) and der.get("agent_may_set") is None


@lru_cache(maxsize=None)
def _body_schema(kind: str, frozen: bool = False, changed: str | None = None) -> str:
    """Self-contained copy of the kind's body schema (its overlay when one is in force, unless `frozen`): every
    reference (other files, local `$defs`) becomes an entry of the root `$defs` and a `#/$defs/<name>` reference, so
    recursive definitions stay exact. Unless `frozen`, a field that only the control plane sets (SR-00, SW4-09) is left
    out: an agent that sends one is refused, so it is not offered. `changed`: the key of an approved addition to the body."""
    schemas = k5() if changed is None else overlays.k5_with_overlays()
    root_key = changed or schema_key(kind)
    root = None if frozen else _overlay(kind)
    defs: dict[str, Any] = {}

    def target(base_key: str, ref: str) -> tuple[str, str]:
        file, _, frag = ref.partition("#")
        key = posixpath.normpath(posixpath.join(posixpath.dirname(base_key), file)) if file else base_key
        return schemas.key_for(key), frag

    def node_at(key: str, pointer: str) -> Any:
        node: Any = (None if frozen else _ref_overlay(key)) or schemas.schema(key)
        for part in [p for p in pointer.split("/") if p]:
            node = node[part.replace("~1", "/").replace("~0", "~")]
        return node

    def rewrite(node: Any, base_key: str) -> Any:
        if isinstance(node, dict):
            out = {}
            for k, v in node.items():
                if k == "$ref" and isinstance(v, str):
                    key, ptr = target(base_key, v)
                    name = _def_name(key, ptr)
                    if name not in defs:
                        defs[name] = None                       # reserve first: recursive references terminate
                        defs[name] = rewrite(_strip(node_at(key, ptr)), key)
                    out[k] = f"#/$defs/{name}"
                elif k in ("$defs", "$id", "$schema"):
                    continue                                    # local $defs are reached through references only
                elif k == "properties" and isinstance(v, dict) and not frozen:
                    out[k] = {n: rewrite(s, base_key) for n, s in v.items() if not _controller_only(s)}
                else:
                    out[k] = rewrite(v, base_key)
            return out
        if isinstance(node, list):
            return [rewrite(v, base_key) for v in node]
        return node

    body = rewrite(_strip(root if root is not None else schemas.schema(root_key)), root_key)
    out = {"$schema": DIALECT, **body}
    if defs:
        out["$defs"] = dict(sorted(defs.items()))
    return json.dumps(out, sort_keys=True)


def _strip(node: Any) -> Any:
    if isinstance(node, dict):
        return {k: v for k, v in node.items() if k not in ("$id", "$schema")}
    return copy.deepcopy(node)


def body_schema(kind: str, *, frozen: bool = False, phase: int = RUNTIME_PHASE) -> dict[str, Any]:
    return json.loads(_body_schema(kind, frozen, None if frozen else changed_body_key(kind, phase)))


def proposal_config(role: str, task_kind: str, composed: Collection[str] | None = None, *, phase: int = RUNTIME_PHASE) -> dict[str, Any]:
    """The runtime-config entries for the proposal tools of one run (empty kinds: the tools are not offered)."""
    kinds = kinds_for(role, task_kind, composed, phase=phase)
    return {"proposal_kinds": kinds, "proposal_schemas": {k: body_schema(k, phase=phase) for k in kinds}}


def envelope_ids(run_id: str, kind: str, target: Mapping[str, Any], body: Mapping[str, Any],
                 rationale: str | None = None, refused: int = 0) -> tuple[str, str]:
    """(proposal_id, idempotency_key) as a function of the run and everything the message carries: the endpoint
    answers a reused key with a different request with 409, (reason IDEMPOTENCY_KEY_REUSED), which refuses that delivery only (sdk.lease_lost).
    `refused`: how often the control plane has REJECTED exactly this in this run. A delivery repeated by the shim keeps its key; the same
    proposal sent again after a refusal is a new request, because its cause may lie elsewhere and be put right by now (FR-13-4)."""
    canon = json.dumps({"kind": kind, "target": target, "body": body, "rationale": rationale, **({"refused": refused} if refused else {})}, sort_keys=True,
                       separators=(",", ":"),
                       ensure_ascii=False)
    h = hashlib.sha256(f"{run_id}\0{canon}".encode()).digest()
    return new_id("prp", ms=int.from_bytes(h[10:16], "big"), rand=h[:10]), f"{run_id}:prp:{h.hex()[:32]}"


def default_target(kind: str) -> dict[str, Any]:
    return {"entity": kind.split(".", 1)[0]}


# Proposal fields that carry a file the run hands back (run 11): the run writes the file with write_file at
# outputs/<name> and puts the placeholder {{output:<name>}} in the field; the runtime uploads the file and puts its
# content digest there. Equivalent search: protected_test.submit and research_report.submit (phase 2, S2.7.3) are
# the kinds whose committers read run outputs.
OUTPUT_FIELDS: dict[str, tuple[tuple[str, ...], ...]] = {"protected_test.submit": (("test", "body", "content_digest"),),
                                                         "research_report.submit": (("report", "body_digest"),)}


def output_howto(kind: str) -> str | None:
    """The instruction for a kind's output fields (None: it has none)."""
    fields = OUTPUT_FIELDS.get(kind) if isinstance(kind, str) else None
    if not fields:
        return None
    names = ", ".join("`" + ".".join(f) + "`" for f in fields)
    return (f"`{kind}` hands back a file: write it with the `write_file` tool at the relative path `outputs/<name>` "
            f"(for example `outputs/test_approve.py`; nothing else you write leaves the sandbox), then set {names} to "
            "the literal text `{{output:<name>}}` (for example `{{output:test_approve.py}}`). The harness uploads "
            "that file and puts its sha256 digest in the field. Never compute or type a digest yourself: a digest "
            "that matches no file you wrote to outputs/ is refused.")


def output_field_problems(kind: str, body: Any, uploaded: Collection[str]) -> list[str]:
    """After {{output:<name>}} expansion: each output field must hold the digest of a file this run uploaded."""
    out = []
    for path in (OUTPUT_FIELDS.get(kind, ()) if isinstance(kind, str) else ()):   # agent-typed: any JSON value
        v: Any = body
        for k in path:
            v = v.get(k) if isinstance(v, Mapping) else None
        if v is None:
            continue                                  # missing: the schema check names it
        if not isinstance(v, str) or v not in uploaded:          # a list/object is no digest (and unhashable)
            out.append(f"{'.'.join(path)}: {str(v)[:80]!r} is not the digest of a file this run wrote to outputs/. "
                       + (output_howto(kind) or ""))
    return out


def object_from_string(value: Any) -> tuple[Any, bool]:
    """(value, False), or (the object, True) when `value` is a JSON string that decodes to an object: a transport
    normalisation for models that serialise a nested argument (run 18). Anything else is left as sent, so check_call
    and the control plane still refuse it."""
    if isinstance(value, str):
        try:
            parsed = json.loads(value)
        except ValueError:
            return value, False
        if isinstance(parsed, dict):
            return parsed, True
    return value, False


def check_call(kinds: list[str], kind: Any, body: Any, target: Any) -> list[str]:
    """Local shape checks before anything is sent (the control plane repeats every check)."""
    errs = []
    if kind not in kinds:
        errs.append(f"kind {kind!r} is not offered to this run; offered: {', '.join(kinds) or 'none'}")
    if not isinstance(body, dict):
        errs.append("body must be a JSON object")
    if target is not None and (not isinstance(target, dict) or not isinstance(target.get("entity"), str)):
        errs.append("target must be an object with a string `entity`")
    return errs


__all__ = ["OUTPUT_FIELDS", "object_from_string", "output_field_problems", "output_howto", "OVERLAYS", "REF_OVERLAYS", "TOOL_NAMES", "overlay_validator", "body_schema", "check_call", "default_target", "envelope_ids", "kinds_for",
           "proposal_config", "schema_key"]
