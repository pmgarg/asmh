"""CR-0137 (PROPOSED, not approved): what a deployment needs beside the build's signature (FR-RL-03, FR-RL-06; K3 section 5).

The deployer does nothing on a release file alone. With each `apply` the control plane hands over an order, and `refusal` compares it with the deployment:

* the release intent that runs now: of this project, for this environment, share, release, manifest and file, under its one-time id, given to its executor within
  INTENT_S;
* for a deployment, what the verification service signed about exactly this file, of the commit and tree that the build service signed: SUP-1 and SUP-2 for
  staging; for production also APV-3 and every due check of staging, and the way back must have been rehearsed over the release that serves there now;
* for the way back, a file that has served that environment whole before. That and the control plane's word permit nothing yet: what a rollback starts, restarts or
  deploys again needs its own signed authorisation (asmh.release.deploy_permit). Only taking away needs none, because it must work when nothing else does.

Trusted, and who can write it: the evidence is the verification service's, by the signer's published keys. What serves, and what served, is the deployer's own
state. The intent is the control plane's word, and neither EXECUTING nor `may_start` authorises anything: that a person approved exactly this and may, and that neither the
approval nor any evidence under it was taken back or replaced since, is for asmh.release.deploy_permit to establish, from the person's signature, root's file and the
verification service's fresh answer."""
from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Any, Iterable, Mapping

from asmh.core.api import AsmhError
from asmh.gates.api import core_catalogue
from asmh.release.deploy_verifier import DATA_CHECKS, LEVEL5_CHECKS, LEVEL5_SUITE
from asmh.release.model import PRODUCTION, STAGE_OF_INTENT, STAGING, intent_params, tree_digest

INTENT_S, EVIDENCE_S, AHEAD_S = 3600, 7 * 86400, 300
ITEMS = {"SUP-1": "SUPPLY_CHAIN", "SUP-2": "SUPPLY_CHAIN", "APV-3": "OPERATIONS"}
KEYS = {"intent", "manifest", "evidence", "approval", "standing"}
OVER = re.compile(r'(?<!\\)"previous_file":(null|"sha256:[0-9a-f]{64}")')         # canonical JSON: before it stands no text that a product wrote


def needed(environment: str, manifest: Mapping[str, Any]) -> tuple[str, ...]:
    """The gate items and staging checks whose signed PASS a deployment to this environment rests on."""
    if environment == STAGING:
        return "SUP-1", "SUP-2"
    return "SUP-1", "SUP-2", "APV-3", *LEVEL5_CHECKS, *(DATA_CHECKS if manifest["changes_data"] is not False else ())


def mandatory(environment: str, manifest: Mapping[str, Any]) -> tuple[str, ...]:
    """Everything that has to stand as a PASS for this environment: each mandatory item of the gate catalogue that applies, and the checks on staging. DATA applies
    unless the manifest says that no stored data changes. COMPLIANCE applies when a regime is declared, which nothing here can do yet: what an approval binds of it counts all the same."""
    late = {"OPERATIONS", *(("DATA",) if manifest["changes_data"] is not False else ())} if environment != STAGING else set()
    core = core_catalogue()
    items = [i.id for i in core.items if i.mandatory and (core.gates[i.gate]["applicability"] == "always" or i.gate in late)]
    return (*items, *(n for n in needed(environment, manifest) if n not in items))


def name_of(record: Mapping[str, Any]) -> str | None:
    """Under which of those names a record counts."""
    about = record["subject"].get("gate_item")
    if about is not None:
        return about["item"] if ITEMS.get(about["item"]) == about["gate"] and record["scope"] == "GATE_ITEM" else None
    suite = record["test_suite"]["suite_id"]
    return suite.removeprefix(LEVEL5_SUITE) if record["scope"] == "STAGING_LEVEL5" and suite.startswith(LEVEL5_SUITE) else None


def refusal(order: Mapping[str, Any], *, project_id: str, environment: str, key: str, release_id: str, digest: str, shares: Iterable[int], percent: int,
            source: Mapping[str, str], state: Mapping[str, Any], records: Any, now: float) -> str | None:
    """Why this deployment is not ordered, or None. `source`: {"gitCommit", "gitTree"} in the build's signed provenance; `state`: the environment's own."""
    if set(order) != KEYS or not isinstance(order["intent"], Mapping) or not isinstance(order["manifest"], Mapping) or not isinstance(order["evidence"], (list, tuple)):
        return "the release intent, the manifest, the signed evidence, the person's approval and the answer about the newest evidence must be handed over"
    i, m = order["intent"], order["manifest"]
    try:
        kind, params, at = i["kind"], i["params"], float(i["executed_at"])
        named = (i["project_id"], i["idempotency_key"], i["state"])
        ends = params["restores"] if kind == "ROLLBACK" else params["release_id"]
    except (KeyError, TypeError, ValueError):
        return "the release intent is not whole"
    if named != (project_id, key, "EXECUTING") or ends != release_id:
        return "the release intent that runs now is of another project, another deployment or another release"
    if not now - INTENT_S <= at <= now + AHEAD_S:
        return f"the release intent was given out for execution at {_text(at)}, not within the last hour"
    if kind == "ROLLBACK":
        if (i.get("permission") or {}).get("may_start") is not True:                     # CR-0112 point 5
            return "the release intent only takes a release away, it starts none: the release it names was not found to pass the release decision"
        if i["target"].partition("/")[0].upper() != environment or percent != 100:
            return "the release intent takes back another environment"
        served = any(k.get("state") == "DONE" and k.get("percent") == 100 and (k.get("release_id"), k.get("digest")) == (release_id, digest) for k in state["keys"].values())
        return None if served else "a way back leads to a release file that has served this environment whole, and this one has not"
    if STAGE_OF_INTENT.get(kind) != environment or percent not in shares:
        return f"a release intent {kind} does not order {percent} percent of {environment}"
    try:
        (artifact,) = m["artifacts"]
        same = (m["project_id"], m["release_id"], artifact["digest"], m["source_commit"], m["source_tree"]) == (
            project_id, release_id, digest, source["gitCommit"], source["gitTree"]) and all(params.get(k) == v for k, v in intent_params(m).items())        # it also says under which authorisation
    except (KeyError, TypeError, ValueError):
        same = False
    return _unproven(order["evidence"], m, environment, project_id, digest, state, records, now) if same else \
        "the release intent or its manifest names another release file, commit or tree than the build service signed"


def _unproven(envelopes: Iterable[Any], m: Mapping[str, Any], environment: str, project_id: str, digest: str, state: Mapping[str, Any], records: Any, now: float) -> str | None:
    shown: dict[str, Mapping[str, Any]] = {}
    for e in envelopes:
        try:
            v = records.verify_evidence(e)
        except AsmhError as why:
            return f"evidence that was handed over does not verify: {why}"[:600]
        r = v.record
        about = r["subject"]
        exact = {digest} if "gate_item" not in about else {digest, tree_digest(m["source_tree"])}
        if v.key_project != project_id or r["project_id"] != project_id or about["source_commit"] != m["source_commit"] or set(about["artifact_digests"]) != exact:
            return f"the evidence {r['id']} is about something else than this release file"
        if (name := name_of(r)) is not None and (name not in shown or shown[name]["created_at"] < r["created_at"]):
            shown[name] = r
    for name in needed(environment, m):
        if (r := shown.get(name)) is None:                       # type: ignore[assignment]
            return f"a build signature alone orders no deployment: the verification service's signed {name} of this file is missing"
        if r["result"]["outcome"] != "PASS":
            return f"the verification service signed {name} as {r['result']['outcome']}"
        if not now - EVIDENCE_S <= _time(r["created_at"]) <= now + AHEAD_S:
            return f"the evidence of {name} is of {r['created_at']}, not of the last {EVIDENCE_S // 86400} days"
    if environment == PRODUCTION:
        said = OVER.search(shown[LEVEL5_CHECKS[2]]["result"]["details"])
        over = None if said is None else said[1].strip('"')
        if said is None or (others := {r["digest"] for r in state["active"]} - {digest}) and others != {over}:
            return f"the way back was rehearsed over {over or 'nothing'}, and production is served by {', '.join(sorted(others)) if said else 'something it does not name'}"
    return None


def order_of(intent: Mapping[str, Any], state: str, manifest: Mapping[str, Any], environment: str, store: Any) -> dict[str, Any]:
    """The control plane's side: the order of one deployment, with the newest record of each kind that is due and not revoked, whatever its outcome. `approval` and
    `standing` are for the caller to add; a way back has only `standing`: the deployer kept the approval itself."""
    last: dict[str, Mapping[str, Any]] = {}
    if intent["kind"] != "ROLLBACK":
        revoked, due = store.revoked_ids(), needed(environment, manifest)
        digest = manifest["artifacts"][0]["digest"]
        for r in store.all_evidence():
            if r["id"] in revoked or r["subject"].get("source_commit") != manifest["source_commit"] or digest not in r["subject"].get("artifact_digests", ()):
                continue
            if (name := name_of(r)) in due and (name not in last or (last[name]["created_at"], last[name]["id"]) < (r["created_at"], r["id"])):
                last[str(name)] = r
    return {"intent": {**{k: intent.get(k) for k in ("kind", "target", "params", "project_id", "idempotency_key", "executed_at", "permission")}, "state": state},
            "manifest": dict(manifest), "evidence": [store.envelope(r["id"]) for r in last.values()], "approval": None, "standing": None}


def _time(text: str) -> float:
    at = datetime.fromisoformat(str(text).replace("Z", "+00:00"))
    return (at if at.tzinfo else at.replace(tzinfo=timezone.utc)).timestamp()


def _text(at: float) -> str:
    return datetime.fromtimestamp(at, timezone.utc).isoformat(timespec="seconds")


__all__ = ["mandatory", "needed", "order_of", "refusal"]
