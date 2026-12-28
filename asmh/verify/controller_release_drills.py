"""CR-0137, point 7 (PROPOSED, not approved: what is signed here counts for no acceptance before the owner's yes). The row RELEASE_DRILLS of GATES
(asmh/verify/controller_gates.py): the drills of FR-OP-06 on a copy of the release that this service makes itself, from the file that it verified, in its own engine.
`watched` is OPS-3 (gates.yaml) for the row RELEASE_PRODUCT: by the runtime manifest in that file, and by this service's own newest drills of it.

Of the control plane it takes the operations declaration, which the owner approved there, and about which dependencies an alert once arrived; each signed text
says so. A drill is bound to the declaration's digest: under another declaration it shows nothing. The copy has no data and no way out."""
from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Mapping

from asmh.core.api import NotFound, ValidationError, canonical_json, record_digest, workdirs
from asmh.verify import controller_release_gates as R
from asmh.verify.controller_release_data import admission, signed_build
from asmh.verify.controller_release_staging import newest

DRILLS = {"admission": Mapping, "manifest": Mapping, "file": bytes, "provenance": Mapping, "declaration": Mapping}
ROW, SUITE = "RELEASE_DRILLS", "asmh-operations-drills"
WORDS = "the operations declaration {} as the owner approved it there"


def declaration(text: Mapping[str, Any]) -> tuple[dict[str, Any], str]:
    """The declaration in the one shape it has in force, and its digest; any other shape is refused."""
    from asmh.ops.api import checked_declaration
    try:
        same = checked_declaration({**text, "dependencies": [{**d, "name": n} for n, d in text["dependencies"].items()]})
    except (KeyError, TypeError, AttributeError):
        same = None
    if same is None or canonical_json(same) != canonical_json(dict(text)):
        raise ValidationError("the operations declaration is named as it is in force")
    return same, record_digest(same)


def drills(session: Any, job: Any, a: Any) -> Any:
    from asmh.ops.api import Drills
    from asmh.release.api import DrillCopy, opened
    from asmh.verify.controller_gates import Found
    b, m, under = a.about, R._manifest(session, a), admission(session, a)            # a drill stores the examples of the project's own journeys
    signed_build(session.service, session.project, m, b["file"], b["provenance"])
    text, digest = declaration(b["declaration"])
    if not isinstance(m.get("release_id"), str):
        raise ValidationError("the manifest says which release it is")
    rid, file = m["release_id"], m["artifacts"][0]["digest"]

    def of(release_id: str) -> Mapping[str, Any]:
        if release_id != rid:
            raise NotFound(f"no release {release_id}")
        return m
    # CR-0133: whether the product keeps nothing is asked of the design that is approved here, not of the control plane or of the manifest alone
    design = {"digest": record_digest(a.what.design), "interfaces": a.what.design["interfaces"]}
    made: list[Mapping[str, Any]] = []
    now = session.service.clock
    clock = SimpleNamespace(ts=now, dt=lambda: datetime.fromtimestamp(now(), timezone.utc))
    about = SimpleNamespace(projection=lambda _kind, release_id: SimpleNamespace(data=of(release_id)))
    Drills(lambda read: read(about), clock, lambda r: made.append(r) or r["id"], lambda: a.policy_bundle, session.harness_version).run(
        session.project, rid, {"text": text, "digest": digest}, DrillCopy(session.project, manifest=of, file=lambda _digest: b["file"], design=lambda: design))

    whose = "by the control plane: " + WORDS.format(digest)
    with workdirs.held("release-drills") as at:
        runtime = dict(opened(b["file"], file, Path(at) / "file").runtime)
    seen = {r["obligation_id"]: {"outcome": r["result"]["outcome"], **json.loads(r["result"]["details"])} for r in made}
    log = {"drills": seen, "file": file, "declaration": digest, "runtime": runtime}
    session.service.details.append(session.project, {"drill_log": record_digest(log), **log})         # what `watched` reads later; its digest is in the ledger
    items = {r["obligation_id"]: {"scope": "STAGING_LEVEL5", "outcome": r["result"]["outcome"], "details": r["result"]["details"]} for r in made}
    extra = {}
    for r in made:                                              # its readers take the text as JSON: what is the control plane's word stands in it
        said = json.dumps({**json.loads(r["result"]["details"]), "taken": whose, "copy": r["environment_digest"]}, sort_keys=True)
        extra[r["obligation_id"]] = {"subject": {"source_commit": a.commit, "artifact_digests": [file]}, "level": 5, "execution_profile": "staging", "obligation_id": r["obligation_id"],
                                     "test_suite": {"tier": 2, "suite_id": SUITE, "digest": digest}, "result": {**r["result"], "details": said, "logs_digest": record_digest(log)}}
    return Found({"suite_id": SUITE, "digest": digest}, items, f"file {file}, drills {record_digest(log)}, with data that is {under}, {whose}", {"drills": seen}, extra)


def watched(session: Any, a: Any, m: Mapping[str, Any]) -> tuple[str, str]:
    """OPS-3: monitoring, alerts and the runbook are there for every component of this release."""
    from asmh.ops.api import fault_obligation, watch_answer
    said = a.about["operations"]
    if set(said) != {"declaration", "alerted"} or not isinstance(said["alerted"], (list, tuple)) or not all(isinstance(n, str) for n in said["alerted"]):
        raise ValidationError("the operations of a release are named by the declaration in force and the dependencies about which an alert arrived")
    text, digest = declaration(said["declaration"])
    last = newest(session, a, ROW, m)
    log = None if last is None else next((d for d in session.service.details.read(session.project) if d.get("drill_log") and f"drills {d['drill_log']}," in last.line["taken"]), None)
    if last is None or log is None or log["declaration"] != digest:
        return R.OPEN, "this service has made no drills of this file under this declaration, or their log has ended"
    without = {}
    for n, d in text["dependencies"].items():
        if d["critical"]:
            ob = fault_obligation(n)
            outcome = last.outcomes.get(ob)
            without[n] = (log["drills"][ob]["without"], None) if outcome == "PASS" else (None, f"its last drill here is {outcome or 'missing or revoked'}")
    outcome, why, _facts = watch_answer(log["runtime"], text, without, set(said["alerted"]))
    return outcome or R.OPEN, f"{why}; by the control plane: {WORDS.format(digest)}, and {len(said['alerted'])} dependencies about which an alert arrived"


__all__ = ["DRILLS", "drills", "watched"]
