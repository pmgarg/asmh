"""CR-0137 (PROPOSED, not approved: what is signed here counts for no acceptance before the owner's yes). The row RELEASE_STAGING of GATES
(asmh/verify/controller_gates.py): a release on staging, seen and signed by the verification controller's service (FR-RL-06; S4.2.1).

It signs the level 5 records smoke and recovery, and the gate items OPS-1 by smoke, OPS-2 by recovery and by this service's own newest rehearsal of the way back
(the row RELEASE_DATA). `product_on_staging` is APV-3 (FR-VR-37) for the row RELEASE_PRODUCT: a session of this file that PASSED after this service saw it on
staging, while staging still runs it.

The service establishes all of it itself: the file is the signed build of this commit and tree; staging runs exactly this file, before and after; what it
answers; that the data of the project is admitted, by the owner's signed statement. Of the control plane it takes nothing. What staging answers is the deployer's word where the deployer falsifies it (asmh.release.staging_access)."""
from __future__ import annotations

from typing import Any, Mapping, NamedTuple

from asmh.core.api import AsmhError, canonical_json, record_digest
from asmh.verify import controller_release_gates as R
from asmh.verify.controller_release_data import admission, signed_build

STAGING = {"admission": Mapping, "manifest": Mapping, "file": bytes, "provenance": Mapping}
ROW, DATA_ROW, BACK = "RELEASE_STAGING", "RELEASE_DATA", "rollback_rehearsal"
NO_WAY = "OWNER: this service has no way to the staging environment of the project"
WORST = ("FAIL", "UNVERIFIABLE", "PASS")


class Look(NamedTuple):
    at: int                                                     # its place in the ledger
    outcomes: Mapping[str, str]
    line: Mapping[str, Any]


def newest(session: Any, a: Any, row: str, m: Mapping[str, Any]) -> Look | None:
    """This service's newest look by this row at exactly this commit, tree and file; revoked evidence says nothing."""
    from asmh.verify.controller_orders import REVOCATION
    lines = session.service.entries(session.project)
    revoked = {e["evidence"] for e in lines if e["kind"] == REVOCATION}
    gone = {(e["run"], e["key"].partition("#")[0]) for e in lines if e["kind"] == "EVIDENCE" and e["evidence"] in revoked}
    for n, e in reversed(list(enumerate(lines))):
        if e["kind"] == "GATE" and e["gate"] == row and (e["candidate"], e["tree"]) == (a.commit, a.tree) and f"file {m['artifacts'][0]['digest']}" in e["taken"]:
            return Look(n, {i: o for i, o in e["outcomes"].items() if (e["run"], i) not in gone}, e)
    return None


def staging(session: Any, job: Any, a: Any) -> Any:
    from asmh.release.api import Checked, StagingLook, gate_suites, level5_suites
    from asmh.verify.controller_gates import Found
    b, m, under = a.about, R._manifest(session, a), admission(session, a)            # recovery reads what the project's own tests stored on staging
    signed_build(session.service, session.project, m, b["file"], b["provenance"])
    way = session.service.staging.get(session.project)
    checks = [Checked(c, "UNVERIFIABLE", NO_WAY) for c in ("smoke", "recovery")] if way is None else StagingLook(way).look(m, b["file"])
    digest, level5, gates = m["artifacts"][0]["digest"], level5_suites(), gate_suites()
    items: dict[str, dict[str, Any]] = {}
    extra: dict[str, dict[str, Any]] = {}
    for c in checks:
        suite = "asmh-staging/" + c.check
        items[c.check] = {"scope": "STAGING_LEVEL5", "outcome": c.outcome,
                          "details": canonical_json({"check": c.check, "outcome": c.outcome, "said": c.said, "measured": dict(c.measured)}).decode()}
        extra[c.check] = {"subject": {"source_commit": a.commit, "artifact_digests": [digest]}, "level": 5, "execution_profile": "staging",
                          "test_suite": {"tier": 2, "suite_id": suite, "digest": level5[suite]}}
    back = newest(session, a, DATA_ROW, m)
    said = {c.check: c.outcome for c in checks} | {BACK: "UNVERIFIABLE" if back is None else back.outcomes.get(BACK, "UNVERIFIABLE")}
    for item, rests in (("OPS-1", ("smoke",)), ("OPS-2", ("recovery", BACK))):
        suite, about = "asmh-release-gates/" + item, {"gate": "OPERATIONS", "item": item}
        items[item] = {"scope": "GATE_ITEM", "gate_item": about, "outcome": min((said[c] for c in rests), key=WORST.index), "details": "; ".join(f"{c} is {said[c]}" for c in rests)}
        extra[item] = {"subject": {"source_commit": a.commit, "artifact_digests": sorted([digest, record_digest({"git_tree": a.tree})]), "gate_item": about},
                       "test_suite": {"tier": 2, "suite_id": suite, "digest": gates[suite]}}
    return Found({"suite_id": "release-staging", "digest": record_digest({i: x["test_suite"]["digest"] for i, x in extra.items()})}, items,
                 f"seen by this service itself, file {digest}, with data that is {under}", {"items": {i: x["details"] for i, x in items.items()}}, extra)


def product_on_staging(session: Any, a: Any, m: Mapping[str, Any], lines: list, last: Mapping[str, Any], said: tuple[str, str]) -> tuple[str, str]:
    """APV-3. `last`: the newest session of this file, `said`: what APV-1 says of it. It counts here when the file was seen healthy on staging before that session
    began to be written down, and runs there now."""
    from asmh.release.api import StagingDoor, runs_alone
    way, seen = session.service.staging.get(session.project), newest(session, a, ROW, m)
    if way is None:
        return "UNVERIFIABLE", NO_WAY
    if seen is None or seen.outcomes.get("smoke") != "PASS":
        return "UNVERIFIABLE", "this service has not seen this file healthy on staging yet"
    if lines.index(last) < seen.at:
        return "UNVERIFIABLE", f"the session {last['run']} is of before the file was seen on staging"
    try:
        runs_alone(StagingDoor(way), m)
    except AsmhError as e:
        return "UNVERIFIABLE", f"{type(e).__name__}: {e}"[:600]
    return said[0], f"seen on staging, then {said[1]}"


def way(session: Any) -> bool:
    """Whether the owner configured a way to the staging environment of the project; whether it answers shows when it is asked."""
    return session.project in session.service.staging


CALLS = {"staging_way": way}
__all__ = ["CALLS", "STAGING", "newest", "product_on_staging", "staging", "way"]
