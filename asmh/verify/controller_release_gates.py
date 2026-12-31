"""The gate items of a release, in the verification controller's service: three rows of GATES (asmh/verify/controller_gates.py).

* RELEASE_PRODUCT: REQ-1, FUN-1, RGR-1, SEC-2, REQ-3, FUN-3, FUN-2, APV-1, APV-2 and the items that a merge decided (REQ-2, ARC-1, ARC-2, ARC-3, QLT-1), all
  read from this service's own ledger: its runs of the whole product at exactly this commit, its sessions of exactly this file, its own evaluations of exactly
  this tree, the person's signature under the review;
* RELEASE_SUPPLY: SUP-1, SUP-2 (signatures, provenance, SBOM, admitted packages, licences, a fresh vulnerability report; FR-RL-02 to FR-RL-04, FR-AD-05);
* RELEASE_SECURITY: SEC-1, QLT-2 (the scan of the code, the attack on the running product, static analysis; QLT-2 refers to this service's own answer for SEC-2).

The last two run the checks of asmh.release ReleaseJudge, the same as on a plane that signs itself. The service gives the judge what it holds itself: the signer's
published keys, the owners of its deployment, both approved policies by their approved digest, its own time, and the commit and the tree that it exported. The
file is what was handed over, by its own digest, and it must be the one that the build service signed for that commit (SUP-1).

What it takes from the control plane, and the signed text says so: which packages are admitted now, which code in
the source is the same as something that was fetched for the project (what the release file itself shows of it is found here), under which licence profile the project runs, which
statement and which report are the newest (their age is measured here), and what the manifest says beside commit, tree and file. An owner's trust record that
is older than one shown before is refused: the ledger keeps the newest. For RELEASE_PRODUCT and RELEASE_SECURITY it takes which defects are open and which merged tasks are of
high risk (both can only take a PASS away), for RELEASE_SECURITY the project's threat models or why there is none (CR-0132 point 3), and by which
digest the control plane finds each answer again (`asked`).

Level 5, and APV-3, OPS-1, OPS-2, OPS-3 and DAT-1 that rest on staging, are not here: the service has no way to the staging environment (CR-0137, proposed)."""
from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from importlib import resources
from pathlib import Path
from typing import Any, Mapping

from asmh.core.api import PolicyDenied, ValidationError, bytes_digest, documents, record_digest, thaw
from asmh.security.api import DEPENDENCY_POLICY_KEY, TRUST_FILE, verified_policy, verified_trust_policy
from asmh.verify.gate_checks import adversarial, observed_interfaces
from asmh.verify.sign_in_review import reviewed
from asmh.verify.signed_in import signed_in_interfaces

TRUST = "RELEASE_TRUST"
SUPPLY = {"manifest": Mapping, "file": bytes, "trust": Mapping, "envelopes": Mapping, "reports": Mapping, "admitted": (list, tuple), "copied": Mapping, "profile": str}
SECURITY = {"manifest": Mapping, "file": bytes, "risky": (list, tuple), "threat": Mapping, "review": Mapping, "asked": str}
PRODUCT = {"manifest": Mapping, "asked": Mapping, "evidence": (list, tuple), "review": Mapping, "defects": (list, tuple), "risky": (list, tuple),
           "operations": Mapping}
MERGED = {"REQ-2": ("REQUIREMENTS", "TRACE"), "ARC-1": ("ARCHITECTURE", "ARCHITECTURE"), "ARC-2": ("ARCHITECTURE", "TRACE"),
          "ARC-3": ("ARCHITECTURE", "ARCHITECTURE"), "QLT-1": ("QUALITY", "QUALITY")}                            # item -> (its gate, the row of GATES that decides it)
ITEMS = {"REQ-1": "REQUIREMENTS", "FUN-1": "FUNCTIONALITY", "RGR-1": "REGRESSION", "SEC-2": "SECURITY", "REQ-3": "REQUIREMENTS", "FUN-3": "FUNCTIONALITY",
         "FUN-2": "FUNCTIONALITY", "APV-1": "FUNCTIONALITY", "APV-2": "FUNCTIONALITY", "APV-3": "OPERATIONS", "OPS-3": "OPERATIONS", **{i: g for i, (g, _row) in MERGED.items()}}
WORSE = {"PASS": 0, "UNVERIFIABLE": 1, "FAIL": 2}
OPEN = "UNVERIFIABLE"
DIGEST = re.compile(r"sha256:[0-9a-f]{64}")


class _Unsigned:
    """The judge hands its records over unsigned: `gate_evidence` signs what was found, once, with its own line in the ledger."""

    @staticmethod
    def produce(record: Mapping[str, Any]) -> Mapping[str, Any]:
        return record


def dependency_policy() -> dict[str, Any]:
    """The approved dependency policy in force, from this service's own code."""
    register = json.loads(resources.files("asmh.core").joinpath("contracts/approved-policies.json").read_text(encoding="utf-8"))["policies"]
    paths = [p["document_path"] for p in register if p.get("key") == DEPENDENCY_POLICY_KEY and p.get("status") == "ACTIVE"]
    if len(paths) != 1:
        raise PolicyDenied("exactly one dependency policy has to be in force")
    return verified_policy(documents.read(Path(TRUST_FILE).parents[2] / paths[0], "the dependency policy"))


def _judge(session: Any, a: Any, profile: str = "") -> Any:
    from asmh.release.api import ReleaseJudge
    from asmh.verify.controller_orders import owners_trust
    from asmh.verify.controller_release import records_of
    service = session.service
    return ReleaseJudge(producer=_Unsigned, owner=owners_trust(service), records=records_of(service),
                        policy=verified_trust_policy(documents.read(TRUST_FILE, "the trust policy")), dependency_policy=dependency_policy(), profile=profile,
                        environment=lambda: a.environment, policy_bundle=a.policy_bundle, clock=lambda: datetime.fromtimestamp(service.clock(), timezone.utc),
                        version=session.harness_version)


def _manifest(session: Any, a: Any) -> dict[str, Any]:
    """The manifest of a release of exactly this commit, tree and file."""
    from asmh.verify.controller_constraints import git
    m = a.about["manifest"]
    own = git(a.repo, "rev-parse", "--verify", "-q", f"{a.commit}^{{tree}}").stdout.decode().strip()
    try:
        (artifact,) = m["artifacts"]
        said = (m["project_id"], m["source_commit"], m["source_tree"], artifact["digest"])
        has = bytes_digest(a.about["file"]) if "file" in a.about else said[3]             # without the bytes: `product` asks its own ledger for the file
    except (KeyError, TypeError, ValueError):
        raise ValidationError("a release is named by its manifest: its project, its commit, its tree and its one file") from None
    if said != (session.project, a.commit, own, has) or a.tree != own:
        raise PolicyDenied("the manifest is of another project, commit, tree or file than what was handed over")
    return m


def _newest(session: Any, data: Mapping[str, Any]) -> int:
    """The version of the owner's trust record; the newest that was ever verified here is not replaced by an older one, or by another of its number."""
    from asmh.release.api import trust_problem, verified_trust
    from asmh.verify.controller_orders import owners_trust
    record = data.get("record")
    if trust_problem(record):
        return 0                                                # the judge says what is wrong with it
    policy = verified_trust_policy(documents.read(TRUST_FILE, "the trust policy"))
    try:
        verified_trust(data, session.project, record["version"], owner=owners_trust(session.service), policy=policy)
    except PolicyDenied:
        return int(record["version"])                           # not signed so: the judge fails it, and it is remembered by nobody
    mine = {"version": record["version"], "record": record_digest(record)}
    with session.scope_lock:
        known = max(({k: e[k] for k in mine} for e in session.service.entries(session.project) if e["kind"] == TRUST), key=lambda e: e["version"], default=None)
        if known is not None and known != mine and mine["version"] <= known["version"]:
            raise PolicyDenied(f"the owner's trust record in version {known['version']} was shown before; this one is version {mine['version']} and does not replace it")
        if known != mine:
            session.service.ledger(session.project, {"kind": TRUST, "session": session.id, **mine})
    return int(record["version"])


def _found(records: list[Mapping[str, Any]], inputs: str, taken: str) -> Any:
    from asmh.verify.controller_gates import Found
    items = {r["subject"]["gate_item"]["item"]: r for r in records}
    return Found({"suite_id": "release-file", "digest": record_digest({i: r["test_suite"]["digest"] for i, r in items.items()})},
                 {i: {"scope": "GATE_ITEM", "gate_item": dict(r["subject"]["gate_item"]), "outcome": r["result"]["outcome"], "details": r["result"]["details"]}
                  for i, r in items.items()},
                 f"{inputs} {taken}", {"items": {i: r["result"]["details"] for i, r in items.items()}},
                 {i: {"subject": thaw(r["subject"]), "test_suite": thaw(r["test_suite"])} for i, r in items.items()})


def supply(session: Any, job: Any, a: Any) -> Any:
    """SUP-1 and SUP-2. ``inputs``, the first word of the signed text, is the digest of what was handed over, by which the control plane finds its answer again."""
    b, m = a.about, _manifest(session, a)
    try:
        admitted = [tuple(str(x) for x in row) for row in b["admitted"]]
    except TypeError:
        raise ValidationError("an admitted package is named by its name, its version and its digest") from None
    inputs = record_digest([m, b["trust"], b["reports"], [list(x) for x in admitted], b["profile"], b["copied"]])
    got = _judge(session, a, b["profile"]).supply_chain(manifest=m, trust_record=b["trust"], trust_version=_newest(session, b["trust"]), envelopes=b["envelopes"],
                                                        reports=b["reports"], file=b["file"], admitted=admitted, copied=b["copied"], inputs="")
    known = "no answer" if "open" in b["copied"] else f"{b['copied'].get('compared')} works, {str(b['copied'].get('works'))[:19]}"
    return _found(got, inputs, f"file {m['artifacts'][0]['digest']}, by the control plane: {len(admitted)} packages admitted now, the comparison of the source with all that was fetched ({known}), the licence profile {b['profile'][:60]}, and that no newer report or trust record exists")


def security(session: Any, job: Any, a: Any) -> Any:
    """SEC-1 and QLT-2."""
    from asmh.release.api import LATER, security_inputs
    m, risky, asked = _manifest(session, a), sorted(map(str, a.about["risky"])), a.about["asked"]
    if not DIGEST.fullmatch(asked):
        raise ValidationError("a release is asked about by the digest of what the control plane found for SEC-2")
    outcome, why = _adversarial(session, a)
    if outcome == OPEN:
        why = LATER + why                                       # QLT-2 is asked for again: a run of the whole product may answer it
    models, missing = _threat(a.about["threat"])
    needs = signed_in_interfaces(a.what.requirements, {r: {**x, "by": "PERSON"} for r, x in a.what.security.items()}, a.what.design, models, missing_model=missing)
    who = ""
    if not needs:                                               # that no source names a sign-in is no answer: a person's signed review is (CR-0132)
        why_open, who = reviewed(session, a, models)
        needs = [why_open] if why_open else []
    got = _judge(session, a).security(manifest=m, file=a.about["file"], adversarial={"outcome": outcome, "said": why, "signed_in": needs}, inputs="")
    return _found(got, security_inputs(m, risky, asked), f"file {m['artifacts'][0]['digest']}{f', no sign-in is needed by the signed security review of {who}' if who else ''}, by the control plane: {len(risky)} merged tasks of high risk, and "
                  f"{f'{len(models)} threat models' if models else missing or 'that no threat model exists'}")


def _threat(said: Mapping[str, Any]) -> tuple[list[dict[str, Any]], str]:
    """The threat models of the control plane, and why one is missing. No person's signature on one reaches this service, so its word is taken and named."""
    from asmh.verify.threat_model import threat_model_problems
    if set(said) != {"models", "missing"} or not isinstance(said["models"], (list, tuple)) or not isinstance(said["missing"], str):
        raise ValidationError("the threat models come as {models, missing}")
    if bad := [p for m in said["models"] for p in threat_model_problems(m)]:
        raise ValidationError(f"a threat model cannot be read: {'; '.join(bad)[:600]}")
    return [thaw(m) for m in said["models"]], said["missing"][:200]


# ------------------------------------------------------------------------------------------------------ what the service saw of the product
def product(session: Any, job: Any, a: Any) -> Any:
    from asmh.verify.controller_gates import Found
    m, asked, lines = _manifest(session, a), a.about["asked"], session.service.entries(session.project)
    if not asked or not set(asked) <= set(ITEMS) or not all(isinstance(d, str) and d.startswith("sha256:") and len(d) == 71 for d in asked.values()):
        raise ValidationError(f"a release is asked about by items among {sorted(ITEMS)}, each with the digest under which its answer is found again")
    digest = m["artifacts"][0]["digest"]
    sessions = [e for e in lines if e["kind"] == "PRODUCT" and e.get("release") == digest and e["candidate"] == a.commit]
    if not sessions:
        raise PolicyDenied(f"this service has not run the release file {digest[:19]} of the commit {a.commit[:12]} yet: nothing says here that it is the signed build")
    own = _evidence(session, a)
    found = {**_requirements(a, m), **_verified(session, a, own), **_merged(session, a, lines, own), "FUN-2": _reviewed(session, a), **_sessions(a, lines, sessions)}
    if "APV-3" in asked:
        from asmh.verify.controller_release_staging import product_on_staging
        found["APV-3"] = product_on_staging(session, a, m, lines, sessions[-1], found["APV-1"])
    if "OPS-3" in asked:
        from asmh.verify.controller_release_drills import watched
        found["OPS-3"] = watched(session, a, m)
    subject = {"source_commit": a.commit, "artifact_digests": sorted([digest, record_digest({"git_tree": a.tree})])}
    return Found({"suite_id": "release-product", "digest": record_digest(dict(asked))},
                 {i: {"scope": "GATE_ITEM", "gate_item": {"gate": ITEMS[i], "item": i}, "outcome": found[i][0], "details": found[i][1]} for i in sorted(asked)},
                 f"file {digest}, by the control plane: {len(a.about['defects'])} open defects, {len(a.about['risky'])} merged tasks of high risk, and what it asked by",
                 {"items": {i: found[i][1] for i in sorted(asked)}},
                 {i: {"subject": {**subject, "gate_item": {"gate": ITEMS[i], "item": i}}, "test_suite": {"tier": 2, "suite_id": "release-gate:" + i, "digest": asked[i]}}
                  for i in asked})


def _evidence(session: Any, a: Any) -> list[tuple[dict[str, Any], dict[str, Any]]]:
    """This service's own PASS records of approved criteria at exactly the released commit."""
    from asmh.verify.controller_gates import own_evidence
    versions = {c: str(d["version"]) for d in a.what.requirements.values() for c in d.get("criteria") or ()}
    rows = list(own_evidence(session, a, a.about["evidence"], a.commit, lambda _kind, c: versions.get(c)))
    if any(rec["subject"]["source_commit"] != a.commit for rec, _line in rows):
        raise PolicyDenied("a release rests on evidence of exactly its own commit, not of one before it")
    return rows


def _requirements(a: Any, m: Mapping[str, Any]) -> dict[str, tuple[str, str]]:
    """REQ-1: the release names exactly the approved requirements, each at its approved version."""
    try:
        named = {r["id"]: r["version"] for r in m["requirement_versions"]}
    except (KeyError, TypeError):
        raise ValidationError("the manifest names the requirements of its scope with their versions") from None
    bad = sorted({r for r in {*named, *a.what.versions} if named.get(r) != a.what.versions.get(r)})
    return {"REQ-1": ("FAIL", f"not in scope as they are approved: {bad[:10]}") if bad or not named else ("PASS", f"{len(named)} requirements in scope are approved in that version")}


def _whole_run(session: Any, a: Any) -> tuple[Mapping[str, Any], Mapping[str, Any]] | tuple[str, str]:
    """(its line in the ledger, its details) of the newest run of the whole product at this commit; or why it carries nothing."""
    kept = {e["run"]: e for e in session.service.details.read(session.project) if e.get("whole") is True and e.get("candidate") == a.commit and e.get("tree") == a.tree}
    runs = [e for e in session.service.entries(session.project) if e["kind"] == "RUN" and e["run"] in kept]
    if not runs:
        return OPEN, "no run of the whole product at this commit"
    line, run = runs[-1], kept[runs[-1]["run"]]
    from asmh.verify.controller_standing import void
    if any(r == line["run"] for r, _check in void(session.service.entries(session.project), a.policy_bundle["digest"])):
        return OPEN, f"evidence of the run {line['run']} was revoked or signed under another policy bundle: the product is verified again"
    if line["outcome"] != "PASS" or line["omitted"]:
        outcome = "FAIL" if line["outcome"] == "FAIL" else OPEN
        return outcome, f"the run {line['run']} of the whole product is {line['outcome']}; omitted: {line['omitted'][:3]}"[:900]
    if not session.store.suite_grew_from(line["suite"]):
        return OPEN, f"the protected tests changed since the run {line['run']}"
    return _profile(session, a) or (line, run)


def _adversarial(session: Any, a: Any) -> tuple[str, str]:
    """SEC-2: the adversarial tests (level 3) of that run, and whether its counts reach the mandatory mutation threshold of this service's own policy."""
    line, run = _whole_run(session, a)
    if isinstance(line, str):
        return line, str(run)
    outcome, why = adversarial(run.get("levels") or {}, [str(t)[:80] for t in a.about["risky"]])
    return outcome, f"{why} (run {line['run']})"


def _verified(session: Any, a: Any, own: list) -> dict[str, tuple[str, str]]:
    """FUN-1, RGR-1, SEC-2, REQ-3, FUN-3 by the newest run of the whole product at this commit, and by the evidence that was signed of it."""
    line, run = _whole_run(session, a)
    if isinstance(line, str):
        return dict.fromkeys(("FUN-1", "RGR-1", "SEC-2", "REQ-3", "FUN-3"), (line, str(run)))
    shown = {rec["subject"]["requirement"]["criterion_id"] for rec, _line in own}
    out = {}
    for names, what, crits in ((("FUN-1",), "mandatory", set(a.what.mandatory_criteria)), (("REQ-3", "FUN-3"), "preferred", set(a.what.criteria) - set(a.what.mandatory_criteria))):
        lacking = sorted(crits - shown)
        said = (OPEN, f"no evidence in force at this commit for the {what} criteria {lacking[:10]}") if lacking or what == "mandatory" and not crits else (
            "PASS", f"run {line['run']}: evidence of this service at this commit for each of the {len(crits)} {what} criteria")
        out |= dict.fromkeys(names, said)
    reg = run.get("regression") or {}
    bad = sorted(t for t, o in (reg.get("outcomes") or {}).items() if o != "PASS")
    whole = reg.get("release") is True and reg.get("scope") == "FULL_SUITE" and reg.get("build") == "PASS" and set(reg.get("suite") or ()) == set(reg.get("tests") or ())
    out["RGR-1"] = (OPEN, f"the run {line['run']} was not the full regression suite") if not whole else (
        "FAIL" if bad else "PASS", f"run {line['run']}: full suite of {len(reg['suite'])} test files" + (f"; not passed: {bad[:10]}" if bad else ""))
    return {**out, "SEC-2": _adversarial(session, a)}


def _profile(session: Any, a: Any) -> tuple[str, str] | None:
    """The newest checks of the project's profile at this commit, when one of them is no PASS."""
    last = next((e for e in reversed(session.service.entries(session.project)) if e["kind"] == "PROFILE" and e["candidate"] == a.commit), None)
    bad = sorted(c for c, o in (last or {}).get("outcomes", {}).items() if o != "PASS")
    return None if not bad else ("FAIL" if "FAIL" in last["outcomes"].values() else OPEN, f"checks of the profile at this commit are no PASS: {bad[:10]}")


def _merged(session: Any, a: Any, lines: list, own: list) -> dict[str, tuple[str, str]]:
    """What this service found of exactly this tree when it was merged, under the requirements and the design that are approved now; the worst that it
    found by the newest rules decides. ARC-2 is open where the code shows no signature: for an interface seen from outside its tests decide (CR-0111)."""
    from asmh.verify.controller_standing import void
    gone = void(lines, a.policy_bundle["digest"])
    design, out = record_digest(a.what.design), {}
    for item, (_gate, row) in MERGED.items():
        mine = [e for e in lines if e["kind"] == "GATE" and e["gate"] == row and e["tree"] == a.tree and (e["requirements"], e["design"]) == (a.what.decision, design)
                and item in e["outcomes"] and (e["run"], item) not in gone]
        same = [e for e in mine if e["suite"] == mine[-1]["suite"]]
        worst = max(same, key=lambda e: WORSE.get(e["outcomes"][item], 1), default=None)
        out[item] = (OPEN, f"this service has not evaluated {item} of the tree {a.tree[:12]} under what is approved now") if worst is None else (
            worst["outcomes"][item], f"{item} of this tree is {worst['outcomes'][item]} in {worst['run']}")
        if item == "ARC-2" and worst is not None and worst["outcomes"][item] == "UNVERIFIABLE" and worst.get("unmatched"):
            about, lacking = observed_interfaces(a.what.design, {rec.get("obligation_id") for rec, _line in own}, worst["unmatched"])
            out[item] = (OPEN, "; ".join(lacking)[:900]) if lacking else (
                "PASS", f"decided by their tests, each passed at this commit: {', '.join(sorted(about))}; every other interface by its signature")
    return out


def _reviewed(session: Any, a: Any) -> tuple[str, str]:
    """FUN-2: a person's review of exactly this commit against every approved criterion; a PASS counts with their signature alone."""
    from asmh.verify.controller_reviews import person_verdict
    from asmh.verify.oracles import judged_verdict
    from asmh.verify.service import freeze, release_check
    if not a.about["review"]:
        return OPEN, "a person has not reviewed this commit against the requirements yet"
    check = release_check(a.commit, a.what.criteria)
    got = person_verdict(session, check, freeze(a.repo, a.commit, a.root.parent / "reviewed"), dict(a.about["review"]))
    outcome, why = judged_verdict(check["oracle"], got)
    return outcome if outcome in WORSE else OPEN, f"semantic review of {len(a.what.criteria)} criteria: {why or outcome}"[:900]


def _sessions(a: Any, lines: list, sessions: list) -> dict[str, tuple[str, str]]:
    """APV-1, APV-2: this service's newest session of exactly this file, under the newest manifest that QA signed. A known defect takes the PASS away, whoever
    names it."""
    from asmh.verify.controller_product import MANIFEST
    last, defects = sessions[-1], sorted(str(d)[:80] for d in a.about["defects"])
    said = last["verdict"] if last["verdict"] in WORSE else OPEN
    if last["qa"] is None:
        said = "FAIL" if said == "FAIL" else OPEN
    signed = max((e for e in lines if e["kind"] == MANIFEST), key=lambda e: e["attested_at"], default=None)
    if signed is not None and lines.index(signed) > lines.index(last):
        said = "FAIL" if said == "FAIL" else OPEN               # QA signed another manifest since
    bad = [j for j, o in sorted(last["journeys"].items()) if o != "PASS"]
    return {"APV-1": (said, f"session {last['run']} of this file is {last['verdict']}, manifest " + ("without a QA signature" if last["qa"] is None else f"signed by QA for {last['qa']} use") + (
        f"; not passed: {bad[:5]}" if bad else "")),
        "APV-2": ("FAIL", f"open defects: {defects[:5]}") if defects else (said, f"no open defect, and session {last['run']} is {last['verdict']}")}


__all__ = ["ITEMS", "PRODUCT", "SECURITY", "SUPPLY", "TRUST", "dependency_policy", "product", "security", "supply"]
