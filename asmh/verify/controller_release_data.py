"""CR-0137 (PROPOSED, not approved: what this row signs counts for no acceptance before the owner's yes). The row RELEASE_DATA of GATES
(asmh/verify/controller_gates.py): the data of a release on staging, seen and signed by the verification controller's service (FR-RL-06, FR-RL-07, FR-OP-08; S4.2.2).

It signs one level 5 record each of rollback_rehearsal, migration, backup_restore, reconciliation and privacy, all of one run, and the gate item DAT-1 by them.
A release that is said to change no stored data gets the first alone; its rehearsal fails when the tables do change.

What the service establishes itself: the file and that of the release before it are the signed builds of this project, of the commits and trees that their
manifests name (the build service's signature; asmh.verify.controller_release.records_of); that the project's data is admitted: by the owner's signed data
statement, checked with the register of persons that root gave this service, for this project, the phase and the data profile of this code (`admission`;
CR-0029, CR-0135); without it nothing runs and nothing is signed; that staging runs exactly this file, before and after; what the
releases do to the data, in an environment of its own; that a deletion test passed at this commit, by its own evidence.

What it takes from the control plane, and the signed text says so: which release serves production, and what persons stated of each data set. The deployer
knows what serves, and lets no release go there whose way back was rehearsed over another one (asmh.release.deploy_order). No stored data of production comes here.

A question that staging does not answer is signed as UNVERIFIABLE. A caller that names another file, commit or project gets nothing signed."""
from __future__ import annotations

from types import SimpleNamespace
from typing import Any, Mapping

from asmh.core.api import PolicyDenied, Unavailable, ValidationError, bytes_digest, canonical_json, record_digest
from asmh.thread.api import EvidenceRejected
from asmh.verify import controller_release_gates as R

DATA = {"admission": Mapping, "manifest": Mapping, "file": bytes, "provenance": Mapping, "previous": Mapping, "datasets": (list, tuple), "evidence": (list, tuple)}
PREVIOUS = {"manifest", "file", "provenance"}
WORST = ("FAIL", "UNVERIFIABLE", "PASS")


def signed_build(service: Any, project: str, m: Mapping[str, Any], file: bytes, provenance: Mapping[str, Any]) -> None:
    """The file is the one that the build service signed for this project and for the commit and the tree of its manifest; refused otherwise."""
    from asmh.release.api import PROVENANCE, subject_digests
    from asmh.verify.controller_release import records_of
    try:
        (artifact,) = m["artifacts"]
        named = (m["project_id"], artifact["digest"], m["source_commit"], m["source_tree"])
        st = records_of(service).statement(provenance, project)
        built = {str(d["uri"]).partition("+")[0]: d["digest"] for d in st["predicate"]["buildDefinition"]["resolvedDependencies"]}["git"]
        signed = (project, *subject_digests(st), built["gitCommit"], built["gitTree"])
    except EvidenceRejected as e:
        raise PolicyDenied(f"the release has no provenance of the build service for this project: {e}"[:600]) from None
    except (KeyError, TypeError, ValueError, AttributeError):
        raise ValidationError("a release is named by its manifest with one file, and by the signed provenance of that file") from None
    if st.get("predicateType") != PROVENANCE or signed != named or bytes_digest(file) != named[1]:
        raise PolicyDenied("the build service signed another project, commit, tree or file than the manifest names")


def admission(session: Any, a: Any) -> str:
    """The owner's data statement under which the products of this project may store test data here, in words; refused without one that holds now."""
    from asmh.release.api import rehearsal_admitted
    from asmh.verify.controller_reviews import trust
    return rehearsal_admitted(a.about["admission"], trust(session.service), project_id=session.project)


def approved_design(a: Any) -> dict[str, Any] | None:
    """CR-0133: whether the product keeps nothing is asked of the design that is approved in this service, not of the control plane or of the manifest."""
    return None if a.what is None or a.what.design is None else {"digest": record_digest(a.what.design), "interfaces": a.what.design["interfaces"]}


class _OwnEvidence:
    """Of a deletion test counts what this service signed at exactly the released commit and nobody revoked."""

    def __init__(self, session: Any, a: Any):
        self.session, self.a = session, a

    def verify_evidence(self, envelope: Mapping[str, Any]) -> Any:
        from asmh.verify.controller_gates import own_evidence
        versions = {c: str(d["version"]) for d in self.a.what.requirements.values() for c in d.get("criteria") or ()}
        ((record, _line),) = own_evidence(self.session, self.a, [envelope], self.a.commit, lambda _kind, c: versions.get(c))
        return SimpleNamespace(record=record, key_project=self.session.project)


class _Closed:
    """No way to staging is configured for the project: every question is without an answer."""

    def running(self, _environment: str) -> Any:
        raise Unavailable("OWNER: this service has no way to the staging environment of the project")


def data(session: Any, job: Any, a: Any) -> Any:
    from asmh.release.api import DataRehearsal, StagingDoor, data_inputs, gate_suites, level5_suites
    from asmh.verify.controller_gates import Found
    b, m, under = a.about, R._manifest(session, a), admission(session, a)
    signed_build(session.service, session.project, m, b["file"], b["provenance"])
    if type(m.get("changes_data")) is not bool or not isinstance(m.get("release_id"), str):
        raise ValidationError("the manifest says which release it is and whether it changes stored data")
    old = b["previous"]
    if old:
        if set(old) != PREVIOUS or not isinstance(old["manifest"], Mapping) or not isinstance(old["file"], bytes) or not isinstance(old["provenance"], Mapping):
            raise ValidationError(f"the release that serves is handed over as its {', '.join(sorted(PREVIOUS))}")
        signed_build(session.service, session.project, old["manifest"], old["file"], old["provenance"])
    way = session.service.staging.get(session.project)
    door: Any = _Closed() if way is None else StagingDoor(way)
    design = approved_design(a)
    checks = DataRehearsal(door, records=_OwnEvidence(session, a), admitted=lambda: under, design=lambda: design).rehearse(
        m, b["file"], (old["manifest"], old["file"]) if old else None, {"datasets": list(b["datasets"]), "evidence": list(b["evidence"])})

    inputs = data_inputs(m, old["manifest"]["artifacts"][0]["digest"] if old else None, b["datasets"], b["evidence"], b["admission"])
    digest, level5, gates = m["artifacts"][0]["digest"], level5_suites(), gate_suites()
    items: dict[str, dict[str, Any]] = {}
    extra: dict[str, dict[str, Any]] = {}
    for c in checks:
        suite = "asmh-staging/" + c.check
        items[c.check] = {"scope": "STAGING_LEVEL5", "outcome": c.outcome,
                          "details": canonical_json({"check": c.check, "outcome": c.outcome, "said": c.said, "measured": dict(c.measured)}).decode()}
        extra[c.check] = {"subject": {"source_commit": a.commit, "artifact_digests": [digest]}, "level": 5, "execution_profile": "staging",
                          "test_suite": {"tier": 2, "suite_id": suite, "digest": level5[suite]}}
    if m["changes_data"]:
        rests = [c for c in checks if c.check != "rollback_rehearsal"]
        about = {"gate": "DATA", "item": "DAT-1"}
        suite = "asmh-release-gates/DAT-1"
        items["DAT-1"] = {"scope": "GATE_ITEM", "gate_item": about, "outcome": min((c.outcome for c in rests), key=WORST.index),
                          "details": "; ".join(f"{c.check} is {c.outcome}" for c in rests) + ", all of this run"}
        extra["DAT-1"] = {"subject": {"source_commit": a.commit, "artifact_digests": sorted([digest, record_digest({"git_tree": a.tree})]), "gate_item": about},
                          "test_suite": {"tier": 2, "suite_id": suite, "digest": gates[suite]}}
    return Found({"suite_id": "release-data", "digest": record_digest({i: x["test_suite"]["digest"] for i, x in extra.items()})}, items,
                 f"{inputs} file {digest}, over test data that is {under}; by the control plane: {len(b['datasets'])} data sets as persons stated them, "
                 f"{'which release serves' if old else 'that no release serves yet'}",
                 {"inputs": inputs, "items": {i: x["details"] for i, x in items.items()}}, extra)


__all__ = ["DATA", "admission", "approved_design", "data", "signed_build"]
