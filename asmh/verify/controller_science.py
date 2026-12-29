"""The records of phases 4 and 5 that the verification controller's service computes and signs itself (K3 section 10, typed records): the calibration
report of a judge (S4.3.1, FR-VR-18, LLD C13.9) and the clean replay of a paper's results (S5.2.4, FR-VR-20, LLD C13.11). The rules are the ones the
control plane uses (asmh/verify/calibration.py, judges.py, scientific/), run here over what the service has itself.

* :func:`calibrate` (job): the labels come from the two people's signed files, each verified here against the owner's register: whose
  key, for which project, which examples and which answers. The service draws the order, asks for the judge's answer to one example at a time and
  counts. An example is asked of one judge configuration once: the ledger says what was asked before, whatever the control plane still knows.
* :func:`scientific_replay` (job): the service freezes the commit, draws the seeds, cleans the package and runs it in its own sandboxes. Seeds and
  results stay here, so a commit is not tried until it fits.
* :func:`replay_decision`: the expert's decision, from the file they signed about exactly that record. The verdict is computed from it.
* :func:`paper_runtime` (job): whether a candidate runs at all. It signs nothing.

What it takes from the control plane, and writes into the signed bindings where it matters: that a judge's answer came from the model that the
report names (`judge_asked_through`: this service has no connection to a provider; the calls are in the broker's books), how many runs of this judge
were begun here before (`begun_before`: an aborted run leaves no report), and for a replay that a person approved the frozen contract and what the
requirement review said of its units (`from_control_plane`).

Whose signature counts is read from the register of the protected governance branch, as it is at that moment (:func:`people_now`, CR-0170 point 6), before a
signed file is accepted, once more before a report over it is signed, and each time that the plane rests on it later (:func:`decisions_stand`). The role of the
key is the role of its holder (a labeller, an expert, an owner who attests that a labeller is independent). That the holder has the role in the plane's
directory too is the plane's question."""
from __future__ import annotations

import threading
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Callable, Iterator, Mapping, Sequence

from asmh.core.api import Conflict, NotFound, PolicyDenied, Unavailable, ValidationError, new_id, record_digest, thaw, workdirs
from asmh.policy.api import CALIBRATION_LABELS, LABELLER_INDEPENDENCE, REPLAY_DECISION, operation_claims, owner_operation_authorizer
from asmh.schemas import k5
from asmh.verify import scientific
from asmh.verify.calibration import independence_problem, load_examples, register_labels, rounds, run_calibration, sheet_answers
from asmh.verify.controller_reviews import scope_problems
from asmh.verify.judges import CALIBRATED_JUDGE_FROM_PHASE, JudgeRegistry, family_key, judge_identity
from asmh.verify.qa_signers import persons_problem
from asmh.verify.scientific.phase import PHASE
from asmh.verify.scientific.replay import REPLAY, decision_of
from asmh.verify.service import freeze
from asmh.verify.typed_records import sign_typed_record

CALIBRATION, ASKED = "CALIBRATION", "CALIBRATION_BEGUN"                      # kinds of ledger lines
REPORT_SCHEMA, REPLAY_SCHEMA = "artifacts/judge-calibration-report.schema.json", "artifacts/scientific-replay-record.schema.json"
MAX_RUN_S = 3600
_ONE = threading.Lock()                                                    # a line of the ledger is held against the ones before it


def _in_scope(session: Any, policy_bundle: Any) -> None:
    if problems := scope_problems(session, policy_bundle):
        raise PolicyDenied("no record is signed here: " + "; ".join(problems), issues=problems)


def _phase(session: Any, since: int) -> int:
    """The phase that this service itself runs, never one that the caller names: no word of the control plane opens a later phase here."""
    phase = session.service.enabled_phase
    if phase < since:                                       # a refusal for good, not an outage that the control plane would try again
        raise PolicyDenied(f"this service does that from phase {since} on; it runs phase {phase}")
    return phase


def people_now(service: Any) -> Any:
    """CR-0170 point 6: whose key counts now, and in which role. Raises Unavailable when it cannot be established: an outage and no refusal for good, for
    the plane keeps the signed file and asks again."""
    from asmh.evals.api import ReviewerRegister, ReviewerTrust
    return ReviewerTrust(ReviewerRegister(service.reviewers_now()))


def _signed(session: Any, people: Any, envelope: Any, capability: str, operation: str) -> tuple[dict[str, str], dict[str, Any]]:
    """(target, grant) of a person's signed operation about this project. It is about one digest, so it does not end with the hours in which the
    control plane may take it from its inbox; a key that counts no more ends it, and a date that is still to come is none."""
    if not isinstance(envelope, Mapping):
        raise ValidationError("a person's decision is their signed file")
    claims = operation_claims(envelope)
    try:
        begins = datetime.fromisoformat(str(claims["granted_at"]).replace("Z", "+00:00"))
        target = dict(claims["target"])
    except (KeyError, TypeError, ValueError):
        raise PolicyDenied("the signed file names no target or no time") from None
    grant = owner_operation_authorizer(people, clock=lambda: begins)(
        envelope, {"capability": capability, "operation": operation, "project": session.project, "target": target})
    if grant["granted_at"] > session.service.clock():
        raise PolicyDenied("the file is dated ahead of this service's clock")
    return target, grant


# ------------------------------------------------------------------------------------------------ the calibration of a judge
def _labels(session: Any, family: str, examples: Mapping[str, Any], files: Sequence[Any], attestations: Sequence[Any]) -> dict[str, Any]:
    """{examples, answers: {person: {digest: answer}}, at: when the last file was signed, files, attestations: their digests}: what two people signed, and
    the owner about each of them."""
    name, _question, held = load_examples(examples)
    if name != family:
        raise ValidationError(f"the examples are of {name}, not of {family}")
    if not isinstance(files, (list, tuple)) or not files:
        raise ValidationError("a calibration names the files that the labellers signed")
    digest, given, people = record_digest(dict(examples)), [], people_now(session.service)
    for f in files:
        target, grant = _signed(session, people, f, CALIBRATION_LABELS, "answer")
        if (target.get("examples"), target.get("family")) != (digest, family):
            raise PolicyDenied(f"{grant['decided_by']} signed answers about other examples")
        given.append((grant["granted_at"], grant["authorization"], grant["decided_by"], sheet_answers(family, target["answers"])))
    if len({a for _, a, _, _ in given}) != len(given):
        raise ValidationError("one signed file stands twice")
    given.sort(key=lambda g: g[0])
    stands = rounds(held, [(who, said) for _, _, who, said in given])
    two = sorted(stands["answers"])
    if len(two) != 2:
        raise PolicyDenied(f"only {two[0]} answered: two people label the examples")
    entries = people.register.entries
    if why := persons_problem(two[0], [e for e in entries if e["identity"] == two[0]], two[1], [e for e in entries if e["identity"] == two[1]]):
        raise PolicyDenied(f"two different people label the examples: {why}")
    if not isinstance(attestations, (list, tuple)):
        raise ValidationError("a calibration names the files in which the owner attests that the labellers are independent")
    attested = {}
    for f in attestations:
        target, grant = _signed(session, people, f, LABELLER_INDEPENDENCE, "attest")
        if (target.get("examples"), target.get("family")) != (digest, family):
            raise PolicyDenied("the owner attested the independence of a labeller from other examples")
        if why := independence_problem(target, entries):
            raise PolicyDenied(why)
        attested[target["labeller"]] = grant["authorization"]
    if open_ := [who for who in two if who not in attested]:
        raise PolicyDenied(f"the owner has not attested that {' and '.join(open_)} neither wrote nor chose the examples")
    if stands["missing"] or stands["again"]:
        raise PolicyDenied(f"the labels are not complete: {stands['missing']} examples are not answered by both, {len(stands['again'])} are asked once more")
    return {"examples": held, "answers": {who: stands["answers"][who] for who in two}, "at": given[-1][0], "digest": digest, "files": [a for _, a, _, _ in given],
            "attestations": [attested[who] for who in two]}


def _earlier(session: Any, family: str, judge: Mapping[str, Any]) -> list[dict[str, Any]]:
    mine = (family_key(family), judge_identity(judge))
    return [e for e in session.service.entries(session.project) if e["kind"] in (CALIBRATION, ASKED) and (e["family"], e["judge"]) == mine]


def _kept(session: Any, line: Mapping[str, Any]) -> dict[str, Any]:
    for d in session.service.details.read(session.project):
        if d.get("calibration") == line["report"] and record_digest(d["envelope"]) == line["envelope"]:
            return {"report_id": d["calibration"], "report": d["report"], "envelope": d["envelope"]}
    raise PolicyDenied("the report of this calibration was signed, and its text is not kept here any more: label new examples")


def calibrate(session: Any, job: Any, *, family: str, examples: Mapping[str, Any], files: Sequence[Any], attestations: Sequence[Any], item_sets: Sequence[str],
              judge: Mapping[str, Any], thresholds: Mapping[str, float], policy_bundle: Mapping[str, str]) -> dict[str, Any]:
    """{report_id, report, envelope}. `item_sets`: under which names the plane registered the two halves of the labels; what is in them is computed
    here. The same question again gets the same report, without asking the judge."""
    _in_scope(session, policy_bundle)
    enabled_phase = _phase(session, CALIBRATED_JUDGE_FROM_PHASE)
    service, project = session.service, session.project
    if not isinstance(item_sets, (list, tuple)) or not all(isinstance(i, str) and i for i in item_sets) or len(set(item_sets)) != 2 or len(item_sets) != 2 or not isinstance(judge, Mapping):
        raise ValidationError("a calibration names a judge and the two item sets of the plane's register")
    labels = _labels(session, family, examples, files, attestations)
    question = record_digest({"family": family, "judge": thaw(judge), "files": sorted(labels["files"]), "item_sets": list(item_sets), "thresholds": dict(thresholds)})
    earlier = _earlier(session, family, judge)
    if (same := next((e for e in earlier if e["kind"] == CALIBRATION and e["question"] == question), None)) is not None:
        return _kept(session, same)
    about = {"labels": {"examples": labels["digest"], "signed_files": labels["files"], "independence": labels["attestations"]}, "judge_asked_through": "the control plane, one example at a time",
             "begun_before": sum(e["kind"] == ASKED for e in earlier)}

    def refuse_used(report: Mapping[str, Any] | None = None) -> None:
        done = [e for e in _earlier(session, family, judge) if e["kind"] == CALIBRATION]
        if any(d in labels["examples"] for e in done for d in e["items"]):
            raise PolicyDenied("this judge has seen some of these examples in an earlier calibration; label new ones")
        if any(e["status"] != "CALIBRATED" and labels["at"] <= e["signed_at"] for e in done):
            raise PolicyDenied("these labels are older than a calibration that this judge failed: label new examples")

    def seal(report: Mapping[str, Any], bindings: Mapping[str, Any]) -> dict[str, Any]:
        if report["status"] not in ("CALIBRATED", "NOT_CALIBRATED"):
            raise ValidationError("the run is not valid: " + "; ".join(report.get("invalid_reasons") or ()))
        _labels(session, family, examples, files, attestations)                # the run takes long: a key or a role may have ended meanwhile
        with _ONE:                                                             # of two runs at the same moment the first one counts
            refuse_used()
            envelope = sign_typed_record(session.signing, REPORT_SCHEMA, report, {**bindings, **about})
            service.details.append(project, {"calibration": bindings["report_id"], "report": thaw(report), "envelope": envelope})
            service.ledger(project, {"kind": CALIBRATION, "session": session.id, "family": family_key(family), "judge": judge_identity(judge), "question": question,
                                     "report": bindings["report_id"], "status": report["status"], "items": list(report["item_digests"]), "signed_at": service.clock(),
                                     "envelope": record_digest(envelope)})
            return envelope
    refuse_used()
    names = iter(item_sets)
    registry = JudgeRegistry(project, lambda: _iso(service), human_roles=lambda who: ("reviewer",) if who in labels["answers"] else (), enabled_phase=enabled_phase,
                             id_of=lambda kind: next(names) if kind == "item_set" else new_id("art"),
                             seal=seal, seal_ok=lambda *_: False)                  # nothing here asks whether the judge is qualified
    register_labels(registry, labels["examples"], [({"id": who, "kind": "human"}, said) for who, said in labels["answers"].items()])
    service.ledger(project, {"kind": ASKED, "session": session.id, "family": family_key(family), "judge": judge_identity(judge), "question": question})
    rid = run_calibration(registry, family=family, judge=judge, item_sets=list(item_sets), content_of=lambda d: labels["examples"][d]["content"],
                          ask=lambda content: job.ask("judge_item", content=dict(content)), thresholds=thresholds)
    made = registry.get(rid)
    return {"report_id": rid, "report": made.record, "envelope": thaw(made.envelope)}


def _iso(service: Any) -> str:
    return datetime.fromtimestamp(service.clock(), timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


# ------------------------------------------------------------------------------------------------ paper to code
class _Replays:
    """Where the replays of a project are kept here, in the form in which asmh.verify.scientific.ScientificReplays reads and writes the control
    plane's records: each version is a line of the sealed log, and the ledger says which line is the last one of a replay."""

    def __init__(self, session: Any, *, held: Mapping[str, Any] | None = None, authorization: str | None = None):
        self.session, self.held, self.authorization = session, held, authorization
        self.store = SimpleNamespace(read=self._read)

    @contextmanager
    def _read(self) -> Iterator[Any]:
        yield SimpleNamespace(projections=SimpleNamespace(get=self._get))

    def last(self, replay_id: str) -> dict[str, Any] | None:
        service, project = self.session.service, self.session.project
        line = next((e for e in reversed(service.entries(project)) if e["kind"] == "REPLAY" and e["replay"] == replay_id), None)
        if line is None:
            return None
        for d in service.details.read(project):
            if d.get("replay") == replay_id and record_digest(d) == line["kept"]:
                return d
        raise PolicyDenied(f"the replay {replay_id} ran here, and its record is not kept any more")

    def _get(self, _kind: str, replay_id: str) -> Any:
        d = self.last(replay_id)
        return None if d is None else SimpleNamespace(data={**d["data"], "project_id": self.session.project}, version=d["version"])

    def put_record(self, _kind: str, replay_id: str, data: Mapping[str, Any], *, expected_version: int, **_: Any) -> None:
        service, project = self.session.service, self.session.project
        with _ONE:
            now = self.last(replay_id)
            if (now["version"] if now else 0) != expected_version:
                raise Conflict("another run of this replay ended meanwhile")
            d = {"replay": replay_id, "version": expected_version + 1, "data": thaw(data), "held": thaw(self.held or now["held"]), "authorization": self.authorization}
            service.details.append(project, d)
            service.ledger(project, {"kind": "REPLAY", "session": self.session.id, "replay": replay_id, "candidate": data["commit"], "status": data["status"],
                                     "verdict": (data["record"] or {}).get("verdict"), "kept": record_digest(d)})


def _contract(held: Any, units: Mapping[str, Any] | None = None) -> dict[str, Any]:
    """{contract, rubric, digest} of a frozen paper contract, whose parts belong together."""
    if not isinstance(held, Mapping) or set(held) != {"contract", "rubric", "digest"}:
        raise ValidationError("a paper contract is handed over as its text, its rubric and its digest")
    c = thaw(held["contract"])
    k5().validate("artifacts/paper-contract.schema.json", c)
    rubric = thaw(held["rubric"])
    if record_digest(c) != held["digest"] or (c["validation_plan"].get("scientific_rubric") or {}).get("digest") != record_digest(rubric):
        raise ValidationError("the digest is not of this contract, or the rubric is not the one it names")
    if wrong := scientific.rubric_problems(rubric, c):
        raise ValidationError("the rubric cannot score this contract: " + "; ".join(wrong[:10]))
    if units is not None and (set(units) != {u["unit_id"] for u in c["units"] if u["status"] != "DESCOPED"} or not all(isinstance(v, str) for v in units.values())):
        raise ValidationError("the requirement review gives one verdict on each unit of the contract")
    return {"contract": c, "rubric": rubric, "digest": held["digest"]}


def _datasets(job: Any, named: Sequence[Mapping[str, Any]], into: Path) -> list[Any]:
    """The registry's datasets, handed over as files. Their digests are checked where they are mounted (clean_package)."""
    out = []
    for n, d in enumerate(named):
        path = None
        if d["there"] is True:
            data = job.ask("dataset", digest=d["digest"])
            if not isinstance(data, bytes):
                raise ValidationError(f"the control plane did not hand over the dataset {d['name']}")
            path = into / f"d{n}"
            path.write_bytes(data)
        out.append(scientific.Dataset(str(d["name"]), str(d["digest"]), path, d["substituted"] is True))
    return out


def _seconds(timeout_s: Any) -> int:
    if type(timeout_s) is not int or not 0 < timeout_s <= MAX_RUN_S:
        raise ValidationError(f"one run takes at most {MAX_RUN_S} s")
    return timeout_s


def paper_runtime(session: Any, job: Any, *, repository: str, commit: str, held: Mapping[str, Any], datasets: Sequence[Mapping[str, Any]], timeout_s: int) -> list[dict[str, Any]]:
    phase, c = _phase(session, PHASE), _contract(held)
    with workdirs.held("paper", session._sub("verify")) as d:
        tree, seconds = freeze(session.repository(repository), commit, d / "tree"), _seconds(timeout_s)
        out = scientific.validate_runtime(Path(tree.root), tree.files, contract=c["contract"], executor=session.service.executor, timeout_s=seconds,
                                          datasets=_datasets(job, datasets, d), phase=phase)
    session.service.ledger(session.project, {"kind": "PAPER_RUNTIME", "session": session.id, "candidate": commit, "contract": c["digest"],
                                             "outcomes": {r["check"]: r["outcome"] for r in out}})
    return out


def _service_of(session: Any, kept: _Replays, *, phase: int, held: Mapping[str, Any], **ports: Any) -> Any:
    service = session.service
    said = {"from_control_plane": ["the approval of the contract", "the verdicts of the requirement review",
                                   "which datasets are approved, and whether one stands in for the paper's"]}
    return scientific.ScientificReplays(
        kept, **{"executor": service.executor, "candidate_of": _none, "unit_verdicts": _none, **ports}, contract_of=lambda _p, _c: held,
        clock=lambda: datetime.fromtimestamp(service.clock(), timezone.utc), phase=phase,
        sign=lambda record, bindings: sign_typed_record(session.signing, REPLAY_SCHEMA, record, {**bindings, **said}))


def _none(*_: Any) -> Any:
    raise NotFound("a decision on a replay runs nothing")


def scientific_replay(session: Any, job: Any, *, repository: str, commit: str, contract_id: str, held: Mapping[str, Any], units: Mapping[str, str],
                      datasets: Sequence[Mapping[str, Any]], timeout_s: int, policy_bundle: Mapping[str, str]) -> dict[str, Any]:
    """{replay_id, data}: as ScientificReplays.replay gives it, from this service's own runs."""
    _in_scope(session, policy_bundle)
    phase, c, seconds = _phase(session, PHASE), _contract(held, units), _seconds(timeout_s)
    with workdirs.held("paper", session._sub("verify")) as d:
        tree = freeze(session.repository(repository), commit, d / "tree")
        sets = _datasets(job, datasets, d)
        rid, data = _service_of(session, _Replays(session, held=c), phase=phase, held=c, candidate_of=lambda _p, _c: tree, unit_verdicts=lambda *_: dict(units),
                                datasets_of=lambda _p, _c: sets, timeout_s=seconds).replay(project_id=session.project, contract_id=contract_id, commit=commit)
    return {"replay_id": rid, "data": data}


def replay_decision(session: Any, *, envelope: Mapping[str, Any], policy_bundle: Mapping[str, str]) -> dict[str, Any]:
    """{replay_id, data} after the expert's signed decision. The same file again gets the same answer."""
    _in_scope(session, policy_bundle)
    phase = _phase(session, PHASE)
    target, grant = _signed(session, people_now(session.service), envelope, REPLAY_DECISION, "decide")
    said, kept = decision_of(target), _Replays(session, authorization=grant["authorization"])
    last = kept.last(said["replay_id"])
    if last is None:
        raise NotFound(f"no replay {said['replay_id']} ran here")
    if last["authorization"] == grant["authorization"]:
        return {"replay_id": said["replay_id"], "data": last["data"]}
    who = grant["decided_by"]
    data = _service_of(session, kept, phase=phase, held=last["held"], human_roles=lambda i: ("expert",) if i == who else ()).review(
        project_id=session.project, principal={"id": who, "kind": "human"}, **said)
    return {"replay_id": said["replay_id"], "data": data}


def decisions_stand(session: Any, *, files: Sequence[Mapping[str, Any]]) -> list[str | None]:
    """For each {capability, operation, envelope}: who signed it, if their key counts now in the role that the operation needs; None: it does not. The plane asks
    before it rests on a calibration or a reproduction again, and nothing is kept from one question to the next."""
    if not isinstance(files, (list, tuple)) or not all(isinstance(f, Mapping) and set(f) == {"capability", "operation", "envelope"} for f in files):
        raise ValidationError("the signed files come as {capability, operation, envelope}")
    if any((f["capability"], f["operation"]) not in SIGNED_HERE for f in files):
        raise ValidationError(f"only these are looked at here: {', '.join(c for c, _ in SIGNED_HERE)}")
    people = people_now(session.service)

    def who(f: Mapping[str, Any]) -> str | None:
        try:
            return _signed(session, people, f["envelope"], f["capability"], f["operation"])[1]["decided_by"]
        except (PolicyDenied, ValidationError):
            return None
    return [who(f) for f in files]


SIGNED_HERE = ((CALIBRATION_LABELS, "answer"), (LABELLER_INDEPENDENCE, "attest"), (REPLAY_DECISION, "decide"))
CALLS: dict[str, Callable[..., Any]] = {"replay_decision": replay_decision, "decisions_stand": decisions_stand}
JOBS: dict[str, Callable[..., Any]] = {"calibrate": calibrate, "paper_runtime": paper_runtime, "scientific_replay": scientific_replay}

__all__ = ["CALLS", "JOBS", "calibrate", "decisions_stand", "paper_runtime", "replay_decision", "scientific_replay"]
