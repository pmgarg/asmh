"""Clean scientific replay with hierarchical rubric and expert review (S5.2.4; LLD C13.11; FR-VR-20; P21 sections 3.3 and 3.4).

`replay` takes a commit whose build is ready (every unit reviewed, runtime checks passed), strips it to its sources (package.py), runs the frozen
contract's replay command once per seed in the isolated executor, and computes the K5 scientific-replay-record from what those runs wrote. Files
that came with the submission are gone before the first run, so a cached result earns nothing.

What the record trusts, and who writes it: the seeds (drawn here, after the commit is fixed, and the same ones for every try of that commit, so
nobody can draw until it fits); the exit codes and files of the runs (the executor); the targets, tolerances and rubric (the frozen contract); the
unit verdicts (the requirement review). The value of a metric is what the submission's own code reported, and the record's remarks say so; that is
why the code is reviewed, and why a person with the role expert must accept the result before it is called reproduced, fully or partly.

A record is final at once when no expert could make it better than NOT_REPRODUCED. A commit is replayed again only when its replay could not run
(UNVERIFIABLE); every try stays in the record. ExecutorUnavailable is no result and leaves the try open.
"""
from __future__ import annotations

import ast
import json
import platform
import re
import secrets
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Iterable, Mapping, Sequence

from asmh.core.api import (RUNTIME_PHASE, Conflict, NotFound, PolicyDenied, Unavailable, ValidationError, bounded, record_digest, thaw, workdirs)
from asmh.schemas import k5
from asmh.verify.scientific.numeric import comparison, frozen_targets, refuse_claimed_verdict, with_verdict
from asmh.verify.scientific.package import KINDS, LOCKFILES, Clean, Dataset, Run, clean_package, run_once, shown
from asmh.verify.scientific.phase import require_phase
from asmh.verify.scientific.rubric import score
from asmh.verify.scientific.rules import numeric_pass

STORY = "S5.2.4"
REPLAY = "scientific_replay"
CONTROLLER = {"id": "asmh-verification-controller", "kind": "service"}
ACCEPTS = ("ACCEPT", "ACCEPT_WITH_LIMITATIONS")
DECISIONS = (*ACCEPTS, "REJECT")
MAX_COMMENT = 8000
# CR-0172 (proposed): the responsible person decides on reviews of AI agents. Their reason begins with the sentence, and names the record of those reviews
AI_REVIEWED = re.compile(r"\s*No human expert has reviewed this\. Decided on AI reviews sha256:[0-9a-f]{64}(?![0-9a-f])")


def basis_problem(decision: str, reason: str) -> str | None:
    """Why this decision cannot rest on what its reason says; None: it can (CR-0172, proposed). Who begins with "No human expert" means
    the sentence, so a slip in it is refused and never read as an expert's decision. Any other reason is an expert's own: no program can tell more."""
    if not AI_REVIEWED.match(reason):
        return ("a decision without a human expert begins with: No human expert has reviewed this. Decided on AI reviews sha256:<the record of the reviews>"
                if " ".join(reason.split()).casefold().startswith("no human expert") else None)
    return "without a human expert the most is ACCEPT_WITH_LIMITATIONS" if decision == "ACCEPT" else None


def reviewed_by(record: Mapping[str, Any]) -> str:
    """Who stands behind a replay, in the words of a report (CR-0172, proposed)."""
    review = record.get("expert_review") or {}
    who = (review.get("reviewer") or {}).get("id")
    if not who:
        return "nobody decided on this replay"
    return f"reviewed by AI agents, decided by the responsible person {who}; no human expert has reviewed it" if AI_REVIEWED.match(review.get("comments") or "") \
        else f"decided by {who}, registered as an expert"


def decision_of(target: Mapping[str, str]) -> dict[str, Any]:
    """The arguments of :meth:`ScientificReplays.review` in the target of the signed operation REPLAY_DECISION decide: replay, digest, decision,
    tolerances_approved (true or false), scores (the JSON object {leaf: 0 to 1} of the EXPERT leaves, {} when there are none) and reason."""
    if set(target) != {"replay", "digest", "decision", "tolerances_approved", "scores", "reason"} or not all(isinstance(v, str) and v.strip() for v in target.values()) \
            or len(target["reason"]) > MAX_COMMENT:
        raise ValidationError("a decision on a replay names exactly replay, digest, decision, tolerances_approved, scores and reason, of at most 8000 characters")
    try:
        scores = json.loads(target["scores"])
        approved = {"true": True, "false": False}[target["tolerances_approved"]]
        if not isinstance(scores, dict):
            raise ValueError("no object")
    except (KeyError, ValueError, RecursionError):
        raise ValidationError("tolerances_approved is true or false, and scores a JSON object of the leaves that an expert scores") from None
    return {"replay_id": target["replay"], "expected_digest": target["digest"], "decision": target["decision"], "tolerances_approved": approved,
            "scores": scores, "comments": target["reason"]}


class ScientificReplays:
    """Ports: `contract_of(project_id, contract_id)`: the record of the frozen paper contract, else it raises (PaperContracts.frozen);
    `candidate_of(project_id, commit)`: a frozen snapshot (asmh.verify.api.freeze); `unit_verdicts(project_id, contract_id, commit)`: raises unless
    the build is ready for its replay (PaperBuilds.verdicts); `datasets_of(project_id, contract_id)`: from the approved registry; `judge(item,
    commit)`: a calibrated judge's verdict on a JUDGE leaf, None = there is none; `sign(record, bindings)`: seals a final record."""

    def __init__(self, engine: Any, *, executor: Any, contract_of: Callable[[str, str], Mapping[str, Any]], candidate_of: Callable[[str, str], Any],
                 unit_verdicts: Callable[[str, str, str], Mapping[str, str]], clock: Callable[[], datetime],
                 datasets_of: Callable[[str, str], Sequence[Dataset]] = lambda _p, _c: (), human_roles: Callable[[str], Iterable[str]] = lambda _id: (),
                 judge: Callable[[str, str], bool | None] = lambda _item, _commit: None,
                 sign: Callable[[Mapping[str, Any], Mapping[str, Any]], Mapping[str, Any]] | None = None,
                 draw_seed: Callable[[], int] = lambda: secrets.randbelow(1 << 31), timeout_s: int = 3600, phase: int = RUNTIME_PHASE):
        self.engine, self.executor, self.contract_of, self.candidate_of, self.unit_verdicts = engine, executor, contract_of, candidate_of, unit_verdicts
        self.datasets_of, self.human_roles, self.judge, self.sign, self.draw_seed = datasets_of, human_roles, judge, sign, draw_seed
        self.clock, self.timeout_s, self.phase = clock, timeout_s, phase

    # ---------------------------------------------------------------- the record
    @staticmethod
    def id_of(contract_digest: str, commit: str) -> str:
        from asmh.research.api import derived_id           # asmh.research reaches this package through asmh.verify.api
        return derived_id("art", f"{REPLAY}:{contract_digest}:{commit}")

    def _get(self, project_id: str, replay_id: str) -> tuple[dict[str, Any] | None, int]:
        with self.engine.store.read() as u:
            p = u.projections.get(f"record:{REPLAY}", replay_id)
        if p is None or p.data["project_id"] != project_id:
            return None, 0
        return {k: v for k, v in thaw(p.data).items() if k != "project_id"}, p.version

    def _put(self, project_id: str, replay_id: str, data: Mapping[str, Any], version: int, actor: Mapping[str, str] = CONTROLLER) -> None:
        self.engine.put_record(REPLAY, replay_id, data, project_id=project_id, actor=dict(actor), expected_version=version,
                               idempotency_key=f"{replay_id}:{version}:{record_digest(data)}")

    def get(self, project_id: str, replay_id: str) -> dict[str, Any]:
        data, _ = self._get(project_id, replay_id)
        if data is None:
            raise NotFound(f"no scientific replay {replay_id}")
        return data

    # ---------------------------------------------------------------- the replay
    def replay(self, *, project_id: str, contract_id: str, commit: str) -> tuple[str, dict[str, Any]]:
        """(replay id, its data). The result of the last try stands in `data["record"]`, its standing in `data["status"]`:
        AWAITING_EXPERT or FINAL. Asked again for a commit that has a result, it gives that result and runs nothing."""
        require_phase(self.phase, "replay", STORY)
        held = self.contract_of(project_id, contract_id)
        contract, rubric, digest = held["contract"], held["rubric"], held["digest"]
        targets = frozen_targets(contract)
        rid = self.id_of(digest, commit)
        data, version = self._get(project_id, rid)
        if data is not None and data["status"] != "OPEN" and data["record"]["verdict"] != "UNVERIFIABLE":
            return rid, data
        units = dict(self.unit_verdicts(project_id, contract_id, commit))
        if data is None:
            data = {"contract_id": contract_id, "contract_digest": digest, "commit": commit, "seeds": self._seeds(contract), "tries": [],
                    "record": None, "remarks": [], "removed": []}
        data["status"] = "OPEN"
        self._put(project_id, rid, data, version)                 # the seeds are fixed before anything runs
        version += 1
        made = self._run(project_id, contract_id, held, commit, data["seeds"], targets, rubric, units, len(data["tries"]) + 1)
        k5().validate("artifacts/scientific-replay-record.schema.json", made["record"])
        best = self._reviewed(made["record"], contract, {"reviewer": {"id": "nobody", "kind": "human"}, "decision": "ACCEPT", "tolerances_approved": True},
                              {x["id"]: 1.0 for x in rubric if x["scoring_rule"] == "EXPERT"})
        data |= made
        data["status"] = "AWAITING_EXPERT" if best["verdict"] in ("REPRODUCED", "PARTIALLY_REPRODUCED") else "FINAL"
        data["tries"].append({"at": made["record"]["created_at"], "verdict": made["record"]["verdict"], "status": data["status"],
                              "record_digest": record_digest(made["record"]), "failure": made["record"]["replay"].get("failure", "")})
        if data["status"] == "FINAL":
            data["envelope"] = self._sealed(made["record"], data)
        self._put(project_id, rid, data, version)
        return rid, data

    def _seeds(self, contract: Mapping[str, Any]) -> list[int]:
        need = max([1, *(int(t["stochastic"].get("seeds_min", 3)) for t in frozen_targets(contract).values() if t["stochastic"])])
        seeds: dict[int, None] = {}
        for _ in range(100 * need):
            seeds[int(self.draw_seed())] = None
            if len(seeds) == need:
                return list(seeds)
        raise ValidationError(f"no {need} different seeds")

    def _run(self, project_id: str, contract_id: str, held: Mapping[str, Any], commit: str, seeds: Sequence[int], targets: Mapping[str, Any],
             rubric: Sequence[Mapping[str, Any]], units: Mapping[str, str], attempt: int) -> dict[str, Any]:
        contract, identity = held["contract"], self.executor.identity()
        datasets = list(self.datasets_of(project_id, contract_id))
        missing = sorted(d.name for d in datasets if d.path is None)
        candidate = self.candidate_of(project_id, commit)
        if candidate.commit != commit:
            raise ValidationError(f"the snapshot is of {candidate.commit}, not of {commit}")
        command, started = contract["validation_plan"]["replay_command"], time.monotonic()
        with workdirs.held("replay") as work:
            pkg = clean_package(Path(candidate.root), candidate.files, contract, work / "ws", [] if missing else datasets)
            runs = [] if missing else [run_once(self.executor, pkg, command, seed=s, timeout_s=self.timeout_s, out=work / f"run-{i}")
                                       for i, s in enumerate(seeds)]
            remarks = self._remarks(pkg, targets, runs)
            lock = next((pkg.kept[n] for n in LOCKFILES if n in pkg.kept), record_digest({"dependencies": list(contract["architecture"]["dependencies"])}))
        seen = runs or [Run(s, None, False, "", {}, (), {}) for s in seeds]
        failed = [f"dataset {n} is missing from the registry" for n in missing] + [
            f"run {i} (seed {r.seed}): {'took too long' if r.timed_out else f'exit code {r.exit_code}'}: {r.log_tail[-400:]}" for i, r in enumerate(runs) if not r.ok]
        rows = [comparison(m, t, [shown(m, r) for r in seen]) for m, t in sorted(targets.items())]
        remarks = [*(w for _, why in rows for w in why), *(f"run {i}: {p}" for i, r in enumerate(runs) for p in r.problems), *remarks]
        rec: dict[str, Any] = {
            "artifact_type": "ScientificReplayRecord", "schema_version": "1.0.0-draft.3", "project_id": project_id, "version": attempt,
            "created_at": self._now(), "produced_by": {"principal": dict(CONTROLLER)},
            "submission": {"source_commit": commit, "package_digest": record_digest(dict(pkg.kept)), "replay_entry": command},
            "environment": {"image_digest": identity["image_id"], "lockfile_digest": lock, "hardware": platform.machine(), "network": "disabled",
                            "limits": f"{self.timeout_s} s for each run; isolation {identity.get('isolation', 'not stated')}"},
            "replay": {"cleaned_outputs": True, "exit_status": next((r.exit_code if r.exit_code is not None else -1 for r in seen if not r.ok), 0),
                       "wall_seconds": round(time.monotonic() - started, 3), "seeds": list(seeds),
                       "input_digests": [d.digest for d in datasets], "source_hashes": sorted(set(pkg.kept.values())),
                       "regenerated_artifacts": [{"path": f"run-{i}/{p}", "digest": d, "kind": KINDS[p.split("/")[0]]}
                                                 for i, r in enumerate(runs) for p, d in sorted(r.files.items())],
                       **({"failure": "; ".join(failed)[:4000]} if failed else {})},
            "numeric_comparisons": [row for row, _ in rows], "rubric": list(thaw(rubric)), "stage_scores": {}, "total_score": 0, "verdict": "UNVERIFIABLE",
            # the contract has no field for the paper's hardware, so nothing is claimed about it
            "platform": {"reference_hardware": "not stated in the paper contract", "replay_hardware": platform.machine(), "variation_policy": "ANY"},
            "dataset_availability": "MISSING" if missing else "SUBSTITUTED_APPROVED" if any(d.substituted for d in datasets) else "AVAILABLE"}
        passed = with_verdict(rec, contract=contract, phase=self.phase)["numeric_comparisons"]
        rec["rubric"] = score(rec["rubric"], units=units, metrics={c["metric"]: c["pass"] for c in passed},
                              artifacts=[r.files if r.ok else {} for r in seen], judge=lambda item: self.judge(item, commit))
        return {"record": with_verdict(rec, contract=contract, phase=self.phase), "remarks": remarks[:200], "removed": list(pkg.removed)[:500]}

    def _now(self) -> str:
        return self.clock().astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")

    @staticmethod
    def _remarks(pkg: Clean, targets: Mapping[str, Any], runs: Sequence[Run]) -> list[str]:
        """What the expert should look at. No remark changes a score."""
        out = ["each metric value is what the submission's own code reported"] if targets else []
        for path in sorted(pkg.kept):
            text = bounded.read_file(pkg.root / path) if path.endswith(".py") else None
            try:
                tree = ast.parse(text) if text else None
            except (SyntaxError, ValueError, RecursionError):
                tree = None
            for n in ast.walk(tree) if tree else ():
                if isinstance(n, ast.Constant) and type(n.value) is float:
                    out += [f"{path}:{n.lineno} holds the constant {n.value}, which would pass as {m}" for m, t in sorted(targets.items())
                            if t["paper_value"] and numeric_pass(t["paper_value"], n.value, t["mode"], t["abs_tol"], t["rel_tol"])]
        for m, t in sorted(targets.items()):
            values = [s.value for s in (shown(m, r) for r in runs) if s.value is not None]
            if t["stochastic"] and len(values) > 1 and len(set(values)) == 1:
                out.append(f"{m} is the same for every seed, though the contract calls it stochastic")
        return out

    # ---------------------------------------------------------------- expert review
    def _reviewed(self, rec: Mapping[str, Any], contract: Mapping[str, Any], review: Mapping[str, Any], scores: Mapping[str, float]) -> dict[str, Any]:
        rubric = [{**x, "score": scores[x["id"]]} if x["scoring_rule"] == "EXPERT" else dict(x) for x in rec["rubric"]]
        return with_verdict({**rec, "rubric": rubric, "expert_review": dict(review)}, contract=contract, phase=self.phase)

    def review(self, *, project_id: str, replay_id: str, expected_digest: str, principal: Mapping[str, str], decision: str, tolerances_approved: bool,
               scores: Mapping[str, float] | None = None, comments: str = "", signed: Mapping[str, Any] | None = None) -> dict[str, Any]:
        """The expert's decision on exactly the record they read (`expected_digest` is its digest). The verdict is computed from it, not given.
        `signed`: the file they signed it with; the verification controller's own process takes nothing else (controller_science_client.py)."""
        require_phase(self.phase, "review", STORY)
        if principal.get("kind") != "human" or "expert" not in set(self.human_roles(str(principal.get("id")))):
            raise PolicyDenied("a scientific replay is reviewed by a registered person with the role expert")
        data, version = self._get(project_id, replay_id)
        if data is None:
            raise NotFound(f"no scientific replay {replay_id}")
        if data["status"] != "AWAITING_EXPERT":
            raise Conflict(f"the replay is {data['status']}: no review is asked for")
        rec = data["record"]
        if expected_digest != record_digest(rec):
            raise Conflict("the replay changed since it was read")
        if decision not in DECISIONS or type(tolerances_approved) is not bool:
            raise ValidationError(f"the decision is one of {', '.join(DECISIONS)}, with tolerances_approved true or false")
        if why := basis_problem(decision, comments):
            raise ValidationError(why)
        wanted, scores = {x["id"] for x in rec["rubric"] if x["scoring_rule"] == "EXPERT"}, dict(scores or {})
        if set(scores) != wanted or any(type(v) not in (int, float) or not 0 <= v <= 1 for v in scores.values()):
            raise ValidationError(f"the expert scores exactly the EXPERT leaves {sorted(wanted)}, each from 0 to 1")
        held = self.contract_of(project_id, data["contract_id"])
        if held["digest"] != data["contract_digest"]:
            raise Conflict("the paper contract is not the one this replay was made for")
        who = {"id": str(principal["id"]), "kind": "human"}
        review = {"reviewer": who, "decision": decision, "tolerances_approved": tolerances_approved, **({"comments": comments[:MAX_COMMENT]} if comments else {})}
        final = self._reviewed(rec, held["contract"], review, scores)
        refuse_claimed_verdict(final, contract=held["contract"], phase=self.phase)
        k5().validate("artifacts/scientific-replay-record.schema.json", final)
        data |= {"record": final, "status": "FINAL", "envelope": self._sealed(final, data)}
        if self.sign is not None and data["envelope"] is None:
            raise Unavailable("the project has no session of the verification controller that signs, and an unsigned replay counts for nothing: decide again when there is one")
        self._put(project_id, replay_id, data, version, who)
        return data

    def _sealed(self, record: Mapping[str, Any], data: Mapping[str, Any]) -> dict[str, Any] | None:
        if self.sign is None:
            return None
        env = self.sign(record, {"project_id": record["project_id"], "contract_digest": data["contract_digest"], "source_commit": data["commit"]})
        return None if env is None else dict(env)
