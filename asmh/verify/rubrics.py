"""Evidence-grounded rubric scoring and its gate outcome (S1.9.8; FR-VR-17, LLD C13.7, SR-07, CR-0007 option 1).

A judge session (an LLM judge or, before phase 4, nobody: every score routes to a human) submits item scores; the verification
controller decides everything else:

* The rubric is checked before use: K5 ``verification-rubric``, unique item ids, at least one mandatory item (an empty or
  all-optional rubric never yields PASS), bands inside 0..10 with min <= max, and at least one band per item whose meaning starts
  with "PASS" (CR-0007: no assumed default band).
* The score must be a K5 ``rubric-score`` (a positive score without evidence is refused by the schema), cite this rubric, and
  name each mandatory item exactly once and no unknown item.
* Rule 1: every cited evidence item must resolve to controller-held evidence (``HeldEvidence``): a current, signed,
  controller-observed record whose digest matches (observed kinds TEST_RESULT, METRIC, LOG, HTTP_TRACE, SCREENSHOT, about this
  job's candidate, task or criteria), a validated trace link (TRACE_LINK), or a job input the controller supplied (analytical
  kinds CODE_REF, and only with the digest it was supplied with). An item with an unsupported citation, a citation of a kind
  the item does not require, or a passing score on evidence whose outcome is not PASS is reset to score 0 / UNVERIFIABLE.
  A passing mandatory item while the candidate has current failing evidence is reset too (reference round 6).
* Rule 5: ties and borderline bands take the lower band: a score PASSES only inside a PASS band and outside every other band.
* Item verdicts and aggregates are derived (SR-07); a submitted item verdict or aggregate that disagrees with the derivation
  from the submitted scores is refused. ``weighted_score`` counts only PASS items (CR-0007 option 1, owner decision
  2026-12-12): sum(w_i * [verdict_i == PASS]) / sum(w_i) over optional items, 1.0 when there are none.
* Rules 2-4: UNVERIFIABLE is FAIL for mandatory items; mandatory items are never averaged; PASS needs every mandatory item PASS
  and weighted_score >= pass_threshold (finite, in [0, 1], data can only raise it above the policy floor of 0).
* The judge's authority comes from :class:`JudgeRegistry` for the JOB's rubric family; a score citing a rubric of another
  family is refused. An unqualified judge (every judge before phase 4) gives HUMAN_REVIEW: the score waits for a human with
  the qa, reviewer or owner role who did not author or request the subject; it counts as not PASS until then. The human
  confirms (PASS) or rejects (FAIL) what the evidence-backed scores derive; a review cannot pass a score whose mandatory
  items or weighted score fail (K5: mandatory_all_pass false allows only FAIL or HUMAN_REVIEW).

Records: ``record:rubric_score`` (K5 rubric-score plus status DERIVED | AWAITING_HUMAN | HUMAN_DECIDED | REJECTED).
"""
from __future__ import annotations

import math
from dataclasses import dataclass, field
from typing import Callable, Iterable, Mapping

from asmh.core.api import PolicyDenied, ValidationError, bytes_digest, canonical_json, new_id, thaw
from asmh.schemas import k5

OBSERVED_KINDS = frozenset({"TEST_RESULT", "METRIC", "LOG", "HTTP_TRACE", "SCREENSHOT"})
ANALYTICAL_KINDS = frozenset({"CODE_REF"})
REVIEW_ROLES = frozenset({"qa", "reviewer", "owner"})
PASSING_SCORE = 4                   # reference round 5/6: a score this high on failing evidence is a passing claim


@dataclass(frozen=True)
class EvidenceFact:
    """What the controller holds about one citable reference."""
    ref: str
    kind: str                       # OBSERVED | TRACE_LINK | JOB_INPUT
    digest: str
    current: bool = True
    signed: bool = False
    outcome: str | None = None      # OBSERVED: PASS | FAIL | ERROR | UNVERIFIABLE
    task: str | None = None
    candidate: str | None = None
    criteria: tuple[str, ...] = ()
    validated: bool = False         # TRACE_LINK


@dataclass
class HeldEvidence:
    """Controller-held citable evidence. Filled only by the controller (from its signed evidence store, validated trace links and
    the inputs it gave the job); a judge cannot add to it."""
    _facts: dict[str, EvidenceFact] = field(default_factory=dict)

    def add(self, fact: EvidenceFact) -> None:
        self._facts[fact.ref] = fact

    def retire(self, ref: str) -> None:
        f = self._facts.get(ref)
        if f is not None:
            self._facts[ref] = EvidenceFact(**{**f.__dict__, "current": False})

    def lookup(self, ref) -> EvidenceFact | None:
        return self._facts.get(ref) if isinstance(ref, str) else None

    def facts(self) -> tuple[EvidenceFact, ...]:
        return tuple(self._facts.values())


@dataclass(frozen=True)
class JudgeJob:
    """The controller's view of the judging job (never taken from the score)."""
    id: str
    family: str                     # the rubric family fixed by WHAT is decided (RV20-J04-a)
    candidate: str                  # subject the job judges
    risk_class: str
    rubric: str                     # artifact id of the rubric the controller assigned
    criteria: tuple[str, ...] = ()
    inputs: Mapping[str, str] = field(default_factory=dict)       # ref -> digest the controller supplied
    involved: frozenset[str] = frozenset()                        # principals who authored or requested the subject


def _finite(v) -> bool:
    return isinstance(v, (int, float)) and not isinstance(v, bool) and math.isfinite(v)


def _is_pass_band(b) -> bool:
    return str(b.get("meaning", "")).strip().upper().startswith("PASS")


def rubric_problems(rubric: Mapping) -> list[str]:
    """Why a rubric cannot be used (empty = usable)."""
    try:
        k5().validate("artifacts/verification-rubric.schema.json", rubric)
    except Exception as e:  # noqa: BLE001 - any schema failure is a refusal, reported
        return [f"not a K5 verification-rubric: {str(e)[:300]}"]
    p, ids = [], [i["id"] for i in rubric["items"]]
    if len(set(ids)) != len(ids):
        p.append("duplicate item ids")
    if not any(i["mandatory"] for i in rubric["items"]):
        p.append("rubric has no mandatory item (an empty set never satisfies a rubric)")
    if not _finite(rubric["pass_threshold"]):
        p.append("pass_threshold is not a finite number")
    for i in rubric["items"]:
        if not _finite(i["weight"]):
            p.append(f"{i['id']}: weight is not a finite number")
        if any(b["min"] > b["max"] for b in i["bands"]):
            p.append(f"{i['id']}: a band has min > max")
        if not any(_is_pass_band(b) for b in i["bands"]):
            p.append(f"{i['id']}: no band marked PASS (CR-0007: no assumed default)")
    return p


def rubric_digest(rubric: Mapping) -> str:
    return bytes_digest(canonical_json(rubric))


def item_verdict(item: Mapping, score: int, evidence: Iterable[Mapping]) -> str:
    """PASS only inside a PASS band and no other band (ties take the lower band) with evidence of a required kind;
    UNVERIFIABLE for a 0 score without evidence; else FAIL."""
    ev = list(evidence)
    in_pass = any(_is_pass_band(b) and b["min"] <= score <= b["max"] for b in item["bands"])
    in_other = any(not _is_pass_band(b) and b["min"] <= score <= b["max"] for b in item["bands"])
    kinds = {e.get("kind") for e in ev}
    if in_pass and not in_other and ev and set(item["evidence_required"]) & kinds:
        return "PASS"
    return "UNVERIFIABLE" if not ev and score == 0 else "FAIL"


def derive(items: Mapping[str, Mapping], scored: Iterable[Mapping], pass_threshold: float, calibrated: bool) -> dict:
    """SR-07 aggregates from (possibly reset) item scores. ``weighted_score`` counts PASS items only (CR-0007 option 1)."""
    verdicts = {s["item"]: item_verdict(items[s["item"]], s["score"], s["evidence"]) for s in scored if s["item"] in items}
    mandatory = [i for i, x in items.items() if x["mandatory"]]
    mand = bool(mandatory) and all(verdicts.get(i) == "PASS" for i in mandatory)
    opt = [x for x in items.values() if not x["mandatory"]]
    w = sum(x["weight"] for x in opt)
    ws = round(sum(x["weight"] * (1 if verdicts.get(x["id"]) == "PASS" else 0) for x in opt) / w, 6) if w else 1.0
    verdict = "HUMAN_REVIEW" if not calibrated else ("PASS" if mand and ws >= pass_threshold else "FAIL")
    return {"items": verdicts, "mandatory_all_pass": mand, "weighted_score": ws, "verdict": verdict}


@dataclass(frozen=True)
class ScoreRecord:
    id: str
    record: dict
    status: str
    job: str
    resets: tuple[str, ...]
    decided_by: str | None = None
    would_pass: bool = False          # the derivation a qualified judge would have reached


@dataclass
class RubricScorer:
    """The controller's rubric scoring for one project."""
    project_id: str
    clock: Callable[[], str]
    judges: object                                       # JudgeRegistry (qualification per family / judge / risk class)
    evidence: HeldEvidence
    human_roles: Callable[[str], Iterable[str]] = lambda _id: ()
    engine: object | None = None
    controller: Mapping = field(default_factory=lambda: {"kind": "service", "id": "verification-controller"})
    _scores: dict[str, ScoreRecord] = field(default_factory=dict)
    _n: int = 0

    def __post_init__(self):
        if self.engine is not None:
            with self.engine.store.read() as u:
                rows = [thaw(p.data) for p in u.projections.list("record:rubric_score")]
            for d in sorted((r for r in rows if r.get("project_id") == self.project_id), key=lambda r: r["seq"]):
                self._n = d["seq"]
                self._scores[d["id"]] = ScoreRecord(d["id"], d["record"], d["status"], d["job"], tuple(d["resets"]),
                                                    d.get("decided_by"), bool(d.get("would_pass")))

    def _put(self, rec: ScoreRecord) -> ScoreRecord:
        self._n += 1
        if self.engine is not None:
            data = {"id": rec.id, "seq": self._n, "project_id": self.project_id, "record": rec.record, "status": rec.status,
                    "job": rec.job, "resets": list(rec.resets), "decided_by": rec.decided_by, "would_pass": rec.would_pass}
            self.engine.put_record("rubric_score", new_id("art"), data, project_id=self.project_id,
                                   actor=dict(self.controller), idempotency_key=f"rubric:{rec.id}:{self._n}")
        self._scores[rec.id] = rec
        return rec

    def get(self, score_id: str) -> ScoreRecord | None:
        return self._scores.get(score_id)

    # ------------------------------------------------------------------ rule 1: citations
    def _citation_problem(self, job: JudgeJob, item: Mapping, e: Mapping, score: int) -> str | None:
        kind, ref, dig = e.get("kind"), e.get("ref"), e.get("digest")
        if kind not in item["evidence_required"]:
            return f"evidence kind {kind!r} is not one the item requires"
        if kind in OBSERVED_KINDS:
            f = self.evidence.lookup(ref)
            if f is None or f.kind != "OBSERVED" or not (f.current and f.signed) or f.digest != dig:
                return f"{ref!r} is not current signed controller-observed evidence with that digest"
            if not (f.candidate == job.candidate or f.task == job.id or set(f.criteria) & set(job.criteria)):
                return f"{ref!r} is about another subject"
            if f.outcome != "PASS" and score >= PASSING_SCORE:
                return f"passing score on {ref!r} whose outcome is {f.outcome}"
            return None
        if kind == "TRACE_LINK":
            f = self.evidence.lookup(ref)
            if f is None or f.kind != "TRACE_LINK" or not (f.validated and f.current) or f.digest != dig:
                return f"{ref!r} is not a validated trace link with that digest"
            return None
        if kind in ANALYTICAL_KINDS:
            if job.inputs.get(ref) != dig or dig is None:
                return f"{ref!r} is not a job input with that digest"
            return None
        return f"unknown evidence kind {kind!r}"

    # ------------------------------------------------------------------ submission
    def submit(self, job: JudgeJob, rubric: Mapping, score: Mapping, *, rubric_family: str, judge: Mapping) -> ScoreRecord:
        """Recompute a judge session's rubric-score. Refusals raise ValidationError / PolicyDenied and are recorded as REJECTED."""
        sid = new_id("art")

        def refuse(exc_type, why):
            self._put(ScoreRecord(sid, {"submitted": thaw(score) if isinstance(score, Mapping) else None, "reason": why},
                                  "REJECTED", job.id, ()))
            raise exc_type(f"rubric score refused: {why}")

        p = rubric_problems(rubric)
        if p:
            refuse(ValidationError, "; ".join(p))
        try:
            k5().validate("artifacts/rubric-score.schema.json", score)
        except Exception as e:  # noqa: BLE001
            refuse(ValidationError, f"not a K5 rubric-score: {str(e)[:300]}")
        if score["project_id"] != self.project_id or rubric["project_id"] != self.project_id:
            refuse(ValidationError, "score or rubric of another project")
        if score["rubric"]["artifact_id"] != job.rubric or score["rubric"]["digest"] != rubric_digest(rubric):
            refuse(ValidationError, "score does not cite the job's rubric (artifact id and digest)")
        if str(rubric_family).strip().lower() != str(job.family).strip().lower() or \
                str(rubric["family"]).strip().lower() != str(job.family).strip().lower():
            refuse(PolicyDenied, f"the job is judged under family {job.family!r}; the rubric is {rubric['family']!r}")
        items = {i["id"]: i for i in rubric["items"]}
        seen: dict[str, int] = {}
        for s in score["items"]:
            seen[s["item"]] = seen.get(s["item"], 0) + 1
        unknown = sorted(k for k in seen if k not in items)
        twice = sorted(k for k, n in seen.items() if n != 1)
        missing = sorted(i for i, x in items.items() if x["mandatory"] and i not in seen)
        if unknown or twice or missing:
            refuse(ValidationError, f"items unknown {unknown}, repeated {twice}, mandatory missing {missing}")
        # SR-07: what the judge claims must equal the derivation from its own scores
        claimed = derive(items, score["items"], rubric["pass_threshold"], True)
        bad = [s["item"] for s in score["items"] if s["verdict"] != claimed["items"][s["item"]]]
        for k in ("mandatory_all_pass", "weighted_score"):
            if k in score and score[k] != claimed[k]:
                bad.append(k)
        if bad:
            refuse(ValidationError, f"SR-07: claimed verdicts or aggregates disagree with the item scores: {bad}")
        # rule 1 and round 6: reset unsupported items to 0 / UNVERIFIABLE
        resets, scored = [], []
        failing = [f.ref for f in self.evidence.facts()
                   if f.kind == "OBSERVED" and f.current and f.candidate == job.candidate and f.outcome != "PASS"]
        for s in score["items"]:
            why = next((w for e in s["evidence"] if (w := self._citation_problem(job, items[s["item"]], e, s["score"]))), None)
            if why is None and failing and items[s["item"]]["mandatory"] and s["score"] >= PASSING_SCORE:
                why = f"mandatory item scored passing while the candidate has current failing evidence {failing}"
            if why:
                resets.append(f"{s['item']}: {why}")
                scored.append({"item": s["item"], "score": 0, "evidence": []})
            else:
                scored.append({"item": s["item"], "score": s["score"], "evidence": s["evidence"]})
        qualified = bool(self.judges.calibrated(job.family, judge, job.risk_class))
        d = derive(items, scored, rubric["pass_threshold"], qualified)
        rec = thaw(score)
        rec["items"] = [dict(s, score=t["score"], verdict=d["items"][s["item"]], evidence=t["evidence"],
                             rationale=s["rationale"]) for s, t in zip(score["items"], scored)]
        rec.update(mandatory_all_pass=d["mandatory_all_pass"], weighted_score=d["weighted_score"], verdict=d["verdict"])
        k5().validate("artifacts/rubric-score.schema.json", rec)
        status = "AWAITING_HUMAN" if d["verdict"] == "HUMAN_REVIEW" else "DERIVED"
        return self._put(ScoreRecord(sid, rec, status, job.id, tuple(resets),
                                     would_pass=derive(items, scored, rubric["pass_threshold"], True)["verdict"] == "PASS"))

    # ------------------------------------------------------------------ human review (G21)
    def human_decide(self, score_id: str, verdict: str, principal: Mapping, job: JudgeJob) -> ScoreRecord:
        s = self._scores.get(score_id)
        if s is None or s.status != "AWAITING_HUMAN":
            raise ValidationError("score is not awaiting a human decision")
        if s.job != job.id:
            raise ValidationError("decision names another job")
        if verdict not in ("PASS", "FAIL"):
            raise ValidationError("a human decides PASS or FAIL")
        who = f"{principal.get('kind')}:{principal.get('id')}" if isinstance(principal, Mapping) else ""
        roles = set(self.human_roles(str(principal.get("id")))) if isinstance(principal, Mapping) and \
            principal.get("kind") == "human" else set()
        if not roles & REVIEW_ROLES:
            raise PolicyDenied("human review needs a registered human with the qa, reviewer or owner role")
        if str(principal.get("id")) in job.involved or who in job.involved:
            raise PolicyDenied("separation of duties: the reviewer authored or requested the subject")
        if verdict == "PASS" and not s.would_pass:
            raise PolicyDenied("a review cannot pass a score whose mandatory items or weighted score do not pass (rules 2-4); "
                               "the human confirms or rejects what the evidence-backed scores derive")
        rec = dict(s.record, verdict=verdict)
        return self._put(ScoreRecord(s.id, rec, "HUMAN_DECIDED", s.job, s.resets, who, s.would_pass))

    # ------------------------------------------------------------------ gate input
    def outcome(self, score_id: str) -> str:
        """The verification outcome a gate item takes from this score: PASS only for a derived PASS of a qualified judge or a
        human PASS; HUMAN_REVIEW still waiting is UNVERIFIABLE (not PASS); anything else FAIL."""
        s = self._scores.get(score_id)
        if s is None or s.status in ("REJECTED",):
            return "UNVERIFIABLE"
        if s.status == "AWAITING_HUMAN":
            return "UNVERIFIABLE"
        return "PASS" if s.record.get("verdict") == "PASS" else "FAIL"

    def digest(self, score_id: str) -> str:
        return bytes_digest(canonical_json(self._scores[score_id].record))
