"""Evidence-grounded rubric scoring and its gate outcome (S1.9.8; FR-VR-17, LLD C13.7, SR-07, CR-0007 option 1).

A judge session (an LLM judge or, before phase 4, nobody: every score routes to a human) submits item scores; the verification
controller decides everything else:

* The rubric is checked before use: K5 ``verification-rubric``, unique item ids, at least one mandatory item (an empty or
  all-optional rubric never yields PASS), bands inside 0..10 with min <= max, and at least one band per item whose meaning starts
  with "PASS" (CR-0007: no assumed default band).
* The score must be a K5 ``rubric-score`` (a positive score without evidence is refused by the schema), cite this rubric, and
  name each mandatory item exactly once and no unknown item.
* Rule 1: every cited evidence item must resolve to controller-held evidence (``HeldEvidence``): a current, signed,
  controller-observed record whose digest matches, of EXACTLY the cited type (observed kinds TEST_RESULT, METRIC, LOG,
  HTTP_TRACE, SCREENSHOT; no substitution), about this job's candidate AND inside this job's criteria (and the item's own
  criterion when the item names one: a shared criterion never admits another candidate's evidence), a validated trace link (TRACE_LINK), or a job input the controller supplied (analytical
  kinds CODE_REF, and only with the digest it was supplied with). An item with an unsupported citation, a citation of a kind
  the item does not require, or a passing score on evidence whose outcome is not PASS is reset to score 0 / UNVERIFIABLE.
  A passing mandatory item while the candidate has current failing evidence is reset too (reference round 6).
* A "passing claim" is a score inside the item's PASS band and no other band (the rubric decides, no global constant).
* Scores are never trusted after the fact: the human decision and every ``outcome`` re-resolve the citations against the
  evidence held now and revalidate the bound rubric; ``outcome`` also rechecks the judge's authority (a revoked calibration
  invalidates stored judge-derived scores). The threshold is compared with the unrounded weighted score.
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

from asmh.core.api import PolicyDenied, ValidationError, bytes_digest, canonical_json, named_in, new_id, quotas, same_json, thaw
from asmh.schemas import k5

OBSERVED_KINDS = frozenset({"TEST_RESULT", "METRIC", "LOG", "HTTP_TRACE", "SCREENSHOT"})
ANALYTICAL_KINDS = frozenset({"CODE_REF"})
REVIEW_ROLES = frozenset({"qa", "reviewer", "owner"})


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
    etype: str | None = None        # OBSERVED: the exact evidence type (TEST_RESULT, METRIC, LOG, HTTP_TRACE, SCREENSHOT)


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

    def to_data(self) -> dict:
        return {"id": self.id, "family": self.family, "candidate": self.candidate, "risk_class": self.risk_class,
                "rubric": self.rubric, "criteria": list(self.criteria), "inputs": dict(self.inputs),
                "involved": sorted(self.involved)}

    @classmethod
    def from_data(cls, d: Mapping) -> "JudgeJob":
        return cls(d["id"], d["family"], d["candidate"], d["risk_class"], d["rubric"], tuple(d["criteria"]),
                   dict(d["inputs"]), frozenset(d["involved"]))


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


def passing_claim(item: Mapping, score) -> bool:
    """A score inside the item's PASS band and no other band (rule 5): what the judge claims passes, whatever the evidence."""
    return any(_is_pass_band(b) and b["min"] <= score <= b["max"] for b in item["bands"]) and \
        not any(not _is_pass_band(b) and b["min"] <= score <= b["max"] for b in item["bands"])


def item_verdict(item: Mapping, score: int, evidence: Iterable[Mapping]) -> str:
    """PASS only inside a PASS band and no other band (ties take the lower band) with evidence of a required kind;
    UNVERIFIABLE for a 0 score without evidence; else FAIL."""
    ev = list(evidence)
    kinds = {e.get("kind") for e in ev}
    if passing_claim(item, score) and ev and set(item["evidence_required"]) & kinds:
        return "PASS"
    return "UNVERIFIABLE" if not ev and score == 0 else "FAIL"


def derive(items: Mapping[str, Mapping], scored: Iterable[Mapping], pass_threshold: float, calibrated: bool) -> dict:
    """SR-07 aggregates from (possibly reset) item scores. ``weighted_score`` counts PASS items only (CR-0007 option 1)."""
    verdicts = {s["item"]: item_verdict(items[s["item"]], s["score"], s["evidence"]) for s in scored if s["item"] in items}
    mandatory = [i for i, x in items.items() if x["mandatory"]]
    mand = bool(mandatory) and all(verdicts.get(i) == "PASS" for i in mandatory)
    opt = [x for x in items.values() if not x["mandatory"]]
    w = sum(x["weight"] for x in opt)
    raw = sum(x["weight"] * (1 if verdicts.get(x["id"]) == "PASS" else 0) for x in opt) / w if w else 1.0
    # the threshold is compared with the UNROUNDED score; rounding is for the reported value only (review A09)
    verdict = "HUMAN_REVIEW" if not calibrated else ("PASS" if mand and raw >= pass_threshold else "FAIL")
    return {"items": verdicts, "mandatory_all_pass": mand, "weighted_score": round(raw, 6), "verdict": verdict}


@dataclass(frozen=True)
class ScoreRecord:
    id: str
    record: dict
    status: str
    job: str
    resets: tuple[str, ...]
    decided_by: str | None = None
    would_pass: bool = False          # the derivation a qualified judge would have reached (at scoring; rechecked at every use)
    context: Mapping | None = None    # {"job", "rubric", "judge"} the score was derived under: rechecked at decision and use
    rationale: str | None = None      # the human reviewer's stated reason (K4 human-review-decision), with the decision


@quotas.one_act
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
                                                    d.get("decided_by"), bool(d.get("would_pass")), d.get("context"),
                                                    d.get("rationale"))

    def _put(self, rec: ScoreRecord) -> ScoreRecord:
        self._n += 1
        if self.engine is not None:
            data = {"id": rec.id, "seq": self._n, "project_id": self.project_id, "record": rec.record, "status": rec.status,
                    "job": rec.job, "resets": list(rec.resets), "decided_by": rec.decided_by, "would_pass": rec.would_pass,
                    "context": thaw(rec.context) if rec.context is not None else None,
                    **({"rationale": rec.rationale} if rec.rationale is not None else {})}
            self.engine.put_record("rubric_score", new_id("art"), data, project_id=self.project_id,
                                   actor=dict(self.controller), idempotency_key=f"rubric:{rec.id}:{self._n}")
        self._scores[rec.id] = rec
        return rec

    def get(self, score_id: str) -> ScoreRecord | None:
        return self._scores.get(score_id)

    def scores_of(self, job_id: str) -> list[ScoreRecord]:
        """The scores of one judge job, in the order they were recorded."""
        return [s for s in self._scores.values() if s.job == job_id]

    # ------------------------------------------------------------------ rule 1: citations
    def _citation_problem(self, job: JudgeJob, item: Mapping, e: Mapping, score: int) -> str | None:
        kind, ref, dig = e.get("kind"), e.get("ref"), e.get("digest")
        if kind not in item["evidence_required"]:
            return f"evidence kind {kind!r} is not one the item requires"
        if kind in OBSERVED_KINDS:
            f = self.evidence.lookup(ref)
            if f is None or f.kind != "OBSERVED" or not (f.current and f.signed) or f.digest != dig:
                return f"{ref!r} is not current signed controller-observed evidence with that digest"
            if f.etype != kind:                                      # exact evidence type, never a substitute (review A09)
                return f"{ref!r} is {f.etype or 'of no recorded type'}, cited as {kind}"
            # exact binding: the job's candidate AND, where the item or the evidence names criteria, this job's criteria;
            # a shared criterion never authorizes evidence about another candidate (review A09)
            if f.candidate != job.candidate:
                return f"{ref!r} is about candidate {f.candidate!r}, the job judges {job.candidate!r}"
            if not set(f.criteria) <= set(job.criteria):
                return f"{ref!r} is about criteria {sorted(f.criteria)} outside this job's {sorted(job.criteria)}"
            if item.get("criterion") and (item["criterion"] not in job.criteria or item["criterion"] not in f.criteria):
                return f"{ref!r} is not about the item's criterion {item['criterion']!r}"
            if f.outcome != "PASS" and passing_claim(item, score):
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
            if k in score and not same_json(score[k], claimed[k]):
                bad.append(k)
        if bad:
            refuse(ValidationError, f"SR-07: claimed verdicts or aggregates disagree with the item scores: {bad}")
        resets, scored = self._ground(job, items, score["items"])
        qualified = bool(self.judges.calibrated(job.family, judge, job.risk_class))
        d = derive(items, scored, rubric["pass_threshold"], qualified)
        rec = thaw(score)
        rec["items"] = [dict(s, score=t["score"], verdict=d["items"][s["item"]], evidence=t["evidence"],
                             rationale=s["rationale"]) for s, t in zip(score["items"], scored)]
        rec.update(mandatory_all_pass=d["mandatory_all_pass"], weighted_score=d["weighted_score"], verdict=d["verdict"])
        k5().validate("artifacts/rubric-score.schema.json", rec)
        status = "AWAITING_HUMAN" if d["verdict"] == "HUMAN_REVIEW" else "DERIVED"
        return self._put(ScoreRecord(sid, rec, status, job.id, tuple(resets),
                                     would_pass=derive(items, scored, rubric["pass_threshold"], True)["verdict"] == "PASS",
                                     context={"job": job.to_data(), "rubric": thaw(rubric), "judge": thaw(judge)}))

    def _ground(self, job: JudgeJob, items: Mapping[str, Mapping], score_items: Iterable[Mapping]) -> tuple[list, list]:
        """Rule 1 and round 6 against the evidence held NOW: unsupported items reset to 0 / UNVERIFIABLE."""
        resets, scored = [], []
        failing = [f.ref for f in self.evidence.facts()
                   if f.kind == "OBSERVED" and f.current and f.candidate == job.candidate and f.outcome != "PASS"]
        for s in score_items:
            why = next((w for e in s["evidence"] if (w := self._citation_problem(job, items[s["item"]], e, s["score"]))), None)
            if why is None and failing and items[s["item"]]["mandatory"] and passing_claim(items[s["item"]], s["score"]):
                why = f"mandatory item scored passing while the candidate has current failing evidence {failing}"
            if why:
                resets.append(f"{s['item']}: {why}")
                scored.append({"item": s["item"], "score": 0, "evidence": []})
            else:
                scored.append({"item": s["item"], "score": s["score"], "evidence": s["evidence"]})
        return resets, scored

    def recheck(self, score_id: str) -> tuple[bool, bool, list[str]]:
        """(passes now, judge authorized now, why not) for a stored score: the bound rubric is revalidated and every citation
        re-resolved against the evidence held now (a revoked, superseded or re-signed record no longer supports the item)."""
        s = self._scores.get(score_id)
        if s is None or not s.context:
            return False, False, ["no scoring context recorded"]
        job, rubric, judge = JudgeJob.from_data(s.context["job"]), s.context["rubric"], s.context["judge"]
        why = rubric_problems(rubric)
        if rubric_digest(rubric) != s.record["rubric"]["digest"]:
            why.append("the bound rubric no longer has the digest the score cites")
        if why:
            return False, False, why
        items = {i["id"]: i for i in rubric["items"]}
        resets, scored = self._ground(job, items, s.record["items"])
        d = derive(items, scored, rubric["pass_threshold"], True)
        authorized = bool(self.judges.calibrated(job.family, judge, job.risk_class))
        return d["verdict"] == "PASS" and not resets, authorized, resets

    # ------------------------------------------------------------------ human review (G21)
    def human_decide(self, score_id: str, verdict: str, principal: Mapping, job: JudgeJob,
                     rubric: Mapping | None = None, *, rationale: str | None = None) -> ScoreRecord:
        s = self._scores.get(score_id)
        if s is None or s.status != "AWAITING_HUMAN":
            raise ValidationError("score is not awaiting a human decision")
        if s.job != job.id or (s.context and s.context["job"] != job.to_data()):
            raise ValidationError("decision names another job (or the job changed since scoring)")
        if rubric is not None and (not s.context or rubric_digest(rubric) != rubric_digest(s.context["rubric"])):
            raise ValidationError("decision names another rubric than the one the score was derived under")
        if verdict not in ("PASS", "FAIL"):
            raise ValidationError("a human decides PASS or FAIL")
        who = f"{principal.get('kind')}:{principal.get('id')}" if isinstance(principal, Mapping) else ""
        roles = set(self.human_roles(str(principal.get("id")))) if isinstance(principal, Mapping) and \
            principal.get("kind") == "human" else set()
        if not roles & REVIEW_ROLES:
            raise PolicyDenied("human review needs a registered human with the qa, reviewer or owner role")
        if named_in(principal.get("id"), job.involved) or named_in(who, job.involved):
            raise PolicyDenied("separation of duties: the reviewer authored or requested the subject")
        if verdict == "PASS" and not s.would_pass:
            raise PolicyDenied("a review cannot pass a score whose mandatory items or weighted score do not pass (rules 2-4); "
                               "the human confirms or rejects what the evidence-backed scores derive")
        if verdict == "PASS":
            ok, _auth, why = self.recheck(score_id)       # evidence and rubric revalidated NOW, not the cached derivation
            if not ok:
                raise PolicyDenied(f"the evidence or rubric no longer supports PASS: {why}")
        rec = dict(s.record, verdict=verdict)
        return self._put(ScoreRecord(s.id, rec, "HUMAN_DECIDED", s.job, s.resets, who, s.would_pass, s.context,
                                     rationale))

    # ------------------------------------------------------------------ gate input
    def outcome(self, score_id: str) -> str:
        """The verification outcome a gate item takes from this score: PASS only for a derived PASS of a qualified judge or a
        human PASS; HUMAN_REVIEW still waiting is UNVERIFIABLE (not PASS); anything else FAIL. A stored PASS is never taken
        on trust: the citations are re-resolved against the evidence held now and, for a judge-derived PASS, the judge's
        authority is rechecked (a revoked calibration invalidates every later use, review A05); either failing gives
        UNVERIFIABLE (re-score or human review)."""
        s = self._scores.get(score_id)
        if s is None or s.status in ("REJECTED",):
            return "UNVERIFIABLE"
        if s.status == "AWAITING_HUMAN":
            return "UNVERIFIABLE"
        if s.record.get("verdict") != "PASS":
            return "FAIL"
        ok, authorized, _why = self.recheck(score_id)
        if not ok or (s.status == "DERIVED" and not authorized):
            return "UNVERIFIABLE"
        return "PASS"

    def digest(self, score_id: str) -> str:
        return bytes_digest(canonical_json(self._scores[score_id].record))
