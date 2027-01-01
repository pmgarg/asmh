"""Structured feedback of engineers on runs and releases (LLD C17.9; FR-EV-18 with A-P06-4; story S6.2.1).

A person of the project tags a run or a release. The tag alone decides which improvement backlog the feedback reaches; nobody
chooses the backlog. Another person, in the reviewing role, says whether it is fair. The backlogs improve the harness offline:
no gate, no release decision and no agent's context reads them, and no model is trained on them.

Rests on change request CR-0141 (record type and the two K4 operations), which is not approved yet. The record has the shape
of its schema. `who` is the principal the API or the owner's window authenticated, never a name out of the request.
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Callable, Mapping

from asmh.context.api import contains_secret
from asmh.core.api import Conflict, NotFound, PolicyDenied, PreconditionFailed, ReadView, Unavailable, ValidationError, new_id, quotas, record_digest, thaw
from asmh.security.api import has_personal

FEEDBACK = "engineer_feedback"
FEEDBACK_PHASE = 6
BACKLOG_OF = {"MISUNDERSTOOD_REQUIREMENT": "ELICITATION", "OVER_COMPLICATED_DESIGN": "ARCHITECTURE_SELECTION",
              "INCONVENIENT_RESULT": "USABILITY_VERIFICATION", "UNNECESSARY_QUESTIONS": "CONSULTATION_POLICY",
              "TOO_SLOW": "ROUTING_AND_PLANNING", "HUMAN_REPAIR_NEEDED": "VERIFICATION_GAPS"}
POLARITIES = ("POSITIVE", "NEGATIVE")
REASONS = ("EXECUTION", "MISUNDERSTANDING", "OMISSION", "COMMUNICATION", "OTHER")
SUBJECTS = {"RUN": "execution_run", "RELEASE": "release"}
REVIEWING_ROLE = "reviewer"
MAX_WORDS = 2000
FIELDS = frozenset({"subject", "tag", "polarity", "cited_words", "reason_category"})
CLASS = "PROJECT_MEMORY"                          # a person's words: they end with the project's memory, not with its audit trail
ACTOR = {"id": "asmh-control-plane", "kind": "service"}


@quotas.one_act
class FeedbackBook:
    def __init__(self, engine: Any, roles: Callable[[str, str], frozenset[str]], clock: Callable[[], datetime]):
        """`roles(project_id, who)`: the roles that this human holds in the project; empty for anybody else."""
        self.engine, self.roles, self.clock = engine, roles, clock

    def _person(self, project_id: str, who: str) -> frozenset[str]:
        if self.engine.enabled_phase < FEEDBACK_PHASE:
            raise Unavailable(f"engineer feedback (C17.9) is disabled until phase {FEEDBACK_PHASE} (R31)")
        roles = self.roles(project_id, who)
        if not roles:
            raise PolicyDenied("only a person with a role in this project gives or reviews feedback")
        return roles

    def _put(self, feedback_id: str, project_id: str, record: Mapping[str, Any], version: int, what: str) -> None:
        self.engine.put_record(FEEDBACK, feedback_id, {"data_class": CLASS, "record": dict(record)}, project_id=project_id, actor=ACTOR,
                               idempotency_key=f"{what}:{feedback_id}:{version}", expected_version=version)

    def record(self, project_id: str, who: str, body: Mapping[str, Any]) -> str:
        """Record one piece of feedback; its id. The same words of the same person about the same thing are one record."""
        self._person(project_id, who)
        subject = body.get("subject") if isinstance(body, Mapping) else None
        if not isinstance(body, Mapping) or set(body) != FIELDS or not isinstance(subject, Mapping) or set(subject) != {"type", "id"}:
            raise ValidationError(f"feedback has exactly {sorted(FIELDS)}; the backlog and the fairness flag are never given with it")
        for name, allowed in (("tag", tuple(BACKLOG_OF)), ("polarity", POLARITIES), ("reason_category", REASONS)):
            if body[name] not in allowed:
                raise ValidationError(f"feedback {name}: one of {', '.join(allowed)}")
        words = body["cited_words"]
        if not isinstance(words, str) or not words.strip() or len(words) > MAX_WORDS:
            raise ValidationError(f"feedback cited_words: 1 to {MAX_WORDS} characters")
        if contains_secret(words) is not None:
            raise PolicyDenied("the cited words hold what looks like a secret; leave it out")
        if has_personal(words):
            raise PolicyDenied("the cited words hold what looks like an e-mail address, a telephone, card or account number; leave it out")
        if subject["type"] not in SUBJECTS or not isinstance(subject["id"], str):
            raise ValidationError(f"feedback is about one of {', '.join(SUBJECTS)}")
        fid = new_id("art", ms=0, rand=bytes.fromhex(record_digest([project_id, who, thaw(body)])[7:27]))
        with self.engine.store.read() as u:
            view = ReadView(u)
            about = view.projection(SUBJECTS[subject["type"]], subject["id"])
            if about is None or about.data.get("project_id") != project_id:
                raise NotFound(f"no {subject['type']} {subject['id']} in this project")
            if view.projection(f"record:{FEEDBACK}", fid) is not None:
                return fid
            at = self.clock().astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            rec = {"artifact_type": "EngineerFeedback", "schema_version": "1.0.0-draft.6", "project_id": project_id, "version": 1,
                   "created_at": at, "produced_by": {"principal": {"id": who, "kind": "human"}}, "feedback_id": fid, **thaw(body),
                   "backlog": BACKLOG_OF[body["tag"]]}
        try:
            self._put(fid, project_id, rec, 0, "feedback")
        except Conflict:
            with self.engine.store.read() as u:                 # the same request, sent twice at once
                if ReadView(u).projection(f"record:{FEEDBACK}", fid) is None:
                    raise
        return fid

    def give(self, project_id: str, who: str, body: Mapping[str, Any]) -> tuple[str, str]:
        """`record`, and the backlog that the tag sends it to."""
        return self.record(project_id, who, body), BACKLOG_OF[body["tag"]]

    def review(self, project_id: str, who: str, feedback_id: str, fair: bool) -> None:
        """The reviewing role says once whether the feedback is fair. Not its author; and it stays in its backlog either way."""
        if REVIEWING_ROLE not in self._person(project_id, who):
            raise PolicyDenied(f"the fairness of feedback is judged in the role {REVIEWING_ROLE}")
        if not isinstance(fair, bool):
            raise ValidationError("fairness is true or false")
        with self.engine.store.read() as u:
            p = ReadView(u).projection(f"record:{FEEDBACK}", feedback_id)
        if p is None or p.data.get("project_id") != project_id:
            raise NotFound(f"no feedback {feedback_id} in this project")
        rec = thaw(p.data)["record"]
        if rec["produced_by"]["principal"]["id"] == who:
            raise PolicyDenied("nobody judges the fairness of their own feedback")
        if "fairness_flag" in rec:
            if rec["fairness_flag"] == fair and rec["reviewed_by"]["id"] == who:
                return
            raise PreconditionFailed(f"feedback {feedback_id} was reviewed already")
        self._put(feedback_id, project_id, {**rec, "version": rec["version"] + 1, "fairness_flag": fair,
                                                  "reviewed_by": {"id": who, "kind": "human"}}, p.version, "review")

    @staticmethod
    def backlog(view: Any, name: str, project_id: str | None = None) -> list[dict[str, Any]]:
        """What reached an improvement backlog, oldest first; of one project, or of every project of this plane (the harness is
        improved as a whole). The route is computed again from the tag, so a record that names another backlog is not listed."""
        if name not in BACKLOG_OF.values():
            raise NotFound(f"no improvement backlog {name}")
        recs = [thaw(p.data)["record"] for p in view.projections(f"record:{FEEDBACK}") if project_id in (None, p.data.get("project_id"))]
        return sorted((r for r in recs if r["backlog"] == name == BACKLOG_OF.get(r["tag"])), key=lambda r: (r["created_at"], r["feedback_id"]))


__all__ = ["BACKLOG_OF", "FEEDBACK", "FeedbackBook"]
