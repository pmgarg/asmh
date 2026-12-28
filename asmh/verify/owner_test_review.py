"""The owner's signed yes to one protected test, on the control plane's side (external review of 2026-12-28, DEC28-01; CR-0093).

The verification controller's service takes a person's review of a protected test, and a person's answer to a question that the operator's
rule leaves open, only with that person's own signature (asmh/verify/controller_reviews.py, which decides). Here is what brings it there:
PROTECTED_TEST / ``accept``, target ``{test, digest, reason}``, in the owner's inbox (asmh.sched.owner_operations). It grants the request that
waits for this answer and lies in the log with its signature; ``ProtectedTestJobs.bind_reviews`` hands the signature to the store.

:meth:`OwnerTestReviews.needs` lists what waits, for ``questions.json`` (``tests``) and the run's list of pending items. Nothing here is
trusted by the service: a yes that the owner did not sign is refused there.

PROTECTED_TEST / ``retire``, the same target, takes a test out of the suite that was set aside without a signed change of its requirement
(DEC28-02). It lies in the log, and asmh.verify.approved_records shows it to the service."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable, Collection, Mapping

from asmh.core.api import PolicyDenied, PreconditionFailed, ReadView, ValidationError, evaluation_of, thaw
from asmh.policy.api import PROTECTED_TEST
from asmh.verify.controller_reading import READ
from asmh.verify.controller_reviews import open_questions, review_digest, review_of
from asmh.verify.jobs import CONTROLLER
from asmh.verify.regression_scenarios import scenario_reviews

_PURPOSE = "the owner's signed review of a protected test (FR-VR-06)"


def signature_of(view: Any, project_id: str, facts: Mapping[str, Any]) -> dict | None:
    """The newest signed operation in the log that accepts exactly this test as it is now (`facts`: the store's review_facts)."""
    want, found = {"test": facts["handle"], "digest": review_digest(facts)}, []
    for p in view.projections("record:owner_operation"):
        d = thaw(p.data)
        if d.get("project_id") == project_id and (d.get("capability"), d.get("operation")) == (PROTECTED_TEST, "accept") and {k: d["target"].get(k) for k in want} == want:
            found.append((str(d.get("at")), p.entity_id, d["envelope"]))
    return max(found, key=lambda f: f[:2])[2] if found else None


def _command(operation: str, project_id: str, handle: str, digest: str) -> str:
    return (f"reviewer_cli.py owner-operation --capability {PROTECTED_TEST} --operation {operation} --project {project_id} "
            f"--target test={handle} --target digest={digest} --target reason=TEXT --ref REF --credential-file PATH --out FILE")


@dataclass
class OwnerTestReviews:
    engine: Any
    approvals: Any                                       # B's ApprovalService
    waits: Any                                           # the plane's WaitBounds, which keep the ask of a question
    store_of: Callable[[str], Any]                       # project id -> its protected test store or None
    left_to_sign: Callable[[], Collection[str]] = tuple  # the TEST_REVIEW requests that the evaluation operator's rule leaves to a person

    def _asks(self, view: Any, project_id: str) -> dict[str, tuple[str, str]]:
        """{test: (its open request or "", its words)}: questions that the owner is asked about a test, those they said yes to, the reviews of the
        regression scenarios, those that the evaluation operator's rule leaves to a person (the tests of the design compiler's tier 1
        obligations) and, where no operator reviews, those of the other tests."""
        from asmh.verify.test_jobs import ACCEPTED, REVIEW_SUBJECT, REWORK_RECORD, rework_wait_key
        out: dict[str, tuple[str, str]] = {}
        project, persons = view.projection("project", project_id), {*scenario_reviews(view, project_id), *self.left_to_sign()}
        for a in view.projections("approval") if project is not None and (persons or evaluation_of(project.data) is None) else ():
            s = a.data.get("subject") or {}
            if a.state == "REQUESTED" and a.data.get("project_id") == project_id and (a.data.get("kind"), s.get("type")) == ("TEST_REVIEW", REVIEW_SUBJECT) \
                    and (a.entity_id in persons or evaluation_of(project.data) is None):
                out[str(s["id"])] = (a.entity_id, "is this test right for its criterion?")
        for p in view.projections(f"record:{REWORK_RECORD}"):
            d = thaw(p.data)
            if d.get("project_id") != project_id or not d.get("questions") or d.get("status") not in ("ESCALATED", ACCEPTED):
                continue
            if d["status"] == ACCEPTED:
                out.setdefault(str(d["handle"]), ("", "; ".join(map(str, d["questions"]))))
                continue
            esc = (self.waits.record(project_id, rework_wait_key(d["key"])) or {}).get("escalation") or {}
            ask = view.projection("approval", str(esc.get("approval")))
            if ask is not None and ask.state == "REQUESTED" and (esc.get("details") or {}).get("rework") == p.entity_id:
                out[str(d["handle"])] = (ask.entity_id, str(esc.get("reason") or "; ".join(map(str, d["questions"]))))
        return out

    def needs(self, project_id: str) -> list[dict[str, Any]]:
        """The tests that wait for the owner's signature: where the store is the verification controller's service, which demands one."""
        return self._questions(project_id) + self._set_aside(project_id)

    def _set_aside(self, project_id: str) -> list[dict[str, Any]]:
        from asmh.verify.test_jobs import ORDER_KEY
        with self.engine.store.read() as u:
            if not any(t.data.get("project_id") == project_id and t.data.get(ORDER_KEY) for t in ReadView(u).projections("task")):
                return []                                                    # no test was ever ordered, so there may be no store
        try:
            store = self.store_of(project_id)
        except PolicyDenied:                                                 # the daily job, which may not open the tests
            return []
        return [{"test": t["test"], "digest": t["digest"], "criterion": t["criterion"], "approval": None,
                 "question": f"may this test leave the suite for good? {t['why']}. Criterion {t['criterion']} gets no evidence before you sign", "sign":
                 _command("retire", project_id, t["test"], t["digest"])} for t in (getattr(store, "tests_set_aside", None) or list)()]

    def _questions(self, project_id: str) -> list[dict[str, Any]]:
        with self.engine.store.read() as u:
            asks = self._asks(ReadView(u), project_id)
        if not asks:                                                         # most projects, also those that never have a store
            return []
        try:
            store = self.store_of(project_id)
        except PolicyDenied as e:                                            # the daily job, which may not open the tests
            return [{"test": h, "question": words, "approval": ask or None, "sign": f"the trial itself writes the command here ({e})"[:300]}
                    for h, (ask, words) in sorted(asks.items())]
        if store is None or not callable(getattr(store, "owner_questions", None)):
            return []
        reviews, out = set(self.unread(project_id)), []
        for h, (ask, words) in sorted(asks.items()):
            facts = store.review_facts(CONTROLLER, h, purpose=_PURPOSE)
            with self.engine.store.read() as u:
                signed = signature_of(ReadView(u), project_id, facts)
            if signed is None and not facts["reviewed"] and facts["status"] in ("PROPOSED", "STALE"):
                digest = review_digest(facts)
                out.append({"test": h, "digest": digest, "of": review_of(facts), "criterion": facts["criterion"], "question": words, "approval": ask or None,
                            "read": f"{READ} {'' if h in reviews else 'question-'}{h}", "sign": _command("accept", project_id, h, digest)})
        return out

    def unread(self, project_id: str) -> list[str]:
        """The tests whose own review waits here, for whoever has the service lay their text out for the person (asmh.evals.approval_review)."""
        with self.engine.store.read() as u:
            view = ReadView(u)
            return sorted(h for h, (ask, _words) in self._asks(view, project_id).items() if ask and view.projection("approval", ask).data.get("kind") == "TEST_REVIEW")

    def retire(self, project_id: str, target: Mapping[str, Any]) -> dict[str, Any]:
        """The owner's signed word that a test leaves the suite: refused when nothing waits for it, or for a test that is another one now."""
        if set(target) != {"test", "digest", "reason"} or not str(target["reason"]).strip():
            raise ValidationError("the retirement of a protected test names test, digest and reason")
        store = self.store_of(project_id)
        waits = {t["test"]: t for t in (getattr(store, "tests_set_aside", None) or list)()}
        if (t := waits.get(str(target["test"]))) is None:
            raise ValidationError(f"no protected test {target['test']} waits to leave the suite")
        if t["digest"] != target["digest"]:
            raise PolicyDenied(f"protected test {t['test']} is another one now: sign the digest {t['digest']}")
        return {"test": t["test"], "criterion": t["criterion"]}

    def apply(self, project_id: str, target: Mapping[str, Any], principal: Mapping[str, str]) -> dict[str, Any]:
        """The owner's signed yes: it grants the open request about this test, if there is one. Safe to repeat after a crash."""
        if set(target) != {"test", "digest", "reason"} or not str(target["reason"]).strip():
            raise ValidationError("the acceptance of a protected test names test, digest and reason")
        store, h = self.store_of(project_id), str(target["test"])
        if store is None:
            raise ValidationError(f"{project_id} has no protected test store")
        facts = store.review_facts(CONTROLLER, h, purpose=_PURPOSE)
        if review_digest(facts) != target["digest"]:
            raise PolicyDenied(f"protected test {h} is another one now, or has other open questions ({open_questions(facts)}): sign the digest "
                               f"{review_digest(facts)}")
        with self.engine.store.read() as u:
            asks = self._asks(ReadView(u), project_id)
        if h not in asks:
            raise ValidationError(f"nothing waits for a person's answer about protected test {h}")
        ask = asks[h][0]
        if ask:
            try:
                self.approvals.grant(ask, dict(principal), self.approvals.record(ask)["binds_digest"])
            except PreconditionFailed as e:
                raise PolicyDenied(f"{principal['id']} may not decide {ask}: {(e.extensions or {}).get('failed') or e}"[:1000]) from None
        return {"test": h, "approval": ask or None}


__all__ = ["OwnerTestReviews", "signature_of"]
