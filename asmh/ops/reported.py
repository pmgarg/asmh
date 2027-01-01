"""The end of a vulnerability that somebody reported (LLD C16.7; FR-OP-07; story S6.2.3).

No scanner knows it, so nothing the plane can compare says that it is gone. A test does, and which one is a person's judgement: someone in
the role `qa` states which obligation of the approved design shows it. What counts then is the verification controller's own signed evidence:
every protected test of exactly that obligation passed on exactly the commit that serves, and not all of them had passed on a release that was
affected, because a test that passes on both shows nothing.

Trusted: the design in force, the protected store and the signed evidence, all through `ProtectedTests`, and the plane's directory for the role.
Not trusted: the words of the statement (kept, they decide nothing), and whoever repaired it: neither an agent nor the plane can state this.
"""
from __future__ import annotations

from typing import Any, Callable, Mapping

from asmh.core.api import PolicyDenied, PreconditionFailed, ValidationError, quotas
from asmh.ops.interface import ProtectedTests
from asmh.ops.records import bounded, iso, told

ROLE = "qa"
FIELDS = frozenset({"obligation_id", "reason"})
WAIT = "reported-vulnerability-test"
FAILED, NEVER_RUN = "FAILED", "NEVER_RUN"
WORDS = {FAILED: "the test failed there, as it should", NEVER_RUN: "the test never ran there: that it finds the fault is the person's word"}


class ShownByTest:
    def __init__(self, tests: ProtectedTests | None, roles: Callable[[str], Any] | None, clock: Any):
        self.tests, self.roles, self.clock = tests, roles, clock

    def statement(self, view: Any, project_id: str, item: Mapping[str, Any], said: Any, by: Mapping[str, Any]) -> dict[str, Any]:
        """What the item's record keeps of the statement; refused with the reason."""
        if self.tests is None or self.roles is None:
            raise PreconditionFailed("the protected tests of the project are not composed with its operations: no test could be named")
        who = by.get("id")
        if by.get("kind") != "human" or not isinstance(who, str) or ROLE not in quotas.roles_for(self.roles, project_id, view)(who):
            raise PolicyDenied(f"which test shows that a reported vulnerability is gone is stated by a person in the role {ROLE}")
        if not isinstance(said, Mapping) or set(said) != FIELDS or not all(isinstance(said[k], str) and said[k].strip() for k in FIELDS):
            raise ValidationError(f"the statement is an object of {sorted(FIELDS)}")
        if not item.get("report") or item["record"]["state"] == "DONE":
            raise PreconditionFailed("this is no open item of a reported vulnerability")
        now = self.tests.obligation(view, project_id, said["obligation_id"])
        if now is None or not now["tests"]:
            raise PreconditionFailed(f"{bounded(said['obligation_id'], 200)} is no test obligation of the design in force with a protected test that counts")
        new = {"obligation": said["obligation_id"], "digest": now["digest"], "tests": sorted(now["tests"]), "design": dict(now["design"]),
               "reason": told(said["reason"], 2000), "by": {"id": who, "kind": "human"}, "at": iso(self.clock.dt())}
        self._before(view, project_id, item, new)
        return new

    def _before(self, view: Any, project_id: str, item: Mapping[str, Any], s: Mapping[str, Any]) -> dict[str, str]:
        """What these tests said about each affected release; refused when all of them passed on one."""
        out = {}
        for rid in item["record"]["affected_releases"]:
            ran = self.tests.ran(view, project_id, rid, s["obligation"])
            said = [ran["tests"].get(t) for t in s["tests"]] if ran is not None else []
            if said and all(o == "PASS" for o in said):
                raise PreconditionFailed(f"the tests of {s['obligation']} passed on release {rid} too, which is affected: they do not show the fault")
            out[rid] = FAILED if "FAIL" in said else NEVER_RUN
        return out

    def problem(self, view: Any, project_id: str, item: Mapping[str, Any]) -> str | None:
        """Why no statement is in force; None = one is."""
        s = item.get("shown_by")
        if s is None:
            return f"nobody in the role {ROLE} has stated which test shows that it is gone"
        now = None if self.tests is None else self.tests.obligation(view, project_id, s["obligation"])
        if now is None or (now["digest"], sorted(now["tests"])) != (s["digest"], list(s["tests"])):
            return f"the obligation {s['obligation']} or its tests changed since {s['by']['id']} stated that they show it"
        try:
            self._before(view, project_id, item, s)
        except PreconditionFailed as e:
            return e.detail
        return None

    def shown(self, view: Any, project_id: str, item: Mapping[str, Any], release_id: str) -> dict[str, Any]:
        """The proof for this release, as the closed item keeps it; PreconditionFailed says what is missing."""
        if (why := self.problem(view, project_id, item)) is not None:
            raise PreconditionFailed(why)
        s = item["shown_by"]
        ran = self.tests.ran(view, project_id, release_id, s["obligation"])  # type: ignore[union-attr]
        if ran is None:
            raise PreconditionFailed(f"there is no signed evidence in force of {s['obligation']} on the commit of release {release_id}")
        bad = sorted(t for t in s["tests"] if ran["tests"].get(t) != "PASS")
        if bad or ran["outcome"] != "PASS" or not ran["evidence"]:
            raise PreconditionFailed(f"{s['obligation']} did not pass on release {release_id}: {ran['outcome']}, {len(bad)} of {len(s['tests'])} tests without a PASS")
        before = self._before(view, project_id, item, s)
        return {"obligation": s["obligation"], "tests": list(s["tests"]), "commit": ran["commit"], "evidence": sorted(ran["evidence"]), "stated_by": s["by"]["id"],
                "on_affected": {r: {"result": o, "says": WORDS[o]} for r, o in before.items()}}


__all__ = ["ROLE", "ShownByTest", "WAIT"]
