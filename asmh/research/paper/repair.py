"""Validate-and-repair rounds and repair-ticket admission (S5.2.3, S5.3.4; LLD C09.12 Validate and repair, C13.12, C13.18; FR-RS-07, FR-RS-12;
SR-20; P20 section 3.4).

One record per frozen contract (`paper_build`) holds every candidate, both reports of each, and every ticket. `step` alone says what is next, and
everybody asks it:

  GENERATE   no candidate yet
  REVIEW     units of the candidate have no verdict: the independent requirement review reads them (never the generator's session)
  PERSON     a review whose judge is not calibrated waits for a person with the qa or expert role
  RUNTIME    the runtime validation of the candidate is missing
  TICKET     something failed: `diagnose` says why. Only a diagnosis whose recovery is REPAIR becomes a ticket; RETRY runs the checks again, bounded
  APPROVAL   the ticket would edit a unit that already passed: a person's REVIEW approval of exactly this ticket is asked for
  REPAIR     the admitted ticket is to be worked on
  REPLAY     every unit passed, the runtime checks passed, the invariant holds: the clean replay is next. Until it is done nothing is "reproduced"
  STOPPED    the repair budget is used up, or a person said no; `why` keeps every unresolved verdict. An expert, architect or owner may withdraw
             the contract, and the task then proposes another

What the checks trust: the files of the commit, read by the controller (`files_of`); the unit verdicts of the review job, taken only from another run
than the generator's; the runtime checks the controller ran; the approval store. Never the ticket's or the candidate's own word: the files a unit
lives in come from the frozen contract, the units to check again from the imports the controller read (rules.derive_reverify), and an approval in
the ticket's text authorises nothing.

A repair that changes a file its ticket does not name is refused as a whole, counts as a used attempt, and the candidate before it stays the base.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Callable, Iterable, Mapping, Sequence

from asmh.core.api import RUNTIME_PHASE, Conflict, NotFound, PolicyDenied, ValidationError, bytes_digest, new_id, quotas, record_digest, thaw
from asmh.research.paper.contract import CONTROLLER, PaperContracts, _rules, active, file_dependencies, surface_path, surface_symbol
from asmh.research.paper.generate import provenance_problems, region_problems
from asmh.research.paper.observe import observed_imports, surface_verdict
from asmh.research.semantics import derived_id
from asmh.schemas import k5

BUILD = "paper_build"
TICKET_SUBJECT = "paper_repair"                 # approval subject type of a ticket that edits a protected unit
REVIEW_FAMILY = "requirement_review"
REVIEW_ROLES = frozenset({"qa", "expert"})
VERDICTS = ("PASS", "MISSING", "WRONG_SURFACE", "INCONSISTENT_WITH_SOURCE")
MAX_TEXT = 2000
MAX_RERUNS = 2                                  # of the runtime checks of one candidate, when what failed was not the candidate (C13.10: bounded)


@dataclass(frozen=True)
class Step:
    state: str
    why: str = ""
    commit: str | None = None
    units: tuple[str, ...] = ()
    ticket: Mapping[str, Any] | None = None


@quotas.one_act
class PaperBuilds:
    """Ports: `files_of(project_id, commit)`: the committed text files {path: text}; `judge_route(family, judge)`: JUDGE or HUMAN_REVIEW
    (JudgeRegistry.route)."""

    def __init__(self, engine: Any, contracts: PaperContracts, *, files_of: Callable[[str, str], Mapping[str, str]], clock: Callable[[], datetime],
                 judge_route: Callable[[str, Mapping[str, Any]], str] = lambda _family, _judge: "HUMAN_REVIEW",
                 human_roles: Callable[[str], Iterable[str]] = lambda _id: (), phase: int = RUNTIME_PHASE):
        self.engine, self.contracts, self.files_of, self.clock = engine, contracts, files_of, clock
        self.judge_route, self.human_roles, self.phase = judge_route, human_roles, phase

    # ---------------------------------------------------------------- the record
    def _on(self, operation: str, story: str = "S5.2.3") -> None:
        _rules().require_phase(self.phase, operation, story)

    def _now(self) -> str:
        return self.clock().astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")

    def _open(self, project_id: str, contract_id: str) -> tuple[dict[str, Any], str, dict[str, Any], int]:
        """(frozen contract record, build id, build, its version). One build per frozen digest: a withdrawn contract's build stays as it is."""
        frozen = self.contracts.frozen(project_id, contract_id)
        bid = derived_id("art", f"{BUILD}:{contract_id}:{frozen['digest']}")
        with self.engine.store.read() as u:
            p = u.projections.get(f"record:{BUILD}", bid)
        if p is None:
            return frozen, bid, {"contract_id": contract_id, "contract_digest": frozen["digest"], "rounds": [], "tickets": []}, 0
        return frozen, bid, {k: v for k, v in thaw(p.data).items() if k != "project_id"}, p.version

    def _save(self, project_id: str, bid: str, build: Mapping[str, Any], version: int, key: str, actor: Mapping[str, str] = CONTROLLER) -> None:
        self.engine.put_record(BUILD, bid, build, project_id=project_id, actor=dict(actor), idempotency_key=key, expected_version=version)

    @staticmethod
    def _base(build: Mapping[str, Any]) -> dict[str, Any] | None:
        """The candidate everything now refers to: the last one that was not refused."""
        return next((r for r in reversed(build["rounds"]) if not r["refused"]), None)

    # ---------------------------------------------------------------- candidates
    def add_candidate(self, *, project_id: str, contract_id: str, commit: str, run_id: str, provenance: Sequence[Mapping[str, Any]],
                      idempotency_key: str) -> Step:
        """A generated or repaired candidate. `provenance`: the regions the run stated for this commit."""
        self._on("add_candidate")
        frozen, bid, b, version = self._open(project_id, contract_id)
        if any(r["commit"] == commit for r in b["rounds"]):
            return self.step(project_id, contract_id)
        now = self._step(project_id, frozen, bid, b)
        if now.state not in ("GENERATE", "REPAIR"):
            raise Conflict(f"no candidate is asked for: the build is at {now.state} ({now.why})")
        files = dict(self.files_of(project_id, commit))
        base = self._base(b)
        ticket = now.ticket if now.state == "REPAIR" else None
        refused = [] if base is None else self._repair_problems(base["files"], files, ticket)
        regions = [thaw(r) for r in provenance]
        if base is not None:                                 # the files a repair left alone keep the provenance they had
            regions += [r for r in base["provenance"] if r["path"] not in ticket["ticket"]["target_files"]
                        and r["path"] not in {x["path"] for x in regions}]
        refused += region_problems(frozen, regions, files)
        deps, unknown = observed_imports(files)
        verdicts: dict[str, Any] = {}
        if base is not None and not refused:
            # a file the repair added may be the one an old file now finds under a name, so the graph is read again
            new = {"files": files, "imports": deps, "unread": unknown}
            again = {*ticket["ticket"]["reverify_units"], *self._closure(frozen, new, {*ticket["ticket"]["target_files"], *(files.keys() - base["files"])})}
            verdicts = {u: v for u, v in base["verdicts"].items() if u not in again}
        for u in active(frozen["contract"]) if not refused else ():
            if u["unit_id"] not in verdicts:
                seen = [v for s in u["implementation_surfaces"] if (v := surface_verdict(files, surface_path(s), surface_symbol(s)))]
                if seen:
                    verdicts[u["unit_id"]] = {"verdict": seen[0], "evidence": "a declared surface is not where the contract says", "by": dict(CONTROLLER)}
        b["rounds"].append({"commit": commit, "run_id": run_id, "ticket": ticket["id"] if ticket else None, "refused": refused[:50], "at": self._now(),
                            "files": {p: bytes_digest(t.encode("utf-8", "surrogateescape")) for p, t in sorted(files.items())}, "provenance": regions,
                            "imports": deps, "unread": unknown, "verdicts": verdicts, "pending": None, "runtime": None,
                            "violations": provenance_problems(frozen, regions, files)})
        if ticket:
            next(t for t in b["tickets"] if t["id"] == ticket["id"])["status"] = "USED"
        self._save(project_id, bid, b, version, f"candidate:{idempotency_key}")
        return self.step(project_id, contract_id)

    @staticmethod
    def _repair_problems(before: Mapping[str, str], files: Mapping[str, str], ticket: Mapping[str, Any]) -> list[str]:
        """C13.12: only the files of the ticket change; a new helper file may come."""
        targets = set(ticket["ticket"]["target_files"])
        after = {p: bytes_digest(t.encode("utf-8", "surrogateescape")) for p, t in files.items()}
        out = [f"the repair changes {p}, which its ticket does not name" for p in sorted(before) if p in after and after[p] != before[p] and p not in targets]
        return out + [f"the repair removes {p}" for p in sorted(before.keys() - after.keys())]

    # ---------------------------------------------------------------- requirement review
    def record_review(self, *, project_id: str, contract_id: str, commit: str, run_id: str, judge: Mapping[str, Any],
                      verdicts: Mapping[str, Mapping[str, str]], idempotency_key: str) -> Step:
        """The verdicts of a review job for the units `step` named. They count at once from a calibrated judge, else after a person's decision."""
        self._on("record_review")
        _, bid, b, version = self._open(project_id, contract_id)
        now = self.step(project_id, contract_id)
        if now.state != "REVIEW" or now.commit != commit:
            raise Conflict(f"no review of {commit} is asked for: the build is at {now.state}")
        if run_id in {r["run_id"] for r in b["rounds"]}:
            raise PolicyDenied("the requirement review is independent of the generator: this run wrote a candidate")
        self._full(verdicts, now.units)
        rows = {u: {"verdict": v["verdict"], "evidence": str(v.get("evidence") or "")[:MAX_TEXT], "by": {"id": run_id, "kind": "agent_role"}}
                for u, v in verdicts.items()}
        r = self._base(b)
        if self.judge_route(REVIEW_FAMILY, judge) == "JUDGE":
            r["verdicts"].update(rows)
        else:
            r["pending"] = rows
        self._save(project_id, bid, b, version, f"review:{run_id}:{idempotency_key}")
        return self.step(project_id, contract_id)

    @staticmethod
    def _full(verdicts: Mapping[str, Mapping[str, str]], units: Iterable[str]) -> None:
        want = set(units)
        if set(verdicts) != want:
            raise ValidationError(f"a review answers for exactly the units it was asked about: missing {sorted(want - set(verdicts))}, "
                                  f"not asked {sorted(set(verdicts) - want)}")
        if odd := sorted(u for u, v in verdicts.items() if v.get("verdict") not in VERDICTS):
            raise ValidationError(f"{odd}: a verdict is one of {', '.join(VERDICTS)}")

    def decide_review(self, *, project_id: str, contract_id: str, commit: str, principal: Mapping[str, str], verdicts: Mapping[str, Mapping[str, str]],
                      idempotency_key: str) -> Step:
        """A person's own verdict on every unit the uncalibrated review read."""
        self._on("decide_review")
        if principal.get("kind") != "human" or not REVIEW_ROLES & set(quotas.roles_for(self.human_roles, project_id)(str(principal.get("id")))):
            raise PolicyDenied("a requirement review is decided by a registered person with the qa or expert role")
        _, bid, b, version = self._open(project_id, contract_id)
        r = self._base(b)
        if r is None or r["commit"] != commit or r["pending"] is None:
            raise Conflict(f"no review of {commit} waits for a person")
        self._full(verdicts, r["pending"])
        who = {"id": str(principal["id"]), "kind": "human"}
        r["verdicts"].update({u: {"verdict": v["verdict"], "evidence": str(v.get("evidence") or "")[:MAX_TEXT], "by": who} for u, v in verdicts.items()})
        r["reviewed"], r["pending"] = r["pending"], None
        self._save(project_id, bid, b, version, f"decide:{idempotency_key}", who)
        return self.step(project_id, contract_id)

    def refuse_review(self, *, project_id: str, contract_id: str, commit: str, principal: Mapping[str, str], reason: str, idempotency_key: str) -> Step:
        """A person does not accept what an uncalibrated judge read: nothing of it counts, and another review is asked for."""
        self._on("refuse_review")
        if principal.get("kind") != "human" or not REVIEW_ROLES & set(quotas.roles_for(self.human_roles, project_id)(str(principal.get("id")))):
            raise PolicyDenied("a requirement review is decided by a registered person with the qa or expert role")
        _, bid, b, version = self._open(project_id, contract_id)
        r = self._base(b)
        if r is None or r["commit"] != commit or r["pending"] is None:
            raise Conflict(f"no review of {commit} waits for a person")
        who = {"id": str(principal["id"]), "kind": "human"}
        r["refused_reviews"] = [*(r.get("refused_reviews") or ()), {"review": r["pending"], "by": who, "reason": reason[:MAX_TEXT], "at": self._now()}]
        r["pending"] = None
        self._save(project_id, bid, b, version, f"refuse:{version}:{idempotency_key}", who)
        return self.step(project_id, contract_id)

    def reviewers(self, project_id: str, contract_id: str) -> list[str]:
        """The people who accepted, corrected or refused a review of this product's code, in any round."""
        by = [x.get("by") or {} for r in self._open(project_id, contract_id)[2]["rounds"] for x in (*r["verdicts"].values(), *(r.get("refused_reviews") or ()))]
        return sorted({str(b["id"]) for b in by if b.get("kind") == "human"})

    def asked(self, project_id: str, contract_id: str) -> dict[str, int]:
        """What tells one ask from the next: how many candidates came, and how many reviews of the last one a person refused."""
        return self.asked_in(self._open(project_id, contract_id)[2])

    @classmethod
    def asked_in(cls, b: Mapping[str, Any]) -> dict[str, int]:
        return {"round": len(b["rounds"]), "refused_reviews": len((cls._base(b) or {}).get("refused_reviews") or ())}

    def pending(self, project_id: str, contract_id: str) -> dict[str, Any]:
        """The verdicts of an uncalibrated judge that a person decides on (state PERSON)."""
        r = self._base(self._open(project_id, contract_id)[2])
        return dict((r or {}).get("pending") or {})

    # ---------------------------------------------------------------- runtime validation
    def record_runtime(self, *, project_id: str, contract_id: str, commit: str, checks: Sequence[Mapping[str, Any]], idempotency_key: str) -> Step:
        """What the verification controller saw (asmh.verify.scientific.runtime): [{check, outcome, log_digest, files, detail}]."""
        self._on("record_runtime")
        frozen, bid, b, version = self._open(project_id, contract_id)
        r = self._base(b)
        if r is None or r["commit"] != commit or r["runtime"] is not None:
            raise Conflict(f"no runtime validation of {commit} is asked for")
        want = list(frozen["contract"]["validation_plan"]["runtime_checks"])
        if sorted(c["check"] for c in checks) != sorted(set(want)):
            raise ValidationError(f"the plan asks for {sorted(set(want))}, each once; got {sorted(c['check'] for c in checks)}")
        r["runtime"] = [thaw(c) for c in checks]
        self._save(project_id, bid, b, version, f"runtime:{version}:{idempotency_key}")
        return self.step(project_id, contract_id)

    # ---------------------------------------------------------------- what is next
    def step(self, project_id: str, contract_id: str) -> Step:
        self._on("step")
        frozen, bid, b, _ = self._open(project_id, contract_id)
        return self._step(project_id, frozen, bid, b)

    def stands(self, project_id: str, frozen: Mapping[str, Any], bid: str, b: Mapping[str, Any]) -> Step:
        """What is next for a contract and build the caller read in its own view (a guard's); no store is opened, so a person's no to a ticket
        still reads as APPROVAL here."""
        return self._step(project_id, frozen, bid, b, denied=lambda *_: None)

    def _step(self, project_id: str, frozen: Mapping[str, Any], bid: str, b: Mapping[str, Any], denied: Callable[..., str | None] | None = None) -> Step:
        r = self._base(b)
        if r is None:
            return Step("STOPPED", "; ".join(b["rounds"][-1]["refused"])) if len(b["rounds"]) > frozen["contract"]["repair_budget"] else Step("GENERATE")
        if r["pending"] is not None:
            return Step("PERSON", "the reviewing judge is not calibrated", r["commit"], tuple(sorted(r["pending"])))
        units = tuple(u["unit_id"] for u in active(frozen["contract"]) if u["unit_id"] not in r["verdicts"])
        if units:
            return Step("REVIEW", commit=r["commit"], units=units)
        if r["runtime"] is None:
            return Step("RUNTIME", commit=r["commit"])
        failed, why = self._failed(frozen, r)
        if not failed:
            return Step("REPLAY", commit=r["commit"])
        t = next((t for t in reversed(b["tickets"]) if t["base"] == r["commit"] and t["status"] != "USED"), None)
        left = frozen["contract"]["repair_budget"] - (len(b["rounds"]) - 1)
        if t is None:
            return Step("STOPPED", f"the repair budget is used up; unresolved: {'; '.join(why)}", r["commit"], tuple(failed)) if left <= 0 else \
                Step("TICKET", "; ".join(why), r["commit"], tuple(failed))
        if t["status"] == "ADMITTED":
            return Step("REPAIR", "; ".join(why), r["commit"], tuple(failed), t)
        if (denied or self.contracts.approvals.denied)(project_id, ("REVIEW",), t["id"], t["digest"]) is not None:
            return Step("STOPPED", f"a person refused the edit of protected units; unresolved: {'; '.join(why)}", r["commit"], tuple(failed), t)
        return Step("APPROVAL", "the repair would edit units that already passed", r["commit"], tuple(failed), t)

    def _failed(self, frozen: Mapping[str, Any], r: Mapping[str, Any]) -> tuple[list[str], list[str]]:
        """(failed units, or `check:<name>` for a runtime check no unit explains; each reason in words)."""
        failed = {u: f"{u}: {v['verdict']} ({v['evidence']})" for u, v in r["verdicts"].items() if v["verdict"] != "PASS"}
        for x in self._violations(frozen, r):
            failed.setdefault(x["unit_id"], f"{x['unit_id']}: {x['predicate']} is empty")
        for c in r["runtime"] or ():
            if c["outcome"] != "PASS":                       # SKIPPED too: the plan asked for it
                failed[f"check:{c['check']}"] = f"{c['check']}: {c['outcome']} {str(c.get('detail') or '')[:300]}"
        return sorted(failed), [failed[k] for k in sorted(failed)]

    def _violations(self, frozen: Mapping[str, Any], r: Mapping[str, Any]) -> list[dict[str, str]]:
        """The preservation invariant on the recorded candidate: own, proj, prov not empty, and a verdict for every active unit."""
        return r["violations"] + [{"unit_id": u["unit_id"], "predicate": "VERDICT"} for u in active(frozen["contract"]) if u["unit_id"] not in r["verdicts"]]

    # ---------------------------------------------------------------- diagnosis (C13.10)
    def _diagnosis(self, project_id: str, frozen: Mapping[str, Any], b: Mapping[str, Any]) -> dict[str, Any]:
        r = self._base(b)
        return _rules().diagnose(project_id=project_id, task_id=frozen["task_id"], contract_digest=frozen["digest"], commit=r["commit"], attempt=len(b["rounds"]),
                                 created_at=self._now(), verdicts=r["verdicts"], violations=self._violations(frozen, r), runtime=r["runtime"] or ())

    def diagnose(self, *, project_id: str, contract_id: str, idempotency_key: str) -> dict[str, Any]:
        """The controller's diagnosis of the candidate that failed, recorded once with it; what it reads is its own record of the checks and verdicts."""
        self._on("diagnose", "S5.3.4")
        frozen, bid, b, version = self._open(project_id, contract_id)
        now = self._step(project_id, frozen, bid, b)
        if now.state != "TICKET":
            raise Conflict(f"no failure waits for a diagnosis: the build is at {now.state}")
        r, d = self._base(b), self._diagnosis(project_id, frozen, b)
        if (held := r.get("diagnosis")) is not None and held["failure_key"] == d["failure_key"]:
            return held
        r["diagnosis"] = d
        self._save(project_id, bid, b, version, f"diagnose:{version}:{idempotency_key}")
        return d

    def rerun(self, *, project_id: str, contract_id: str, idempotency_key: str) -> Step:
        """Have the runtime checks run again because their diagnosis says RETRY: the failure was not the candidate's. At most MAX_RERUNS times for
        one candidate; what was seen stays on record. After that the build stands until a person acts."""
        self._on("rerun", "S5.3.4")
        frozen, bid, b, version = self._open(project_id, contract_id)
        r = self._base(b)
        if self._step(project_id, frozen, bid, b).state != "TICKET" or (r.get("diagnosis") or {}).get("recovery_action") != "RETRY" \
                or r["diagnosis"]["failure_key"] != self._diagnosis(project_id, frozen, b)["failure_key"]:
            raise PolicyDenied("the checks run again only after a diagnosis of exactly this failure whose recovery is RETRY")
        if len(before := r.get("reruns") or []) >= MAX_RERUNS:
            raise PolicyDenied(f"the checks of {r['commit']} ran {len(before) + 1} times and failed for reasons outside the candidate: a person decides")
        r["reruns"] = [*before, {"runtime": r["runtime"], "diagnosis": r["diagnosis"], "at": self._now()}]
        r["runtime"], r["diagnosis"] = None, None
        self._save(project_id, bid, b, version, f"rerun:{version}:{idempotency_key}")
        return self.step(project_id, contract_id)

    def stuck(self, project_id: str, contract_id: str) -> dict[str, Any] | None:
        """The diagnosis that leaves the build to a person: neither a repair, nor another run of the checks that is still allowed."""
        return self.stuck_in(self._open(project_id, contract_id)[2])

    @classmethod
    def stuck_in(cls, b: Mapping[str, Any]) -> dict[str, Any] | None:
        r = cls._base(b) or {}
        d = r.get("diagnosis")
        return d if d and (d["recovery_action"] not in ("REPAIR", "RETRY") or d["recovery_action"] == "RETRY" and len(r.get("reruns") or ()) >= MAX_RERUNS) else None

    # ---------------------------------------------------------------- tickets (C13.12, C13.18)
    def open_ticket(self, *, project_id: str, contract_id: str, task_id: str, idempotency_key: str) -> Step:
        """The controller builds the ticket for what failed. The units to check again are the whole impact closure; an edit to a file of a unit
        that passed is written into it and needs a person."""
        self._on("open_ticket", "S5.3.4")
        frozen, bid, b, version = self._open(project_id, contract_id)
        now = self._step(project_id, frozen, bid, b)
        if now.state != "TICKET":
            return now
        r, c = self._base(b), frozen["contract"]
        if task_id != frozen["task_id"]:
            raise PolicyDenied(f"the contract is the one of task {frozen['task_id']}, not of {task_id}")
        d, held = self._diagnosis(project_id, frozen, b), r.get("diagnosis")
        if held is None or (held["failure_key"], held["recovery_action"]) != (d["failure_key"], d["recovery_action"]) or d["recovery_action"] != "REPAIR":
            raise PolicyDenied(f"a repair needs the diagnosis of exactly this failure, with REPAIR as its recovery (got "
                               f"{held['recovery_action'] if held else 'no diagnosis'})")
        unit_files = {u["unit_id"]: list(u["file_contracts"]) for u in active(c)}
        failed = [u for u in now.units if u in unit_files]
        targets = {p for u in failed for p in unit_files[u]}
        for x in r["runtime"]:
            if x["outcome"] != "PASS":
                # what the failed check points at; without that, every file a unit lives in could hold the fault
                targets |= {p for p in x.get("files") or () if p in r["files"]} or ({*c["architecture"]["file_tree"]} if not failed else set())
        t = self._ticket(project_id, frozen, r, task_id, failed=list(now.units), targets=sorted(targets), edits=now.why.split("; "),
                         left=c["repair_budget"] - (len(b["rounds"]) - 1))
        t["diagnosis"] = held["failure_key"]
        b["tickets"].append(self._admitted(project_id, frozen, r, t))
        self._save(project_id, bid, b, version, f"ticket:{version}:{idempotency_key}")
        return self.step(project_id, contract_id)

    @staticmethod
    def _graph(frozen: Mapping[str, Any], r: Mapping[str, Any]) -> dict[str, list[str]]:
        """What needs what: the contract's own graph and the imports the controller read. A file whose needs nobody could read may need any other."""
        declared, files = file_dependencies(frozen["contract"]), sorted(r["files"])
        return {f: [x for x in files if x != f] if f in r["unread"] else sorted({*r["imports"].get(f, ()), *declared.get(f, ())}) for f in files}

    def _closure(self, frozen: Mapping[str, Any], r: Mapping[str, Any], targets: Iterable[str]) -> list[str]:
        return _rules().derive_reverify(targets, self._graph(frozen, r), {u["unit_id"]: u["file_contracts"] for u in active(frozen["contract"])})

    def _ticket(self, project_id: str, frozen: Mapping[str, Any], r: Mapping[str, Any], task_id: str, *, failed: list[str], targets: list[str],
                edits: list[str], left: int) -> dict[str, Any]:
        c = frozen["contract"]
        passed = sorted(u for u, v in r["verdicts"].items() if v["verdict"] == "PASS" and u not in failed)
        files = {u["unit_id"]: set(u["file_contracts"]) for u in active(c)}
        touched = [u for u in passed if files[u] & set(targets)]
        packages = {w["id"]: w for w in c["work_packages"]}
        exported = {f["path"] for f in frozen["file_contracts"] if packages[f["owner_package"]]["public_interface"]}
        ticket = {"artifact_type": "RepairTicket", "schema_version": "1.0.0-draft.3", "project_id": project_id, "version": 1, "created_at": self._now(),
                  "produced_by": {"principal": dict(CONTROLLER)}, "task_id": task_id, "failed_units": failed, "target_files": targets,
                  "evidence_ids": sorted({e for f in frozen["file_contracts"] if f["path"] in targets for e in f["evidence_ids"]}),
                  "required_edits": [e[:MAX_TEXT] for e in edits], "protected_units": passed,
                  "protected_files": sorted({p for u in passed for p in files[u]} - set(targets)),
                  "scope": "INTERFACE_LEVEL" if exported & set(targets) else "FILE_LOCAL", "budget_remaining": left - 1, "feedback_tier": "TIER1_FULL",
                  "reverify_units": self._closure(frozen, r, targets), "protected_region_edits": [
                      {"unit_id": u, "justification": f"{u} passed and shares {sorted(files[u] & set(targets))} with what failed: {', '.join(failed)}"[:MAX_TEXT],
                       "authorised_by": dict(CONTROLLER)} for u in touched]}
        k5().validate("artifacts/repair-ticket.schema.json", ticket)
        return {"id": new_id("art"), "base": r["commit"], "ticket": ticket, "status": "PROPOSED",
                "digest": record_digest({"ticket": ticket, "base": r["commit"]})}

    def _admitted(self, project_id: str, frozen: Mapping[str, Any], r: Mapping[str, Any], t: dict[str, Any]) -> dict[str, Any]:
        """SR-20 on a ticket. K5 keeps no approval reference in a ticket, so the one the store gave stands beside it (`approval`)."""
        edits = t["ticket"]["protected_region_edits"]
        yes = self.contracts.approvals.granted(project_id, ("REVIEW",), t["id"], t["digest"]) if edits else None
        unit_files = {u["unit_id"]: list(u["file_contracts"]) for u in active(frozen["contract"])}
        passed = [u for u, v in r["verdicts"].items() if v["verdict"] == "PASS"]
        shown = {**t["ticket"], "protected_region_edits": [{**e, "approval_ref": yes} for e in edits]}
        errors = _rules().sr20_repair(shown, self._graph(frozen, r), unit_files, passed, granted_approvals=[yes] if yes else [])
        t["errors"] = errors
        if not errors:
            t["status"], t["approval"] = "ADMITTED", yes
        return t

    def admit_ticket(self, *, project_id: str, contract_id: str, ticket_id: str, idempotency_key: str) -> Step:
        """Try the admission again after a person answered. A ticket that is not admitted never becomes a repair."""
        self._on("admit_ticket", "S5.3.4")
        frozen, bid, b, version = self._open(project_id, contract_id)
        t = next((t for t in b["tickets"] if t["id"] == ticket_id), None)
        r = self._base(b)
        if t is None:
            raise NotFound(f"no repair ticket {ticket_id}")
        if t["status"] == "PROPOSED":
            if r is None or t["base"] != r["commit"]:
                raise Conflict("the ticket is about an earlier candidate")
            self._admitted(project_id, frozen, r, t)
            if t["errors"]:
                raise PolicyDenied("; ".join(t["errors"]), problems=t["errors"])
            self._save(project_id, bid, b, version, f"admit:{version}:{idempotency_key}")
        return self.step(project_id, contract_id)

    def open_questions(self, project_id: str, contract_id: str) -> list[dict[str, Any]]:
        """The approval the build waits for, as asmh.policy.approvals.request takes it."""
        s = self.step(project_id, contract_id)
        if s.state != "APPROVAL":
            return []
        t = s.ticket
        return [{"kind": "REVIEW", "subject": (TICKET_SUBJECT, t["id"]), "binds": {"artifact_digests": [t["digest"]]}, "authors": [],
                 "questions": [f"May the repair edit {e['unit_id']}? {e['justification']}" for e in t["ticket"]["protected_region_edits"]]}]

    def subject_binds(self) -> dict[str, Callable[[Any, str], dict[str, Any] | None]]:
        def ticket(view: Any, tid: str) -> dict[str, Any] | None:
            for p in view.projections(f"record:{BUILD}"):
                for t in p.data["tickets"]:
                    if t["id"] == tid and t["status"] != "USED":
                        return {"artifact_digests": [t["digest"]]}
            return None
        return {TICKET_SUBJECT: ticket}

    # ---------------------------------------------------------------- the two typed reports
    def reports(self, project_id: str, contract_id: str) -> list[dict[str, Any]]:
        """K5 repro-validation-report, requirement review and runtime validation, of every candidate that was not refused, oldest first."""
        frozen, _, b, _ = self._open(project_id, contract_id)
        out = []
        for i, r in enumerate(b["rounds"], 1):
            if r["refused"]:
                continue
            head = {"artifact_type": "ReproValidationReport", "schema_version": "1.0.0-draft.3", "project_id": project_id, "version": i, "created_at": r["at"],
                    "produced_by": {"principal": dict(CONTROLLER)}, "source_commit": r["commit"], "contract_digest": b["contract_digest"],
                    "invariant_violations": self._violations(frozen, r)}
            out.append({**head, "report_type": "REQUIREMENT_REVIEW", "unit_verdicts": [
                {"unit_id": u, "verdict": v["verdict"], **({"evidence": v["evidence"]} if v["evidence"] else {})} for u, v in sorted(r["verdicts"].items())]})
            if r["runtime"] is not None:
                out.append({**head, "report_type": "RUNTIME_VALIDATION",
                            "runtime_checks": [{k: c[k] for k in ("check", "outcome", "log_digest")} for c in r["runtime"]]})
        for rep in out:
            k5().validate("artifacts/repro-validation-report.schema.json", rep)
        return out

    def verdicts(self, project_id: str, contract_id: str, commit: str) -> dict[str, str]:
        """The unit verdicts of one candidate, for the MODELING leaves of its replay; a candidate that is not at REPLAY has none to give."""
        s = self.step(project_id, contract_id)
        if s.state != "REPLAY" or s.commit != commit:
            raise Conflict(f"commit {commit} is not ready for its replay: the build is at {s.state} {s.why}")
        return {u: v["verdict"] for u, v in self._base(self._open(project_id, contract_id)[2])["verdicts"].items()}


def validate_and_repair(builds: PaperBuilds, *, project_id: str, contract_id: str, task_id: str, generate: Callable[[Step], tuple[str, str, list]],
                        review: Callable[[Step], tuple[str, Mapping, Mapping]], runtime: Callable[[Step], list]) -> Step:
    """Drive a build as far as it goes without a person (LLD C09.12). `generate(step) -> (commit, run id, provenance)` answers GENERATE and REPAIR;
    `review(step) -> (run id, judge, verdicts)`; `runtime(step) -> checks`. Returns at REPLAY, STOPPED, PERSON, APPROVAL, or
    TICKET when the diagnosis allows no repair; safe to call again."""
    where: dict[str, Any] = {"project_id": project_id, "contract_id": contract_id}
    seen: set[str] = set()
    while True:
        s = builds.step(**where)
        mark = record_digest({"state": s.state, "commit": s.commit, "units": list(s.units), "ticket": (s.ticket or {}).get("id")})
        if s.state in ("REPLAY", "STOPPED", "PERSON", "APPROVAL"):
            return s
        if s.state in ("GENERATE", "REPAIR"):
            commit, run_id, regions = generate(s)
            if commit in seen:
                raise ValidationError(f"the repair handed in commit {commit} again")
            seen.add(commit)
            builds.add_candidate(**where, commit=commit, run_id=run_id, provenance=regions, idempotency_key=commit)
        elif s.state == "REVIEW":
            run_id, judge, verdicts = review(s)
            builds.record_review(**where, commit=s.commit, run_id=run_id, judge=judge, verdicts=verdicts, idempotency_key=mark)
        elif s.state == "RUNTIME":
            builds.record_runtime(**where, commit=s.commit, checks=runtime(s), idempotency_key=mark)
        elif builds.diagnose(**where, idempotency_key=mark)["recovery_action"] != "REPAIR":
            return s
        else:
            builds.open_ticket(**where, task_id=task_id, idempotency_key=mark)
