"""Paper contract: units, work packages, evidence, freeze (S5.2.3, S5.3.4, S5.4.2; LLD C09.12 Prepare/Plan, C13.18; FR-RS-07, FR-RS-12,
FR-VR-27 MC; SR-03).

A research agent proposes the contract G = (U, W, E, A, V); the controller keeps it, checks it and is the only one who freezes it. What each
check trusts:

* the paper: the snapshot the research broker stored under the digest the contract names. A unit's source passage is a quote of that text (or
  the id of a reference evidence entry); a passage that only sounds like the paper is refused;
* the rules of SR-03 (asmh.verify.api.scientific.validate_before_freeze), recomputed here at the freeze from the stored contract;
* a person's REVIEW approval, bound to the digest of exactly this contract and its rubric, for what no rule can decide: a tolerance the paper
  does not state, a paper value no quote of its unit states, the licence of reused code nobody but the agent has named. `questions` lists
  them in words. A REVIEW or RISK_ACCEPTANCE approval of its own for each unit left out (DESCOPED), bound to that unit's definition.

States: PROPOSED (an agent handed it in), FREEZE_REJECTED (with the violations; the agent hands in a corrected one), AWAITING_APPROVAL (only
the person's answers are missing; `open_questions` names them; a no is a violation), FROZEN, WITHDRAWN (a person took a frozen contract back
with a reason: the task may then propose again). A frozen contract never changes: another proposal of its task is refused.

The agent's word is not taken for: `frozen`, `freeze_validation` (refused), `licence_allowed`, a unit's `status` other than ACTIVE or DESCOPED,
`descope_approval`, `file_contracts`, the rubric reference (all set by the freeze step).
"""
from __future__ import annotations

import re
import shlex
from collections import Counter
from datetime import datetime, timezone
from typing import Any, Callable, Iterable, Mapping, Protocol

from asmh.core.api import RUNTIME_PHASE, Conflict, NotFound, PolicyDenied, ValidationError, quotas, record_digest, thaw
from asmh.research.broker import snapshot_text
from asmh.research.checker import normalise_ws, quote_in_snapshot
from asmh.research.quantities import quantities
from asmh.research.semantics import derived_id
from asmh.schemas import k5

CONTRACT = "paper_contract"
RUBRIC = "scientific_rubric"
CONTROLLER = {"id": "asmh-research-controller", "kind": "service"}
CONTRACT_SUBJECT, UNIT_SUBJECT = "paper_contract", "paper_unit"        # approval subject types
PROPOSED, REJECTED, AWAITING, FROZEN, WITHDRAWN = "PROPOSED", "FREEZE_REJECTED", "AWAITING_APPROVAL", "FROZEN", "WITHDRAWN"
WITHDRAW_ROLES = frozenset({"owner", "expert", "architect"})
MAX_CHUNK = 12_000                    # characters of the paper in one chunk for the preparing agent
_HEADING = re.compile(r"(?:#{1,6}\s+\S|(?:Appendix\s+)?(?:\d{1,2}|[A-Z])(?:\.\d{1,2}){0,3}\.?\s+[A-Z]|Abstract\b|References\b)")


class Approvals(Protocol):
    def granted(self, project_id: str, kinds: Iterable[str], subject_id: str, digest: str) -> str | None: ...

    def denied(self, project_id: str, kinds: Iterable[str], subject_id: str, digest: str) -> str | None: ...


def _rules() -> Any:
    from asmh.verify.api import scientific             # at use: C13 imports other components while it loads
    return scientific


# ------------------------------------------------------------------------------------------------ Prepare
def chunk_paper(text: str) -> list[dict[str, Any]]:
    """The paper by section, a section without headings or over MAX_CHUNK by paragraph (LLD C09.12). Lines are 1-based; every line is in
    exactly one chunk, so a quote of a chunk is a quote of the paper."""
    lines = text.splitlines()
    starts = [0] + [i for i, ln in enumerate(lines) if i and len(ln) < 200 and _HEADING.match(ln)]
    out: list[dict[str, Any]] = []

    def add(a: int, b: int) -> None:
        if b > a:
            out.append({"lines": f"{a + 1}-{b}", "heading": lines[a].strip()[:120], "text": "\n".join(lines[a:b])})
    for a, b in zip(starts, starts[1:] + [len(lines)]):
        size, first, blank = 0, a, None
        for i in range(a, b):
            size += len(lines[i]) + 1
            if size > MAX_CHUNK and i > first:
                cut = blank if blank is not None and blank > first else i
                add(first, cut)
                first, blank = cut, None
                size = sum(len(x) + 1 for x in lines[cut:i + 1])
            if not lines[i].strip():
                blank = i
        add(first, b)
    return out


# ------------------------------------------------------------------------------------------------ digests
def unit_digest(unit: Mapping[str, Any]) -> str:
    """What a person's approval to leave a unit out binds: the unit's definition."""
    return record_digest({k: v for k, v in thaw(unit).items() if k not in ("status", "descope_approval", "file_contracts")})


def content_digest(contract: Mapping[str, Any], rubric: Iterable[Mapping[str, Any]]) -> str:
    """What a person's approval of the contract binds: everything the agent proposed and the rubric it will be scored by, without the fields
    the controller derives."""
    c = {k: v for k, v in thaw(contract).items() if k not in ("frozen", "frozen_at", "freeze_validation", "version", "created_at", "produced_by")}
    c["units"] = [{k: v for k, v in u.items() if k not in ("descope_approval", "file_contracts")} for u in c["units"]]
    c["reference_evidence"] = [{k: v for k, v in e.items() if k != "licence_allowed"} for e in c["reference_evidence"]]
    c["validation_plan"] = {k: v for k, v in c["validation_plan"].items() if k != "scientific_rubric"}
    return record_digest({"contract": c, "rubric": [thaw(x) for x in rubric]})


def unit_subject(contract_id: str, unit_id: str) -> str:
    return f"{contract_id}#{unit_id}"


# ------------------------------------------------------------------------------------------------ Plan
def surface_path(surface: str) -> str:
    return str(surface).split("::")[0].split("#")[0]


def surface_symbol(surface: str) -> str | None:
    for sep in ("::", "#"):
        if sep in str(surface):
            return str(surface).split(sep, 1)[1] or None
    return None


def active(contract: Mapping[str, Any]) -> list[Mapping[str, Any]]:
    return [u for u in contract["units"] if u["status"] != "DESCOPED"]


def file_dependencies(contract: Mapping[str, Any]) -> dict[str, list[str]]:
    """{file: files it needs} from `architecture.dependency_graph`, whose pairs are [file, file it depends on]."""
    out: dict[str, list[str]] = {}
    for a, b in contract["architecture"]["dependency_graph"]:
        if a != b:
            out.setdefault(a, []).append(b)
    return {k: sorted(set(v)) for k, v in out.items()}


def plan_problems(contract: Mapping[str, Any]) -> list[dict[str, str]]:
    """What keeps the contract from being projected into file contracts and replayed; one violation per fault."""
    v: list[dict[str, str]] = []

    def bad(unit: str, rule: str) -> None:
        v.append({"unit_id": unit, "rule": rule})
    tree = contract["architecture"]["file_tree"]
    for p in tree:
        if p.startswith("/") or "\\" in p or any(x in ("", ".", "..", ".git") for x in p.split("/")):
            bad(p, "FILE_TREE_PATH_NOT_RELATIVE")
    owner: dict[str, set[str]] = {}
    for u in active(contract):
        for s in u["implementation_surfaces"]:
            owner.setdefault(surface_path(s), set()).update(u.get("owner_packages") or ())
    for path, pkgs in sorted(owner.items()):
        if len(pkgs) > 1:
            bad(path, "FILE_OF_TWO_PACKAGES")
    deps = file_dependencies(contract)
    for f in sorted({*deps, *(d for ds in deps.values() for d in ds)} - set(tree)):
        bad(f, "DEPENDENCY_GRAPH_NAMES_NO_FILE")
    if order_of(deps, tree) is None:
        bad("*", "FILE_DEPENDENCY_CYCLE")
    for e in contract["architecture"]["entry_points"]:
        if surface_path(e) not in tree:
            bad(e, "ENTRY_POINT_NOT_IN_FILE_TREE")
    try:
        ok = bool(shlex.split(contract["validation_plan"]["replay_command"]))
    except ValueError:
        ok = False
    if not ok:
        bad("*", "REPLAY_COMMAND_MISSING")
    # the author does not choose which checks a build owes; the numbers themselves are owed to the replay in any case
    owed = ["IMPORT", "ENTRY_POINTS", "SMOKE", *(["INSTALL"] if contract["architecture"].get("dependencies") else [])]
    for check in owed:
        if check not in contract["validation_plan"]["runtime_checks"]:
            bad(check, "RUNTIME_CHECK_MISSING")
    said = Counter((u["type"], normalise_ws(u["statement"]).casefold()) for u in active(contract))
    for u in active(contract):
        if said[(u["type"], normalise_ws(u["statement"]).casefold())] > 1:
            bad(u["unit_id"], "UNIT_STATED_TWICE")
    return v


def order_of(deps: Mapping[str, Iterable[str]], files: Iterable[str]) -> list[str] | None:
    """The files, each after the files it depends on (by name where the graph leaves the order open); None: a cycle."""
    left = {f: {d for d in deps.get(f, ()) if d != f} for f in files}
    out: list[str] = []
    while left:
        ready = sorted(f for f, ds in left.items() if not ds & left.keys())
        if not ready:
            return None
        out += ready
        for f in ready:
            del left[f]
    return out


def plan_packages(contract: Mapping[str, Any], *, created_at: str) -> list[dict[str, Any]]:
    """The file contracts (K5 file-contract) that cover every surface of every active unit, in generation order."""
    if problems := plan_problems(contract):
        raise ValidationError("; ".join(f"{p['rule']} ({p['unit_id']})" for p in problems), problems=problems)
    pkgs = {w["id"]: w for w in contract["work_packages"]}
    checks: dict[str, list[str]] = {}
    for c in contract["validation_plan"]["unit_checks"]:
        checks.setdefault(c["unit_id"], []).append(c["check"])
    deps = file_dependencies(contract)
    by_file: dict[str, list[Mapping[str, Any]]] = {}
    for u in active(contract):
        for p in {surface_path(s) for s in u["implementation_surfaces"]}:
            by_file.setdefault(p, []).append(u)
    out = []
    for path in order_of(deps, contract["architecture"]["file_tree"]) or ():
        units = by_file.get(path)
        if not units:
            continue                                          # a helper file: no unit is realised in it
        pkg = pkgs[units[0]["owner_packages"][0]]
        ids = {u["unit_id"] for u in units}
        symbols = sorted({sy for u in units for s in u["implementation_surfaces"] if surface_path(s) == path and (sy := surface_symbol(s))})
        said = {s: next((i for i in pkg["public_interface"] if re.search(rf"\b{re.escape(s.rsplit('.', 1)[-1])}\b", i)), s) for s in symbols}
        rec = {"artifact_type": "FileContract", "schema_version": "1.0.0-draft.3", "project_id": contract["project_id"], "version": 1,
               "created_at": created_at, "produced_by": {"principal": dict(CONTROLLER)}, "path": path, "owner_package": pkg["id"],
               "units": sorted(ids), "imports": deps.get(path, []), "exports": [{"symbol": s, "signature": said[s]} for s in symbols],
               "evidence_ids": sorted(e["evidence_id"] for e in contract["reference_evidence"]
                                      if e["package"] == pkg["id"] and ids & set(e["units"])),
               "artifacts": sorted(pkg["artifacts"]), "review_checks": sorted({c for u in ids for c in checks.get(u, ())}),
               "depends_on_files": deps.get(path, [])}
        k5().validate("artifacts/file-contract.schema.json", rec)
        out.append(rec)
    return out


# ------------------------------------------------------------------------------------------------ what the paper says
def passage_problems(contract: Mapping[str, Any], paper: str | None) -> list[dict[str, str]]:
    """Every active unit quotes the paper: each of its `paper_evidence` is a quote of the stored text or names a reference evidence entry,
    and at least one is a quote."""
    if paper is None:
        return [{"unit_id": "*", "rule": "PAPER_NOT_HELD"}]
    known = {e["evidence_id"] for e in contract["reference_evidence"]}
    out = []
    for u in active(contract):
        quotes = [e for e in u["paper_evidence"] if e not in known]
        if not quotes:
            out.append({"unit_id": u["unit_id"], "rule": "NO_SOURCE_PASSAGE"})
        elif any(not quote_in_snapshot(paper, q, None) for q in quotes):
            out.append({"unit_id": u["unit_id"], "rule": "PASSAGE_NOT_IN_PAPER"})
    return out


def _states_value(quotes: Iterable[str], value: float) -> bool:
    return any(q[0] == "num" and _equal(q[1], value) for text in quotes for q in quantities(text))


def _equal(said: Any, value: float) -> bool:
    try:
        return float(said) == float(value)
    except (TypeError, ValueError, OverflowError):
        return False


def questions(contract: Mapping[str, Any], licence_of: Callable[[str, str], str | None] = lambda _repo, _commit: None) -> list[str]:
    """What a person must confirm before this contract may be frozen, in words. Empty: the rules decide alone."""
    out = []
    for u in active(contract):
        for t in u["verification_targets"]:
            if t["kind"] != "METRIC" or t.get("paper_value") is None:
                continue
            tol, name = t.get("tolerance") or {}, t.get("metric")
            if tol.get("source") != "PAPER":
                out.append(f"{u['unit_id']}: the paper does not state the tolerance of {name} (abs {tol.get('abs', 0)}, rel {tol.get('rel', 0)}, "
                           f"source {tol.get('source')})")
            if not _states_value(u["paper_evidence"], t["paper_value"]):
                out.append(f"{u['unit_id']}: no passage it quotes states the paper value {t['paper_value']} of {name}")
    for e in contract["reference_evidence"]:
        if e["role"] == "LOCAL_REUSE" and licence_of(e["repo"], e["commit"]) is None:
            out.append(f"{e['evidence_id']}: only the agent says that {e['repo']} at {e['commit'][:12]} is under {e['licence']}")
    return out


# ------------------------------------------------------------------------------------------------ the controller's side
@quotas.one_act
class PaperContracts:
    """The paper contracts of a plane. Ports: `approvals` (GRANTED and DENIED, current and bound: composed over the approval store),
    `clock` (the plane's), `human_roles` (trusted role records), `licence_of(repo, commit)`: the licence the controller read itself, None = nobody
    but the agent says it."""

    def __init__(self, engine: Any, *, approvals: Approvals, clock: Callable[[], datetime], human_roles: Callable[[str], Iterable[str]] = lambda _id: (),
                 licence_of: Callable[[str, str], str | None] = lambda _repo, _commit: None, phase: int = RUNTIME_PHASE):
        self.engine, self.approvals, self.human_roles, self.licence_of, self.clock, self.phase = engine, approvals, human_roles, licence_of, clock, phase

    def _on(self, operation: str, story: str) -> None:
        _rules().require_phase(self.phase, operation, story)

    def _now(self) -> str:
        return self.clock().astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")

    def _get(self, project_id: str, contract_id: str) -> Any:
        with self.engine.store.read() as u:
            p = u.projections.get(f"record:{CONTRACT}", contract_id)
        if p is None or p.data.get("project_id") != project_id:
            raise NotFound(f"no paper contract {contract_id}")
        return p

    def _put(self, p: Any, data: Mapping[str, Any], project_id: str, contract_id: str, actor: Mapping[str, str], key: str) -> Any:
        return self.engine.put_record(CONTRACT, contract_id, {k: v for k, v in data.items() if k != "project_id"}, project_id=project_id,
                                      actor=dict(actor), idempotency_key=key, expected_version=p.version if p is not None else 0)

    @staticmethod
    def id_of(task_id: str) -> str:
        return derived_id("art", f"{CONTRACT}:{task_id}")

    # ---------------------------------------------------------------- Prepare
    def prepare(self, content_digest_: str) -> list[dict[str, Any]]:
        """The stored paper in chunks, for the agent that extracts the units."""
        self._on("prepare", "S5.2.3")
        text = snapshot_text(self.engine, content_digest_)
        if text is None:
            raise NotFound("the paper has no stored snapshot: fetch it through the research broker first")
        return chunk_paper(text)

    # ---------------------------------------------------------------- paper_contract.submit
    def submit(self, *, project_id: str, task_id: str, contract: Mapping[str, Any], actor: Mapping[str, str], idempotency_key: str) -> Any:
        """Keep an agent's proposal. It is checked for form here and for substance at the freeze, so the agent learns every violation at once."""
        self._on("submit", "S5.3.4")
        c = thaw(contract)
        k5().validate("artifacts/paper-contract.schema.json", c)
        if c["project_id"] != project_id:
            raise PolicyDenied("the contract names another project")
        if c.get("frozen") or c.get("freeze_validation") or c.get("frozen_at"):
            raise PolicyDenied("SR-03: frozen and its validation are set only by the controller's freeze step; hand the contract in without them")
        claimed = sorted(u["unit_id"] for u in c["units"] if u["status"] not in ("ACTIVE", "DESCOPED"))
        if claimed:
            raise PolicyDenied(f"SR-00: the status of {claimed} is a verdict of the requirement review; propose ACTIVE, or DESCOPED for a unit to be left out")
        for u in c["units"]:
            u.pop("descope_approval", None)
            u.pop("file_contracts", None)
        for e in c["reference_evidence"]:
            e.pop("licence_allowed", None)
        c["validation_plan"].pop("scientific_rubric", None)
        cid = self.id_of(task_id)
        with self.engine.store.read() as u:
            p = u.projections.get(f"record:{CONTRACT}", cid)
        if p is not None and p.data["status"] == FROZEN and p.data.get("submitted_with") != idempotency_key:
            raise Conflict(f"SR-03: paper contract {cid} is frozen; its units, packages and evidence no longer change. An expert, architect or "
                           "owner may withdraw it with a reason")
        history = list(thaw(p.data)["history"]) if p is not None else []
        if p is not None and p.data.get("submitted_with") == idempotency_key:
            return p
        c["version"] = (p.data["contract"]["version"] if p is not None else 0) + 1
        return self._put(p, {"task_id": task_id, "contract": c, "status": PROPOSED, "violations": [], "questions": [], "file_contracts": [],
                             "rubric": [], "submitted_by": dict(actor), "submitted_with": idempotency_key, "history": history},
                         project_id, cid, actor, idempotency_key)

    # ---------------------------------------------------------------- the freeze step
    def _rubric(self, project_id: str, contract_id: str, contract: Mapping[str, Any]) -> tuple[list[dict[str, Any]], list[str]]:
        with self.engine.store.read() as u:
            r = u.projections.get(f"record:{RUBRIC}", contract_id)
        leaves = thaw(r.data["leaves"]) if r is not None and r.data.get("project_id") == project_id else _rules().draft_rubric(contract)
        return leaves, _rules().rubric_problems(leaves, contract)

    def _checked(self, project_id: str, contract_id: str, contract: Mapping[str, Any]) -> tuple[dict, list[dict], list[str], list[str]]:
        """(contract with every derived field set, rubric leaves, questions to a person, approvals that answer); violations are in the first."""
        rules, c = _rules(), thaw(contract)
        extra: list[dict[str, str]] = []
        used: list[str] = []
        for u in c["units"]:
            if u["status"] == "DESCOPED":
                kinds, subject, dg = ("REVIEW", "RISK_ACCEPTANCE"), unit_subject(contract_id, u["unit_id"]), unit_digest(u)
                if (yes := self.approvals.granted(project_id, kinds, subject, dg)) is not None:
                    u["descope_approval"] = yes
                    used.append(yes)
                elif self.approvals.denied(project_id, kinds, subject, dg) is not None:
                    extra.append({"unit_id": u["unit_id"], "rule": "DESCOPE_REFUSED_BY_A_PERSON"})
        allowed = {x.lower() for x in rules.ALLOWED_LICENCES}
        for e in c["reference_evidence"]:
            read = self.licence_of(e["repo"], e["commit"])
            if read is not None and read.strip().lower() != e["licence"].strip().lower():
                extra.append({"unit_id": ",".join(e["units"]), "rule": "REFERENCE_LICENCE_IS_ANOTHER"})
            e["licence_allowed"] = (read or e["licence"]).strip().lower() in allowed
        v = rules.validate_before_freeze(c)["violations"]
        # a unit left out whose approval is only missing is a question, not a fault of the contract
        waiting = [x["unit_id"] for x in v if x["rule"] == "DESCOPE_WITHOUT_APPROVAL"]
        v = [x for x in v if x["rule"] != "DESCOPE_WITHOUT_APPROVAL"] + extra
        v += plan_problems(c) + passage_problems(c, snapshot_text(self.engine, c["paper"]["content_digest"]))
        leaves, wrong = self._rubric(project_id, contract_id, c)
        v += [{"unit_id": "*", "rule": f"SCIENTIFIC_RUBRIC: {w}"} for w in wrong]
        asked = questions(c, self.licence_of)
        if asked:
            dg = content_digest(c, leaves)
            if (yes := self.approvals.granted(project_id, ("REVIEW",), contract_id, dg)) is not None:
                used.append(yes)
                asked = []
            elif self.approvals.denied(project_id, ("REVIEW",), contract_id, dg) is not None:
                v.append({"unit_id": "*", "rule": "REFUSED_BY_A_PERSON"})
        refused = {x["unit_id"] for x in extra if x["rule"] == "DESCOPE_REFUSED_BY_A_PERSON"}
        asked += [f"{u}: the unit is left out of the reproduction" for u in waiting if u not in refused]
        c["freeze_validation"] = {"status": "FAIL" if v else "PASS", "violations": v, "by": dict(CONTROLLER)}
        return c, leaves, asked, used

    def freeze(self, *, project_id: str, contract_id: str, idempotency_key: str) -> Any:
        """The controller's freeze step. Safe to repeat: after new approvals, or after a stop. Returns the record; its status says what is next."""
        self._on("freeze", "S5.4.2")
        p = self._get(project_id, contract_id)
        if p.data["status"] in (FROZEN, REJECTED, WITHDRAWN):
            return p
        d = thaw(p.data)
        c, leaves, asked, used = self._checked(project_id, contract_id, d["contract"])
        v = c["freeze_validation"]["violations"]
        d.update(violations=v, questions=asked, status=REJECTED if v else AWAITING if asked else FROZEN)
        if d["status"] == FROZEN:
            files = plan_packages(c, created_at=self._now())
            for u in c["units"]:
                u["file_contracts"] = sorted(f["path"] for f in files if u["unit_id"] in f["units"])
            c["validation_plan"]["scientific_rubric"] = {"artifact_id": contract_id, "digest": record_digest(leaves)}
            c.update(frozen=True, frozen_at=self._now())
            if wrong := _rules().sr03_paper_contract(c):
                raise ValidationError("; ".join(wrong))
            d.update(contract=c, file_contracts=files, rubric=leaves, approvals=used, digest=record_digest(c))
        k5().validate("artifacts/paper-contract.schema.json", c)
        if d == thaw(p.data):
            return p
        return self._put(p, d, project_id, contract_id, CONTROLLER, f"freeze:{p.version}:{idempotency_key}")

    # ---------------------------------------------------------------- readers
    def record(self, project_id: str, contract_id: str) -> dict[str, Any]:
        return thaw(self._get(project_id, contract_id).data)

    def frozen(self, project_id: str, contract_id: str) -> dict[str, Any]:
        """The record of a frozen contract, or a refusal: nothing later in the pipeline works from a contract that may still change."""
        d = self.record(project_id, contract_id)
        if d["status"] != FROZEN or d.get("digest") != record_digest(d["contract"]):
            raise Conflict(f"paper contract {contract_id} is {d['status']}, not frozen")
        return d

    def open_questions(self, project_id: str) -> list[dict[str, Any]]:
        """Every approval a contract waits for: what to ask, about which subject, bound to which digest."""
        with self.engine.store.read() as u:
            rows = [p for p in u.projections.list(f"record:{CONTRACT}") if p.data.get("project_id") == project_id and p.data["status"] == AWAITING]
        out = []
        for p in sorted(rows, key=lambda r: r.entity_id):
            d = thaw(p.data)
            c, leaves, asked, _ = self._checked(project_id, p.entity_id, d["contract"])
            units = {u["unit_id"]: u for u in c["units"] if u["status"] == "DESCOPED" and not u.get("descope_approval")}
            own = [q for q in asked if q.split(":")[0] not in units]
            if own:
                out.append({"kind": "REVIEW", "subject": (CONTRACT_SUBJECT, p.entity_id), "questions": own,
                            "binds": {"artifact_digests": [content_digest(c, leaves)]}, "authors": [d["submitted_by"]["id"]]})
            out += [{"kind": "REVIEW", "subject": (UNIT_SUBJECT, unit_subject(p.entity_id, uid)), "authors": [d["submitted_by"]["id"]],
                     "questions": [f"May the reproduction leave this out: {u['statement']}"], "binds": {"artifact_digests": [unit_digest(u)]}}
                    for uid, u in units.items()]
        return out

    def subject_binds(self) -> dict[str, Callable[[Any, str], dict[str, Any] | None]]:
        """The current binds of the approval subjects of this module, for the approval guards (asmh.policy.approvals `subject_binds`)."""
        def read(view: Any, cid: str) -> dict[str, Any] | None:
            p = view.projection(f"record:{CONTRACT}", cid)
            return thaw(p.data) if p is not None else None

        def whole(view: Any, cid: str) -> dict[str, Any] | None:
            d = read(view, cid)
            if d is None:
                return None
            r = view.projection(f"record:{RUBRIC}", cid)
            leaves = d["rubric"] or (thaw(r.data["leaves"]) if r is not None else _rules().draft_rubric(d["contract"]))
            return {"artifact_digests": [content_digest(d["contract"], leaves)]}

        def unit(view: Any, sid: str) -> dict[str, Any] | None:
            cid, _, uid = sid.partition("#")
            d = read(view, cid)
            u = next((x for x in d["contract"]["units"] if x["unit_id"] == uid and x["status"] == "DESCOPED"), None) if d else None
            return {"artifact_digests": [unit_digest(u)]} if u else None
        return {CONTRACT_SUBJECT: whole, UNIT_SUBJECT: unit}

    # ---------------------------------------------------------------- what people do
    def _human(self, project_id: str, principal: Mapping[str, str], roles: frozenset[str], what: str) -> dict[str, str]:
        if principal.get("kind") != "human" or not roles & set(quotas.roles_for(self.human_roles, project_id)(str(principal.get("id")))):
            raise PolicyDenied(f"{what} needs a registered person who is {' or '.join(sorted(roles))}")
        return {"id": str(principal["id"]), "kind": "human"}

    def register_rubric(self, *, project_id: str, contract_id: str, leaves: Iterable[Mapping[str, Any]], principal: Mapping[str, str],
                        idempotency_key: str) -> Any:
        """An expert's own rubric in place of the derived one, before the freeze."""
        self._on("register_rubric", "S5.2.4")
        who = self._human(project_id, principal, frozenset({"expert"}), "a scientific rubric")
        p = self._get(project_id, contract_id)
        if p.data["status"] == FROZEN:
            raise Conflict("the contract is frozen, and its rubric with it")
        rows = [thaw(x) for x in leaves]
        if wrong := _rules().rubric_problems(rows, p.data["contract"]):
            raise ValidationError("; ".join(wrong), problems=wrong)
        with self.engine.store.read() as u:
            old = u.projections.get(f"record:{RUBRIC}", contract_id)
        return self.engine.put_record(RUBRIC, contract_id, {"leaves": rows, "by": who}, project_id=project_id, actor=who,
                                      idempotency_key=idempotency_key, expected_version=old.version if old is not None else 0)

    def withdraw(self, *, project_id: str, contract_id: str, principal: Mapping[str, str], reason: str, idempotency_key: str) -> Any:
        """A person takes a contract back, a frozen one too; its task may then propose another. What was built on it stays on record under its digest."""
        self._on("withdraw", "S5.3.4")
        who = self._human(project_id, principal, WITHDRAW_ROLES, "taking a paper contract back")
        if not reason.strip():
            raise ValidationError("say why the contract is withdrawn")
        p = self._get(project_id, contract_id)
        d = thaw(p.data)
        if d["status"] == WITHDRAWN:
            return p
        d["history"] = [*d["history"], {"version": d["contract"]["version"], "status": d["status"], "digest": d.pop("digest", None),
                                        "withdrawn_by": who, "reason": reason.strip()[:2000]}]
        d["status"] = WITHDRAWN
        return self._put(p, d, project_id, contract_id, who, f"withdraw:{idempotency_key}")
