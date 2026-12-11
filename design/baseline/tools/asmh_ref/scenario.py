"""Executable end-to-end contract simulation (G22). Drives the reference kernel through a greenfield product increment and a
requirement change, then runs the negative variants. SIMULATION ONLY: agents are scripted; external systems are simulated
(kernel.Env). It proves that the contracts are mutually consistent and that every path the audit named is reachable and guarded;
it does not prove that a real runtime, model or deployment target behaves this way (those are RUNTIME_VERIFIED by the phase
acceptance tests, not here)."""
import copy, json
from .kernel import Kernel, Rejected
from . import semantic as S

TS = "2026-12-08T00:00:00.000Z"
OWNER, QA, RM, EXPERT, ARCH = "human:owner", "human:qa", "human:release-manager", "human:expert", "human:architect"


def deep(a, b):
    a = copy.deepcopy(a)
    for k, v in b.items():
        if isinstance(v, dict) and isinstance(a.get(k), dict): a[k] = deep(a[k], v)
        else: a[k] = copy.deepcopy(v)
    return a


IDP = {}      # (kernel, principal) -> credential. Outside the kernel's trust boundary: it stands for the humans' identity provider.
# Draft.6 r2 (P17 wired into dependency.add): registry facts the controller fetches for a package from the approved registry proxy
REG_FACTS = {"exists": True, "first_publish_age_days": 900, "malicious_history": False, "osv_ids": [], "licence": "MIT", "vulns": [], "install_scripts": False}


def commit_of(name):
    """A 40-hex commit id for a named fixture candidate (merge requests carry commit ids)."""
    import hashlib
    return hashlib.sha1(name.encode()).hexdigest()


def app_manifest(K):
    """Application runtime manifest of the scenario's expense-sharing product (FR-VR-36): one mandatory journey per mandatory criterion
    (add an expense through the UI, see it listed, restart, still listed, in the durable store)."""
    crit = K._mandatory_criteria()
    steps = [{"do": "ui", "control": "add-expense", "body": {"amount": 12, "payer": "alice"}}, {"do": "expect_listed", "op": "list_expenses"},
             {"do": "expect_stored", "entity": "expense"}, {"do": "restart"}, {"do": "expect_listed", "op": "list_expenses"}]
    return qa_attest(K, {"build": {"command": "make build", "artifact": "image"}, "install": {"command": "helm install", "script": "deploy/install.sh"}, "startup": {"command": "app serve", "timeout_s": 60},
            "dependencies": [{"name": "db", "role": "DATASTORE"}], "readiness": {"probe": "/ready"}, "environment": {"profile": "isolated", "config": "staging-like", "data": "synthetic-v1", "network": "DENY_EXCEPT_DECLARED"},
            # draft.6 (K01): the product profile; this sample is a stateful web application, so the optional STATE_MODEL oracle applies
            "profile": {"category": "WEB_APPLICATION", "adapters": ["BROWSER", "API"], "oracles": ["STATE_MODEL", "EXPECTED_OUTPUT", "PERFORMANCE", "SECURITY"]},
            "interfaces": {"pages": {"expenses": [{"id": "add-expense", "api": "create_expense"}]},
                           "api": [{"name": "create_expense", "kind": "create", "entity": "expense", "required": ["amount", "payer"], "needs": "db"},
                                   {"name": "list_expenses", "kind": "list", "entity": "expense"}]},
            "journeys": [{"id": f"J-{c}", "criteria": [c], "mandatory": True, "steps": steps} for c in crit] or [{"id": "J-smoke", "criteria": [], "mandatory": True, "steps": steps}],
            "resource_budgets": {"p95_ms": 500, "memory_mb": 512}, "monitoring": {"health": "/health"}, "cleanup": {"command": "helm uninstall"}})


def qa_attest(K, m):
    """Fixture: the QA human authored these obligations and attests them (review round 23, K07-a). Returns m unchanged."""
    obl = list(m.get("journeys") or []) + [c for c in m.get("checks") or [] if isinstance(c, dict)]
    if obl and (id(K), QA) in IDP: K.attest_obligations(obl, human(K, QA))
    return m


def human(K, pid):
    """A human acting: log in with the credential only that human holds and return the bearer session. A principal without a credential
    (an agent, a task, an unregistered name) gets a forged token, which the kernel refuses."""
    cred = IDP.get((id(K), pid))
    return K.login(pid, cred) if cred else "forged-session-for-" + str(pid)

def item_sets(K, tag, pos=80, neg=80, risk_class=None):
    """Round 13: calibration items labelled and registered by two humans (QA positives, OWNER negatives) for a direct calibrate_judge call.
    Round 14: risk_class tags every item with that class (a risk-class breakdown must be backed by tagged items)."""
    rc = {"risk_class": risk_class} if risk_class else {}
    mk = lambda who, lab, n: K.register_calibration_items([dict({"id": f"{tag}-{lab[0]}{i}", "content_digest": S.digest([tag, lab, i, K.clock, len(K.art)]), "label": lab}, **rc) for i in range(n)], human(K, who))
    return [mk(QA, "POSITIVE", pos), mk(OWNER, "NEGATIVE", neg)]


class Sim:
    def __init__(self, root, deployed_phase=8, trace=None):
        self.K = Kernel(root, deployed_phase); self.root = root; self.steps = []; self.trace = trace
        for pid, roles in ((OWNER, ("owner", "product")), (QA, ("qa", "reviewer")), (RM, ("release_manager",)), (EXPERT, ("expert",)), (ARCH, ("architect",)),
                           ("human:designer", ("designer",)), ("human:dev", ("builder",))):
            IDP[(id(self.K), pid)] = self.K.register_principal(pid, roles)     # the credential stays with the human (identity provider stand-in); project membership (OIDC identities and roles), not asserted by callers
        # draft.6 (K04) fixture: the scenario's early increments are foundation work, classified explicitly by the architect; registering the
        # runtime manifest (to_release) makes the project runnable, after which every increment needs integrated product validation to merge
        self.K.classify_increment("PROJECT_DEFAULT", "NON_RUNNABLE_FOUNDATION", "scenario foundation increments before the first runnable increment", human(self.K, ARCH))

    def body(self, kind, over):
        key = "proposals/" + kind.replace(".", "-").replace("_", "-") + ".schema.json"
        return deep(self.K.gen.instance(self.K.C["schemas"][key]), over)

    def step(self, text): self.steps.append(text)

    def P(self, task, kind, over, role=None):
        t = self.K.db["task"][task]
        return self.K.submit(task, kind, self.body(kind, over), token=t.get("lease_token"), role=role)

    def task_of(self, kind, state=None):
        c = [t for t in self.K.db["task"].values() if t["kind"] == kind and (state is None or t["state"] == state)]
        return c[-1]["id"] if c else None

    JUDGE = {"model": {"provider": "sim", "name": "judge-sim", "version": "2026-12-01"}, "prompt_digest": "sha256:" + "c" * 64}

    def calibrate(self, family, fp=0, fn=0, n=80, set_id=None):
        """Controller-side calibration of a judge family (C13.9, SR-02): 80 negatives and 80 positives labelled by two humans."""
        K = self.K; K.judges[family] = copy.deepcopy(self.JUDGE)
        cs = {"negatives": n, "positives": n, "labelled_by": ["human:qa", "human:owner"]}
        # round 13: every calibration is made on FRESH items labelled and registered by humans (not a new label on old data)
        self._cal_n = getattr(self, "_cal_n", 0) + 1; set_id = set_id or f"auto{self._cal_n}"
        if True:
            mk = lambda who, lab: K.register_calibration_items([{"id": f"{family}-{set_id}-{lab[0]}{i}", "content_digest": S.digest([family, set_id, lab, i, K.clock]), "label": lab} for i in range(n)], human(K, who))
            cs = dict(cs, set_id=set_id, item_sets=[mk(QA, "POSITIVE"), mk(OWNER, "NEGATIVE")])
        return K.calibrate_judge(family, copy.deepcopy(self.JUDGE), {"tp": n - fn, "fn": fn, "fp": fp, "tn": n - fp},
                                 {"min_kappa": 0.6, "max_fpr": 0.05, "max_fnr": 0.1}, cs)

    def judge_job(self, assurance, subject, rubric_aid, item_scores):
        """Run a VERIFICATION_JOB (AUTH-4) that submits item scores only; the controller derives the verdict (SR-07)."""
        K = self.K; j = K.controller_create_job(assurance, subject); jt = K.run_task(j)
        b = self.body("rubric_score.submit", {}); sc = b["score"]; sc["rubric"] = dict(sc.get("rubric", {}), artifact_id=rubric_aid)
        base = dict(sc["items"][0]) if sc.get("items") else {}
        items = []
        ref_, dig_ = next(iter(K.db["task"][j]["inputs"].items()))     # the judge cites the input the controller handed it
        for iid, score, kind in item_scores:
            it = dict(base); it.update({"item": iid, "score": score, "rationale": "scripted judge", "verdict": "PASS" if score >= 4 else "FAIL",
                                        "evidence": [dict((base.get("evidence") or [{}])[0], kind=kind, ref=ref_, digest=dig_) if kind not in K.OBSERVED_KINDS else
                                                     dict((base.get("evidence") or [{}])[0], kind=kind, ref=K.record_evidence(j, f"obl-{iid}", "PASS"), digest=S.digest(iid))]})
            items.append(it)
        sc["items"] = items
        for k in ("mandatory_all_pass", "weighted_score", "verdict"): sc.pop(k, None)
        aid = K.submit(j, "rubric_score.submit", b, token=jt); self.finish(j); return aid

    def review_derivation(self, child, score=5):
        K = self.K; r = K.db["requirement"][child]
        return self.judge_job("REQUIREMENT_REVIEW", ("requirement", child), K.scope_rubric(), [("NO_ADDED_BEHAVIOUR", score, "TRACE_ANALYSIS")])

    def supersede(self, rid, statement, author="tsk_elic2"):
        """Requirement change through the kernel: new version (DRAFT) -> Q01 -> SPEC approval -> Q02; then the old version takes Q04."""
        K = self.K; nid = K.propose_requirement_version(rid, statement, author)
        K.fire("requirement", nid, "Q01", actor=author)
        a = next(x for x in K.db["approval"].values() if x["kind"] == "SPEC" and x["subject"] == ("requirement", nid))
        K.grant(a["id"], human(K, OWNER)); K.fire("requirement", nid, "Q02"); K.fire("requirement", rid, "Q04"); return nid

    def finish(self, tid, candidate=None):
        K = self.K; K.complete_run(tid, candidate, token=K.db["task"][tid]["lease_token"]); K.fire("task", tid, "T12"); return K.db["task"][tid]["state"]

    # ------------------------------------------------------------------------------------------------ phases of the scenario
    def intake(self, brownfield_commit=None):
        K = self.K
        pj = K.create("project", owner=OWNER, risk_class="MEDIUM", request_accepted=True, request_digest="req-text-v1")
        K.fire("project", pj["id"], "P01"); self.step("P01 intake accepted; DISCOVERY task created by effect planning_task.create")
        d = self.task_of("DISCOVERY"); K.run_task(d)
        rep = {"problem_statement": "Small teams lose track of shared expenses", "project_id": pj["id"]}
        if brownfield_commit: rep["brownfield_baseline"] = {"repo_commit": brownfield_commit, "index_ref": K.index_repository(brownfield_commit, {"src/app.py": "x"})}
        art = self.P(d, "discovery_report.submit", {"report": rep})
        self.finish(d)
        apr = next(a for a in K.db["approval"].values() if a["kind"] == "DISCOVERY")
        K.grant(apr["id"], human(K, OWNER)); K.fire("project", pj["id"], "P02")
        self.step("P02 DISCOVERY approval (owner, separation of duties checked) -> REQUIREMENTS"); return pj["id"]

    def requirements(self):
        K = self.K; e = self.task_of("ELICITATION"); tok = K.run_task(e)
        r1 = self.P(e, "requirement.draft", {"title": "Record an expense", "statement": "A member records an expense split between members", "priority": "MANDATORY",
                                             "acceptance_criteria": [{"given": "a group", "when": "a member adds an expense", "then": "balances update"}, {"given": "an invalid amount", "when": "submitted", "then": "it is rejected with an error"}],
                                             "source_refs": [{"source_id": "s1", "kind": "SECTION", "value": "1"}], "_research_level": 2} if False else
                    {"title": "Record an expense", "statement": "A member records an expense split between members", "priority": "MANDATORY",
                     "acceptance_criteria": [{"given": "a group", "when": "a member adds an expense", "then": "balances update"}, {"given": "an invalid amount", "when": "submitted", "then": "it is rejected with an error"}],
                     "source_refs": [{"source_id": "s1", "kind": "SECTION", "value": "1"}]})
        r2 = self.P(e, "requirement.draft", {"title": "Settle up", "statement": "A member settles the balance with another member", "priority": "PREFERRED",
                                             "acceptance_criteria": [{"given": "a debt", "when": "settled", "then": "both balances are zero"}], "source_refs": [{"source_id": "s1", "kind": "SECTION", "value": "2"}]})
        self.finish(e)
        for r in (r1, r2):
            K.fire("requirement", r, "Q01", actor=e)
            a = next(x for x in K.db["approval"].values() if x["kind"] == "SPEC" and x["subject"] == ("requirement", r))
            K.grant(a["id"], human(K, OWNER)); K.fire("requirement", r, "Q02")
        self.r1, self.r2 = r1, r2
        self.step("Q01/Q02 two requirements drafted by ELICITATION, SPEC approval granted by the owner")
        K.fire("project", K.pid, "P03"); self.step("P03 depth selector level 2 -> RESEARCH")

    def research(self, fail_node=False, expert_route=False):
        K = self.K; rt = self.task_of("RESEARCH"); t = K.db["task"][rt]
        if expert_route: t["route"] = "EXPERT_REVIEW"
        t["experiment"] = True; t["experiment_budget"] = 5.0; t["profile"] = "research_experiment"
        tok = K.run_task(rt)
        plan = {"question": "Which storage engine meets the consistency criterion?", "level": 2, "unknowns": ["U1"],
                "ephemeral_rubric": [{"id": "E1", "name": "consistency", "guidance": "ACID", "kind": "EPHEMERAL", "mandatory": True, "gap_type": "NONE"}],
                "subtasks": [{"id": "ST-1", "question": "literature", "depth": 0, "type": "SEARCH", "depends_on": [], "executed": False, "status": "PENDING", "addresses": ["U1"]},
                             {"id": "ST-2", "question": "spike", "depth": 1, "type": "SPIKE", "depends_on": ["ST-1"], "executed": False, "status": "PENDING", "addresses": ["U1"]},
                             {"id": "ST-3", "question": "synthesis", "depth": 0, "type": "SYNTHESIS", "depends_on": ["ST-2"], "executed": False, "status": "PENDING", "addresses": ["U1"]}],
                "reflections": [{"iteration": 1, "action_ids": ["ST-1", "ST-2", "ST-3"], "verdict": "ACCEPT", "reason": "actions address U1 and are within budget",
                                 "outcomes": [{"action_id": "ST-1", "result": "ACCEPTED"}, {"action_id": "ST-2", "result": "ACCEPTED"}, {"action_id": "ST-3", "result": "ACCEPTED"}]}],
                "executions": [], "outcome": "IN_PROGRESS"}
        b = self.body("research_plan.update", {"plan": {}}); bp = deep(b["plan"], plan)
        self._plan = bp
        self.K.submit(rt, "research_plan.update", {"plan": bp}, token=tok)
        self.step("research plan with SEARCH -> SPIKE -> SYNTHESIS; reflection outcomes ACCEPTED before execution (P19 Alg 3)")
        # ready frontier: only ST-1
        assert S.ready_frontier(bp) == ["ST-1"], S.ready_frontier(bp)
        bp["subtasks"][0]["status"] = "FAILED" if fail_node else "SUCCEEDED"; bp["executions"].append({"iteration": 1, "action_ids": ["ST-1"]})
        self.K.submit(rt, "research_plan.update", {"plan": bp}, token=tok)
        if fail_node:
            assert S.ready_frontier(bp) == [], "FAILED dependency must not unlock dependants"
            bad = copy.deepcopy(bp); bad["subtasks"][1]["status"] = "RUNNING"; bad["executions"].append({"iteration": 2, "action_ids": ["ST-2"]})
            try: self.K.submit(rt, "research_plan.update", {"plan": bad}, token=tok); raise AssertionError("dependant of FAILED node accepted")
            except Rejected as r: self.step(f"NEG failed research: dependant of FAILED node rejected ({r.layer})")
            return rt
        K.env.source_catalog["PostgreSQL Global Development Group"] = {"quality": "PRIMARY_OFFICIAL", "current_version": "16", "domains": ["postgresql.org"], "version_pattern": "/docs/{v}/"}   # curated catalog (C09.14)
        PGDOC = "https://www.postgresql.org/docs/16/transaction-iso.html"; K.env.web[PGDOC] = "Serializable isolation ..."; K.tool_fetch(rt, PGDOC, tok)
        # SEARCH result committed to the claim ledger first: ST-1 counts for its dependants only through committed evidence (SR-09)
        ledger = {"claims": [{"id": "CLM-1", "statement": "Postgres serialisable isolation prevents lost updates", "materiality": "DECISIVE", "supporting": [], "contradicting": [],
                              "status": "PROPOSED", "applicability": {"match": "MATCH"}, "experimental_strength": {"grade": "MODERATE"}, "subtask_ids": ["ST-1", "ST-2"]}],
                  "sources": [{"source_id": "SRC-1", "identity": {"authors_or_org": "PostgreSQL Global Development Group", "url": PGDOC}, "quality": "PRIMARY_OFFICIAL", "version": "16", "origin_experiment": "pg-docs", "fresh": True},
                              {"source_id": "SRC-2", "identity": {"authors_or_org": "spike"}, "quality": "PRIMARY_SOURCE_CODE", "version": "1", "origin_experiment": "spike-1", "fresh": True}]}
        lb = self.body("research_evidence.add", {"question": plan["question"], "level": 2, "sources": [{"id": "SRC-1"}], "stopping_reason": "frontier exhausted"})
        lb["claim_ledger"] = deep(lb["claim_ledger"], {k: v for k, v in ledger.items() if k != "claims"}); lb["claim_ledger"]["claims"] = [deep(lb["claim_ledger"]["claims"][0], ledger["claims"][0])]
        lb["claim_ledger"]["sources"] = [deep(self.inst_sub("claim-ledger", "sources"), s) for s in ledger["sources"]]
        led = self.K.submit(rt, "research_evidence.add", lb, token=tok)
        # independent claim check of the SEARCH result before any dependant runs (SR-09 counts only SUPPORTED claims; SR-12)
        if "claim_check" not in K.judges: self.calibrate("claim_check")
        j = K.controller_create_job("CLAIM_CHECK", led); jt = K.run_task(j)
        v1 = [{"claim_id": "CLM-1", "source_id": "SRC-1", "side": "SUPPORTING", "valid_quote": True, "entailment": "SUPPORTS", "applicability": "MATCH"}]
        b1 = self.body("claim_verdict.submit", {"ledger": {"artifact_id": led, "digest": K.art[led]["digest"]}, "verdicts": v1,
                                                "relevance": [{"claim_id": "CLM-1", "subtask_id": "ST-1", "verdict": "ANSWERS"}]}); b1.pop("report_statements", None)
        cc = K.submit(j, "claim_verdict.submit", b1, token=jt)
        self.finish(j)
        if K.art[cc]["type"] == "claim-check": K.human_review_decide(cc, "PASS", human(K, QA), roles=("qa",))
        assert K.art[led]["record"]["claims"][0]["status"] == "SUPPORTED"
        self.step("CLAIM_CHECK job on the SEARCH result: CLM-1 derived SUPPORTED (fresh primary source) before the dependant spike may run (SR-12, SR-09)")
        K.env.registry[("sqlite-bench", "1.2.0")] = dict({"integrity": "sha256:" + "1" * 64}, **REG_FACTS)
        self.K.submit(rt, "experiment_dependency.add", self.body("experiment_dependency.add", {"name": "sqlite-bench", "version": "1.2.0", "integrity_hash": "sha256:" + "1" * 64, "scope": "SCRATCH", "reason": "spike"}), token=tok)
        spike = self.K.submit(rt, "spike_report.submit", self.body("spike_report.submit", {"report": {"subtask_id": "ST-2", "hypothesis": "Postgres meets p95 < 50 ms", "options": ["postgres", "sqlite"],
                                     "metrics": [{"name": "p95_ms", "option": "postgres", "value": 31.0, "unit": "ms", "runs": 5}], "status": "CLAIMED"}}), token=tok)
        self.spike = spike
        st = K.replay_spike(spike, {"rel_tol": 0.1, "metrics": [{"name": "p95_ms", "option": "postgres", "value": 32.5}]})
        assert st == "REPLAYED_CONSISTENT", st
        bp["subtasks"][1]["status"] = "SUCCEEDED"; bp["executions"].append({"iteration": 2, "action_ids": ["ST-2"]})
        self.K.submit(rt, "research_plan.update", {"plan": bp}, token=tok)
        self.step("spike in research_experiment profile with experiment_dependency.add; controller replay -> REPLAYED_CONSISTENT (SR-16)")
        rep = self.K.submit(rt, "research_report.submit", self.body("research_report.submit", {"report": {"question": plan["question"], "recommendation": "Use Postgres", "cited_claims": ["CLM-1"]}}), token=tok)
        bp["subtasks"][2]["status"] = "SUCCEEDED"; bp["executions"].append({"iteration": 3, "action_ids": ["ST-3"]})
        self.K.submit(rt, "research_plan.update", {"plan": bp}, token=tok)
        adr = self.P(rt, "adr.draft", {"title": "Storage engine", "context": "consistency", "options": [{"name": "postgres", "pros": ["ACID"], "cons": [], "evidence_claims": ["CLM-1"]},
                                                                                                  {"name": "sqlite", "pros": ["simple"], "cons": ["single writer"], "evidence_claims": []}],
                                       "choice": "postgres", "evidence_refs": [{"id": led, "version": 1}], "unresolved_limitations": []}, role="research")
        self.finish(rt)
        # independent claim check job (VERIFICATION_JOB CLAIM_CHECK, AUTH-4)
        j = K.controller_create_job("CLAIM_CHECK", led); jt = K.run_task(j)
        verdicts = [{"claim_id": "CLM-1", "source_id": "SRC-1", "side": "SUPPORTING", "valid_quote": True, "entailment": "SUPPORTS", "applicability": "MATCH"},
                    {"claim_id": "CLM-1", "source_id": "SRC-2", "side": "SUPPORTING", "valid_quote": True, "entailment": "SUPPORTS", "applicability": "MATCH"}]
        stmts = [{"text": "Postgres serialisable isolation prevents lost updates", "material": True, "matched_claim": "CLM-1", "verdict": "SUPPORTED", "kind": "FACT"},
                 {"text": "Use Postgres", "material": True, "matched_claim": "CLM-1", "verdict": "SUPPORTED", "kind": "RECOMMENDATION"}]
        cc = K.submit(j, "claim_verdict.submit", self.body("claim_verdict.submit", {"ledger": {"artifact_id": led, "digest": K.art[led]["digest"]}, "verdicts": verdicts, "report_statements": stmts,
                                                                                     "report_digest": K.report_version_digest(rep),
                                                                                     "relevance": [{"claim_id": "CLM-1", "subtask_id": "ST-1", "verdict": "ANSWERS"},
                                                                                                   {"claim_id": "CLM-1", "subtask_id": "ST-2", "verdict": "ANSWERS"}]}), token=jt)
        self.finish(j)
        if K.art[cc]["type"] == "claim-check": K.human_review_decide(cc, "PASS", human(K, QA), roles=("qa",))
        assert K.art[led]["record"]["claims"][0]["status"] == "SUPPORTED"
        self.step("CLAIM_CHECK job verdicts -> claim status derived SUPPORTED (SR-12); final synthesis audit PASS (SR-13)")
        K.accept_adr(adr)
        self.plan_art = t["plan_art"]; self.adr = adr; self.ledger = led
        if expert_route:
            a = K.request_approval("REVIEW", ("artifact", t["plan_art"]), requested_by=rt); K.grant(a, human(K, EXPERT), roles=("expert",))
            self.step("expert-review route (research level 2 before phase 5): REVIEW approval by the expert on the plan")
        K.fire("project", K.pid, "P05"); self.step("P05 research RESOLVED (SUFFICIENT, audit PASS), ADR ACCEPTED -> DESIGN")
        return rt

    def _sub(self, art, field):
        s = self.K.C["schemas"][f"artifacts/{art}.schema.json"]["properties"].get(field)
        return s.get("items") if s and s.get("type") == "array" else None

    def inst_sub(self, art, field):
        s = self.K.C["schemas"][f"artifacts/{art}.schema.json"]
        return self.K.gen.gen(self._sub(art, field), self.K.reg.resolver(base_uri=s["$id"]))

    def design(self, untested_interface=False, nversion=False):
        K = self.K; d = self.task_of("DESIGN"); tok = K.run_task(d)
        r1 = K.db["requirement"][self.r1]; r2 = K.db["requirement"][self.r2]
        c11, c12 = r1["criteria"]; c21 = r2["criteria"][0]
        # ARC decomposition: derived child requirement that adds no behaviour (Q06), G01
        child = self.P(d, "requirement.derive", {"parent": {"id": self.r1, "version": r1["version"]}, "title": "Expense amount validation", "statement": "Amounts must be positive with two decimals",
                                                 "kind": "FUNCTIONAL", "priority": "MANDATORY", "acceptance_criteria": [{"given": "amount", "when": "submitted", "then": "validated", "parent_criteria": [c12]}], "rationale": "decomposes AC2"})
        assert K.db["requirement"][child]["state"] == "DRAFT", "a derivation is never approved on the agent's own trace (reviewer CX-1)"
        if "derivation_scope" not in K.judges: self.calibrate("derivation_scope")
        sc = self.review_derivation(child)
        if K.art[sc]["status"] == "AWAITING_HUMAN":        # before phase 4 the judge is never calibrated (G21): a QA person decides
            try: K.human_review_decide(sc, "PASS", human(K, "human:designer"), roles=("designer",)); raise AssertionError("non-QA human decision accepted")
            except Rejected: pass
            K.human_review_decide(sc, "PASS", human(K, QA), roles=("qa",)); self.step("phase 1 fallback: derivation-scope judge uncalibrated -> HUMAN_REVIEW; QA decided PASS (non-QA refused)")
        assert K.db["requirement"][child]["state"] == "APPROVED", "Q06 after an independent REQUIREMENT_REVIEW confirmed no added behaviour"
        self.child = child; cc1 = K.db["requirement"][child]["criteria"][0]
        sem = lambda op: {"operation": op, "preconditions": ["member of group"], "postconditions": [f"{op} persisted"], "errors": [{"code": "E_INVALID", "condition": "invalid input"}], "state_effects": ["balances"], "idempotent": False, "version": "1.0", "breaking_change_policy": "NEW_VERSION"}
        IFS = [("IF-ADD-EXPENSE", "API_OPERATION", {"event_in": "AddExpense", "operation": "POST /expenses", "event_out": "ExpenseAdded"}, [c11, c12, cc1], ["AddExpense"], ["ExpenseAdded"]),
               ("IF-BALANCES", "DATA_ENTITY", {"entity": "Balance", "attributes": ["member", "amount"]}, [c11], ["ExpenseAdded"], []),
               ("IF-SETTLE", "API_OPERATION", {"event_in": "Settle", "operation": "POST /settlements", "event_out": "Settled"}, [c21], ["Settle"], ["Settled"])]
        base_if = self.inst_sub("design-compilation", "interfaces")
        ifaces = [deep(base_if, {"id": i, "kind": k, "name": i, "location": "api", "binding": {"language": "PYTHON", "encoding": "JSON"}, "signature": sig, "realises": rl, "consumes": co, "produces": pr, "requirement_nodes": ["RN-1"], "semantics": sem(i), "status": "PROPOSED", "external_consumer": i in ("IF-SETTLE", "IF-BALANCES")})
                  for i, k, sig, rl, co, pr in IFS]
        for x in ifaces: x.pop("external_consumer")
        base_to = self.inst_sub("design-compilation", "test_obligations")
        contract = lambda pol: deep(base_to["contract"], {"preconditions": ["group exists"], "trigger": {"kind": "EVENT", "ref": "AddExpense"}, "expected": {"outputs": {"status": 201}}, "assertions": [{"subject": "status", "operator": "EQUALS", "expected": 201}], "polarity": pol, "cleanup": ["drop group"]})
        obls = [deep(base_to, {"id": "TO-ADD", "level": "CONTRACT", "interfaces": ["IF-ADD-EXPENSE", "IF-BALANCES"], "criteria": [c11], "tier": 2, "contract": contract("POSITIVE")}),
                deep(base_to, {"id": "TO-ADD-NEG", "level": "UNIT", "interfaces": ["IF-ADD-EXPENSE"], "criteria": [c12, cc1], "tier": 2, "contract": contract("NEGATIVE")}),
                deep(base_to, {"id": "TO-SETTLE", "level": "UNIT", "interfaces": [] if untested_interface else ["IF-SETTLE"], "criteria": [c21], "tier": 2, "contract": contract("POSITIVE")})]
        events = [{"name": "AddExpense"}, {"name": "ExpenseAdded"}, {"name": "Settle"}, {"name": "Settled"}]
        comp = {"requirement_versions": [{"id": self.r1, "version": r1["version"]}, {"id": self.r2, "version": r2["version"]}],
                "interfaces": ifaces, "test_obligations": obls, "call_edges": [["IF-ADD-EXPENSE", "IF-BALANCES"]],
                "implementation_order": [{"step": 1, "interfaces": ["IF-BALANCES"], "layer": "DATA"}, {"step": 2, "interfaces": ["IF-ADD-EXPENSE", "IF-SETTLE"], "layer": "API"}],
                "data_flows": []}
        b = self.body("design_compilation.submit", {"compilation": {}}); cc = deep(b["compilation"], {k: v for k, v in comp.items() if k not in ("implementation_order", "events")})
        cc["implementation_order"] = [deep(b["compilation"]["implementation_order"][0], s) for s in comp["implementation_order"]] if b["compilation"].get("implementation_order") else comp["implementation_order"]
        cc["events"] = [deep(self.inst_sub("design-compilation", "events"), e_) for e_ in events] if self._sub("design-compilation", "events") else events
        # external producers/consumers for UI-side events
        cc["interfaces"][0]["consumes"] = ["AddExpense"]; cc["interfaces"][2]["consumes"] = ["Settle"]
        self._fix_events(cc)
        self.comp = K.submit(d, "design_compilation.submit", {"compilation": cc}, token=tok)
        # C10.12 architecture comparison (SR-25) by the controller: satisfaction recomputed per alternative; PERFORMANCE measured by the replayed spike;
        # the other dimensions are estimates citing the ADR, so an architect reviews them (reviewer 2, G11)
        alt_b = copy.deepcopy(cc); alt_b["interfaces"] = [i for i in alt_b["interfaces"] if i["id"] != "IF-SETTLE"]
        dims = lambda vals: [{"dimension": d_, "value": v, "evidence": [self.spike] if d_ == "PERFORMANCE" else [self.adr], "method": "MEASURED" if d_ == "PERFORMANCE" else "ESTIMATED"}
                             for d_, v in zip(S.ARCH_DIMENSIONS, vals)]
        # J02: frozen basis (mandatory latency constraint backed by the replayed spike), feasibility per alternative
        self.arch_basis = K.freeze_architecture_basis([{"id": "C-LAT", "statement": "p95 < 50 ms for expense recording", "mandatory": True, "target": {"metric": "p95_ms", "op": "<", "value": 50, "option": "postgres"},
                                                        "established_by": [K.art[self.spike]["record"]["subtask_id"]]}])
        feas = [{"constraint_id": "C-LAT", "verdict": "PASS", "evidence": [self.spike]}]
        ac = K.compare_architectures([{"name": "postgres-monolith", "compilation": self.comp, "dimensions": dims([0, 0.8, 0.8, 0.7, 0.6, 0.6, 0.5, 0.9]), "feasibility": feas},
                                      {"name": "sqlite-embedded", "compilation": alt_b, "dimensions": dims([0, 0.9, 0.7, 0.8, 0.9, 0.9, 0.9, 0.9]), "feasibility": feas}], self.arch_basis)
        sat = K.art[ac]["record"]["satisfaction"]; assert K.art[ac]["record"]["selected"] == "postgres-monolith", K.art[ac]["record"]
        K.grant(K.art[ac]["review"], human(K, ARCH), roles=("architect",))
        self.step(f"C10.12 architecture comparison derived by the controller over 8 dimensions (SR-25): sqlite scores higher on cost but covers {sat['sqlite-embedded']:.2f} of the criteria, so postgres is selected; estimated dimensions REVIEWED by the architect")
        self.step("DESIGN: compilation accepted (SR-08 interface semantics); requirement.derive child approved via Q06 only after an independent REQUIREMENT_REVIEW job (calibrated judge) confirmed no added behaviour (SR-14, SR-07, G01)")
        self.finish(d)
        # protected tests by independent TEST_AUTHORING job (G02)
        j = K.controller_create_job("TEST_AUTHORING", self.comp); jt = K.run_task(j)
        base_pt = self.body("protected_test.submit", {})["test"]
        for o in K.art[self.comp]["record"]["test_obligations"]:
            req = K.req_of_criterion(o["criteria"][0])
            K.submit(j, "protected_test.submit", {"test": deep(base_pt, {"obligation_id": o["id"], "criterion": o["criteria"][0], "requirement": {"id": req["id"], "version": req["version"]},
                                                                           "interface": (o["interfaces"] or ["IF-SETTLE"])[0], "contract": o["contract"], "authoring": {"job_task_id": j, "saw_candidate": False}, "status": "PROPOSED"})}, token=jt)
        self.finish(j)
        for a in [x for x in K.db["approval"].values() if x["kind"] == "TEST_REVIEW" and x["state"] == "REQUESTED"]: K.grant(a["id"], human(K, QA), roles=("qa",))
        self.step("TEST_AUTHORING job (test_author profile, no candidate code) wrote protected tests; TEST_REVIEW granted by QA for the critical requirement")
        ok, r = K.try_fire("project", K.pid, "P07")
        return ok, r

    def _fix_events(self, cc):
        # UI events are produced by the client and consumed by the API; Settled/ExpenseAdded consumed by UI (external consumer)
        cc["interfaces"].append(deep(cc["interfaces"][0], {"id": "IF-UI", "kind": "UI_VIEW", "name": "ui", "signature": {"layout_ref": "ui/main", "events_out": ["AddExpense", "Settle"], "events_in": ["ExpenseAdded", "Settled"]},
                                                          "realises": [], "consumes": ["ExpenseAdded", "Settled"], "produces": ["AddExpense", "Settle"]}))
        cc["interfaces"][-1]["realises"] = cc["interfaces"][0]["realises"][:1]
        for o in cc["test_obligations"]:
            if o["id"] == "TO-ADD": o["interfaces"] = o["interfaces"] + ["IF-UI"]
        cc["implementation_order"][-1]["interfaces"] = cc["implementation_order"][-1]["interfaces"] + ["IF-UI"]

    def implementation(self, missing_evidence=False, candidate_only=False):
        K = self.K; pl = self.task_of("PLANNING"); tok = K.run_task(pl)
        r1 = K.db["requirement"][self.r1]; r2 = K.db["requirement"][self.r2]
        self.capabilities()           # the capability register of the approved requirements; SR-24 needs it before the first planning cycle
        sig = lambda imp, gain: {"importance": imp, "severity": 0.0, "dependency_criticality": 0.5, "repair_cost": 0.3, "regression_history": 0.0, "budget_fit": 1, "expected_gain": gain, "evidence_uncertainty": 0.1}
        sel = K.plan_cycle([{"objective": "Implement expense recording", "class": "GROWTH", "capability": "expenses", "signals": sig(0.9, 0.9), "score": 0, "selected": False},
                            {"objective": "Implement settle up", "class": "GROWTH", "capability": "settle", "signals": sig(0.7, 0.7), "score": 0, "selected": False}], {"repair_streak": 0})
        self.step(f"C03.6 first planning cycle (SR-24, mandatory before any IMPLEMENTATION task, reviewer 3 AT3-05): selected {sel}")
        base = self.body("task_graph.update", {})
        add = [{"client_ref": "i1", "objective": "Implement expense recording", "completion_check": "TO-ADD and TO-ADD-NEG pass", "kind": "IMPLEMENTATION", "role": "builder",
                "requirement_refs": [{"id": self.r1, "version": r1["version"]}], "acceptance_criteria_refs": r1["criteria"], "depends_on": [], "_write_scope": ["src/expenses"]},
               {"client_ref": "i2", "objective": "Implement settle up", "completion_check": "TO-SETTLE passes", "kind": "IMPLEMENTATION", "role": "builder",
                "requirement_refs": [{"id": self.r2, "version": r2["version"]}], "acceptance_criteria_refs": r2["criteria"], "depends_on": [], "_write_scope": ["src/settle"]}]
        _s = self.K.C["schemas"]["proposals/task-graph-update.schema.json"]; item = self.K.gen.gen(_s["properties"]["add_tasks"]["items"], self.K.reg.resolver(base_uri=_s["$id"]))
        body = deep(base, {"objectives": ["expenses", "settle"]}); body["add_tasks"] = [deep(item, {k: v for k, v in a.items() if not k.startswith("_")}) for a in add]
        tasks = K.submit(pl, "task_graph.update", body, token=tok)
        self.finish(pl)
        self.impl = tasks
        self.step("PLANNING: two IMPLEMENTATION tasks bound to approved requirement versions and criteria (AUTH-2)")
        for t_ in tasks:
            tk = K.run_task(t_); t = K.db["task"][t_]
            ifcs = ["IF-ADD-EXPENSE", "IF-BALANCES", "IF-UI"] if t_ == tasks[0] else ["IF-SETTLE"]; dir_ = t["write_scope"][0]
            cand_ = commit_of(f"cand-{t_}")         # a commit id (40 hex) of what the builder wrote in its sandbox
            K.env.workspace[cand_] = {f"{dir_}/{ifc}.py": [] for ifc in ifcs}
            for ifc in ifcs:
                lk = self.body("trace_link.propose", {"link": {"link_id": f"L-impl-{ifc}", "from": {"type": "CODE_FILE", "id": f"{dir_}/{ifc}.py", "version": cand_}, "to": {"type": "INTERFACE", "id": ifc, "version": "1.0"},
                                                                "edge": "implements", "origin": "AGENT_PROPOSED", "evidence": [{"method": "AST_MATCH", "ref": f"{dir_}/{ifc}.py"}], "validation": {"status": "PROPOSED"}}})
                K.submit(t_, "trace_link.propose", lk, token=tk)
            K.submit(t_, "merge.request", self.body("merge.request", {"source_branch": f"feat-{t_[-6:]}", "target_branch": "main", "commit": cand_}), token=tk)
            K.complete_run(t_, cand_, token=K.db["task"][t_]["lease_token"])
        self.step("builders proposed implements links (PROPOSED only), requested merges and completed their runs")
        # controller runs the protected tests: evidence per obligation (CONTROLLER_OBSERVED, signed)
        for t_ in tasks:
            t = K.db["task"][t_]; os_ = K.obligation_set(t)
            for o in os_["expected"]:
                if missing_evidence and o["id"] == "TO-ADD-NEG": continue
                K.record_evidence(t_, o["id"], "PASS", channel="CANDIDATE_REPORTED" if candidate_only else "CONTROLLER_OBSERVED", criteria=K.obligation_criteria(o["id"]))
        results = {}
        for t_ in tasks:
            ok, r = K.try_fire("task", t_, "T12"); results[t_] = (ok, r)
        self.merged = {}
        if all(ok for ok, _ in results.values()) and not missing_evidence and not candidate_only:
            # round 3 (RV24-K04-c): the project default no longer hides application code, so the first runnable merge needs the runtime
            # manifest and a PASS product validation of the exact merge tree, as K04 requires
            if K.active_runtime_manifest() is None: K.register_runtime_manifest(app_manifest(K)); self.step("FR-VR-36 application runtime manifest registered before the first runnable merge (K04)")
            for t_ in tasks:       # draft.6 r2 integration walk-through: verified candidates reach main only through the integration controller
                mr = K.db["task"][t_]["merge_request"]
                if K.art[mr]["record"]["target_revision_at_request"] != K.env.branches.get("main"): K.reintegrate_merge_request(mr)
                iv = K.verify_integration(mr)
                if K.merge_needs_product_validation(t_): K.validate_product(K.art[iv]["record"]["tree"], "MERGE_CANDIDATE")
                mi = K.authorise_merge(mr); self.merged[t_] = K.execute_intent(mi)
            self.step(f"integration controller: each verified candidate merged into main through an authorised MERGE intent ({self.merged})")
        return results

    def traceability(self, unconfirmed=False):
        K = self.K
        for l in list(K.links): K.validate_link(l)                       # builders' implements links: structural assurance computed
        comp = K.art[self.comp]["record"]
        # compiler realises links, written by the controller from the ACCEPTED compilation (not trusted for semantics)
        for i in comp["interfaces"]:
            for c in i["realises"]:
                r = K.req_of_criterion(c); lid = f"L-comp-{i['id']}-{c}"
                K.links[lid] = {"link_id": lid, "from": {"type": "INTERFACE", "id": i["id"], "version": i["semantics"].get("version", "1.0")}, "to": {"type": "CRITERION", "id": c, "version": str(r["version"])},
                                "edge": "realises", "origin": "COMPILER_DERIVED", "evidence": [{"method": "PROVENANCE_RECORD", "ref": self.comp}], "validation": {"status": "PROPOSED"}}
        # independent TRACE_DISCOVERY job (trace_discovery profile): reads requirement text and code, not the compilation (G13, P16 Alg. 2).
        # Its scripted output stands for the discovery model's answer; it also finds a legacy file nobody linked.
        c11, c12 = K.db["requirement"][self.r1]["criteria"]; c21 = K.db["requirement"][self.r2]["criteria"][0]; cc1 = K.db["requirement"][self.child]["criteria"][0]
        found = [("IF-ADD-EXPENSE", c11), ("IF-ADD-EXPENSE", c12), ("IF-ADD-EXPENSE", cc1), ("IF-BALANCES", c11), ("IF-SETTLE", c21), ("IF-UI", c11)]
        if unconfirmed: found.remove(("IF-SETTLE", c21))
        j = K.controller_create_job("TRACE_DISCOVERY", ("artifact", self.comp))
        if K.deployed_phase < K.caps["independent_trace_discovery"]["available_from_phase"]:
            ok, r = K.try_fire("task", j, "T01"); assert not ok, "TRACE_DISCOVERY must not start before phase 2"
            for l in list(K.links):
                if K.links[l]["validation"]["status"] == "PROPOSED": K.validate_link(l)
            K.controller_link_evidence(); return K.trace_report()
        jt = K.run_task(j)
        for n, (ifc, c) in enumerate(found):
            r = K.req_of_criterion(c)
            lk = self.body("trace_link.discover", {"link": {"link_id": f"L-disc-{j[-4:]}-{n}", "from": {"type": "INTERFACE", "id": ifc, "version": "1.0"}, "to": {"type": "CRITERION", "id": c, "version": str(r["version"])},
                                                            "edge": "realises", "origin": "INDEPENDENT_DISCOVERY", "evidence": [{"method": "SEMANTIC_MATCH", "ref": "discovery-model", "score": 0.9}], "validation": {"status": "PROPOSED"}}})
            K.submit(j, "trace_link.discover", lk, token=jt)
        K.index_repository("c0", ["src/legacy/money.py"])      # C08 baseline index of the existing code
        lk = self.body("trace_link.discover", {"link": {"link_id": f"L-disc-{j[-4:]}-legacy", "from": {"type": "CODE_FILE", "id": "src/legacy/money.py", "version": "c0"}, "to": {"type": "INTERFACE", "id": "IF-ADD-EXPENSE", "version": "1.0"},
                                                        "edge": "implements", "origin": "INDEPENDENT_DISCOVERY", "evidence": [{"method": "AST_MATCH", "ref": "src/legacy/money.py"}], "validation": {"status": "PROPOSED"}}})
        K.submit(j, "trace_link.discover", lk, token=jt)
        self.finish(j)
        for l in list(K.links):
            if K.links[l]["validation"]["status"] == "PROPOSED": K.validate_link(l)
        K.controller_link_evidence()                                       # verifies links from the controller's own evidence
        rep = K.trace_report()
        if not unconfirmed:
            self.step(f"trace validator: assurance computed by the kernel; realises needs the TRACE_DISCOVERY job to confirm the compiler (semantic), verifies from controller evidence (behavioural); discovery also found an unproposed link: {rep['discovered_not_proposed']}")
        return rep

    def capabilities(self):
        K = self.K
        if K.arts("capability-register"): return K.capability_status()
        K.put_artifact("capability-register", {"name": "expenses", "criteria": K.db["requirement"][self.r1]["criteria"]})
        K.put_artifact("capability-register", {"name": "settle", "criteria": K.db["requirement"][self.r2]["criteria"]})
        return K.capability_status()

    def to_release(self):
        K = self.K
        K.fire("project", K.pid, "P10"); self.step("P10 increment complete: tasks SUCCEEDED, capabilities VERIFIED (SR-17), trace report COMPLETE")
        v = K.controller_create_job("SEMANTIC_JUDGE", "system"); tok = K.run_task(v); K.complete_run(v, "sys", token=K.db["task"][v]["lease_token"]);
        K.record_evidence(v, "SYSTEM", K.env.system_verification)     # the controller's own system-level run (C13)
        K.fire("task", v, "T12")
        if K.active_runtime_manifest() is None: K.register_runtime_manifest(app_manifest(K)); self.step("FR-VR-36 application runtime manifest registered: every mandatory criterion has a user journey")
        K.fire("project", K.pid, "P12"); self.step("P12 system verification PASS -> RELEASE")
        rel = K.create_release({"artifacts": ["img:sha256:aa"], "signed": True, "provenance": "slsa-l3"})     # build service output (Z5); contents computed by the control plane
        self.rel = rel["id"]; return rel["id"]

    def gates(self, rid, stage, outcome="PASS"):
        K = self.K; rel = K.db["release"][rid]
        # draft.5 (C13.23): gate evaluation enqueues product validation of the exact release artifacts when no CURRENT session exists
        pv_stage = {"PRE_STAGING": "RELEASE_CANDIDATE", "PRODUCTION": "STAGING"}[stage]; subj = K.release_subject(rid)
        if K.active_runtime_manifest() is not None and K.current_product_validation(subj, pv_stage) is None:
            try: K.validate_product(subj, pv_stage)
            except Rejected: pass        # e.g. STAGING before a CONFIRMED staging deployment: APV-3 stays FAIL
        for g in K.gates.values():
            if g["stage"] != stage: continue
            ge = next((x for x in K.db["gate"].values() if x["release"] == rid and x["gate"] == g["id"]), None) or K.create("gate", release=rid, gate=g["id"])
            rel.setdefault("gate_evidence", {})[g["id"]] = K.gate_item_evidence(g, rid, simulated=outcome)
            K.fire("gate", ge["id"], "G04" if outcome == "PASS" else "G05")

    def release(self, interrupt=None):
        K = self.K; rid = self.rel
        K.fire("release", rid, "L01"); K.fire("release", rid, "L02")
        self.gates(rid, "PRE_STAGING")
        pv = K.current_product_validation(K.release_subject(rid), "RELEASE_CANDIDATE"); self.step(f"FR-VR-37 product validation of the packaged release artifacts: {pv and pv['status']}")
        a = K.request_approval("STAGING_DEPLOY", ("release", rid), requested_by="asmh-control-plane"); K.grant(a, human(K, RM), roles=("release_manager",))
        K.fire("release", rid, "L03"); K.fire("release", rid, "L05")
        it = K.release_intent(rid, "DEPLOY_STAGING")[-1]["id"]; K.tick(1); K.execute_intent(it)
        K.fire("release", rid, "L06")
        self.gates(rid, "PRODUCTION"); K.run_staging_checks(rid)
        K.fire("release", rid, "L07"); K.fire("release", rid, "L08")
        ra = next(x for x in K.db["approval"].values() if x["kind"] == "RELEASE" and x["subject"] == ("release", rid))
        K.grant(ra["id"], human(K, RM), roles=("release_manager",)); K.fire("release", rid, "L09")
        self.step("L01-L09 pre-staging gates PASS, STAGING_DEPLOY approval, staging intent CONFIRMED, level 5 evidence, RELEASE approval")
        K.fire("release", rid, "L10"); ci = K.release_intent(rid, "DEPLOY_CANARY")[-1]["id"]; K.tick(1)
        if interrupt == "canary_crash": K.env.crash_after_effect = True
        r = K.execute_intent(ci)
        if r == "UNKNOWN":
            try: K.create_intent("DEPLOY_CANARY", "prod-canary", K.db["release"][rid]["manifest"], subject=("release", rid)); raise AssertionError("duplicate intent accepted")
            except Rejected: self.step("NEG duplicate effect: second DEPLOY_CANARY intent refused while the first is UNKNOWN (INV-13)")
            K.tick(700); K.reconcile(ci); assert K.db["side_effect_intent"][ci]["state"] == "CONFIRMED"
            assert K.env.effects[K.db["side_effect_intent"][ci]["fingerprint"]]["count"] == 1
            self.step("NEG interrupted deployment: executor crashed after the call; reconciler observed it PRESENT -> CONFIRMED; effect performed once")
        if interrupt == "health_breach":
            K.env.health = False
            ok, _ = K.try_fire("release", rid, "L11"); assert not ok
            K.fire("release", rid, "L12"); rb = K.release_intent(rid, "ROLLBACK")[-1]["id"]; K.tick(1)
            K.env.crash_before_effect = True; st = K.execute_intent(rb)
            K.tick(700); obs = K.reconcile(rb)
            if obs == "ABORTED":
                rb2 = K.create_intent("ROLLBACK", "prod", K.db["release"][rid]["manifest"], subject=("release", rid)); K.execute_intent(rb2)
            K.fire("release", rid, "L13"); K.fire("project", K.pid, "P14")
            self.step(f"NEG health breach on canary: L12 rollback; rollback executor crashed before the call; reconciler {obs}; retry allowed only after confirmed absence; ROLLED_BACK; P14 -> VERIFICATION")
            return "ROLLED_BACK"
        K.fire("release", rid, "L11"); fi = K.release_intent(rid, "DEPLOY_FULL")[-1]["id"]; K.tick(1); K.execute_intent(fi)
        K.fire("release", rid, "L14", couple=[("project", K.pid, "P13")])
        self.step("L10-L14 canary, promote, DEPLOYED coupled with P13 -> OPERATIONS")
        return K.db["release"][rid]["state"]

    def change(self):
        """Requirement change after release: new version of R2 supersedes; fan-out invalidates dependent work (C02.7)."""
        K = self.K; pj = K.db["project"][K.pid]; K.accept_change_request("multi-currency settle-up", human(K, OWNER))
        K.fire("project", K.pid, "P15")
        old = K.db["requirement"][self.r2]
        new = K.db["requirement"][self.supersede(old["id"], old["statement"] + " in any currency")]
        inval = []
        for t in list(K.db["task"].values()):
            if old["id"] in t.get("basis", {}).get("requirement_refs", []) and t["state"] not in ("CANCELLED", "INVALIDATED"):
                K.fire("task", t["id"], "T20", changed=[old["id"]]); inval.append(t["id"])
        cap = K.capability_status()
        sig = lambda imp, sev, gain: {"importance": imp, "severity": sev, "dependency_criticality": 0.5, "repair_cost": 0.3, "regression_history": 0.2, "budget_fit": 1, "expected_gain": gain, "evidence_uncertainty": 0.1}
        cands = [{"objective": "Add CSV export", "class": "GROWTH", "capability": "export", "signals": sig(0.9, 0.1, 0.9), "score": 0, "selected": False},
                 {"objective": "Restore settle-up for multi-currency", "class": "REPAIR", "capability": "settle", "signals": sig(0.7, 0.6, 0.4), "score": 0, "selected": False},
                 {"objective": "Keep expense recording green", "class": "PRESERVATION", "capability": "expenses", "signals": sig(0.8, 0.0, 0.0), "score": 0, "selected": False},
                 {"objective": "Add receipts OCR", "class": "GROWTH", "capability": "ocr", "signals": sig(0.5, 0.0, 0.8), "score": 0, "selected": False}]
        sel = K.plan_cycle(cands, {"repair_streak": 0}); self.r2v2 = new["id"]
        assert sel[0] == "Restore settle-up for multi-currency" and len(sel) <= 3, sel
        self.priorities = sel
        self.step(f"C03.6 risk-sensitive planning (SR-24, P01): regressed capability repaired first; selected {sel}")
        self.step(f"P15 change request; R2 v2 approved, v1 SUPERSEDED (Q04) -> invalidation fan-out: {len(inval)} task(s) INVALIDATED (T20), evidence stale, capability {cap}")
        return inval, cap

    def second_increment(self):
        """After the change: redesign, protected test for the new criterion, SR-24-planned repair with a failing first attempt
        (T13 -> T14 -> rerun -> T12), regression re-verification of unchanged capabilities, trace re-validation and a second release."""
        K = self.K; new = K.db["requirement"][self.r2v2]; nc = new["criteria"][0]; old_c = K.db["requirement"][self.r2]["criteria"][0]
        K.fire("project", K.pid, "P03"); K.fire("project", K.pid, "P05")     # earlier research still RESOLVED, ADR still ACCEPTED
        d = self.task_of("DESIGN", "PENDING") or self.task_of("DESIGN", "READY"); tok = K.run_task(d)
        st0 = K.implementation_states()
        rec = copy.deepcopy(K.art[self.comp]["record"])
        rec["requirement_versions"] = [x if x["id"] != self.r2 else {"id": new["id"], "version": new["version"]} for x in rec["requirement_versions"]]
        for i in rec["interfaces"]:
            i["realises"] = [nc if c == old_c else c for c in i["realises"]]
            if i["id"] == "IF-SETTLE": i["semantics"]["version"] = "1.1"          # NEW_VERSION: the old implements link no longer counts
        for o in rec["test_obligations"]:
            if old_c in o["criteria"]: o["criteria"] = [nc if c == old_c else c for c in o["criteria"]]; o["id"] = "TO-SETTLE-V2"
        self.comp = K.submit(d, "design_compilation.submit", {"compilation": rec}, token=tok)
        dims = [{"dimension": d_, "value": v, "evidence": [self.spike] if d_ == "PERFORMANCE" else [self.adr], "method": "MEASURED" if d_ == "PERFORMANCE" else "ESTIMATED"}
                for d_, v in zip(S.ARCH_DIMENSIONS, [0, 0.8, 0.8, 0.7, 0.6, 0.6, 0.5, 0.9])]
        self.arch_basis = K.freeze_architecture_basis([{"id": "C-LAT", "statement": "p95 < 50 ms for expense recording", "mandatory": True, "target": {"metric": "p95_ms", "op": "<", "value": 50, "option": "postgres"},
                                                        "established_by": [K.art[self.spike]["record"]["subtask_id"]]}])   # criteria changed: freeze again
        ac = K.compare_architectures([{"name": "postgres-monolith-v2", "compilation": self.comp, "dimensions": dims,
                                       "feasibility": [{"constraint_id": "C-LAT", "verdict": "PASS", "evidence": [self.spike]}]}], self.arch_basis)
        K.grant(K.art[ac]["review"], human(K, ARCH), roles=("architect",))
        self.finish(d)
        j = K.controller_create_job("TEST_AUTHORING", self.comp); jt = K.run_task(j); base_pt = self.body("protected_test.submit", {})["test"]
        o = next(x for x in rec["test_obligations"] if x["id"] == "TO-SETTLE-V2")
        K.submit(j, "protected_test.submit", {"test": deep(base_pt, {"obligation_id": o["id"], "criterion": nc, "requirement": {"id": new["id"], "version": new["version"]}, "interface": "IF-SETTLE",
                                                                   "contract": o["contract"], "authoring": {"job_task_id": j, "saw_candidate": False}, "status": "PROPOSED"})}, token=jt)
        self.finish(j)
        for a in [x for x in K.db["approval"].values() if x["kind"] == "TEST_REVIEW" and x["state"] == "REQUESTED"]: K.grant(a["id"], human(K, QA), roles=("qa",))
        K.fire("project", K.pid, "P07")
        st1 = K.implementation_states()
        assert st0["IF-SETTLE"] == "IMPLEMENTED" and st0["IF-ADD-EXPENSE"] == "INTEGRATED" and st1["IF-SETTLE"] == "NOT_STARTED", (st0, st1)
        self.step(f"change increment: P03/P05 (research still resolved) -> DESIGN; compilation v2 with IF-SETTLE 1.1 and obligation TO-SETTLE-V2; protected test by TEST_AUTHORING job; P07 -> IMPLEMENTATION. Derived implementation_state of IF-SETTLE: {st0['IF-SETTLE']} at 1.0 (its evidence went stale with the superseded requirement, so no longer VERIFIED), NOT_STARTED at 1.1 although its design is complete (G11)")
        pl = self.task_of("PLANNING", "PENDING") or self.task_of("PLANNING", "READY"); tok = K.run_task(pl)
        _s = K.C["schemas"]["proposals/task-graph-update.schema.json"]; item = K.gen.gen(_s["properties"]["add_tasks"]["items"], K.reg.resolver(base_uri=_s["$id"]))
        mk = lambda obj, crit, ref: deep(item, {"client_ref": "r1", "objective": obj, "completion_check": "TO-SETTLE-V2 passes", "kind": "REPAIR", "role": "builder",
                                              "requirement_refs": [ref], "acceptance_criteria_refs": crit, "depends_on": []})
        bad = deep(self.body("task_graph.update", {}), {}); bad["add_tasks"] = [mk("Add receipts OCR", [nc], {"id": new["id"], "version": new["version"]})]
        try: K.submit(pl, "task_graph.update", bad, token=tok); raise AssertionError("unselected growth task accepted")
        except Rejected as r: assert "SR-24" in str(r.reasons), r
        body = deep(self.body("task_graph.update", {}), {}); body["add_tasks"] = [mk(self.priorities[0], [nc], {"id": new["id"], "version": new["version"]})]
        rt = K.submit(pl, "task_graph.update", body, token=tok)[0]; self.finish(pl)
        self.step("PLANNING under SR-24: a task for an unselected objective (receipts OCR) is refused; the REPAIR task for the selected priority is created")
        for attempt in (1, 2):
            tk = K.run_task(rt)
            if attempt == 1:
                lk = self.body("trace_link.propose", {"link": {"link_id": "L-impl-IF-SETTLE-v2", "from": {"type": "CODE_FILE", "id": "src/settle/IF-SETTLE.py", "version": commit_of("cand-repair-2")}, "to": {"type": "INTERFACE", "id": "IF-SETTLE", "version": "1.1"},
                                                                "edge": "implements", "origin": "AGENT_PROPOSED", "evidence": [{"method": "AST_MATCH", "ref": "src/settle/IF-SETTLE.py"}], "validation": {"status": "PROPOSED"}}})
                K.submit(rt, "trace_link.propose", lk, token=tk)
            rc_ = commit_of(f"cand-repair-{attempt}"); K.env.workspace[rc_] = {"src/settle/IF-SETTLE.py": []}
            if attempt == 2: K.submit(rt, "merge.request", self.body("merge.request", {"source_branch": "repair-settle", "target_branch": "main", "commit": rc_}), token=tk)
            K.complete_run(rt, rc_, token=K.db["task"][rt]["lease_token"])
            for o_ in K.obligation_set(K.db["task"][rt])["expected"]: K.record_evidence(rt, o_["id"], "FAIL" if attempt == 1 else "PASS", criteria=K.obligation_criteria(o_["id"]))
            if attempt == 1:
                ok, _ = K.try_fire("task", rt, "T12"); assert not ok, "T12 must refuse a failing protected test"
                K.fire("task", rt, "T13", failure_class="TEST_ASSERTION")
                K.env.run_failures[rt] = {"TEST_FAILED"}; K.record_diagnosis(rt, [])       # round 3 (P25): the controller-observed failure is diagnosed (REPAIR)
                K.fire("task", rt, "T14")
                self.step("repair attempt 1: protected test TO-SETTLE-V2 FAILS (controller evidence) -> T12 refused -> T13 FAILED_RETRYABLE (TEST_ASSERTION) -> T14 READY")
        reg = K.regression_run(rt)
        K.fire("task", rt, "T12")
        mr = K.db["task"][rt]["merge_request"]          # draft.6 r2: the repair reaches main only through the integration controller
        if K.art[mr]["record"]["target_revision_at_request"] != K.env.branches.get("main"): K.reintegrate_merge_request(mr)
        iv = K.verify_integration(mr)
        try: K.authorise_merge(mr); raise AssertionError("merge authorised with a stale runtime manifest")
        except Rejected as r_: assert "K04" in str(r_.reasons), r_
        K.register_runtime_manifest(app_manifest(K))
        self.step("NEG stale runtime manifest: the requirement change made manifest v1 STALE, so the runnable repair could not merge (K04); QA registered manifest v2 for the new requirements")
        K.validate_product(K.art[iv]["record"]["tree"], "MERGE_CANDIDATE")
        self.merged[rt] = K.execute_intent(K.authorise_merge(mr))
        self.step(f"repair merged into main after a PASS product validation of the exact merge tree (MERGE_CANDIDATE): {self.merged[rt]}")
        self.step(f"repair attempt 2: TO-SETTLE-V2 PASS; regression re-verification of {len(reg)} unchanged obligation(s) against the new candidate PASS; T12 SUCCEEDED")
        cap_art = next(a for a in K.arts("capability-register") if a["record"]["name"] == "settle")
        K.put_artifact("capability-register", {"name": "settle", "criteria": [nc]}, cap_art["id"])
        self.r2 = new["id"]
        rep = self.traceability(); assert rep["verdict"] == "COMPLETE", rep
        cap = K.capability_status(); assert all(v == "VERIFIED" for v in cap.values()), cap
        K.fire("project", K.pid, "P10")
        v = K.controller_create_job("SEMANTIC_JUDGE", "system-2"); K.run_task(v); K.complete_run(v, "sys2", token=K.db["task"][v]["lease_token"])
        K.record_evidence(v, "SYSTEM", K.env.system_verification)
        K.fire("task", v, "T12")
        K.fire("project", K.pid, "P12")
        rel = K.create_release({"artifacts": ["img:sha256:bb"], "signed": True, "provenance": "slsa-l3"}); self.rel = rel["id"]
        st = self.release(); assert st == "DEPLOYED", st
        st2 = K.implementation_states(); assert st2["IF-SETTLE"] == "INTEGRATED", st2
        self.step(f"second increment: implementation_state {st2}; capabilities {cap} VERIFIED again, trace COMPLETE at the new versions, second release DEPLOYED")
        return st


def run_main(root):
    s = Sim(root)
    s.intake(); s.requirements(); s.research()
    ok, r = s.design(); assert ok, r
    s.step("P07 design coverage COMPLETE (SR-01 recomputed), ADR ACCEPTED, protected suite ready -> IMPLEMENTATION")
    res = s.implementation(); assert all(ok for ok, _ in res.values()), res
    s.step("T12 for both tasks: expected obligation set complete, mandatory obligations PASS with CURRENT controller evidence (SR-10)")
    s.traceability(); cap = s.capabilities(); assert all(v == "VERIFIED" for v in cap.values()), cap
    s.to_release(); st = s.release(); assert st == "DEPLOYED", st
    inval, cap = s.change(); assert inval and cap["settle"] in ("REGRESSED",), (inval, cap)
    s.second_increment()
    return s
