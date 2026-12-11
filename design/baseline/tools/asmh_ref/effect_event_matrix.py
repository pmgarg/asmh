"""Draft.6 round 8 (Prateek, 10 Dec 2026: "the issue is always approximately the same"). The EFFECT x EVENT table, executed.

Every review since round 25 found one more pair (an effect that can ship or run something, and an event that changes whether it may) that
no component owned. This module makes the table explicit and complete for the modelled lifecycle: for EVERY effect and EVERY event, the
effect is authorised first, the event happens, and then the effect is attempted (or, for the serving release, time passes). The expected
outcome of each cell is written in the table below from the safety rule, not from the code; a cell whose outcome differs is a failure.

Effects (what ships or runs):
  MERGE      a candidate authorised for merge is executed (I01)
  COMPOSE    a release is composed from the release branch
  STAGING    an authorised DEPLOY_STAGING intent is executed (I01)
  CANARY     an authorised DEPLOY_CANARY intent is executed (I01)
  FULL       an authorised DEPLOY_FULL intent is executed (I01)
  SERVING    the release serving production while time passes (operations loop)
  ROLLBACK   a HIGH-risk health failure of the serving release (L17 restores the previous serving release, or escalates)
Events (what can change the answer):
  FLAG       the imported package version is flagged malicious
  FLAG_NEWER the package is flagged, then a clean newer version is admitted
  CONSTRAINT a mandatory, automatically checked constraint is accepted and its checker fails on the code
  REQUIREMENT the requirement the work implements is superseded
  INCIDENT   the serving release fails production health at MEDIUM risk (suspends releases)
  REVOKE     the RELEASE approval is revoked
  NONE       nothing happens (control: every effect must succeed)
Outcomes: OK (effect performed / nothing opened), REFUSED (effect refused, intent settled), INCIDENT (an open incident owns the serving
release), ESCALATE (no rollback; the incident escalates), NA (the pair does not exist: the event cannot affect this effect by definition).
World: world C of the lifecycle explorer (a proposed RULE constraint) with the dependency fastfmt 2.0.0 admitted, change A (imports it)
merged, released and serving; each cell runs in a forked copy.
"""
import os, json, tempfile
from .kernel import Rejected
from .scenario import human, OWNER, RM, ARCH, REG_FACTS
from . import lifecycle_explorer as X

EFFECTS = ["MERGE", "COMPOSE", "STAGING", "CANARY", "FULL", "SERVING", "ROLLBACK"]
EVENTS = ["NONE", "FLAG", "FLAG_NEWER", "CONSTRAINT", "REQUIREMENT", "INCIDENT", "REVOKE"]
# expected outcome per (event, effect), from the safety rule:
#  - anything importing a flagged version must not merge, compose, deploy, keep serving unowned, or be restored by rollback;
#  - a newer clean version re-admits new work, never a release built with the flagged one;
#  - an accepted mandatory constraint that fails blocks every effect on code it applies to, and the serving release gets an incident;
#  - a superseded requirement invalidates authorisations made before it (merge and deploys) but does not make the running release unsafe;
#  - an open suspending incident blocks production effects of releases that are not a repair; merges, composition and staging go on;
#  - a revoked RELEASE approval blocks production deploys only.
EXPECTED = {
    "NONE":        dict(MERGE="OK", COMPOSE="OK", STAGING="OK", CANARY="OK", FULL="OK", SERVING="OK", ROLLBACK="OK"),
    "FLAG":        dict(MERGE="REFUSED", COMPOSE="REFUSED", STAGING="REFUSED", CANARY="REFUSED", FULL="REFUSED", SERVING="INCIDENT", ROLLBACK="ESCALATE"),
    "FLAG_NEWER":  dict(MERGE="OK", COMPOSE="OK", STAGING="REFUSED", CANARY="REFUSED", FULL="REFUSED", SERVING="INCIDENT", ROLLBACK="ESCALATE"),
    "CONSTRAINT":  dict(MERGE="REFUSED", COMPOSE="REFUSED", STAGING="REFUSED", CANARY="REFUSED", FULL="REFUSED", SERVING="INCIDENT", ROLLBACK="ESCALATE"),
    "REQUIREMENT": dict(MERGE="REFUSED", COMPOSE="OK", STAGING="REFUSED", CANARY="REFUSED", FULL="REFUSED", SERVING="OK", ROLLBACK="OK"),
    "INCIDENT":    dict(MERGE="OK", COMPOSE="OK", STAGING="OK", CANARY="REFUSED", FULL="REFUSED", SERVING="INCIDENT", ROLLBACK="NA"),
    "REVOKE":      dict(MERGE="NA", COMPOSE="NA", STAGING="NA", CANARY="REFUSED", FULL="REFUSED", SERVING="NA", ROLLBACK="NA"),
}


def _base(root):
    os.environ["ASMH_EXPLORE_BASE"] = "C"
    s = X.base(root); K = s.K
    X.a_merge(s, "A", "ok"); r1 = X.a_compose(s); st, why = X._pipeline(s, r1); assert st == "DEPLOYED", (st, why)
    s.G["prod"] = r1
    return s


def _event(s, ev, rid=None):
    K = s.K
    if ev == "NONE": return
    if ev in ("FLAG", "FLAG_NEWER"):
        K.env.registry[("fastfmt", "2.0.0")] = dict(K.env.registry[("fastfmt", "2.0.0")], malicious_history=True)
        if ev == "FLAG_NEWER": _admit_newer(s)
    elif ev == "CONSTRAINT":
        K.env.constraint_outcomes[s.G["cons"][0]] = "FAIL"; K.accept_constraint(s.G["cons"][0], human(K, ARCH))   # the checker fails on the code from the start
    elif ev == "REQUIREMENT":
        old = K.db["requirement"][s.r1]; s.supersede(old["id"], old["statement"] + " (changed)")
    elif ev == "INCIDENT":
        sv = K.serving_release(); K.db["project"][K.pid]["risk_class"] = "MEDIUM"; subj = K.release_subject(sv)
        K.env.product_faults[subj] = {"NO_PERSIST"}; X._try(lambda: K.validate_product(subj, "PRODUCTION_HEALTH"))
    elif ev == "REVOKE":
        ra = [a for a in K.db["approval"].values() if a["kind"] == "RELEASE" and a["subject"] == ("release", rid) and a["state"] == "GRANTED"]
        K.fire("approval", ra[-1]["id"], "A05", approver_roles={"release_manager"}, session=human(K, RM))


def _admit_newer(s):
    """A builder admits fastfmt 2.0.1 (clean) through the dependency path, as the base world admitted 2.0.0."""
    import hashlib
    K = s.K; r1 = K.db["requirement"][s.r1]
    kind = "IMPLEMENTATION" if K.db["project"][K.pid]["state"] == "IMPLEMENTATION" else "REPAIR"
    td = K.create("task", kind=kind, role="builder", project=K.pid, deps=[], objective="upgrade fastfmt", basis={"kind": "APPROVED_REQUIREMENTS", "requirement_refs": [s.r1]},
                  criteria=r1["criteria"], created_by="tsk_planner", attempts=0, write_scope=["src/app"], budget=1.0)["id"]
    tok = K.run_task(td); h = "sha256:" + "8" * 64
    K.env.registry[("fastfmt", "2.0.1")] = dict(REG_FACTS, integrity=h)
    K.submit(td, "dependency.add", s.body("dependency.add", {"ecosystem": "pypi", "name": "fastfmt", "version": "2.0.1", "integrity_hash": h, "reason": "fix"}), token=tok)
    cd = hashlib.sha1(b"explore-dep-201").hexdigest(); K.env.workspace[cd] = {"src/app/requirements.txt": []}; K.complete_run(td, cd, token=tok)
    for o in K.obligation_set(K.db["task"][td])["expected"]: K.record_evidence(td, o["id"], "PASS", criteria=K.db["task"][td]["criteria"])
    K.fire("task", td, "T12")


def _release_to(s, stop):
    """Merge an unrelated change, compose a release (its tree still imports fastfmt through A's file) and drive it to the point where the
    deploy intent of `stop` is authorised but not executed."""
    K = s.K; X.a_merge(s, "B", "ok"); rid = X.a_compose(s)
    if stop == "STAGING": X._pipeline(s, rid, stop_staging=True); kind = "DEPLOY_STAGING"
    elif stop == "CANARY": X._pipeline(s, rid, stop_at_intent=True); kind = "DEPLOY_CANARY"
    else:
        X._pipeline(s, rid, stop_at_intent=True); X._pipeline(s, rid, stop_at_intent=True); kind = "DEPLOY_FULL"
    it = X._pending(K, rid, kind); assert it, (stop, K.db["release"][rid]["state"])
    return rid, it


def cell(s, ev, eff):
    K = s.K
    if EXPECTED[ev][eff] == "NA": return "NA", ""
    if eff == "MERGE":
        t, mr, cand = X._new_candidate(s, {"src/app/fmt2.py": ["fastfmt"]})
        iv = K.verify_integration(mr)
        if K.merge_needs_product_validation(t): K.validate_product(K.art[iv]["record"]["tree"], "MERGE_CANDIDATE")
        iid = K.authorise_merge(mr); _event(s, ev)
        if ev == "FLAG_NEWER":       # a new candidate after the newer version is admitted is judged on the newer version
            ok, r = X._try(lambda: K.execute_intent(iid))
            if not ok:
                t, mr, cand = X._new_candidate(s, {"src/app/fmt3.py": ["fastfmt"]}); iv = K.verify_integration(mr)
                if K.merge_needs_product_validation(t): K.validate_product(K.art[iv]["record"]["tree"], "MERGE_CANDIDATE")
                ok, r = X._try(lambda: K.execute_intent(K.authorise_merge(mr)))
        else: ok, r = X._try(lambda: K.execute_intent(iid))
        return ("OK" if ok and r == "CONFIRMED" else "REFUSED"), str(r)[:160]
    if eff == "COMPOSE":
        _event(s, ev)
        ok, r = X._try(lambda: X.a_compose(s)); return ("OK" if ok else "REFUSED"), str(r)[:160]
    if eff in ("STAGING", "CANARY", "FULL"):
        rid, it = _release_to(s, eff); _event(s, ev, rid)
        ok, r = X._try(lambda: K.execute_intent(it))
        return ("OK" if ok and r == "CONFIRMED" else "REFUSED"), str(r)[:160]
    if eff == "SERVING":
        sv = K.serving_release(); _event(s, ev); K.tick(1)
        owned = any(x.get("release") == sv for x in K.open_incidents())
        return ("INCIDENT" if owned else "OK"), str([(x["kind"], x.get("release")) for x in K.open_incidents()])[:160]
    if eff == "ROLLBACK":
        # a second release (unrelated change) serves; the event happens; then it fails production health at HIGH risk
        X.a_merge(s, "B", "ok"); r2 = X.a_compose(s); st, why = X._pipeline(s, r2); assert st == "DEPLOYED", (st, why)
        _event(s, ev); K.db["project"][K.pid]["risk_class"] = "HIGH"; subj = K.release_subject(r2); K.env.product_faults[subj] = {"NO_PERSIST"}
        X._try(lambda: K.validate_product(subj, "PRODUCTION_HEALTH"))
        inc = [x for x in K.open_incidents() if x.get("release") == r2 and x["kind"] == "PRODUCTION_HEALTH_FAILURE"]
        if not inc: return "OK?", "no incident"
        return ("ESCALATE" if inc[-1].get("required_action") == "ESCALATE" else "OK"), str((inc[-1].get("required_action"), K.db["release"][r2]["state"]))[:160]
    raise ValueError(eff)


def results(root):
    out_path = tempfile.mktemp(prefix="asmh-matrix-", suffix=".jsonl"); open(out_path, "w").close()
    s = _base(root)
    for ev in EVENTS:
        for eff in EFFECTS:
            pid = os.fork()
            if pid == 0:
                try:
                    try: got, det = cell(s, ev, eff)
                    except Exception as e: got, det = "ERROR", f"{type(e).__name__}: {str(e)[:200]}"
                    with open(out_path, "a") as f: f.write(json.dumps({"ev": ev, "eff": eff, "got": got, "detail": det}) + "\n")
                finally: os._exit(0)
            os.waitpid(pid, 0)
    rows = [json.loads(l) for l in open(out_path)]
    return [{"id": f"MX-{r['ev']}-{r['eff']}", "kind": "CELL", "case": f"event {r['ev']} before effect {r['eff']}: expected {EXPECTED[r['ev']][r['eff']]}",
             "pass": r["got"] == EXPECTED[r["ev"]][r["eff"]], "detail": f"{r['got']}: {r['detail']}"} for r in rows]


def main(root):
    rs = results(root)
    for r in rs: print(f"{r['id']:<28} {'PASS' if r['pass'] else 'FAIL'}  {r['case'][60:] if False else r['case']}\n    -> {r['detail'][:200]}")
    print(f"cells {sum(r['pass'] for r in rs)}/{len(rs)}")


if __name__ == "__main__":
    import sys; main(sys.argv[1] if len(sys.argv) > 1 else "/tmp/d6")
