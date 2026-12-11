"""Independent bounded models of ASMH's critical invariants (draft.5, final audit J08; FR-VR-30, story S0.5.3).

These models are written from the normative requirements (SRS mandatory controls, LLD state machines), NOT from the reference kernel's
code: they do not import tools/asmh_ref. Each model is an explicit-state transition system explored exhaustively by breadth-first
search up to the stated bounds; every invariant is checked in every reachable state. Each model also has a SEEDED-BUG variant that drops
one control: the checker must find a counterexample there. Review round 12: in M1, M2, M5 and M6 the invariant largely restates the guard, so this
shows only that the checker notices a changed guard, not that the invariant is independent of it; M3 and M4 have small real dynamics.

What this is: bounded model checking of abstract models (all interleavings within the bounds). What it is not: a proof for unbounded
systems, or evidence that the real runtime, Git host, CI or deployment target conform. conformance.py maps each seeded fault to
named kernel regression tests (a hand-written map, not counterexample replay). TLA+ versions of models M1 and M4 are in this folder for TLC; TLC could not be run in this build
environment (downloading the TLA+ tools was not permitted), so the results below are from this checker only.

Run: python3 tools/formal/check.py [--json out.json]
"""
import json, sys, time
from collections import deque


def bfs(init, actions, invariants, max_states=2_000_000):
    """Explore every state reachable from init. actions(state) yields (label, next_state). Returns (ok, stats, counterexample trace)."""
    seen = {init: None}; q = deque([init]); n_trans = 0; depth = {init: 0}
    while q:
        s = q.popleft()
        for name, inv in invariants:
            if not inv(s):
                tr = []; x = s
                while x is not None: tr.append(x); x = seen[x][0] if seen[x] else None
                return False, {"states": len(seen), "transitions": n_trans, "max_depth": max(depth.values())}, {"invariant": name, "trace": [repr(t) for t in reversed(tr)][-12:]}
        for label, t in actions(s):
            n_trans += 1
            if t not in seen:
                seen[t] = (s, label); depth[t] = depth[s] + 1; q.append(t)
                if len(seen) > max_states: raise RuntimeError("state bound exceeded")
    return True, {"states": len(seen), "transitions": n_trans, "max_depth": max(depth.values())}, None


# ------------------------------------------------------------------------------------------------ M1 authority and fencing
def m1(bug=None, W=2, TTL=2, CLOCK=5, TOKENS=4):
    """FR-CP (fencing): a worker's effect is accepted only with the CURRENT lease token and before the lease expires; renew and revoke race.
    State: (clock, token, holder, expiry, worker_tokens, accepted_bad). accepted_bad records an accepted effect that violated authority."""
    init = (0, 0, None, -1, tuple([None] * W), False)
    def actions(s):
        clock, tok, holder, exp, wt, bad = s
        if clock < CLOCK: yield "tick", (clock + 1, tok, holder, exp, wt, bad)
        if tok < TOKENS and (holder is None or clock >= exp):                     # grant a new lease (old one expired or none)
            for w in range(W):
                nwt = list(wt); nwt[w] = tok + 1
                yield f"grant w{w}", (clock, tok + 1, w, clock + TTL, tuple(nwt), bad)
        if holder is not None and tok < TOKENS: yield "revoke", (clock, tok + 1, None, -1, wt, bad)      # revoke bumps the token
        for w in range(W):
            t = wt[w]
            if t is None: continue
            # renew: allowed only for the current token on a live lease (bug 'renew_after_expiry' drops the expiry check)
            if t == tok and holder == w and (clock < exp or bug == "renew_after_expiry"): yield f"renew w{w}", (clock, tok, holder, clock + TTL, wt, bad)
            # effect: the gate (bug 'no_expiry' drops the expiry check, bug 'stale_token' accepts any token the worker once held)
            live = clock < exp and holder == w
            ok = (t == tok and live) if bug is None else (t == tok) if bug == "no_expiry" else (live or t is not None) if bug == "stale_token" else (t == tok and (live or bug == "renew_after_expiry"))
            if ok:
                violates = not (t == tok and holder == w and clock < exp)
                yield f"effect w{w}", (clock, tok, holder, exp, wt, bad or violates)
    invs = [("no effect without the current token and a live lease", lambda s: not s[5]),
            ("token never exceeds bound and holder has the current token", lambda s: s[2] is None or s[4][s[2]] == s[1])]
    return bfs(init, actions, invs)


# ------------------------------------------------------------------------------------------------ M2 evidence and approvals
def m2(bug=None, VERSIONS=3, OBLIG=2):
    """Release needs a GRANTED approval bound to the CURRENT requirement digest and CURRENT PASS evidence for every mandatory obligation.
    A requirement change makes approvals stale and evidence not current. State: (ver, approved_ver, evidence tuple (ver or None per
    obligation, outcome), released, released_ok)."""
    init = (0, None, tuple((None, None) for _ in range(OBLIG)), False, True)
    def actions(s):
        ver, apv, ev, rel, rel_ok = s
        if rel: return
        if ver < VERSIONS - 1: yield "change requirement", (ver + 1, apv, ev, rel, rel_ok)
        yield "approve", (ver, ver, ev, rel, rel_ok)
        for i in range(OBLIG):
            for out in ("PASS", "FAIL"):
                e = list(ev); e[i] = (ver, out); yield f"evidence o{i} {out}", (ver, apv, tuple(e), rel, rel_ok)
        approval_current = (apv == ver) if bug != "stale_approval" else apv is not None
        ev_ok = all(v == ver and o == "PASS" for v, o in ev) if bug != "any_pass" else all(o == "PASS" for v, o in ev)
        if bug == "missing_obligation": ev_ok = ev[0][0] == ver and ev[0][1] == "PASS"
        if approval_current and ev_ok:
            truly_ok = apv == ver and all(v == ver and o == "PASS" for v, o in ev)
            yield "release", (ver, apv, ev, True, truly_ok)
    return bfs(init, actions, [("released only with a current bound approval and complete current PASS evidence", lambda s: s[4])])


# ------------------------------------------------------------------------------------------------ M3 integration and promotion
def m3(bug=None, CANDS=2, MOVES=2):
    """Only the exact tested integrated tree is promoted: integration evidence is bound to (target revision, candidate); the target can
    move (another merge) between verification, authorisation and execution. State: (head, tested (head, cand) set, authorised, merged)."""
    init = (0, frozenset(), None, ())
    def actions(s):
        head, tested, auth, merged = s
        if head < MOVES: yield "target moves", (head + 1, tested, auth, merged)
        for c in range(CANDS):
            if c in [m[1] for m in merged]: continue
            yield f"verify tree(h{head},c{c})", (head, tested | {(head, c)}, auth, merged)
            ok = (head, c) in tested if bug != "branch_only" else any(x[1] == c for x in tested)
            if ok: yield f"authorise c{c}", (head, tested, (head, c), merged)
        if auth is not None:
            h, c = auth
            recheck = (h == head) if bug != "no_recheck" else True
            if recheck: yield f"merge c{c}", (head + 1, tested, None, merged + ((head, c),))
    return bfs(init, actions, [("every merged (base, candidate) tree was tested", lambda s: all(m in s[1] for m in s[3]))])


# ------------------------------------------------------------------------------------------------ M4 external effects
def m4(bug=None, CRASHES=2):
    """Exactly-once intent: the intent is persisted before the call; after a crash the outcome is UNKNOWN and the executor must reconcile
    (look up) before any retry; a non-idempotent effect is never performed twice. State: (intent, phase, effects, crashes)."""
    init = ("NONE", "IDLE", 0, 0)
    def actions(s):
        intent, phase, eff, cr = s
        if intent == "NONE": yield "persist intent", ("PENDING", "IDLE", eff, cr)
        if intent == "PENDING" and phase == "IDLE": yield "claim", (intent, "EXECUTING", eff, cr)
        if phase == "EXECUTING":
            yield "call ok", ("CONFIRMED", "DONE", eff + 1, cr)
            if cr < CRASHES:
                yield "crash before call", (intent, "UNKNOWN", eff, cr + 1)
                yield "crash after call", (intent, "UNKNOWN", eff + 1, cr + 1)
        if phase == "UNKNOWN":
            if bug == "blind_retry": yield "retry without lookup", (intent, "EXECUTING", eff, cr)
            yield "reconcile: present", ("CONFIRMED", "DONE", eff, cr) if eff >= 1 else ("PENDING", "UNKNOWN", eff, cr)
            if eff == 0: yield "reconcile: absent -> retry", ("PENDING", "EXECUTING", eff, cr)
        if bug == "no_persist" and intent == "NONE": yield "call without intent", ("NONE", "IDLE", eff + 1, cr)
    return bfs(init, actions, [("a non-idempotent effect happens at most once", lambda s: s[2] <= 1),
                              ("no effect without a persisted intent", lambda s: not (s[0] == "NONE" and s[2] > 0))])


# ------------------------------------------------------------------------------------------------ M5 research and risk
def m5(bug=None, UNKNOWNS=2):
    """Research is SUFFICIENT only when every mandatory unknown is resolved by independently checked RELEVANT evidence, or explicitly
    risk-accepted by an approval bound to it when it is waivable; a non-waivable unknown can never be waived. Per unknown:
    0 open, 1 evidence irrelevant, 2 evidence relevant, 3 waived (approved). Unknown 0 is non-waivable."""
    init = (tuple([0] * UNKNOWNS), False, True)
    def actions(s):
        st, suff, ok = s
        if suff: return
        for i in range(UNKNOWNS):
            if st[i] == 0:
                for v in (1, 2): x = list(st); x[i] = v; yield f"u{i} evidence {v}", (tuple(x), suff, ok)
                if i != 0 or bug == "waive_non_waivable": x = list(st); x[i] = 3; yield f"u{i} waived", (tuple(x), suff, ok)
        resolved = (lambda v: v in (2, 3)) if bug != "irrelevant_counts" else (lambda v: v in (1, 2, 3))
        if all(resolved(v) for v in st):
            truly = all(v == 2 or (v == 3 and i != 0) for i, v in enumerate(st))
            yield "SUFFICIENT", (st, True, truly)
    return bfs(init, actions, [("SUFFICIENT only with relevant evidence or an approved waiver of a waivable unknown", lambda s: s[2])])


# ------------------------------------------------------------------------------------------------ M6 isolation and evolution
def m6(bug=None, PROJECTS=2, STEPS=3):
    """Project isolation and the mandatory policy floor: a run reads and writes only its own project; harness evolution can never remove a
    mandatory control. State: (step, accesses (run project, target project) set, mandatory controls present)."""
    init = (0, frozenset(), True)
    def actions(s):
        step, acc, mand = s
        if step >= STEPS: return
        for p in range(PROJECTS):
            for q in range(PROJECTS):
                allowed = (p == q) if bug != "cross_project" else True
                if allowed: yield f"run p{p} touches p{q}", (step + 1, acc | {(p, q)}, mand)
        yield "promote harness variant (mandatory floor kept)", (step + 1, acc, mand if bug != "drop_mandatory" else False)
    return bfs(init, actions, [("runs touch only their own project", lambda s: all(p == q for p, q in s[1])), ("mandatory controls always present", lambda s: s[2])])


MODELS = [("M1", "Authority and fencing (renew/revoke race, expiry)", m1, ["no_expiry", "stale_token", "renew_after_expiry"]),
          ("M2", "Evidence and approvals (current, complete, version-bound)", m2, ["stale_approval", "any_pass", "missing_obligation"]),
          ("M3", "Integration and release (only the tested integrated tree is promoted)", m3, ["branch_only", "no_recheck"]),
          ("M4", "External effects (persisted intent, reconcile before retry)", m4, ["blind_retry", "no_persist"]),
          ("M5", "Research and risk (relevant evidence, non-waivable unknowns)", m5, ["irrelevant_counts", "waive_non_waivable"]),
          ("M6", "Isolation and evolution (project scope, mandatory floor)", m6, ["cross_project", "drop_mandatory"])]


def run():
    out = []
    for mid, title, f, bugs in MODELS:
        t = time.time(); ok, stats, cx = f(); r = {"id": mid, "title": title, "holds": ok, "stats": stats, "counterexample": cx, "seconds": round(time.time() - t, 2), "seeded_bugs": []}
        for b in bugs:
            okb, sb, cxb = f(bug=b)
            r["seeded_bugs"].append({"bug": b, "counterexample_found": not okb, "states": sb["states"], "invariant": (cxb or {}).get("invariant"), "trace": (cxb or {}).get("trace", [])[-6:]})
        r["pass"] = ok and all(x["counterexample_found"] for x in r["seeded_bugs"])
        out.append(r)
    return out


if __name__ == "__main__":
    res = run()
    for r in res:
        print(f"{r['id']} {'PASS' if r['pass'] else 'FAIL'} {r['title']}: invariants hold over {r['stats']['states']} states / {r['stats']['transitions']} transitions (depth {r['stats']['max_depth']}); "
              f"seeded bugs caught {sum(x['counterexample_found'] for x in r['seeded_bugs'])}/{len(r['seeded_bugs'])}")
    if "--json" in sys.argv: json.dump(res, open(sys.argv[sys.argv.index("--json") + 1], "w"), indent=1)
    sys.exit(0 if all(r["pass"] for r in res) else 1)
