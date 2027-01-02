"""The proof of an orderly stop and its resume, on the paid computer. Reads only; uses no key.
usage: python3 stop-proof.py before STATE FOLDER     copies the trial's store at the stop into FOLDER and prints its figures
       python3 stop-proof.py compare STATE FOLDER    compares the store now with that copy"""
import hashlib, json, os, shutil, sqlite3, sys, tempfile, time
from pathlib import Path

DONE_TASK, DONE_RUN = {"SUCCEEDED"}, {"COMPLETED"}
EXACT = 1e-6


def rows(db, sql, *a): return db.execute(sql, a).fetchall()


def copy(state, to):
    for name in ("trial.db", "trial.db-wal", "trial.db-shm", "trial-identity.json"):
        if (state / name).is_file():
            shutil.copy2(state / name, to / name)


def files(state):
    """Every file of the evidence folder with its size and SHA-256 (no content)."""
    base = state / "evidence"
    return {str(p.relative_to(base)): [p.stat().st_size, hashlib.sha256(p.read_bytes()).hexdigest()] for p in sorted(base.rglob("*")) if p.is_file()} if base.is_dir() else {}


def kept(state, name, size, digest):
    """The file still begins with exactly the bytes it had: unchanged, or only longer (a log)."""
    p = state / "evidence" / name
    if not p.is_file():
        return False
    with open(p, "rb") as f:
        return hashlib.sha256(f.read(size)).hexdigest() == digest


def chain(events):
    """The events follow each other without a gap, and each one names the hash of the one before it."""
    return [e[0] for e in events] == list(range(1, len(events) + 1)) and all(b[15] == a[16] for a, b in zip(events, events[1:]))


def usage(proj):
    """call id -> (run, charged USD, tokens) of every usage record; a second record of one call is a duplicate."""
    out, twice = {}, []
    for (kind, _), (_, _, data) in proj.items():
        if kind == "record:usage_record":
            d = json.loads(data)
            call = d.get("call_id")
            if call in out:
                twice.append(call)
            out[call] = (d.get("run_id"), float((d.get("settlement") or {}).get("charged_usd") or 0.0), json.dumps(d.get("tokens"), sort_keys=True))
    return out, twice


def load(folder):
    db = sqlite3.connect(folder / "trial.db")
    assert rows(db, "pragma integrity_check") == [("ok",)], "the copy of the store is damaged"
    events = rows(db, "select * from events order by seq")
    proj = {(t, i): (s, v, d) for t, i, s, v, d in rows(db, "select entity_type, entity_id, state, version, data from projections")}
    idem = {(s, k): (q, r) for s, k, q, r in rows(db, "select scope, key, request_digest, response from idempotency")}
    db.close()
    identity = json.loads((folder / "trial-identity.json").read_text()) if (folder / "trial-identity.json").is_file() else {}
    return {"events": events, "proj": proj, "idem": idem, "identity": identity}


def of(w, kind, states=None): return {i: v for (t, i), v in w["proj"].items() if t == kind and (states is None or v[0] in states)}


def figures(w):
    calls, _ = usage(w["proj"])
    return {"events": len(w["events"]), "last event hash": w["events"][-1][16] if w["events"] else None, "project": sorted(of(w, "project")),
            "project state": [v[0] for v in of(w, "project").values()], "tasks finished": len(of(w, "task", DONE_TASK)), "tasks": len(of(w, "task")),
            "agent runs finished": len(of(w, "execution_run", DONE_RUN)), "agent runs": len(of(w, "execution_run")),
            "requirements": len(of(w, "requirement")), "model calls recorded": len(calls), "charged to the project's budget, USD (scripted double)": round(sum(c[1] for c in calls.values()), 6),
            "identity": {k: w["identity"].get(k) for k in ("status", "generation", "charged_usd")}}


def moved(w, after_seq, kind, transitions_only=True):
    """Entities of a kind that an event after `after_seq` names."""
    return {e[5] for e in w["events"] if e[0] > after_seq and e[4] == kind and (not transitions_only or e[12])}


def compare(a, b, files_a, state):
    """(what was checked, whether it holds, detail)"""
    n, out = len(a["events"]), []
    say = lambda what, ok, detail="": out.append((what, bool(ok), str(detail)[:300]))
    say("the event chain is whole before and after", chain(a["events"]) and chain(b["events"]), f"{n} events before, {len(b['events'])} after")
    say("every event from before the stop is still there, unchanged", b["events"][:n] == a["events"] and len(b["events"]) > n)
    say("no event id appears twice", len({e[1] for e in b["events"]}) == len(b["events"]))
    say("it is one and the same project", len(of(a, "project")) == 1 and set(of(a, "project")) == set(of(b, "project")), sorted(of(b, "project")))
    done = of(a, "task", DONE_TASK)
    bad = [t for t in done if b["proj"].get(("task", t), (None,))[0] not in DONE_TASK]
    say("every task finished before the stop is still finished", done and not bad, f"{len(done)} tasks {bad or ''}")
    again = sorted(set(done) & moved(b, n, "task"))
    say("no finished task was started again", not again, again or "")
    runs = of(a, "execution_run", DONE_RUN)
    bad = [r for r in runs if b["proj"].get(("execution_run", r)) != a["proj"][("execution_run", r)]]
    say("every agent run finished before the stop is unchanged", runs and not bad, f"{len(runs)} runs {bad or ''}")
    new = {r: json.loads(v[2]).get("task_id") for r, v in of(b, "execution_run").items() if r not in of(a, "execution_run")}
    twice = sorted(r for r, t in new.items() if t in done)
    say("no new agent run works on a finished task", not twice, twice or f"{len(new)} new runs, all for other tasks")
    for kind, word in (("record:run_result", "results of agent runs"), ("record:data_admission", "data admission"), ("record:stakeholder_map", "stakeholder map"),
                       ("record:checkpoint", "checkpoints of finished runs")):
        mine = {i: v for i, v in of(a, kind).items() if kind != "record:checkpoint" or i in runs}
        bad = [i for i, v in mine.items() if b["proj"].get((kind, i)) != v]
        say(f"{word}: kept unchanged", not bad, f"{len(mine)} {bad or ''}")
    granted = of(a, "approval", {"GRANTED"})
    lost = [i for i in granted if ("approval", i) not in b["proj"]]
    say("every approval given before is still recorded", not lost, f"{len(granted)} approvals, {sum(b['proj'].get(('approval', i), (None,))[0] == 'GRANTED' for i in granted)} still in force")
    bad = [k for k, v in a["idem"].items() if b["idem"].get(k) != v]
    say("every finished operation keeps its answer, so none is done twice", a["idem"] and not bad, f"{len(a['idem'])} operations {bad[:3] or ''}")
    (ua, da), (ub, db) = usage(a["proj"]), usage(b["proj"])
    bad = [c for c, v in ua.items() if ub.get(c) != v]
    say("every recorded model call is kept with the same tokens and charge", ua and not bad, f"{len(ua)} calls {bad[:3] or ''}")
    say("no model call is recorded twice", not da and not db, (da + db)[:3] or "")
    sa, sb = sum(v[1] for v in ua.values()), sum(v[1] for v in ub.values())
    old = {c for c in ub if c in ua}
    say("the charge from before is counted once: total after = before + new calls", abs(sb - sa - sum(ub[c][1] for c in ub if c not in old)) < EXACT,
        f"{sa:.6f} + {sb - sa:.6f} = {sb:.6f} USD of the scripted double")
    for w, s, word in ((a, sa, "before"), (b, sb, "after")):
        acc = [json.loads(v[2]) for (t, i), v in w["proj"].items() if t == "record:budget_account" and json.loads(v[2]).get("kind") == "project"]
        spent = [float((x.get("spent") or {}).get("cost_usd") or 0.0) for x in acc]
        say(f"the project's budget account equals its recorded calls ({word})", len(spent) == 1 and abs(spent[0] - s) < 1e-4, f"account {spent}, calls {s:.6f}")
    real = [w["identity"].get("charged_usd") for w in (a, b)]
    say("real money in the trial's identity record: USD 0 before and after", real == [0, 0] or real == [0.0, 0.0], real)
    bad = [f for f, (size, digest) in files_a.items() if not kept(state, f, size, digest)]
    longer = sum((state / "evidence" / f).stat().st_size > size for f, (size, _) in files_a.items() if f not in bad)
    say("every evidence file from before the stop is kept unchanged", files_a and not bad, f"{len(files_a)} files, {longer} of them only longer {bad[:3] or ''}")
    return out


def main():
    mode, state, folder = sys.argv[1], Path(sys.argv[2]), Path(sys.argv[3])
    if mode == "before":
        if (folder / "trial.db").is_file():
            print("the copy of the stop exists already; it is not made again")
        else:
            status = json.loads((state / "trial-identity.json").read_text()).get("status")
            if status == "RUNNING":
                sys.exit("NOT YET: the run has not stopped. Run the same line again in a minute")
            folder.mkdir(mode=0o700, parents=True, exist_ok=True)
            with tempfile.TemporaryDirectory(dir=folder.parent) as t:
                copy(state, Path(t))
                load(Path(t))
                (folder / "files.json").write_text(json.dumps(files(state), indent=1, sort_keys=True))
                copy(Path(t), folder)
        w = load(folder)
        print("STATE AT THE STOP", time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime()))
        print(json.dumps({**figures(w), "evidence files": len(json.loads((folder / "files.json").read_text()))}, indent=1))
        return 0
    with tempfile.TemporaryDirectory(dir=folder.parent) as t:
        copy(state, Path(t))
        a, b = load(folder), load(Path(t))
    result = compare(a, b, json.loads((folder / "files.json").read_text()), state)
    print("BEFORE", json.dumps(figures(a)), "\nAFTER ", json.dumps(figures(b)))
    for what, ok, detail in result:
        print("OK  " if ok else "FAIL", what, f"({detail.strip()})" if detail.strip() else "")
    print("STOP AND RESUME:", "ALL CHECKS HOLD" if all(r[1] for r in result) else "NOT PROVEN", time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime()))
    return 0 if all(r[1] for r in result) else 1


if __name__ == "__main__":
    sys.exit(main())
