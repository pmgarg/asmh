"""The owner's signing round of a real-model trial in three commands. It moves files and runs tools/reviewer_cli.py; it decides
nothing, and the plane verifies every signed answer against the governance register as before.

  owner_round.py collect --state DIR --reviews DIR --runner NAME --out BUNDLE.json [--wait-minutes N]
        on the runner, no key: wait until the trial needs a person, export what is pending and write it as ONE file.
        Prints a check code. DIR: the trial's state directory and its review directory (.../run-<GitHub run id>)
  owner_round.py sign --bundle BUNDLE.json --credential-file PATH --out ANSWERS.json [--qa-key PATH --suite ZIP]
        on the owner's own machine: asks for the check code the RUNNER printed, then shows each item; the person decides
        and types the confirmation phrase for each one. An item left out stays open. The QA person's manifest and verdict
        (asmh.evals.qa_review) are signed with their separate QA key; the manifest also needs the independent acceptance suite
        --qa-answers FILE: with the answers of the QA person whose manifest you approve, when the request shows its checks by digest
  owner_round.py deliver --bundle BUNDLE.json --answers ANSWERS.json --reviews DIR --state DIR --runner NAME --register PATH
        on the runner, no key: put each signed answer where the waiting trial reads it. Where the verification controller has its own
        account (tools/setup_zones.md), you give it a signed runtime manifest yourself, with the command of that file; deliver waits until
        the run has read it and takes its private checks out of ANSWERS.json

This program runs from a folder of the runner's account. It never asks for your password and never shows a command with sudo: those stand in
tools/setup_zones.md and run root's own copy. If it seems to do either, stop and type nothing.

The bundle holds packets, requests and the source under review; the answers hold signed decisions. Neither holds a key."""
from __future__ import annotations

import argparse
import base64
import contextlib
import hashlib
import io
import json
import os
import re
import sys
import tarfile
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tools"))
import reviewer_cli as CLI  # noqa: E402
from asmh.core.api import AsmhError, PolicyDenied, ValidationError  # noqa: E402
from asmh.core.screen import json_shown, marked, on_screen, quoted, safe_screen  # noqa: E402
from asmh.evals.approval_review import BODY_AT, nobody_signs, signer_roles, verdicts_of  # noqa: E402
from asmh.evals.review_files import write_json_atomic  # noqa: E402

BUNDLE, ANSWERS = "asmh-owner-round/1", "asmh-owner-round-answers/1"
OWNER_KINDS = ("stakeholder-map", "requirement-review")
QA_KINDS = ("qa-manifest", "qa-replacement", "qa-verdict")
SETTLE_S = 10.0
GIVE_WAIT_S = 900.0                     # how long deliver waits for the person to give the signed manifest to the controller's account
GUIDE = "tools/setup_zones.md"
PROJECT, TEST = re.compile(r"prj_[0-9A-Za-z]{1,40}"), re.compile(r"t_[0-9a-f]{12}")      # as a command may name them: nothing a shell reads
QUESTION = "owner-question"             # an agent's blocking question (RUN-05): answered with one signed owner operation
CHARGE = "unclear-charge"               # a model call whose cost is not known (CR-0074): accepted at its maximum with one signed owner operation
ADMISSION = "data-admission"            # the data the project may use (CR-0029), before the run's first model call
BUDGET = "task-budget"                  # a task its own budget stopped (CR-0082): goes on with the new amounts of one signed owner operation
TEST_YES = "protected-test"             # a protected test, or a question about one (CR-0093): accepted with one signed owner operation
TICKET = "defect-ticket"                # a defect that did not come back (VER-04): closed with one signed owner operation


def _zones() -> dict | None:
    """The deployment of the services on this computer, None where there is none. One that cannot be read is an error, never none."""
    from asmh.security.api import DEPLOYMENT, deployment
    return deployment(DEPLOYMENT) if os.path.lexists(DEPLOYMENT) else None


def _read(p: Path | str) -> dict:
    return json.loads(Path(p).read_text(encoding="utf-8"))


def code_of(raw: bytes) -> str:
    """The short check code of a bundle: what the runner prints and the person types on their own machine."""
    h = hashlib.sha256(raw).hexdigest()[:16]
    return "-".join(h[i:i + 4] for i in range(0, 16, 4))


def _steps(state: Path) -> dict[str, dict]:
    """The requirement steps still open, by a name both sides can derive (never a path)."""
    from asmh.evals.requirement_review import owner_steps          # the runner's side only: the person's machine needs less
    review = state / "requirement-review"
    out = {}
    for d in sorted(review.glob("prj_*")) if review.is_dir() else ():
        for s in owner_steps(review, d.name):
            out["/".join([s["step"], d.name, *([str(s["review_id"]), str(s["ask"])] if s.get("ask") else [])])] = s
    return out


def _open(d: Path) -> bool:
    """A packet with no answer beside it: neither waiting to be read nor already applied (a refused one is open again)."""
    return (d / "packet.json").is_file() and not (d / "decision.json").exists() and not any(d.glob("decision.json.applied-*"))


def _research(state: Path) -> dict[str, dict]:
    """The research decisions the run waits for (asmh.sched.research_decisions writes one packet per project): its sources, while
    none are in force, and each claim check. An answer lies beside the packet until the run has read it."""
    out = {}
    for f in sorted((state / "requirement-review").glob("prj_*/research/packet.json")):
        packet = _read(f)
        cat = packet.get("catalog") or {}
        asks = [("research-catalog", None)] if (cat.get("proposed") or {}).get("catalog") and not (cat.get("in_force") or {}).get("catalog") \
            else []
        asks += [("claim-check", str(c["job_id"])) for c in packet.get("claim_checks") or ()]
        for kind, job in asks:
            answer = f.with_name(f"{kind}-{hashlib.sha256((job or '').encode()).hexdigest()[:12]}.json")
            if not answer.exists():
                out["/".join([kind, f.parent.parent.name, *([job] if job else [])])] = {
                    "kind": kind, "dir": f.parent, "answer": answer, **({"job": job} if job else {})}
    return out


def _qa(state: Path) -> dict[str, dict]:
    """What the QA person still signs (asmh.evals.qa_review): the runtime manifest while the run waits for it, what a signed one
    replaces (another QA person approves that, CR-0091), and after the run the verdict on its evidence packet."""
    from asmh.evals.qa_review import APPROVAL_FILE, APPROVAL_REFUSAL_FILE, DECISION_FILE, PACKET_FILE, QA_DIR, REPLACEMENT_FILE, VERDICT_FILE, VERDICT_PACKET_FILE
    out = {}
    for d in sorted((state / "requirement-review").glob(f"prj_*/{QA_DIR}")):
        for kind, packet, answer in (("qa-manifest", PACKET_FILE, DECISION_FILE), ("qa-replacement", REPLACEMENT_FILE, APPROVAL_FILE), ("qa-verdict", VERDICT_PACKET_FILE, VERDICT_FILE)):
            if (d / packet).is_file() and not (d / answer).exists() and not (kind == "qa-manifest" and (d / REPLACEMENT_FILE).is_file()):
                out[f"{kind}/{d.parent.name}"] = {"kind": kind, "dir": d, "packet": d / packet, "answer": d / answer,
                                                       **({"refusal": APPROVAL_REFUSAL_FILE} if kind == "qa-replacement" else {})}
    return out


def _taken(state: Path, name: str, d: Path, answers: Path, wait_s: float, sleep, clock) -> str:
    """Waits until the run has read the signed manifest from the controller's account ('' = read). The person gives it to that account: this
    program runs from a folder the runner's account can change, so it is no place for a password (V-XDD-03)."""
    from asmh.evals.qa_review import REFUSAL_FILE
    def refused() -> str:
        f = d / REFUSAL_FILE
        return f"{f.stat().st_mtime_ns} {f.read_text(encoding='utf-8', errors='replace')[:2000]}" if f.is_file() else ""
    before, t0 = refused(), clock()
    if name in _qa(state):
        print(f"YOUR TURN, in another window: give {answers} to the verification controller with the command under \"A signed runtime manifest\" in "
              f"tools/setup_zones.md. This window waits up to {int(wait_s // 60)} minutes until the run has read it.", flush=True)
    while name in _qa(state):
        if refused() != before:
            return f"the run refused it: {refused().partition(' ')[2]}"
        if clock() - t0 >= wait_s:
            return "the run has not read it from the verification controller's account. Give it there, then run deliver again"
        sleep(5.0)
    return ""


def _questions(state: Path) -> dict[str, dict]:
    """The questions agents asked the owner, the defect tickets only the owner can close and the charges only the owner can accept
    (asmh.sched.owner_operations writes the list). An answer lies beside the list until the run has read it; a refused one is asked again."""
    out = {}
    for f in sorted((state / "owner-operations").glob("prj_*/questions.json")):
        doc = _read(f)
        for kind, about, q in [(QUESTION, q["consultation"], q) for q in doc["questions"]] + [
                (TICKET, f"{t['ticket']}/{t['session']}", t) for t in doc.get("tickets") or ()] + [
                (CHARGE, str(c["usage_record"]), c) for c in doc.get("charges") or ()] + [
                (TEST_YES, f"{t['test']}/{t['digest']}", t) for t in doc.get("tests") or () if t.get("digest")] + [
                (BUDGET, f"{b['task']}/{b['digest']}", b) for b in doc.get("budgets") or ()]:
            answer = f.with_name(f"answer-{hashlib.sha256(about.encode()).hexdigest()[:12]}.json")
            if not answer.exists():
                out[f"{kind}/{doc['project']}/{about}"] = {
                    "kind": kind, "dir": f.parent, "answer": answer, "question": {**q, "project": doc["project"]}}
    return out


def _newest_baseline(state: Path) -> list[Path]:
    name = f"{state.name}-baseline-"
    kept = [d for d in state.parent.glob(f"{name}*") if d.name[len(name):].isdecimal()]
    return sorted(kept, key=lambda d: int(d.name[len(name):]))[-1:]


def _admissions(state: Path) -> dict[str, dict]:
    """The owner's data admission the run waits for (asmh.evals.data_admission_channel): of its own project and, for a paired run, of the
    baseline's, whose plane is kept beside the trial's state, one per generation (tests/dev/research_slice.py): only the newest one waits."""
    from asmh.evals.data_admission_channel import PACKET_FILE, SIGNED_FILE
    return {f"{ADMISSION}/{d.name}": {"kind": ADMISSION, "dir": d, "answer": d / SIGNED_FILE}
            for d in sorted(d for s in (state, *_newest_baseline(state)) for d in (s / "data-admission").glob("prj_*"))
            if (d / PACKET_FILE).is_file() and not (d / SIGNED_FILE).exists() and not any(d.glob(f"{SIGNED_FILE}.applied-*"))}


def pending(state: Path, reviews: Path) -> dict[str, dict]:
    out = {k: {"kind": s["step"], "step": s} for k, s in _steps(state).items()}
    out.update(_admissions(state))
    out.update(_questions(state))
    out.update(_qa(state))
    out.update(_research(state))
    for d in sorted((reviews / "approvals").glob("*")) if reviews.is_dir() else ():
        if _open(d) and not nobody_signs(_read(d / "packet.json")):
            out[f"approval/{d.name}"] = {"kind": "approval-review", "dir": d}
    for d in sorted(reviews.glob("*")) if reviews.is_dir() else ():
        if d.name != "approvals" and _open(d) and (d / "source.tar").is_file():
            out[f"source/{d.name}"] = {"kind": "source-review", "dir": d}
    return out


def no_signer(reviews: Path) -> list[str]:
    """The approvals the run asks for and no key can sign, each with who is needed (P2C-05): said, never offered for signing."""
    return [why for d in sorted((reviews / "approvals").glob("*")) if _open(d) and (why := nobody_signs(_read(d / "packet.json")))]


def by_hand(reviews: Path, zones: dict | None) -> list[str]:
    """What a person answers outside this round: the qualification test review (CR-0024). Its packet holds protected tests, so this command
    never copies it into a file of the runner's account."""
    from asmh.evals.test_review_packet import DECISION_FILE, PACKET_FILE
    out = []
    for p in sorted(p for p in reviews.glob("prj_*") if PROJECT.fullmatch(p.name)) if reviews.is_dir() else ():
        gens = [g for g in p.glob("gen-*") if g.name[4:].isdecimal() and (g / PACKET_FILE).is_file()]
        d = max(gens, key=lambda g: int(g.name[4:]), default=None)
        if d is None or (d / DECISION_FILE).exists() or any(d.glob(f"{DECISION_FILE}.applied-*")):
            continue
        at = d / PACKET_FILE if zones is None else f"its packet (\"Protected tests that wait for your review\" in {GUIDE})"
        out.append(f"the tests of {p.name} wait for your review: take {at} to your own machine, "
                   f"not through a folder of this account, sign it there with tools/reviewer_cli.py test-review and put {DECISION_FILE} into {d}")
    return out


def _export(kind: str, packet: str, runner: str) -> dict:
    """A fresh digest-bound request each time (an earlier round that was never answered leaves nothing in the way)."""
    with tempfile.TemporaryDirectory() as t, contextlib.redirect_stdout(io.StringIO()) as said:
        out = Path(t) / "request.json"
        if CLI.main(["export-request", "--kind", kind, "--packet", packet, "--runner", runner, "--out", str(out)]) != 0:
            raise ValidationError(f"export-request of {packet} failed")
        return {"request": _read(out), "request_digest": json.loads(said.getvalue().strip().splitlines()[-1])["request_digest"]}


def collect(state: Path, reviews: Path, runner: str, out: Path, *, wait_s: float = 0.0, settle_s: float = SETTLE_S,
            sleep=time.sleep, clock=time.monotonic, zones: dict | None = None) -> dict:
    t0, told = clock(), set()
    while True:
        now = pending(state, reviews)
        if now:
            sleep(settle_s)                       # several asks often open together: take them in one round
            if set(pending(state, reviews)) == set(now):
                break
            continue
        if clock() - t0 >= wait_s:
            raise ValidationError("; ".join(["the trial needs no signature now", *no_signer(reviews), *by_hand(reviews, zones)]))
        if not told:
            print("Waiting until the run needs a signature. Leave this window open.", flush=True)
        for w in by_hand(reviews, zones):
            if w not in told:
                print(f"NOTE: {quoted(w)}", flush=True)
                told.add(w)
        told.add("")
        sleep(5.0)
    items, notes = [], [*no_signer(reviews), *by_hand(reviews, zones)]
    for name, p in now.items():
        item = {"id": name, "kind": p["kind"]}
        if p["kind"] in OWNER_KINDS:
            item.update(_export(p["kind"], p["step"]["packet"], runner))
        else:
            item["packet"] = p.get("question") or _read(p.get("packet") or p["dir"] / "packet.json")
            if p["kind"] == "approval-review":
                notes += [f"{name} is about the protected test {t if TEST.fullmatch(t) else '(it has no proper name: do not sign)'}. Read it on this "
                          f"computer before you sign: \"Protected tests that wait for your review\" in {GUIDE}. Its body_digest there has to be the one you sign"
                          for k, c in (item["packet"].get("content") or {}).items() if isinstance(c, dict) and c.get(BODY_AT)
                          for t in [str(k).partition("/")[2]]]
            if p["kind"] == TEST_YES:
                t = str(item["packet"]["test"])
                notes.append(f"{name}: read {f'{t} (or question-{t}, whichever is listed there)' if TEST.fullmatch(t) else '(it has no proper name: do not sign)'} on "
                             f"this computer before you sign: \"Protected tests that wait for your review\" in {GUIDE}")
            if p["kind"] == "source-review":
                item["source_tar"] = base64.b64encode((p["dir"] / "source.tar").read_bytes()).decode()
            if p.get("job"):
                item["job"] = p["job"]
            refused = p["dir"] / p.get("refusal", "refused.txt")           # one per folder: research decisions of one project share it
            if refused.is_file() and p["kind"] != "qa-verdict" and ("answer" not in p or p["kind"] in QA_KINDS or p["answer"].name in
                                                                    refused.read_text(encoding="utf-8", errors="replace")):
                item["refused_before"] = refused.read_text(encoding="utf-8", errors="replace")[:2000]
        items.append(item)
    write_json_atomic(out, {"format": BUNDLE, "runner": runner, "items": items}, private=True)          # it may hold a protected test body
    return {"items": [i["id"] for i in items], "code": code_of(out.read_bytes()), "notes": notes}


# ---------------------------------------------------------------------------------------------- the person's own machine
def _ask(text: str) -> str:
    if not sys.stdin.isatty():
        raise PolicyDenied("signing needs an interactive terminal")
    sys.stderr.write(text)
    sys.stderr.flush()
    return input("> ").strip()


def _not_taken(answer: str, words: tuple[str, ...]) -> str:
    """Why an answer was not taken, in front of the question that is asked again ('' = nothing was typed yet)."""
    word, _, why = answer.partition(" ")
    if word.upper() not in words:
        return f"\n>>> Not taken: start with {', '.join(words[:-1])}{' or ' if words[1:] else ''}{words[-1]}.\n"
    if not why.strip():
        return f"\n>>> Not taken: add what you checked on the same line, for example: {word.upper()} compared it with the request.\n"
    return "\n>>> Not taken: leave out the = sign.\n"


def _requirement_verdicts(packet: dict, ask) -> list[str]:
    """One answer per requirement (and one for the set) where every check of it passes; anything else item by item."""
    reqs, groups = {r["id"]: r for r in packet.get("requirements") or ()}, {}
    for i in packet["items"]:
        groups.setdefault(i.split(":", 1)[0], []).append(i)
    out = []
    for g, items in groups.items():
        r, names = reqs.get(g), quoted(", ".join(i.split(":", 1)[-1] for i in items))
        if r:
            ask_text = "\n" + "\n".join(CLI._requirement_lines(r)) + "\n" + (
                "  (you check what it must not do in the source review)\n" if r.get("prohibitions") else "")
        else:
            ask_text = f"\nThe whole set of {len(reqs)} requirements ({quoted(g)})\n"
        note = ""
        while True:
            a = ask(f"{note}{ask_text}Checks: {names}\nAll of them pass? Type PASS and what you checked on the same line, "
                    "or EACH to answer one by one ")
            word, _, why = a.partition(" ")
            if word.upper() == "PASS" and why.strip() and "=" not in why:
                out += [f"{i}=PASS:{why.strip()}" for i in items]
                break
            if word.upper() == "EACH":
                for i in items:
                    note = ""
                    while True:
                        a = ask(f"{note}  {quoted(i)}: PASS, FAIL or UNVERIFIABLE, then what you checked on the same line ")
                        v, _, why = a.partition(" ")
                        if v.upper() in ("PASS", "FAIL", "UNVERIFIABLE") and why.strip() and "=" not in why:
                            out.append(f"{i}={v.upper()}:{why.strip()}")
                            break
                        note = _not_taken(a, ("PASS", "FAIL", "UNVERIFIABLE"))
                break
            note = _not_taken(a, ("PASS", "EACH"))
    return out


def _security_answers(packet: dict, ask) -> list[str]:
    """The person's answers whether each requirement is security-relevant (CR-0084), as --security takes them. The packet proposes each from a
    list of English words. Its "no" is only a proposal: a no exists when the person gives it with their own reason, so such a requirement is
    shown as OPEN, and OK answers YES for what is still open."""
    from asmh.req.security import corrected
    shown, given, note = packet.get("security") or [], {}, ""
    titles = {r["id"]: r.get("title") or "" for r in packet.get("requirements") or ()}
    number = {str(n): str(x["requirement"]) for n, x in enumerate(shown, 1)}

    def rows() -> str:
        now = corrected(shown, given)
        out = ""
        for n, r in number.items():
            said = "OPEN" if r not in now else "YES " if now[r]["relevant"] else "NO  "
            why = now[r]["why"] if r in now else "no answer yet, which counts as YES"
            out += f"  {n}. {said} {r} {quoted(titles.get(r, ''))}: {quoted(why)}{' (your answer)' if r in given else ''}\n"
        return out

    def left() -> list[str]:
        return [r for r in number.values() if r not in corrected(shown, given)]

    while shown:
        a = ask(f"{note}\nIs each requirement security-relevant? YES gives its tasks the hardest tests. A list of English words found the YES rows "
                f"and misses some. A NO counts only with your own reason:\n{rows()}Type numbers, YES or NO, and why, on one line, for example: "
                f"1 2 NO they only show the time. Type OK when all is right{': every OPEN one is then signed as YES' if left() else ''} ").strip()
        if a.upper() == "OK":
            break
        words = a.split()
        at = next((i for i, w in enumerate(words) if w.upper() in ("YES", "NO")), None)
        try:
            named = [w for x in words[:at] for w in x.split(",") if w]
            why = " ".join(words[at + 1:]) if at is not None else ""
            if not named or not why:
                raise ValueError("type OK, or for example: 1 YES it decides who may read the list")
            if unknown := [w for w in named if w not in number and w not in number.values()]:
                raise ValueError(f"no requirement has the number {quoted(' '.join(unknown))}")
            one = {**given, **{number.get(w, w): {"relevant": words[at].upper() == "YES", "why": why} for w in named}}
            corrected(shown, one)
            given, note = one, ""
        except ValueError as e:
            note = f"\n>>> Not taken: {e}.\n"
    given.update({r: {"relevant": True, "why": "left open in the signing window, which answers yes"} for r in left()})
    return [f"{r}={'yes' if x['relevant'] else 'no'}:{x['why']}" for r, x in given.items()]


def _claim_answer(packet: dict, job: str, ask) -> tuple[str, str]:
    """PASS or FAIL for one claim check, after its claims and the passages quoted for and against them were shown."""
    (row,) = marked([c for c in packet["claim_checks"] if str(c["job_id"]) == job])
    text = "\nDo the quoted passages say what each claim states?\n" + "".join(
        f"\nClaim {c['id']}: {c.get('statement')}\n" + "".join(
            f"  - {p.get('side', '').lower()}, from {p.get('url')}:\n    \"{p.get('quote')}\"\n" for p in c.get("passages") or ())
        for c in row["claims"])
    note = ""
    while True:
        a = ask(f"{note}{text}\nType PASS or FAIL and what you checked on the same line ")
        v, _, why = a.partition(" ")
        if v.upper() in ("PASS", "FAIL") and why.strip():
            return v.upper(), why.strip()
        note = _not_taken(a, ("PASS", "FAIL"))


def _question_argv(q: dict, ask) -> list[str]:
    """The owner operation that answers one question: the owner picks one of the options the agent offered."""
    options = [str(o) for o in q["options"]]
    text = f"\nAn agent of the run asks you:\n  {quoted(q['question'])}\n" + "".join(f"  {n}. {quoted(o)}\n" for n, o in enumerate(options, 1))
    note = ""
    while not ((a := ask(f"{note}{text}Type the number of your answer ").strip()).isascii() and a.isdigit() and 1 <= int(a) <= len(options)):
        note = f"\n>>> Not taken: type a number from 1 to {len(options)}.\n" if a else ""
    return ["owner-operation", "--capability", "CONSULTATION", "--operation", "answer", "--project", q["project"],
            "--target", f"consultation={q['consultation']}", "--target", f"digest={q['digest']}", "--target", f"choice={options[int(a) - 1]}",
            "--ref", f"the owner's signing round, question of task {q['task']}"]


_ORIGINAL = {"PASS": "it passes on the new build too.",
             "FAIL": "IT STILL FAILS on the new build. Close the ticket only if the replaced check itself was wrong; otherwise the defect is still there.",
             "NOT_RUN": "it could not be run on the new build, so nothing shows that the defect is gone."}


def _ticket_argv(t: dict, ask) -> list[str]:
    """The owner operation that closes one defect ticket, with the owner's reason. Not closing it: Ctrl-D leaves it open."""
    t, signed = marked(t), t                                 # shown and signed: two copies
    r = t.get("replacement")
    text = ("\nA check of the product failed earlier and did not fail again in the later passing session of the same version:\n" if r is None else
            "\nA check of the product failed earlier. QA replaced this check, and the replacement passes on a later build:\n")
    text += f"  defect: {t['class']} at {t.get('where')}\n  ticket: {t['ticket']}\n  passing session: {t['session']}\n"
    if r is not None:
        text += (f"  replaced by: {', '.join(map(str, r.get('by') or ())) or '?'}\n  QA's reason: {r.get('reason')}\n"
                 f"  the replaced check itself: {_ORIGINAL.get(str(r.get('original')), 'nobody knows how it does on the new build.')}\n")
    gone = r is not None and r.get("original") == "PASS"
    if gone and r.get("shown") is False:
        text += ("The replaced check passes too on this build, but the replacement was never seen finding this defect. After closing, only the "
                 "replacement is run.\nClosing it says that the defect is gone and the replacement is good enough to find it again. ")
    else:
        text += f"Closing it says that {'the defect is gone' if gone else 'this was no defect of the product'}. "
    text += "To leave it open press Ctrl-D.\n"
    note = ""
    while (a := ask(f"{note}{text}Type CLOSE and why, on the same line ")).partition(" ")[0].upper() != "CLOSE" or not a.partition(" ")[2].strip():
        note = _not_taken(a, ("CLOSE",))
    return ["owner-operation", "--capability", "DEFECT_TICKET", "--operation", "close", "--project", signed["project"], "--target", f"ticket={signed['ticket']}",
            "--target", f"session={signed['session']}", "--target", f"reason={a.partition(' ')[2].strip()}", "--ref", "the owner's signing round, defect ticket"]


_AMOUNTS = {"cost_usd": "USD", "tokens": "tokens", "wall_seconds": "seconds"}


def _budget_argv(b: dict, ask) -> list[str]:
    """The owner operation that raises one stopped task's budget: the new whole amounts, within what the project has left."""
    def number(text: str) -> float | None:
        try:
            v = float(text)
        except ValueError:
            return None
        return v if v == v and abs(v) != float("inf") else None
    ask_for = {k: (v, b["project_has_left"].get(k)) for k, v in b["at_least"].items()}
    print(f"\nA task stopped because its own budget is used up:\n  task: {quoted(b['task'])}\n"
          + "".join(f"  {_AMOUNTS.get(k, k)}: {b['budget'].get(k)} now, at least {low} to go on, the project has {left} left\n" for k, (low, left) in ask_for.items())
          + "The project's budget does not change. To leave the task stopped press Ctrl-D.", file=sys.stderr)
    target = []
    for k, (low, left) in ask_for.items():
        note = ""
        while (v := number(a := ask(f"{note}Type the task's new budget in {_AMOUNTS.get(k, k)} ").strip())) is None or not low <= v <= left \
                or k != "cost_usd" and v != int(v):
            note = f"\n>>> Not taken: type a number from {low} to {left}.\n" if a else ""
        target += ["--target", f"{k}={a if k == 'cost_usd' else int(v)}"]
    while not (why := ask("Type why, on one line ").strip()):
        pass
    return ["owner-operation", "--capability", "TASK_BUDGET", "--operation", "raise", "--project", b["project"], "--target", f"task={b['task']}",
            "--target", f"digest={b['digest']}", *target, "--target", f"reason={why}", "--ref", "the owner's signing round, task budget"]


def _charge_argv(c: dict, ask) -> list[str]:
    """The owner operation that accepts one charge whose real amount is not known, or that is above what was reserved. It changes no amount."""
    over = c.get("over_reservation") is True
    text = (("\nThis call cost more than was reserved: booked USD {charged_usd}, reserved USD {reserved_usd}\n  the usage the provider reported: {problem}\n"
             if over else "\nThe cost of one model call is not known: {problem}\n").format(**marked(c))
            + f"  call: {quoted(c['call'])} of run {quoted(c['run'])}\n  record: {quoted(c['usage_record'])}\n"
            + ("" if over else f"  booked: USD {c['charged_usd']} (the highest this call could cost: USD {c['reserved_usd']})\n")
            + f"Accepting it keeps the amount {'as booked' if over else 'booked at its maximum'}. It only lets the run go on. To leave it open press Ctrl-D.\n")
    note = ""
    while (a := ask(f"{note}{text}Type ACCEPT and why, on the same line ")).partition(" ")[0].upper() != "ACCEPT" or not a.partition(" ")[2].strip():
        note = _not_taken(a, ("ACCEPT",))
    return ["owner-operation", "--capability", "USAGE_RESOLUTION", "--operation", "accept", "--project", c["project"],
            "--target", f"usage_record={c['usage_record']}", "--target", f"digest={c['digest']}",
            "--target", f"reason={a.partition(' ')[2].strip()}", "--ref", "the owner's signing round, unclear charge"]


def _test_argv(t: dict, ask) -> list[str]:
    """The owner operation that accepts one protected test, or answers the question about one. What it signs is made here from what is shown."""
    from asmh.core.api import record_digest
    of, handle = t["of"], str(t["test"])
    if record_digest(of) != t["digest"] or of["test"] != handle or not TEST.fullmatch(handle):
        raise ValidationError(f"the digest of protected test {quoted(handle)} is not that of what the run says about it: do not sign")
    digests, asked = [str(d) for d in of["binds"]["artifact_digests"]], [str(q) for q in of["questions"]]
    text = (f"\nA protected test waits for your yes. READ IT FIRST on the computer of the run (the collect step says how).\n"
            f"  test: {handle}\n  its criterion: {quoted(t['criterion'])}\n  its body_digest, the same as there: {quoted(digests[0])}\n"
            + "".join(f"  digest of how it is started, or of the files it expects: {quoted(d)}\n" for d in digests[1:])
            + "".join(f"  question: {quoted(q)}\n" for q in asked or [t["question"]])
            + "Your yes lets it judge the product. To leave it open press Ctrl-D.\n")
    note = ""
    while (a := ask(f"{note}{text}Type YES and what you checked, on the same line ")).partition(" ")[0].upper() != "YES" or not a.partition(" ")[2].strip():
        note = _not_taken(a, ("YES",))
    return ["owner-operation", "--capability", "PROTECTED_TEST", "--operation", "accept", "--project", t["project"], "--target", f"test={handle}",
            "--target", f"digest={t['digest']}", "--target", f"reason={a.partition(' ')[2].strip()}", "--ref", "the owner's signing round, protected test"]


def _environments(ask) -> list[dict]:
    """Where the project's production is, in words a person can type. The plane's own rules are checked here already: an answer it refuses
    comes back only in the next round, and the run waits meanwhile."""
    from asmh.sched.phase2_trajectory import registry_problems
    text = ("\nWhere does this project run in production? The run has to know it, because its agents may never touch a production machine.\n"
            "  Type NONE when there is no production environment: the product is only built and tested.\n"
            "  Else type the host names of production, separated by spaces.\n"
            "  Or paste the complete list of environments as JSON, on one line.\n")
    note = ""
    while True:
        a = ask(f"{note}{text}Type NONE, the host names or the list ").strip()
        try:
            said = (json.loads(a) if a.startswith("[") else [{"name": "production", "kind": "PRODUCTION", "production": "NONE"}] if a.upper() == "NONE" else
                    [{"name": "production", "kind": "PRODUCTION", "hosts": a.replace(",", " ").split()}])
            problems = ["yes or no does not say where"] if a.lower() in ("y", "n", "yes", "no") else registry_problems(said)
        except ValueError:
            problems = ["the list is not JSON"]
        if not problems:
            return said
        note = f"\n>>> Not taken: {'; '.join(problems)}.\n" if a else ""


def _statement(packet: dict, ask) -> tuple[str, dict]:
    """The person's verdict and what they state with it, for a question that no APPROVE or DENY answers (CORE2-12)."""
    can, content = verdicts_of(packet), packet["content"]
    if list(can.values()) == [("environments",)]:
        return next(iter(can)), {"environments": _environments(ask)}
    print(json_shown({"what it does": packet.get("effect"), **content}), file=sys.stderr)
    note = ""
    while True:
        word, _, why = ask(f"{note}\nType {' or '.join(can)}" + (" and why, on the same line " if "reason" in next(iter(can.values())) else " ")).partition(" ")
        v = word.upper()
        if v in can and (why.strip() or "reason" not in can[v]):
            break
        note = _not_taken(f"{word} {why}", tuple(can)) if len(can) > 1 else f"\n>>> Not taken: type {next(iter(can))} and why, or press Ctrl-D to leave it open.\n"
    said = {"reason": why.strip()} if "reason" in can[v] else {}
    if "obligation_id" in can[v]:                                # beside its criterion where the answer makes a protected test, alone where one is there
        ways, note, both = content.get("bindings") or [], "", "criterion" in can[v]
        if not ways:
            raise ValidationError("no criterion of the current design can take this scenario: answer REJECT, SPEC_GAP or NOT_A_DEFECT" if both else
                                  "the design in force has no test obligation: leave this open")
        while len(said) == 1:
            a = ask(note + ("\nWhich criterion and obligation does it protect?\n" if both else "\nWhich test obligation shows it?\n") + "".join(
                f"  {n}. " + (f"{quoted(b['criterion'])} by " if both else "") + f"{quoted(b['obligation_id'])}\n" for n, b in enumerate(ways, 1)) + "Type its number ")
            if a.isdigit() and 1 <= int(a) <= len(ways):
                said.update(ways[int(a) - 1])
            note = "\n>>> Not taken: type one of the numbers.\n"
    if "basis" in can[v]:
        n, note = content.get("no_defect") or {}, ""
        if not n.get("possible"):
            raise ValidationError(f"this cannot be called no defect: {quoted(n.get('why_not'))}")
        while len(said) == 1:
            a = ask(note + "\nUnder which criterion or interface is the product right?\n" + "".join(
                f"  {i}. {quoted(b['kind'])} {quoted(b['ref'])}\n" for i, b in enumerate(n["bases"], 1)) + "Type its number ")
            if a.isdigit() and 1 <= int(a) <= len(n["bases"]):
                said["basis"] = n["bases"][int(a) - 1]["ref"]
            note = "\n>>> Not taken: type one of the numbers.\n"
    return v, said


def _unpack(tar: Path, to: Path) -> None:
    """The regular files of the checked archive, each strictly under `to` (no links; works on every Python 3.9 as well)."""
    with tarfile.open(tar) as t:
        for m in t.getmembers():
            dest = (to / m.name).resolve()
            if m.isfile() and to.resolve() in dest.parents:
                dest.parent.mkdir(parents=True, exist_ok=True)
                dest.write_bytes(t.extractfile(m).read())


def _manifests(files) -> list[dict]:
    """The manifests in the QA author's own files: the answers of a signing round or one signed answer (asmh.evals.qa_review answer)."""
    out = []
    for f in files:
        doc = _read(Path(f).expanduser())
        found = [a["manifest"] for a in (doc, *(doc.get("answers") or {}).values()) if isinstance(a, dict) and isinstance(a.get("manifest"), dict)]
        if not found:
            raise ValidationError(f"{f} holds no signed QA manifest")
        out += found
    return out


def _sign_qa(item: dict, qa: dict, ask) -> dict:
    """The QA person's own answers (asmh.evals.qa_review), signed with their QA key and never with the owner's approval key."""
    from asmh.evals import qa_review as Q
    if not qa.get("key") or (item["kind"] == "qa-manifest" and not qa.get("suite")):
        raise ValidationError("this item needs --qa-key" + (" and --suite" if item["kind"] == "qa-manifest" else ""))
    key = Path(qa["key"]).expanduser()
    who = {"identity": qa["identity"], "key_id": Q.key_id_of(key), "use": qa["use"], "ask": ask, "sign": lambda b: Q.signed_with(b, key)}
    if item["kind"] == "qa-replacement":
        return Q.approve(Q.filled_in(item["packet"], _manifests(qa.get("answers") or ())), **who)
    return Q.answer(item["packet"], Q.load_suite(Path(qa["suite"]).expanduser()), **who) if item["kind"] == "qa-manifest" \
        else Q.decide(item["packet"], **who)


def _sign_one(item: dict, cred: str, work: Path, ask, confirm, qa: dict | None = None) -> dict | None:
    out, kind = work / "signed.json", item["kind"]
    if item.get("refused_before"):
        print(f"Your earlier answer was refused: {quoted(item['refused_before'])}", file=sys.stderr)
    if kind in QA_KINDS:
        return _sign_qa(item, qa or {}, ask)
    if kind == QUESTION:
        argv = _question_argv(item["packet"], ask)
    elif kind == TICKET:
        argv = _ticket_argv(item["packet"], ask)
    elif kind == TEST_YES:
        argv = _test_argv(item["packet"], ask)
    elif kind == CHARGE:
        argv = _charge_argv(item["packet"], ask)
    elif kind == BUDGET:
        argv = _budget_argv(item["packet"], ask)
    elif kind in OWNER_KINDS:
        (work / "request.json").write_text(json.dumps(item["request"]), encoding="utf-8")
        argv = ["sign-offline", "--request", str(work / "request.json"), "--expect-digest", item["request_digest"]]
        if kind == "requirement-review":
            for v in _requirement_verdicts(item["request"]["packet"], ask):
                argv += ["--verdict", v]
            for v in _security_answers(item["request"]["packet"], ask):
                argv += ["--security", v]
    else:
        if kind == "approval-review" and (mine := _read(Path(cred)).get("role")) not in signer_roles(item["packet"]):
            print(f"This one is signed by a person with a key {' or '.join(signer_roles(item['packet']))}, not {mine} (CR-0079). They sign the "
                  "same file with their own key; their answers file is delivered the same way", file=sys.stderr)
            return None
        packet = work / "packet.json"
        packet.write_text(json.dumps(item["packet"]), encoding="utf-8")
        argv = [kind, "--packet", str(packet)]
        if kind == "source-review":
            (work / "source.tar").write_bytes(base64.b64decode(item["source_tar"]))
            paths = CLI.checked_source(packet)    # the packet's exact git tree, before anything is unpacked
            _unpack(work / "source.tar", work / "source")
            ask(f"\nThe source to read is in {work / 'source'} ({len(paths)} files). Read it, then press Enter ")
        elif kind == "research-catalog":          # the sources the run proposes; not typing the phrase leaves it open
            (work / "catalog.yaml").write_text(json.dumps(item["packet"]["catalog"]["proposed"]), encoding="utf-8")
            argv += ["--catalog", str(work / "catalog.yaml")]
        elif kind == "approval-review" and set(verdicts_of(item["packet"])) != {"APPROVE", "DENY"}:
            verdict, said = _statement(item["packet"], ask)
            argv += ["--verdict", verdict, "--statement", json.dumps(said)]
        elif kind == "claim-check":
            verdict, why = _claim_answer(item["packet"], item["job"], ask)
            argv += ["--job", item["job"], "--verdict", verdict, f"--rationale={why}"]          # a reason may start with a dash
    try:
        rc = CLI.main([*argv, "--credential-file", cred, "--out", str(out)], confirm=confirm)
    except SystemExit as exc:                     # argparse ends the program on words it cannot read
        raise ValidationError(f"the signing command refused its own arguments (exit {exc.code})") from None
    if rc != 0 or not out.is_file():
        return None
    return _read(out)


def _signed_before(out: Path, code: str, items: list) -> dict:
    """What an earlier sitting over exactly this bundle signed, but an answer that was refused since: that one is asked again. The receiver
    checks every signature, whenever it was made."""
    try:
        a = _read(out)
    except (OSError, ValueError, AsmhError):
        return {}
    known = {i["id"] for i in items if "refused_before" not in i}
    return {k: v for k, v in a["answers"].items() if k in known} if isinstance(a, dict) and (a.get("format"), a.get("code")) == (
        ANSWERS, code) and isinstance(a.get("answers"), dict) else {}


def sign(bundle: Path, cred: str, out: Path, *, ask=_ask, confirm=CLI._tty_confirm, qa: dict | None = None) -> dict:
    raw = bundle.read_bytes()
    b = json.loads(raw)
    if b.get("format") != BUNDLE:
        raise ValidationError(f"{bundle}: not a signing bundle")
    if ask("Type the check code shown on the paid computer ").lower() != code_of(raw):
        raise PolicyDenied("the check code does not match: this is not the file the paid computer wrote. Nothing was signed")
    answers, left, ask_as_is, confirm_as_is = _signed_before(out, code_of(raw), b["items"]), [], ask, confirm

    def keep() -> None:                           # after every item: whatever ends this sitting, what was signed stays signed (FR-16-3)
        write_json_atomic(out, {"format": ANSWERS, "code": code_of(raw), "answers": answers}, private=True)
    ask, confirm = (lambda text: ask_as_is(on_screen(text))), (lambda text: confirm_as_is(on_screen(text)))
    with tempfile.TemporaryDirectory(prefix="asmh-owner-round-") as t:
        for n, item in enumerate(b["items"], 1):
            print(f"\n===== {n} of {len(b['items'])}: {quoted(item['kind'])} =====", file=sys.stderr, flush=True)
            if item["id"] in answers:
                print(f"signed before, kept in {out} (delete that file to sign everything anew)", file=sys.stderr)
                continue
            work = Path(t) / str(n)
            work.mkdir()
            try:
                got = _sign_one(item, cred, work, ask, confirm, qa)
            except (AsmhError, KeyError, ValueError, EOFError) as exc:
                print(f"not signed: {type(exc).__name__}: {quoted(exc)}", file=sys.stderr)
                got = None
            except KeyboardInterrupt:
                print("stopped: this item and the later ones stay open. Run the same command again to sign them", file=sys.stderr)
                left += [i["id"] for i in b["items"][n - 1:] if i["id"] not in answers]
                break
            if got is None:
                left.append(item["id"])
            else:
                answers[item["id"]] = got
                keep()
    keep()
    return {"signed": sorted(answers), "left_open": left}


# ---------------------------------------------------------------------------------------------- back on the runner
def deliver(bundle: Path, answers: Path, state: Path, reviews: Path, runner: str, register: Path, *, zones: dict | None = None,
            wait_s: float = GIVE_WAIT_S, sleep=time.sleep, clock=time.monotonic) -> dict:
    from asmh.evals.requirement_review import LEDGER_DIR
    raw, a = bundle.read_bytes(), _read(answers)
    if a.get("format") != ANSWERS or a.get("code") != code_of(raw):
        raise PolicyDenied("these answers belong to another bundle: nothing was delivered")
    items, steps = {i["id"]: i for i in json.loads(raw)["items"]}, _steps(state)
    now, done, failed, private = pending(state, reviews), [], {}, []
    for name, signed in a["answers"].items():
        item = items.get(name)
        if item is not None and item["kind"] == "qa-manifest" and zones is not None:
            private.append(name)                          # last: it waits for the person
        elif item is None or name not in now:
            failed[name] = "no longer asked"
        elif item["kind"] in OWNER_KINDS:
            s = steps[name]
            with tempfile.TemporaryDirectory() as t:
                req, dec = Path(t) / "request.json", Path(t) / "decision.json"
                req.write_text(json.dumps(item["request"]), encoding="utf-8")
                dec.write_text(json.dumps(signed), encoding="utf-8")
                rc = CLI.main(["import-decision", "--request", str(req), "--decision", str(dec), "--runner", runner, "--register",
                               str(register), "--ledger", str(state / "requirement-review" / LEDGER_DIR), "--out", s["out"]])
            if rc == 0:
                done.append(name)
            else:
                failed[name] = f"import-decision refused it (exit {rc})"
        else:
            write_json_atomic(now[name].get("answer") or now[name]["dir"] / "decision.json", signed)      # the trial verifies it before it counts
            done.append(name)
    for name in list(private):
        if name in now and (why := _taken(state, name, now[name]["dir"], answers, wait_s, sleep, clock)):
            failed[name] = why
            private.remove(name)
        else:
            done.append(name)
    if private:                                       # this account keeps no private check (owner decision I)
        write_json_atomic(answers, {**a, "answers": {k: v for k, v in a["answers"].items() if k not in private}}, private=True)
    return {"delivered": done, "not_delivered": failed}


def main(argv=None) -> int:
    with safe_screen():
        return _main(argv)


def _main(argv) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    c, s, d = sub.add_parser("collect"), sub.add_parser("sign"), sub.add_parser("deliver")
    for p in (c, d):
        for x in ("--state", "--reviews", "--runner"):
            p.add_argument(x, required=True)
    for p in (s, d):
        p.add_argument("--bundle", required=True)
    for p in (c, s):
        p.add_argument("--out", required=True)
    c.add_argument("--wait-minutes", type=float, default=0.0)
    s.add_argument("--credential-file", required=True)
    s.add_argument("--qa-key")
    s.add_argument("--suite")
    s.add_argument("--qa-answers", nargs="*", default=())
    s.add_argument("--qa-identity", default="prateek-qa")
    s.add_argument("--qa-use", default="QUALIFIED")
    d.add_argument("--answers", required=True)
    d.add_argument("--register", required=True)
    a = ap.parse_args(argv)
    try:
        if a.cmd == "collect":
            got = collect(Path(a.state), Path(a.reviews), a.runner, Path(a.out), wait_s=a.wait_minutes * 60, zones=_zones())
            print(f"{len(got['items'])} thing(s) to sign: {quoted(', '.join(got['items']))}\nFile: {a.out}\nCHECK CODE: {got['code']}"
                  + "".join(f"\nNOTE: {quoted(w)}" for w in got["notes"]))
            return 0
        if a.cmd == "sign":
            got = sign(Path(a.bundle), a.credential_file, Path(a.out),
                       qa={"key": a.qa_key, "suite": a.suite, "identity": a.qa_identity, "use": a.qa_use, "answers": a.qa_answers})
            print(f"signed: {len(got['signed'])}, left open: {quoted(', '.join(got['left_open'])) or 'none'}\nSend back this file: {a.out}")
            if any(k.startswith("qa-manifest/") for k in got["signed"]):
                print("It holds the private acceptance checks: copy it straight to the runner's computer. Never upload it to a chat or to GitHub.")
            return 0 if not got["left_open"] else 2
        got = deliver(Path(a.bundle), Path(a.answers), Path(a.state), Path(a.reviews), a.runner, Path(a.register), zones=_zones())
        print(f"delivered: {len(got['delivered'])}" + "".join(f"\nNOT delivered {quoted(k)}: {quoted(v)}" for k, v in got["not_delivered"].items()))
        return 0 if not got["not_delivered"] else 2
    except (AsmhError, OSError, ValueError) as exc:
        print(f"REFUSED: {quoted(exc)}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
