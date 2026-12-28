"""From labelled examples to a calibration report: the labelling sheet, the two people's answers, and the blind run of the judge
(S4.3.1, S4.4.1, S4.5.1; LLD C13.9, C13.21; FR-VR-18, FR-VR-25, FR-VR-26). What a report must be to count is decided in judges.py.

* An example is a text in the store of examples, named by the digest of its content. Whoever wrote it, its label comes from people alone.
* Two people answer the whole sheet independently, each in an order of their own. Where they agree, that is the label; where they do not, they
  get those examples again (`disputed`), and what stays disputed is left out and counted.
* Each person then registers half of the agreed examples under their own name, so every set in the register has the labeller it says.
* The judge is asked one example at a time, in a random order, and gets the example's content only: no label, no id, no count.
* A set that could not calibrate anybody (too small, one labeller, examples used before) is refused before the first question, since each costs money.

`python -m asmh.verify.calibration sheet <examples.json> <folder>` writes the two sheets as HTML pages that work without a network;
`... check <examples.json> <answers 1> <answers 2>` says what is agreed and what is still missing. Neither calls a model."""
from __future__ import annotations

import html
import json
import random
import secrets
import sys
from pathlib import Path
from typing import Any, Callable, Iterable, Mapping, Sequence

from asmh.core.api import PolicyDenied, Unavailable, ValidationError, bytes_digest, canonical_json, documents, named_in, new_id, one_person
from asmh.verify.judges import CALIBRATED_JUDGE_FROM_PHASE, COUNT_KEYS, POLICY, JudgeRegistry, judge_identity, min_n_for_bound
from asmh.verify.qa_signers import person_of

LABELS = {"PASS": "POSITIVE", "FAIL": "NEGATIVE"}
UNSURE = "UNSURE"
RUN = "judge_calibration_run"
NEEDED = {"POSITIVE": min_n_for_bound(POLICY["calibration_max_fnr"]), "NEGATIVE": min_n_for_bound(POLICY["calibration_max_fpr"])}


# ---------------------------------------------------------------- examples
def example_digest(content: Mapping[str, Any]) -> str:
    return bytes_digest(canonical_json(content))


def load_examples(data: Mapping[str, Any]) -> tuple[str, str, dict[str, dict[str, Any]]]:
    """(rubric family, question, {digest: content}). `data`: {"family", "question", "examples": [{"content": {title: text}, "risk_class"?}]}.
    A key that tells the intended answer has no place in the file and is refused."""
    if set(data) != {"family", "question", "examples"}:
        raise ValidationError("an example file holds family, question and examples")
    out: dict[str, dict[str, Any]] = {}
    for e in data["examples"]:
        c = e.get("content")
        if set(e) - {"content", "risk_class"} or not isinstance(c, Mapping) or not c or not all(isinstance(x, str) and x.strip() for kv in c.items() for x in kv):
            raise ValidationError("an example is {content: {title: text}}, with risk_class at most; it carries no label")
        d = example_digest(c)
        if d in out:
            raise ValidationError(f"one example stands twice: {next(iter(c.values()))[:80]}")
        out[d] = dict(e)
    return str(data["family"]), str(data["question"]), out


# ---------------------------------------------------------------- the people's answers
def _answers(examples: Mapping[str, Any], answers: Mapping[str, str]) -> dict[str, str]:
    if odd := sorted(set(answers) - set(examples)):
        raise ValidationError(f"{len(odd)} answers are about no example of this file")
    if odd := sorted({str(v) for v in answers.values()} - {*LABELS, UNSURE}):
        raise ValidationError(f"an answer is PASS, FAIL or UNSURE, not {', '.join(odd)}")
    return dict(answers)


def agreement(examples: Mapping[str, Any], first: Mapping[str, str], second: Mapping[str, str]) -> dict[str, Any]:
    """{agreed: {digest: label}, disputed: [digest], missing: [digest], kappa of the two people, still_needed: {label: n}}."""
    a, b = _answers(examples, first), _answers(examples, second)
    both = [d for d in examples if d in a and d in b]
    agreed = {d: LABELS[a[d]] for d in both if a[d] == b[d] and a[d] in LABELS}
    sure = [d for d in both if a[d] in LABELS and b[d] in LABELS]
    n = len(sure)
    po = sum(a[d] == b[d] for d in sure) / n if n else 0.0
    pa, pb = (sum(x[d] == "PASS" for d in sure) / n if n else 0.0 for x in (a, b))
    pe = pa * pb + (1 - pa) * (1 - pb)
    have = {v: sum(x == v for x in agreed.values()) for v in LABELS.values()}
    return {"agreed": agreed, "disputed": [d for d in both if d not in agreed], "missing": [d for d in examples if d not in a or d not in b],
            "kappa": round((po - pe) / (1 - pe), 4) if n and pe < 1 else None, "still_needed": {k: max(0, NEEDED[k] - have[k]) for k in NEEDED}}


def sheet_answers(family: str, text: str) -> dict[str, str]:
    """{example: answer} of the file a labelling sheet saves. It names no person, and a file that does is refused."""
    def once(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        if len(out := dict(pairs)) != len(pairs):
            raise ValueError("a name stands in it twice")
        return out
    try:
        d = json.loads(text, object_pairs_hook=once)
        if set(d) != {"family", "answers"} or d["family"] != family or not all(isinstance(v, str) for v in d["answers"].values()):
            raise ValueError("it names exactly family and answers, of the family that was signed")
        return dict(d["answers"])
    except (ValueError, TypeError, AttributeError, RecursionError) as e:
        raise ValidationError(f"not the answers of a labelling sheet: {e}") from None


def rounds(examples: Mapping[str, Any], files: Sequence[tuple[str, Mapping[str, str]]], *, accepted: int = 0) -> dict[str, Any]:
    """Where the labelling stands after these files of answers, [(person, answers)] in the order they were given: {answers: {person: {digest: answer}},
    missing: n, again: [digest], kappa, left_out: n}. The last three are there once two people answered; the labels are ready when nothing is
    missing or asked again. A file that breaks the rules is refused: a third person, or an answer given before, which only a difference between the two
    opens again, once. `accepted`: so many of the first files were held against the rules when they came."""
    told: dict[str, list[dict[str, str]]] = {}

    def now() -> dict[str, dict[str, str]]:
        return {who: {d: v for a in given for d, v in a.items()} for who, given in told.items()}
    for n, (who, mine) in enumerate(files):
        agreement(examples, mine, {})                                       # every answer is about an example of the file, and is one of the three
        if not mine:
            raise ValidationError("the file holds no answer")
        if who not in told and len(told) == 2:
            raise PolicyDenied(f"these examples are labelled by two people already: {', '.join(sorted(told))}")
        had, said, other = told.setdefault(who, []), now(), next((x for x in told if x != who), None)
        open_ = set(agreement(examples, said[who], said[other])["disputed"]) if other else set()
        again = [d for d in mine if d in said[who] and (d not in open_ or sum(d in a for a in had) > 1)]
        if again and n >= accepted:
            raise PolicyDenied(f"you answered {len(again)} of these examples before; only what the two of you see differently is asked again, once")
        had.append(dict(mine))
    out: dict[str, Any] = {"answers": now()}
    if len(told) == 2:
        got = agreement(examples, *out["answers"].values())
        out |= {"missing": len(got["missing"]), "kappa": got["kappa"], "left_out": len(got["disputed"]),
                "again": [d for d in got["disputed"] if any(sum(d in a for a in given) < 2 for given in told.values())]}
    return out


def independence_problem(target: Mapping[str, Any], entries: Iterable[Mapping[str, Any]]) -> str | None:
    """Why this statement of the owner does not document that a labeller neither wrote nor chose the examples; None: it does (CR-0170 point 5). `target`:
    {family, examples, labeller, written_by, chosen_by, reason}, the names of everybody who did, separated by commas. `entries`: the register, which says
    under which names one person goes."""
    if set(target) != {"family", "examples", "labeller", "written_by", "chosen_by", "reason"} or not all(isinstance(v, str) and one_person(v) for v in target.values()):
        raise ValidationError("the owner's statement on a labeller names exactly family, examples, labeller, written_by, chosen_by and reason, none of them empty")
    entries, who = list(entries), target["labeller"]
    mine = {person_of(e) for e in entries if named_in(e["identity"], [who])} - {""}
    if not mine:
        return f"the register does not say which person holds the key of {who} (the owner adds 'person' to the entry)"
    for what, did in (("written_by", "wrote"), ("chosen_by", "chose")):
        names = [n for n in target[what].split(",") if one_person(n)]
        if not names:
            raise ValidationError(f"{what} names who {did} the examples")
        for n in names:
            if named_in(n, [who, *mine]) or mine & {person_of(e) for e in entries if named_in(e["identity"], [n])}:
                return f"{who} {did} examples of this file: a labeller neither writes nor chooses what they label"
    return None


def register_labels(registry: JudgeRegistry, examples: Mapping[str, Mapping[str, Any]], answers: Sequence[tuple[Mapping[str, str], Mapping[str, str]]]) -> list[str]:
    """`answers`: [(the signed-in person, their answers)] of exactly two people. Returns the two item sets. Who they are is the caller's
    authentication; that they are registered people with a labeller role is checked by the registry."""
    if len(answers) != 2 or answers[0][0].get("id") == answers[1][0].get("id"):
        raise ValidationError("the examples are labelled by two different people")
    got = agreement(examples, answers[0][1], answers[1][1])
    if got["missing"]:
        raise ValidationError(f"{len(got['missing'])} examples are not answered by both people")
    # by label first, so that both people's sets hold both kinds
    order = sorted(got["agreed"], key=lambda d: (got["agreed"][d], d))
    halves = [order[0::2], order[1::2]]
    if not all(halves):
        raise ValidationError("the two people agree on too few examples")
    held = {(r.record["labelled_by"]["id"], tuple((i["content_digest"], i["label"]) for i in r.record["items"])): r.id for r in registry.records("item_set")}
    out = []
    for (who, _), half in zip(answers, halves):                             # repeated after a crash, it registers only what is not there yet
        out.append(held.get((str(who["id"]), tuple((d, got["agreed"][d]) for d in half))) or registry.register_calibration_items(
            [{"id": d[7:23], "content_digest": d, "label": got["agreed"][d],
              **({"risk_class": examples[d]["risk_class"]} if examples[d].get("risk_class") else {})} for d in half], who))
    return out


# ---------------------------------------------------------------- the blind run
def _ready(registry: JudgeRegistry, family: str, judge: Mapping[str, Any], sets: Sequence[str]) -> list[dict[str, Any]]:
    """The items of the sets, when a run on them could calibrate this judge."""
    recs = [registry.get(s) for s in sets]
    if not recs or any(r is None or r.kind != "item_set" for r in recs) or len(set(sets)) != len(sets):
        raise ValidationError("a calibration runs on registered item sets, each named once")
    if len({r.record["labelled_by"]["id"] for r in recs}) < 2:
        raise ValidationError("the item sets are labelled by one person; a calibration needs two")
    items = [i for r in recs for i in r.record["items"]]
    have = {v: sum(i["label"] == v for i in items) for v in NEEDED}
    if short := {k: NEEDED[k] - have[k] for k in NEEDED if have[k] < NEEDED[k]}:
        raise ValidationError(f"too few examples for the policy's bounds; missing {short}")
    mine = [r for r in registry.records("report") if judge_identity(r.record.get("judge")) == judge_identity(judge)
            and str(r.record.get("rubric_family")).casefold() == family.casefold()]
    if {d for r in mine for d in r.record.get("item_digests", [])} & {i["content_digest"] for i in items}:
        raise ValidationError("this judge has seen some of these examples in an earlier calibration; label new ones")
    return items


def run_calibration(registry: JudgeRegistry, *, family: str, judge: Mapping[str, Any], item_sets: Sequence[str], content_of: Callable[[str], Mapping[str, Any]],
                    ask: Callable[[Mapping[str, Any]], str], thresholds: Mapping[str, float] | None = None) -> str:
    """Ask the judge about every item and record the calibration report; returns its id. `ask(content)` answers PASS or FAIL; anything else is an
    abstention. An exception of `ask` (no provider, no budget) ends the run without a report: a half-asked judge is neither good nor bad."""
    if registry.enabled_phase < CALIBRATED_JUDGE_FROM_PHASE:
        raise Unavailable(f"judges are calibrated from phase {CALIBRATED_JUDGE_FROM_PHASE} on; the runtime phase is {registry.enabled_phase}")
    if registry.seal_ok is not None and registry.seal is None:
        raise Unavailable("the project has no session of the verification controller that signs: a report would count for nothing, and every question costs money")
    items = _ready(registry, family, judge, item_sets)
    contents = {i["content_digest"]: content_of(i["content_digest"]) for i in items}
    if wrong := [d for d, c in contents.items() if example_digest(c) != d]:
        raise ValidationError(f"{len(wrong)} examples are not the ones that were labelled")
    order = list(items)
    random.Random(secrets.randbits(64)).shuffle(order)
    said = {i["content_digest"]: str(ask(contents[i["content_digest"]])) for i in order}

    def count(rows: Iterable[Mapping[str, Any]]) -> dict[str, int]:
        c = dict.fromkeys(COUNT_KEYS, 0)
        for i in rows:
            v = said[i["content_digest"]]
            c["abstain" if v not in LABELS else {("POSITIVE", "PASS"): "tp", ("POSITIVE", "FAIL"): "fn", ("NEGATIVE", "PASS"): "fp"}.get((i["label"], v), "tn")] += 1
        return c
    by_class = {}
    for rc in sorted({i["risk_class"] for i in items if i.get("risk_class")}):
        c = count(i for i in items if i.get("risk_class") == rc)
        by_class[rc] = {"decided": sum(c.values()) - c["abstain"], "abstain": c["abstain"], "confusion": {k: c[k] for k in ("tp", "fn", "fp", "tn")}}
    if registry.engine is not None:
        rid = new_id("art")
        registry.engine.put_record(RUN, rid, {"rubric_family": family, "judge": dict(judge), "item_sets": list(item_sets), "at": registry.clock(),
                                              "answers": [{"content_digest": d, "said": v[:40]} for d, v in sorted(said.items())]},
                                   project_id=registry.project_id, actor=dict(registry.controller), idempotency_key=rid)
    return registry.calibrate(family, judge, count(items), dict(thresholds or {}),
                              {"item_sets": list(item_sets), **({"coverage_by_risk_class": by_class} if by_class else {})})


# ---------------------------------------------------------------- the sheet
_PAGE = """<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>__TITLE__</title>
<style>:root{color-scheme:light dark}body{font:17px/1.5 system-ui,sans-serif;max-width:46rem;margin:0 auto;padding:1rem 1rem 6rem}
section{border-top:1px solid #8886;padding:1rem 0}h1{font-size:1.4rem}h2{font-size:1rem;margin:0 0 .5rem}h3{font-size:.85rem;margin:.6rem 0 0;opacity:.75}
pre{white-space:pre-wrap;overflow-wrap:anywhere;font:inherit;margin:.1rem 0}label{display:inline-block;padding:.5rem 1rem .5rem 0}
footer{position:fixed;inset:auto 0 0 0;background:Canvas;border-top:1px solid #8886;padding:.7rem 1rem}button{font:inherit;padding:.5rem 1rem}</style>
<h1>__TITLE__</h1><p>__QUESTION__</p><p>Please answer alone and do not compare answers with the other person before both are done. Choose "Not sure" when you
cannot decide. Your answers are kept in this browser until you save them as a file.</p><main></main>
<footer><button id="save">Save my answers as a file</button> <span id="left"></span></footer>
<script id="data" type="application/json">__DATA__</script><script>
const D=JSON.parse(document.getElementById('data').textContent),K='labels:'+D.sheet;let A={};try{A=JSON.parse(localStorage.getItem(K)||'{}')}catch(e){}
const main=document.querySelector('main'),left=document.getElementById('left');
function count(){const n=D.examples.filter(e=>!A[e.id]).length;left.textContent=n?n+' of '+D.examples.length+' left':'All answered'}
D.examples.forEach((e,i)=>{const s=document.createElement('section'),h=document.createElement('h2');h.textContent='Example '+(i+1);s.append(h);
for(const [t,x] of Object.entries(e.content)){const a=document.createElement('h3'),p=document.createElement('pre');a.textContent=t;p.textContent=x;s.append(a,p)}
for(const [v,t] of [['PASS','Yes'],['FAIL','No'],['UNSURE','Not sure']]){const l=document.createElement('label'),r=document.createElement('input');r.type='radio';r.value=v;
r.name=e.id;r.checked=A[e.id]===v;r.onchange=()=>{A[e.id]=v;try{localStorage.setItem(K,JSON.stringify(A))}catch(e){}count()};l.append(r,' '+t);s.append(l)}main.append(s)});
document.getElementById('save').onclick=()=>{const a=document.createElement('a');a.href=URL.createObjectURL(new Blob([JSON.stringify({family:D.family,answers:A},null,1)],{type:'application/json'}));
a.download='answers-'+D.family+'-'+D.person+'.json';a.click()};count()</script></html>"""


def sheet(family: str, question: str, examples: Mapping[str, Mapping[str, Any]], person: int, *, only: Iterable[str] | None = None) -> str:
    """One person's page. Each person gets an order of their own; `only`: the disputed examples of the second round."""
    ids = sorted(examples if only is None else only)
    random.Random(f"{family}:{person}").shuffle(ids)
    data = {"family": family, "person": person, "sheet": bytes_digest(canonical_json([family, person, ids]))[7:23],
            "examples": [{"id": d, "content": dict(examples[d]["content"])} for d in ids]}
    text = json.dumps(data, ensure_ascii=False).replace("<", "\\u003c")
    fill = {"__TITLE__": html.escape(f"{family.replace('_', ' ').capitalize()}, person {person}"), "__QUESTION__": html.escape(question), "__DATA__": text}
    page = _PAGE
    for k in ("__TITLE__", "__QUESTION__", "__DATA__"):
        page = page.replace(k, fill[k])
    return page


def main(argv: Sequence[str]) -> int:
    if len(argv) == 3 and argv[0] == "sheet":
        family, question, examples = load_examples(documents.read(argv[1], "the example file"))
        Path(argv[2]).mkdir(parents=True, exist_ok=True)
        for person in (1, 2):
            to = Path(argv[2], f"{family}-person-{person}.html")
            to.write_text(sheet(family, question, examples, person), encoding="utf-8")
            print(to)
        return 0
    if len(argv) == 4 and argv[0] == "check":
        family, _, examples = load_examples(documents.read(argv[1], "the example file"))
        files = [documents.read(p, "the answers in") for p in argv[2:]]
        for p, f in zip(argv[2:], files):
            if f.get("family") != family or not isinstance(f.get("answers"), Mapping):
                raise ValidationError(f"{p} is not about {family}, or holds no answers")
        got = agreement(examples, *(f["answers"] for f in files))
        print(json.dumps({"agreed": len(got["agreed"]), "disputed": len(got["disputed"]), "not answered by both": len(got["missing"]),
                          "kappa of the two people": got["kappa"], "still needed": got["still_needed"]}, indent=1))
        return 0 if not got["missing"] and not any(got["still_needed"].values()) else 1
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
