"""Whether the prose of a design states a fact of a case's reference, states its contrary, or cannot be decided (asmh.arch.design_content).

A postcondition or an error condition is text, so a word in it proves nothing: "never the median" names the median. This module reads
the small part of such text that can be decided by rule and compares it with FACTS the reference states as data:

  {"status": 201}                          the HTTP status of the answer
  {"means": "stored", "of": rx}            a meaning of MEANINGS (its words and their opposites); `of`: what the sentence must be about; `instead`: more
                                           words for the contrary
  {"word": "ACCEPT", "instead": rx}        the literal answer of a protocol, and what would be another answer
  {"computes": [[input, value], ...]}      the function the text names, in words or as a formula (asmh.arch.design_formula), is CALCULATED on the inputs and
                                           must give the values; "for odd n" and "for even n" are two parts, which together must cover the inputs
  {"rule": [[x, y], [x, {"not": y}]], "limit": n}   "two approvers above 500 EUR" is evaluated at x; `limit`: the number behind "the limit";
                                           `except`: what is counted beside it ("from two departments")
  {"value": 10, "unit": rx, "except": rx}  a number with its unit; `except`: words of another row of the same table
  {"sequence": [a, b, c]}                  the order in which the text names the steps
  {"any": [fact, ...]}                     one of them is enough; none may be contradicted
  "defers": rx  (rule, value, sequence)    the source that holds the value may be named instead of the value
  "otherwise": rx  (any fact)              what may not be answered for the other class of input ("an expense without an amount is stored")

`told` answers (shown, contradictions). A sentence about another class of input ("an expense without an amount is not stored") says nothing
about the case's own, a hedged one ("may be stored") nothing at all. TEXT THAT CANNOT BE DECIDED IS NOT SHOWN: a right design in words this
module does not know is refused with the fact it did not find, never passed.

`reading` decides a condition about one thing: PRESENT, ABSENT, INVALID or None. "has no amount", "the amount is required" (as an error)
and "is not given" are ABSENT, "is not missing" is PRESENT.

Sentences come from asmh.req's request extractor (`request_statements`). Its negation flag is one bit for a whole clause, which cannot tell
"never lost" from "never stored"; here a clause's negations are counted against the word they govern.

No domain is named here: the names of what a case is about (`things`: "expense", "order") come with the case, wherever a sentence must
tell them from a general word ("no expense", "one line per order").

TRUST: text the designer wrote, compared with data the author of the case wrote. No model is asked and nothing is executed. Limits: English,
one fact per clause, and the vocabulary below. It decides whether a statement CONTRADICTS the case, not whether the design is good."""
from __future__ import annotations

import re
import statistics
from functools import lru_cache
from typing import Any, Callable, Iterable, Mapping, Sequence

from .design_formula import Formula, replace

PRESENT, ABSENT, INVALID = "PRESENT", "ABSENT", "INVALID"
MAX_TEXT = 2000                                                      # a longer statement is not read; it counts as a contradiction, never as shown
FACTS = ("status", "means", "word", "computes", "rule", "value", "sequence", "any")

# ------------------------------------------------------------------------------------------------ sentences, clauses, polarity
_NEG = re.compile(r"\b(?:no|not|never|none|nothing|nobody|without|nowhere|hardly|refus(?:e|es|ed|ing)|fail(?:s|ed)?|instead of|rather than|in (?:place|lieu) of|other than|forbidden|prohibited"
                  r"|prevent\w*|avoid\w*|declin\w*|den(?:y|ies|ied)|exclud\w*)\b", re.I)
_HEDGE = re.compile(r"\b(?:may|might|could|sometimes|maybe|perhaps|possibly|probably|usually|often|occasionally|randomly|tries|try|attempts?|optionally|"
                    r"some of|most of|if possible|best effort)\b", re.I)
_IDIOM = re.compile(r"\bnot only\b|\bno later than\b|\bnothing (?:else|but)\b|\bno (?:other|further)\b|\b(?:only|exactly|just) once\b|\b(?:the )?(?:newest|latest"
                    r"|oldest|earliest|largest|smallest|most recent|highest|lowest) (?:ones? )?(?:first|last)\b|\b(?:sorted|ordered) (?:by|from) [^,;.]*", re.I)
_CLAUSE = re.compile(r",\s+(?:and\s+|but\s+|then\s+)?|\s+(?:and then|and|but|while|whereas|although|yet)\s+|\s+[-\u2013\u2014]+\s+", re.I)


def _plain(text: Any) -> str:
    t = re.sub(r"[\u2018\u2019]", "'", " ".join(str(text).split()))
    t = re.sub(r"\bcan(?:not|'t)\b", "can not", re.sub(r"\bwon't\b", "will not", t, flags=re.I), flags=re.I)
    t = re.sub(r"(?<=\w)n't\b", " not", t)
    t = re.sub(r"\bno \w+(?:, (?:no )?\w+)*,? (?:or|and|nor) (?:no )?(\w+)\b", r"no \1", t, flags=re.I)              # "no id, name or order is ever stored"
    t = re.sub(r"\bneither\b", "not", re.sub(r",?\s+nor\b", ", not", t, flags=re.I), flags=re.I)
    return re.sub(r"\bno longer\b|\b(?:anything|everything|all) but\b", "not", t, flags=re.I)


def sentences(texts: Iterable[Any], colon: bool = True) -> list[str]:
    """`colon`: "x: y" is two statements; a value is read with the name before its colon."""
    from asmh.req.api import request_statements
    return [p for t in texts for s in request_statements(_plain(t)) for p in re.split(r"(?<!:):(?!:)\s+" if colon else r"\n", s["text"].rstrip(".")) if p.strip()]


def _sign(clause: str, yes: str, no: str) -> int:
    """+1: the clause affirms, -1: it denies, 0: it does not speak of it. The last word of either list is the predicate."""
    found = [(m.start(), -m.end(), -1, m) for m in re.finditer(no, clause, re.I)] if no else []
    found += [(m.start(), -m.end(), 1, m) for m in re.finditer(yes, clause, re.I) if not any(a <= m.start() < -b for a, b, _, _ in found)]
    if not found:
        return 0
    start, end, base, _ = max(found, key=lambda x: (x[0], -x[1]))
    after = re.search(r"\b(?:is|are|was|were|be|been|do|does|did|will|can|has|have|gets?)\s+(?:never|not)\b|\bnowhere\b", clause[-end:], re.I)
    n = len(_NEG.findall(clause[:start])) + bool(after)
    return base * (-1) ** n


# ------------------------------------------------------------------------------------------------ conditions
_ABSENT = re.compile(r"\b(?:missing|absent|lack(?:s|ing)?|omitted|omits?|left out|without|no|none|nothing|nobody|(?<!non-)empty|unknown|incomplete|null|undefined|unset|blank"
                     r"|non-?existent|un(?:attached|registered|specified|stored|identified)|de(?:registered|tached)|disconnected|released|forgotten|gone)\b", re.I)
_NOT = re.compile(r"\b(?:not|never|fail(?:s|ed)? to)\b", re.I)
_PRESENT = re.compile(r"\b(?:has|have|had|holds?|contains?|includes?|carr(?:y|ies)|with|present|given|exists?|known|attach(?:es|ed)?|registered|found|stored|set|supplied|knows?|recogni[sz]\w*"
                      r"|provided|sent|specified|filled|complete|available|non-?empty|there (?:is|are))\b", re.I)
_BAD = re.compile(r"\b(?:invalid|malformed|not valid|not well-?formed|violat\w*|wrong|unreadable|non-?numeric|not (?:an? )?(?:\w+ )?(?:number|numeric|integer|decimal)|fail\w* validation|validation (?:fail\w*|error)"
                  r"|(?:does|do) not (?:match|conform|fit|satisfy|validate|pass|meet)|not (?:conform\w*|match\w*))\b", re.I)
_GOOD = re.compile(r"\b(?:valid|well-?formed|conforms?|matches|(?:an? )?(?:number|numeric|integer|decimal))\b", re.I)
_PART = r"\b(?:required|mandatory|needed)? ?(?:field|attribute|propert(?:y|ies)|parameter|value|member|data)s?\b"
_CMP = (("<=", r"at most|at or (?:below|under)|up to(?: and including)?|(?:less|lower|smaller) than or equal to|no more than|not (?:above|over|more than|greater than|exceed\w*)|<=|\u2264|until"),
        (">=", r"at least|at or (?:above|over)|(?:greater|more|larger|higher) than or equal to|starting (?:at|from)|no less than|not (?:below|under|less than)|>=|\u2265|from|minimum of"),
        (">", r"above|over|exceed(?:s|ing)?|more than|greater than|higher than|larger than|bigger than|beyond|pass(?:es|ed)?|surpass\w*|>"),
        ("<", r"below|under|less than|fewer than|smaller than|lower than|<"),
        ("==", r"of|for|at|equals?|equal to|==?|exactly|is"))
_HOLDS: dict[str, Callable[[float, float], bool]] = {"<=": lambda a, b: a <= b, ">=": lambda a, b: a >= b, ">": lambda a, b: a > b, "<": lambda a, b: a < b,
                                                    "==": lambda a, b: a == b}
_WORDS = {w: n for n, ws in enumerate(("zero no none nobody", "one single", "two second", "three", "four", "five", "six", "seven", "eight", "nine", "ten"))
          for w in ws.split()}
_NUM = r"\d+(?:[.,]\d+)?"


def _number(text: str) -> float:
    return float(_WORDS[text.lower()]) if text.lower() in _WORDS else float(re.sub(r",(?=\d{3}\b)", "", text).replace(",", "."))


def _comparison(text: str, limit: float | None = None, last: float | None = None) -> tuple[str, float] | None:
    """The first comparison in the text: ("above the limit", limit 500) is (">", 500); "none above" compares with the `last` number."""
    best = None
    for op, rx in _CMP:
        for m in re.finditer(rf"(?<!\w)(?:{rx})(?!\w)\s*(?:(?:the|an?|owner's|confirmed|policy's|given|stated|configured|amounts?|of|EUR|€|this|that)\s+)*(?:({_NUM})|(?:\w+ )?(limit|threshold)\b)?",
                             text, re.I):
            to = _number(m.group(1)) if m.group(1) else limit if m.group(2) else last if op != "==" and re.match(r"\s*(?:it|that|this)?\s*$", text[m.end():]) else None
            if to is not None and (best is None or (op == "==", m.start()) < best[0]):     # "is 2 above 500": the threshold, not the equality
                best = ((op == "==", m.start()), op, to)
    return best and best[1:]


def reading(condition: Any, about: str, whole: str = "", given: Any = None) -> set[str]:
    """What a condition says about one thing (`about`: an expression for its names; `whole`: for what carries it, a request or a record).
    `given`: the case's own value; a comparison is PRESENT when that value meets it. Empty: nothing that can be decided; a text too long to read
    is everything at once, so an error with it is refused."""
    if len(str(condition)) > MAX_TEXT:
        return {PRESENT, ABSENT, INVALID}
    text, out, many = _plain(condition), set(), isinstance(given, (list, tuple))
    if whole and re.fullmatch(rf"\W*(?:in|on|for|when|if)?\W*(?:always|(?:for )?(?:the|an?|any|every|each|all)?\s*(?:{whole})s?(?:\s+(?:is|was|are|were))?"
                              rf"(?:\s+(?:sent|stored|received|made|submitted|posted|accepted|complete|valid|well-?formed))?)\W*", text, re.I):
        return {PRESENT}
    if re.fullmatch(r"\W*(?:there (?:is|are|were|was) )?(?:none|nothing|no such \w+)(?: (?:stored|there|yet|is stored|was stored|exists?))*\W*", text, re.I):
        return {ABSENT}
    if many:                                                         # the size of a list says whether there is anything in it
        text = re.sub(r"(?:(?:(?:is|are|has|of)\s+)*(?:==?\s*0\b|<\s*1\b|<=\s*0\b)|\b(?:is |are |of )?(?:zero|0)\b|\b(?:fewer|less) than (?:one|1)\b)(?! or more)", " empty ",
                      re.sub(r">\s*0\b|>=\s*1\b|!=\s*0\b|\b(?:greater|more|larger) than (?:zero|0)\b|\bat least (?:one|1)\b|\b(?:one|1) or more\b", " non-empty ", text))
    subject, generic = bool(re.search(about, text, re.I)), bool(whole and re.search(
        rf"{_PART}|\b(?:{whole}|body|payload|input)\b[^,;]*\b(?:in)?(?:complete|empty|missing|absent|valid)\b|\b(?:empty|missing|no|incomplete|invalid|valid|complete)\s+"
        rf"(?:{whole}|body|payload|input)\b|validation|schema", text, re.I))
    if not subject and not generic:
        return out
    for alternative in re.split(r"\s+or\s+|/", text):
        got = set()
        for part in re.split(r",\s+|\s+(?:and|but)\s+|[;()]|(?<!:):\s+", alternative):
            if _BAD.search(part):
                got.add(INVALID)
                continue
            part = re.sub(r"\bpositive\b", " > 0 ", re.sub(r"\bnegative\b", " < 0 ", re.sub(r"\bnot positive\b", " <= 0 ", part, flags=re.I), flags=re.I), flags=re.I)
            if not many and isinstance(given, (int, float)) and (c := _comparison(part)) and not re.search(r"\bat least (?:one|1)\b", part):
                must = re.search(r"\b(?:must|shall|should|has to|have to)\b", part, re.I)
                if _HOLDS[c[0]](given, c[1]) is not bool(must):
                    got.add(PRESENT)
                continue
            odd = (len(_ABSENT.findall(part)) + len(_NOT.findall(part))) % 2
            some = _ABSENT.search(part) or _NOT.search(part)
            is_ = ABSENT if odd else PRESENT if some or _PRESENT.search(part) or _GOOD.search(part) else None
            if odd and not _ABSENT.search(part) and not _PRESENT.search(part):
                is_ = None                                           # "is not positive": says nothing about its being there
            if re.search(r"\b(?:must|shall|should|has to|have to|needs? to)\b", part, re.I):
                is_ = {ABSENT: PRESENT, PRESENT: ABSENT}.get(is_ or "")
            elif not some and re.search(r"\b(?:is|are|was) (?:required|mandatory|needed|expected|necessary)\b|\b(?:requires?|needs?|expects?)\b", part, re.I):
                is_ = ABSENT                                         # an error that names a requirement is raised when it is not met
            if is_:
                got.add(is_)
        out |= {ABSENT} if ABSENT in got else got
    return out


_IF = re.compile(r"\b(only (?:if|when)|if|when(?:ever)?|unless|in case(?: of)?|as long as|provided(?: that)?|(?:otherwise|else)(?=()))\b\s*((?(2)|[^,;]*?))(?(2)|(?=,\s|;|$|\s+(?:and|but)\s+[^,;]*\botherwise\b"
                 r"|\s+then\s))", re.I)
_NOUN = re.compile(r"^(?:\W*(?:HTTP\s+)?\d{3}\s+)?(.*?\b(?:without|with no|with an? (?:empty|unknown|invalid|missing)|having no|that (?:has|have|is|was|did|does)|whose|which|lacking|missing"
                   r"|unknown|empty|invalid|incomplete|unattached|never attached|not attached)\b.*?)\s+(?:(?:is|are|gets?|gives?|returns?|answers?|fails?|leads?|yields?|raises?|throws?"
                   r"|receives?|causes?|makes?|has|have)\b)(?! (?:no|missing|unknown|empty|attached)\b)", re.I)
_FOR = re.compile(r"\b(?:for|on|with|given|from) ((?:an?|the|any|every|each) (?:\w+ )?(?:without|with no|empty|unknown|missing|incomplete|unattached|lacking|\w+ (?:without|with no"
                  r"|that (?:is|was|has|does|did) (?:not|never|no|empty|unknown|missing)))\b(?:\s+(?:an?\s+|the\s+)?\w+)?|no \w+)", re.I)
_FAILED = re.compile(r"\b(?:fail(?:s|ed|ure)?|errors?|(?:is|was) (?:rejected|refused|not (?:possible|successful))|unavailable|tim(?:es|ed) out|goes wrong)\b", re.I)
_TRIGGER = re.compile(r"\b(?:call(?:s|ed)?|request(?:s|ed)?|sen(?:d|ds|t)|post(?:s|ed)?|submit(?:s|ted)?|press(?:es|ed)?|receiv\w+|ask(?:s|ed)?|success\w*|click\w*|arriv\w+|answer(?:s|ed)?|respon\w+|return(?:s|ed)?|repl(?:y|ies|ied))\b", re.I)


def _parted(sentence: str) -> list[str]:
    """"A if x, B otherwise" is two statements."""
    m = re.search(r"(?:,|;|\band\b)\s*(?=(?:(?!,|;|\band\b).)*\b(?:otherwise|else)\b)", sentence, re.I)
    return [p for p in (sentence[:m.start()], sentence[m.end():]) if p.strip()] if m else [sentence]


def _scoped(sentence: str, case: Mapping[str, Any] | None, before: str | None = "") -> tuple[str, str | None]:
    """(the statement without its condition, the class of input it speaks of): "" the case's own or any, "OTHER", None: a condition nobody can
    decide. `before`: the class of the statement before it, for "otherwise"."""
    about = (lambda t: reading(t, case["of"], case.get("in", ""), case.get("given"))) if case else (lambda t: set())  # noqa: E731
    mine = (case or {}).get("is", PRESENT)
    if m := _FOR.search(sentence):
        got = about(m.group(1))
        if got and mine not in got:
            return sentence[:m.start()] + sentence[m.end():], "OTHER"
    conds, rest = [(m.group(1).lower(), m.group(3)) for m in _IF.finditer(sentence)], _IF.sub(" ", sentence)
    if not conds and (m := _NOUN.match(sentence)):
        got = about(m.group(1))
        if got and mine not in got:
            return sentence[m.end(1):], "OTHER"
        return sentence, ""
    if not conds:
        return sentence, ""
    word, cond = conds[0]
    if word in ("otherwise", "else"):
        return rest, {"OTHER": "", "": "OTHER"}.get(before or "", None) if before is not None else None
    got = about(cond)
    if word == "unless":
        got = {{ABSENT: PRESENT, PRESENT: ABSENT, INVALID: PRESENT}[g] for g in got}
    if not got and case and case.get("also") and re.search(case["also"], cond, re.I) and not _NEG.search(cond):
        got = {mine}
    if not got and _FAILED.search(cond) and word != "unless":
        return rest, "OTHER"
    if got:
        return rest, "" if mine in got else "OTHER"
    return rest, "" if _TRIGGER.search(cond) and not _NEG.search(cond) else None


# ------------------------------------------------------------------------------------------------ meanings
_GONE = (r"dropp?\w*|delet\w*|discard\w*|lost|los(?:e|es|s|ing)|remov\w*|forg[eo]t\w*|thrown away|throws? away|ignor\w*|rolled back|temporar\w*|eras\w*|vanish\w*|expir\w*"
         r"|disappear\w*|reject\w*|until|(?:for|during) (?:this|the|that|one|a single) \w+ only|only (?:for|during|while|until)|left to (?:the|its|a) \w+|another \w+'s")
_STORED = (r"stor(?:e|es|ing|age)|stored(?! (?:record|one|item|entr|value|@)\w*)|sav(?:e|es|ed)|persist\w*|recorded|records|creat\w*|kept|keeps?|add(?:s|ed)|insert\w*|retain\w*|surviv\w*|writ(?:es|ten)|committed"
           r"|new \w*\s?(?:record|entry|row)|(?:be|is|are) (?:then |later |still )?(?:read|found|listed|fetched|retrieved)|exists?|remains?|stays?")
MEANINGS: dict[str, tuple[str, str]] = {                             # name: (words that say it, words that say the contrary); @: the case's things
    "stored": (rf"\b(?:{_STORED})\b", rf"\b(?:{_GONE})\b"),
    "kept": (rf"\b(?:{_STORED}|same|identical|unchanged|equals?|as (?:it was )?(?:submitted|sent|accepted|entered)|submitted with|(?:holds?|contains?|has|gives?|shows?) (?:exactly |only )?(?:what|the (?:submitted|sent|entered|accepted|id|amount)))\b",
             rf"\b(?:{_GONE}|chang(?:e|es|ed|ing)|alter\w*|differ\w*|another|other|overwrit\w*|replac\w*|modif\w*|round(?:ed|s)|truncat\w*|halv\w*|doubled?|(?<!above )(?<!than )zero)\b"),
    "identified": (r"\bunique\w*\b|\b404\b|\bnot found\b", r"\bduplicat\w*|\bshar(?:e|es|ed) (?:an? |one |the )?(?:same )?id\w*"),
    "complete": (r"\b(?:every|all|each|both|complete|entire|whole|full|per|the stored \w+s|(?:contains?|lists?|returns?|shows?|gets?) the \w+s)\b",
                 r"\b(?:only|just|newest|latest|oldest|first|last|empty|some|single|one of|missing|left out|leaves? out|omit\w*|skip\w*|hid(?:es?|den)|except|at most|up to|limited|half|(?:stored|individual|single|submitted) \w+ (?:is|are) not (?:included|listed|shown|returned|part)"
                 r"|twice|duplicat\w*|none|subset|sample|partial\w*|truncat\w*|without (?:the|their|its) \w+|whose \w+ (?:is|are)|(?:older|newer|younger|larger|smaller) than|(?:above|below|under|over) \d+|every (?:second|other|third)|of the (?:previous|last|past|current|same|first|next) \w+|no (?:stored |other )?(?:@)s?)\b"),
    "line_each": (r"\bas many (?:\w+ )?(?:line|row|record)s as\b|\b(?:one|a|1|own|single|separate) (?:\w+ )?(?:line|row|record)s? (?:of \w+ )?(?:for|per|of|with) (?:each|every|per|any|(?:stored )?(?:@)\b)|\b(?:each|every|per) [^,;]*\b(?:one|own"
                  r"|1|single|a|separate) (?:\w+ )?(?:line|row|record)\b|\bone (?:per|for each|for every) (?:stored )?(?:@)\b|\bone (?:\w+ )?(?:per|on each|on every|in each) (?:line|row)\b|\b(?:line|row|record) (?:for|per) (?:each|every)?",
                  r"\b(?:one|a|1|single) (?:\w+ )?(?:line|row|record) [^,;]*\b(?:all|together|both)\b|\b(?:two|three|several|(?<!as )many|no|[02-9]) (?:\w+ )?(?:line|row|record)s?\b"
                  r"|\bevery (?:second|other)\b|\bonly\b|\bexcept\b|\bhalf\b|\btwice\b"),
    "different": (r"\b(?:different|distinct|separate|two|differ|differing|various)\b", r"\b(?:same|one|single|identical|shared|equal)\b"),
    "shown": (r"\b(?:show\w*|display\w*|sees?|appear\w*|present\w*|render\w*|visible|print\w*|reads?|tells?|contains?)\b", r"\b(?:hid(?:es?|den)|conceal\w*|omit\w*|blank|remov\w*|mask\w*)\b"),
    "attached": (r"\b(?:attached|registered|connected|active)\b", r"\b(?:detached|deregistered|unregistered|disconnected|released|idle|refused|rejected)\b"),
    "detached": (r"\b(?:detached|deregistered|unregistered|disconnected|released|idle|removed|forgotten|gone)\b", r"\b(?:attached|registered|connected|active)\b"),
    "up": (r"\b(?:up|running|runs|alive|healthy|available)\b", r"\b(?:down|stopped|dead|unavailable|offline|broken|unhealthy)\b"),
    "returned": (r"\b(?:holds?|contains?|returns?|returned|carr(?:y|ies)|gives?|read|found|with|answers?)\b", r"\b(?:empty|without|another|other|deleted|different)\b"),
    "counted": (r"\b(?:plus|after|from|since|later|add(?:s|ed|ing)?|counted|counts|beg[aiu]n\w*|start(?:s|ed) (?:on|at|from)|over|forward|elapsed)\b|\+",
                r"\b(?:minus|before|earlier|subtract\w*|less|prior|today|now|current|regardless|ignor\w*|independent\w*)\b|(?<=\s)-(?=\s)")}


@lru_cache(maxsize=256)
def _about(text: str, things: tuple[str, ...]) -> str:
    """An expression with the case's things in place of @ (without any, nothing is one)."""
    return text.replace("@", "|".join(map(re.escape, things)) or "(?!)")


def _clauses(sentence: str) -> list[str]:
    return [c for c in _CLAUSE.split(_IDIOM.sub(" ", sentence)) if c and c.strip()]


def _polar(sentence: str, yes: str, no: str) -> set[int]:
    """The signs of its clauses; a hedged clause has none."""
    return {_sign(c, yes, no) for c in _clauses(sentence) if not _HEDGE.search(c)} - {0}


# ------------------------------------------------------------------------------------------------ a function named in prose
def _middle(xs: list[float]) -> float:
    return statistics.median(xs)


_FUNCTIONS: tuple[tuple[str, Callable[[list[float]], float]], ...] = (          # the first match takes its text
    (r"(?:lower|smaller|first|left) (?:one )?of the (?:two )?(?:middle|central)\w*(?: \w+)?", statistics.median_low),
    (r"(?:upper|larger|higher|greater|second|right|last) (?:one )?of the (?:two )?(?:middle|central)\w*(?: \w+)?", statistics.median_high),
    (r"(?:mean|average|midpoint|half the sum|half of the sum) of (?:the |its |their )?(?:two )?(?:middle|central|innermost)(?: (?:two|ones?|values?|numbers?|elements?))*", _middle),
    (r"(?:middle|central)[^,;]*(?:without sorting|unsorted|in the (?:given )?order(?: given)?|as (?:given|stored))", lambda xs: xs[len(xs) // 2]),
    (r"median|(?:middle|central) (?:value|number|element|one|entry)?|50(?:th|\.) percentile|0\.5[- ]quantile|second quartile", _middle),
    (r"(?:sum|total)[^,;]*?(?:divided by|divide\w* by|over|/) (?:the |their |its )?(?:count|number|size|length|amount|n|how many)\b(?: of (?:values|numbers|elements|entries|xs|them|inputs))?"
     r"(?! (?:minus|less|plus)| ?[-+*])", statistics.fmean),
    (r"divid\w* (?:the |their |its )?(?:sum|total|result|it) by (?:the |their |its )?(?:count|number|size|length|n|how many)\b(?: of (?:values|numbers|elements|entries|xs|them|inputs))?"
     r"(?! (?:minus|less|plus)| ?[-+*])", statistics.fmean),
    (r"geometric mean", statistics.geometric_mean), (r"harmonic mean", statistics.harmonic_mean),
    (r"(?:arithmetic )?(?:mean|average)(?: value)?", statistics.fmean),
    (r"sum of (?:the )?squares|squared? sum", lambda xs: sum(x * x for x in xs)),
    (r"(?:sum|total)", sum), (r"product", lambda xs: statistics.geometric_mean(xs) ** len(xs)),
    (r"largest|maximum|max|greatest|highest|biggest", max), (r"smallest|minimum|min|least|lowest", min),
    (r"most frequent|most common|mode", statistics.mode), (r"range|spread", lambda xs: max(xs) - min(xs)), (r"variance", statistics.pvariance),
    (r"standard deviation", statistics.pstdev), (r"first (?:value|number|element|entry)", lambda xs: xs[0]), (r"last (?:value|number|element|entry)", lambda xs: xs[-1]))
_ASIDE = re.compile(r"\b(?:from |between )?(?:the )?(?:smallest|lowest|least|largest|highest|greatest) (?:to|and) (?:the )?(?:largest|highest|greatest|smallest|lowest)\b"
                    r"|\b(?:with|for|if|when) (?:an? )?(?:even|odd)[^,;]*?(?=\b(?:the|it)\b|,|$)|\b(?:if|when) [^,;]*\b(?:even|odd)\b|\b(?:to )?within [^,;]*\btolerance\b[^,;]*", re.I)
_CHANGES = re.compile(r"\b(?:multipl\w*|times|divided|squared?|root|minus|plus|half|twice|doubled?|negat\w*|absolute|round\w*|truncat\w*|integer part|increased|decreased|reduced"
                      r"|incremented|trimmed|weighted|added|subtract\w*|scaled|logarithm|except|excluding|ignoring|omitting|(?:first|last|top|bottom|largest|smallest) (?:\d+|two|three|four|five|six|seven|eight|nine|ten|few|half)\b"
                      r"|\b(?:distinct|unique|positive|negative|non-?zero) (?:value|number|element|entr)\w*)\b|(?<=\s)[-+*/](?=\s)", re.I)


def _computed(clause: str, formulas: Sequence[Formula] = ()) -> tuple[list[tuple[Any, bool]], bool]:
    """([(function, negated)], whether something is done to it that cannot be read)."""
    text, got = re.sub(r"\s*/\s*", " / ", _ASIDE.sub(" ", _LENGTH.sub(" ", clause))), []
    part = bool(re.search(r"\bFORMULA_\d+\s*(?:[*/+%^\[(]|\.\w)|(?:[*/+%^]|\w\()\s*FORMULA_", text))       # of a longer formula that nobody read
    while m := re.search(r"\bFORMULA_(\d+)\b", text):
        got.append((formulas[int(m.group(1))][0], len(_NEG.findall(text[:m.start()])) % 2 == 1))
        text = text[:m.start()] + " " * (m.end() - m.start()) + text[m.end():]
    for rx, f in _FUNCTIONS:
        while m := re.search(rf"\b(?:{rx})", text, re.I):
            got.append((f, len(_NEG.findall(text[:m.start()])) % 2 == 1))
            text = text[:m.start()] + " " * (m.end() - m.start()) + text[m.end():]
    return got, part or bool(_CHANGES.search(text))


_LENGTH = re.compile(r"\b(?:ODD|EVEN)_LENGTH\b")
_PARITY = re.compile(r"(?:\b(?:for|if|when(?:ever)?|with|where|in case|given)\b(?:(?!\b(?:and|but|or|FORMULA_\d+)\b)[^,;:])*?)?(?:\b(?P<not>not )?(?P<word>odd|even)\b(?:[- ](?:numbered|sized|n\b|len\w*|count|size|case"
                     r"|number of \w+|lists?|inputs?|numbers?|elements?))*|\b(?:n|length|count|size) ?(?:%|mod) ?2 ?(?:==?|is) ?(?P<rest>[01])\b)", re.I)
_ELSE = re.compile(r"\b(?:otherwise|else)\b", re.I)


def _lengths(sentence: str, last: str = "") -> tuple[str, str]:
    """(the sentence with ODD_LENGTH or EVEN_LENGTH in place of "for an odd number of values", the length it spoke of last); "otherwise" is the other one."""
    if re.search(r"\b(?:odd|even) (?:or|and) (?:odd|even)\b|\b(?:odd|even)[^,;.]* or not\b", sentence, re.I):
        return sentence, last

    def one(m: re.Match) -> str:
        nonlocal last
        odd = m["rest"] == "1" if m["rest"] else (m["word"].lower() == "odd") is not bool(m["not"])
        last = "ODD_LENGTH" if odd else "EVEN_LENGTH"
        return f" {last} "
    text, at = "", 0
    for m in re.finditer(f"{_PARITY.pattern}|(?P<other>{_ELSE.pattern})", sentence, re.I):
        text += sentence[at:m.start()]
        if not m["other"]:
            text += one(m)
        elif last:
            last = "EVEN_LENGTH" if last == "ODD_LENGTH" else "ODD_LENGTH"
            text += f" {last} "
        else:
            text += m.group()
        at = m.end()
    return text + sentence[at:], last


def _computes(sentence: str, rows: Sequence[tuple[list[float], float]], formulas: Sequence[Formula] = ()) -> tuple[set[int], list[str]]:
    """(the rows whose value the sentence gives, what contradicts the fact)."""
    shown, against, before = set(), [], ""
    whole, changed = _computed(sentence, formulas)
    parts = [sentence] if len(whole) == 1 and not whole[0][1] and not changed else re.split(
        r",\s+(?:and |or |but )?|\s+but\s+|\s+(?:and|or)\s+(?=(?:the|an?)\s|\s*(?:FORMULA_\d+|ODD_LENGTH|EVEN_LENGTH)\b)", sentence)
    for c in parts:
        got, changed = _computed(c, formulas)
        said = set(_LENGTH.findall(c)) or ({before} if before else set())
        before = "" if got else next(iter(said), "") if len(said) == 1 else ""           # "for odd n, <the function>"
        mine = [k for k, (xs, _) in enumerate(rows) if len(said) != 1 or (len(xs) % 2 == 1) is (said == {"ODD_LENGTH"})]
        if changed and not got and shown and not _NEG.search(c):
            against.append(f"{c!r} does something else to it")
        for f, negated in got:
            every = {k for k, (xs, y) in enumerate(rows) if abs(f(list(map(float, xs))) - y) < 1e-9}
            covers = every & set(mine)
            right = bool(covers) and set(mine) <= every
            if negated and right:
                against.append(f"{c!r} denies it")
            elif not negated and mine and (changed or not right):
                xs, y = next((rows[k] for k in mine if k not in every), rows[0])
                against.append(f"{c!r} " + ("does something else to it" if right else f"is {f(list(map(float, xs))):g} of {xs}, not {y:g}"))
            if right and not negated and not changed and not _HEDGE.search(c):
                shown |= covers
    return shown, against


# ------------------------------------------------------------------------------------------------ a rule with a threshold
_STATUS = re.compile(r"\b(?:HTTP(?: status)?(?: code)?|status(?: code)?|code|answer(?:s|ed)?(?: with)?|return(?:s|ed)?|respon(?:ds?|se is)(?: with)?|with)\s+([1-5]\d\d)\b(?!\s*(?:EUR|€|euro|%|[a-z]+s\b))"
                     r"|^\W*([1-5]\d\d)\b(?=\s*(?:with|and|OK|Created|,|$))", re.I)
_COUNT = re.compile(r"(?<![\w.])(?<!\bthe )(?<!\bthese )(?<!\bif )(?<!\bwhen )(?<!\bwhere )(no|none|nobody|zero|one|single|two|second|three|four|five|\d{1,2})\b(?!\s*(?:from|of|per|in|by|another|other)\b|[\w.]|\s*(?:EUR|€|euro\w*|%|days?|years?))", re.I)


def _rules(sentence: str, limit: float | None, things: tuple[str, ...] = (), beside: str | None = None) -> list[tuple[float, Any]]:
    """[(count, comparison or True)] of "one up to 500 EUR, two above": a count and the comparison next to it. `beside`: what else is counted."""
    named = _about("amount|@", things)
    sentence = re.sub(r"\s*(<=|>=|==|[<>=\u2264\u2265])\s*", r" \1 ", sentence)
    text, rows, last = re.sub(r"\bup to and including\b", "up to", _STATUS.sub(" ", _plain(sentence)), flags=re.I), [], None
    count: float | None = None
    cond: Any = None
    for part in re.split(r",\s+|;|(?<=\w)\.\s|:\s|\s+(?:and|but|while)\s+", text):
        if (c := _comparison(part, limit, last)) and c[0] != "==" or c and re.search(rf"\b(?:{named})s? (?:of|is|=)\s*{_NUM}|\b(?:for|at) {_NUM} ?(?:EUR|€|euro)", part, re.I):
            last, here = c[1], c
        elif re.search(rf"\botherwise\b|\belse\b|\bin (?:any|every|all) other cases?\b|\b(?:all|any|every) others?\b|\bother (?:{named})s?\b", part, re.I) and rows:
            here = ("else", rows[-1][1])
        elif re.search(rf"\b(?:always|regardless|whatever|(?:any|every|each|all) (?:{named})s?)\b", part, re.I):
            here = True
        else:
            here = None
        counted = part if beside is None else re.sub(rf"(?<![\w.])(?:\d{{1,2}}|{'|'.join(_WORDS)})\s+(?:(?:different|distinct|separate) )?(?:{beside})", " ", part, flags=re.I)
        m = _COUNT.search(re.sub(rf"(?:{'|'.join(rx for op, rx in _CMP if op != '==')})\s+(?:the |EUR |€\s?)*{_NUM}", " ; ", counted, flags=re.I))
        n = None if m is None else -1.0 if re.search(r"\b(?:not|never)\W+(?:\w+\W+)?$", part[:m.start()], re.I) else _number(m.group(1))
        if n is not None and count is not None:                     # the count before it had no comparison of its own
            rows.append((count, True if cond is None else cond))
            count = cond = None
        count, cond = n if n is not None else count, here if here is not None else cond
        if count is not None and cond is not None:
            rows.append((count, cond))
            count = cond = None
    return rows if count is None else [*rows, (count, True)]


def _applies(cond: Any, x: float) -> bool:
    if cond is True:
        return True
    return not _applies(cond[1], x) if cond[0] == "else" else _HOLDS[cond[0]](x, cond[1])


def _rule(sentence: str, fact: Mapping[str, Any], things: tuple[str, ...]) -> tuple[bool, list[str]]:
    rows = [] if _HEDGE.search(sentence) else _rules(sentence, fact.get("limit"), things, fact.get("except"))
    shown, against = False, []
    for x, y in fact["rule"]:
        got = {n for n, c in rows if _applies(c, x)}
        if isinstance(y, Mapping):
            against += [f"{sentence!r} gives {y['not']} at {x}"] if y["not"] in got else []
        else:
            shown |= got == {y}
            against += [f"{sentence!r} does not give {y} at {x}"] if got - {y} else []
    return shown, against


# ------------------------------------------------------------------------------------------------ one fact against the text
def _one(sentence: str, about: str | None, fact: Mapping[str, Any], things: tuple[str, ...]) -> tuple[bool, list[str]]:
    of = fact.get("of")
    if (want := fact.get("status")) is not None:
        got = [(int(m.group(1) or m.group(2)), bool(_NEG.search(re.split(r",|\band\b|\bbut\b", sentence[:m.start()])[-1]) or _DENIED.match(sentence[m.end():]))) for m in _STATUS.finditer(sentence)]
        return any(s == want and not neg for s, neg in got), [f"{sentence!r} answers {s}, not {want}" if s != want else f"{sentence!r} denies {want}"
                                                             for s, neg in got if (s != want) is not neg]
    shown, against = False, []
    if "rule" in fact:
        shown, against = _rule(sentence, fact, things)
        found = bool(_rules(sentence, fact.get("limit"), things, fact.get("except")))
    elif "value" in fact:
        rows = [(_number(m.group(1)), c, m.start()) for c in _clauses(sentence) for m in re.finditer(rf"\b({_NUM}|{'|'.join(_WORDS)})[ -](?:{fact['unit']})", c, re.I)
                if not (fact.get("except") and re.search(fact["except"], c, re.I))]
        neg = [bool(_NEG.search(c[:at])) for _, c, at in rows]
        shown = any(n == fact["value"] and not x for (n, _, _), x in zip(rows, neg))
        against = [f"{c!r} is not {fact['value']}" for (n, c, _), x in zip(rows, neg) if (n != fact["value"]) is not x]
        found = bool(rows)
    elif "sequence" in fact:
        at = [m.start() if (m := re.search(rf"\b{re.escape(s)}\w*", sentence, re.I)) else None for s in fact["sequence"]]
        said = [a for a in at if a is not None]
        turned = bool(re.search(r"\b(?:after|follows|preceded by)\b", sentence, re.I))
        order = -1 if re.search(r"\b(?:random\w*|any order|unordered|revers\w*|backwards?|no (?:particular|fixed) order)\b", sentence, re.I) else 0
        if len(said) > 1 and not order:
            order = 1 if said == sorted(said, reverse=turned) else -1
        elif fact.get("defers") and not order:
            order = _defers(sentence, fact["defers"])
        if said and _NEG.search(sentence[:min(said)]):
            order = -order
        return order > 0 and (len(said) in (0, len(at))), [f"{sentence!r} is another order than {fact['sequence']}"] if order < 0 else []
    else:
        yes, no = (_about(x, things) for x in MEANINGS[fact["means"]]) if "means" in fact else (rf"\b{re.escape(fact['word'])}(?:s|ed)?\b", rf"\b(?:{fact.get('instead') or '(?!)'})\b")
        if "means" in fact and fact.get("instead"):
            no = rf"{no}|\b(?:{fact['instead']})\b"
        if of and not re.search(of, sentence, re.I):
            return False, []
        signs = _polar(sentence, yes, no)
        if of and signs == {1} and any((m := re.search(yes, c, re.I)) and (o := re.search(of, c[m.end():], re.I)) and _NEG.search(c[m.end():m.end() + o.start()])
                                       and not re.search(of, c[:m.start()], re.I) for c in _clauses(sentence)):
            signs = {-1}                                             # "shows an error in place of the id"
        return signs == {1}, [f"{sentence!r} says the contrary of {fact.get('means') or fact.get('word')!r}"] if -1 in signs else []
    if not found and fact.get("defers"):
        sign = -1 if _CHANGES.search(sentence) and re.search(fact["defers"], sentence) else _defers(sentence, fact["defers"])
        return sign > 0, [f"{sentence!r} does not follow {fact['defers']!r}"] if sign < 0 else []
    return shown, against


_DENIED = re.compile(r"(?: or (?:HTTP )?\d{3})* (?:is|are|will be|does|do) (?:never|not)\b", re.I)                        # "201 or 200 is never sent"


def _defers(sentence: str, source: str) -> int:
    if _HEDGE.search(sentence):
        return 0
    return next((-1 if _NEG.search(c[:m.start()]) or re.search(r"\b(?:whatever|regardless|ignor\w*|independent\w*|other than|contrary|against|opposite|revers\w*)\b", c, re.I) else 1
                 for c in _clauses(sentence) if (m := re.search(source, c, re.I))), 0)


def _function_told(texts: Iterable[Any], fact: Mapping[str, Any], case: Mapping[str, Any] | None) -> tuple[bool, list[str]]:
    """`told` for a function: the statements together must give its value for every input of the fact."""
    plain, formulas = replace([_plain(t) for t in texts])
    rows, shown, against, about, last = fact["computes"], set(), [], "", ""

    def original(s: str) -> str:
        s = re.sub(r"\bFORMULA_(\d+)\b", lambda m: formulas[int(m.group(1))][1], s)
        return s.replace("ODD_LENGTH", "for odd n").replace("EVEN_LENGTH", "for even n")
    for s in sentences(plain):
        s, last = _lengths(s, last)
        for p in _parted(s):
            body, about = _scoped(_ASIDE.sub(" ", p), case, about)
            if about == "OTHER":
                if fact.get("otherwise") and 1 in _polar(body, rf"\b(?:{fact['otherwise']})\b", ""):
                    against.append(f"{original(p)!r} answers another input as if it were the case's")
                continue
            yes, no = _computes(body, rows, formulas)
            shown |= yes if about == "" else set()                   # under a condition nobody can read it is not shown, but may contradict
            against += map(original, no)
    return len(shown) == len(rows), against


def told(texts: Iterable[Any], fact: Mapping[str, Any], case: Mapping[str, Any] | None = None, things: Sequence[str] = ()) -> tuple[bool, list[str]]:
    """(whether the texts state the fact, the statements that contradict it) for the case's own class of input: {of, in, given, is}."""
    texts, things = list(texts), tuple(things)
    if long := [t for t in texts if len(str(t)) > MAX_TEXT]:
        return False, [f"a statement of {len(str(t))} characters cannot be read: {str(t)[:60]!r}" for t in long]
    if "any" in fact:
        got = [told(texts, {**{k: fact[k] for k in ("otherwise",) if k in fact}, **f}, case, things) for f in fact["any"]]
        return any(s for s, _ in got), list(dict.fromkeys(a for _, x in got for a in x))
    if "computes" in fact:
        return _function_told(texts, fact, case)
    shown, against, about = False, [], ""
    for s in [" ; ".join(map(_plain, texts))] if "rule" in fact else [p for s in sentences(texts, "value" not in fact) for p in _parted(s)]:
        body, about = (s, "") if "rule" in fact else _scoped(s, case, about)
        if about == "OTHER":
            if fact.get("otherwise") and 1 in _polar(body, rf"\b(?:{fact['otherwise']})\b", ""):
                against.append(f"{s!r} answers another input as if it were the case's")
            continue
        yes, no = _one(body, about, fact, things)
        shown |= yes and about == ""                                 # under a condition nobody can read it is not shown, but may contradict
        against += no
    return shown, against


def fact_problems(fact: Any) -> list[str]:
    """What is wrong with a fact as the author of a case wrote it."""
    if not isinstance(fact, Mapping) or sum(k in fact for k in FACTS) != 1:
        return [f"{fact!r} is no fact: one of {', '.join(FACTS)}"]
    if "any" in fact:
        return [p for f in fact["any"] for p in fact_problems(f)] if fact["any"] else ["`any` of nothing"]
    if "means" in fact and fact["means"] not in MEANINGS:
        return [f"unknown meaning {fact['means']!r}"]
    if any(k in fact and not fact[k] for k in ("word", "computes", "rule", "sequence")) or "value" in fact and not fact.get("unit"):
        return [f"{fact!r} states nothing"]
    return []


__all__ = ["ABSENT", "FACTS", "INVALID", "MEANINGS", "PRESENT", "fact_problems", "reading", "sentences", "told"]
