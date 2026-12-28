"""CR-0021 (APPROVED 2026-12-16, revision 2): request-to-specification coverage, a pass of the existing automated
specification review (FR-RQ-07) that reads the request end of the RTM (requirement `source_refs`) backwards.

Real-model run 37: the request said "`server.py` listens on port 8080 (or $PORT when set)"; no approved criterion
mentioned $PORT and the specification was approved. FR-RQ-08 only checks requirement -> source.

Deterministic, no model call (CR-0021 section 7):

1. Atomic parts. The accepted request is split into statements S1..Sn (paragraphs, bullets, sentences, semicolons),
   then each statement into parts Sn.a, Sn.b, ... at coordinated clauses that each carry a value, at negated list
   items ("no X, no Y") and at condition / default / exception markers ("(or ... when ...)", "unless", "except",
   "otherwise", "by default"). Citing Sn cites every part of the statement. Each part has an id, text and digest.
2. Facets. Each part's explicit values (number with its unit, $VARIABLE, code span, quoted string, path, file name,
   HTTP method), whether it is conditional (a condition, default or exception marker) and its polarity (negation).
3. Mapping. A requirement cites a part or its statement with {source_id "request", kind SECTION, value "S<n>[.x]",
   excerpt_digest <digest of what it cites>}. A part is COVERED only when citing requirements carry every facet:
   every value in a criterion (given/when/then), an NFR target or a prohibition, with the part's polarity; for a
   conditional part, the condition in the Given/When of the criterion carrying the value; for a negative part without
   values, a prohibition or a criterion whose Then is negated, sharing a content word with the part.
   Polarity is the main clause's (`_reading`): a condition ("if the note does not exist"), a negated modifier of the
   subject ("a request without a token") and quoted text do not negate the statement. They are conditions: the
   criterion must have them in its Given/When. A value in a limit ("not shorter than 12 characters", "at most 10") is
   judged by the direction of the limit (`_limit_carried`), so a criterion that states the limit positively carries it
   and one that states the opposite limit is REVERSED. A period is also carried by two dates that far apart, and a rule that
   refuses what is beyond a limit by the first value beyond it, refused (SW1-12).
4. Findings: MISSING (part not cited, or a facet not carried), CHANGED_VALUE (a citing carrier has another value of
   the same kind: 8081 for 8080, 404 for 400, "5 ms" for "5 s"), REVERSED (opposite polarity), CONTRADICTION (two
   citing criteria with the same Given/When and a different Then), STALE_CITATION (unknown part, wrong digest),
   UNRESOLVED (an elicitation-report ambiguity or conflict naming the part that the owner has not resolved).
5. An assumption never covers a part (owner condition 5); it may record an interpretation, but a requirement must
   still carry the part.
6. Owner resolution. An ambiguity (`affects`) or conflict (`between`) naming a part blocks the part until the project
   owner grants the ASK approval of a record:request_resolution bound to the part digest and the request digest
   (`resolutions_of`). A granted EXCLUDE resolution makes the part EXCLUDED_BY_OWNER. B's grant check refuses anyone
   but the owner (evaluation operator, agent, service, requester).
7. The report (`coverage_report`) binds the request digest, each part digest, the requirements it read (id, version,
   content binding), its findings and the resolutions. `report_stale` says when it no longer describes committed
   state; requirement_binds then returns None, so the SPEC approval is not current.

Limit: the clause split and facet extraction are syntactic. A behaviour change with no value, marker or polarity
change is left to the SPEC approver and the 29148 REQUIREMENT_REVIEW, who see each part beside its citing criteria.
Where the check cannot decide it refuses, and the finding says what it could not decide and which wording settles it
(a condition worded with none of the request's words; a limit whose allowed side the criterion does not state). The
one thing it leaves to the reviewers without a finding is an "otherwise" (the opposite of another part's condition):
the row then says so in `undecided`.
"""
from __future__ import annotations

import re
from functools import lru_cache
from typing import Any, Iterable, Mapping, NamedTuple, Sequence

from asmh.core.api import bytes_digest, record_digest, thaw

REQUEST_COVERAGE = True                  # CR-0021 APPROVED 2026-12-16 16:17 UTC (owner card)
REQUEST_SOURCE_ID = "request"
LOCATOR_KIND = "SECTION"
RESOLUTION_RECORD = "request_resolution"
RESOLUTION_SUBJECT = "request_resolution"
DECISIONS = ("EXCLUDE", "CLARIFY")
FINDING_KINDS = ("MISSING", "CHANGED_VALUE", "REVERSED", "CONTRADICTION", "STALE_CITATION", "UNRESOLVED")

_WS = re.compile(r"\s+")
_BULLET = re.compile(r"^\s*(?:[-*•]|\d+[.)])\s+")
_SENTENCE_END = re.compile(r"(?<=[.!?])\s+(?=[A-Z0-9`\"'(\[$])")
_CODE = re.compile(r"`([^`]+)`")
_QUOTED = re.compile(r"\"([^\"]{1,200})\"")
_VAR = re.compile(r"\$\{?([A-Za-z_][A-Za-z0-9_]*)\}?")
_PATH = re.compile(r"(?<![\w/.:])(/[A-Za-z0-9_\-{}<>.]+(?:/[A-Za-z0-9_\-{}<>.]+)*)")
_FILE = re.compile(r"(?<![\w/.-])([A-Za-z0-9_\-]+(?:\.[A-Za-z0-9_\-]+)*\.(?:py|sh|js|mjs|ts|tsx|json|ya?ml|toml|md|txt"
                   r"|csv|html?|css|sql|go|rs|java|rb|php|c|h|cpp|ini|cfg|env|lock|gz|tgz|tar|zip|whl|jar|xml|log|db"
                   r"|sqlite))\b")
_REL_PATH = re.compile(r"(?<![\w/.$-])([A-Za-z0-9_.-]+/[A-Za-z0-9_.<>{}-]+(?:/[A-Za-z0-9_.<>{}-]+)*)")
_METHOD = re.compile(r"\b(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\b")
UNITS = ("ms", "milliseconds", "millisecond", "s", "sec", "secs", "seconds", "second", "min", "mins", "minutes",
         "minute", "h", "hours", "hour", "days", "day", "b", "bytes", "kb", "mb", "gb", "kib", "mib", "gib", "%",
         "percent", "rps", "items", "characters", "chars", "users", "rows", "times", "retries", "px")
_UNIT_ALIASES = {"milliseconds": "ms", "millisecond": "ms", "sec": "s", "secs": "s", "seconds": "s", "second": "s",
                 "mins": "min", "minutes": "min", "minute": "min", "hours": "h", "hour": "h", "day": "days",
                 "bytes": "b", "percent": "%", "characters": "chars"}
_UNIT_RE = "|".join(sorted(map(re.escape, UNITS), key=len, reverse=True))
# a minus that is a sign ("answers -5", "(-5)"), not a dash of a range, a date or a name ("20-30", "2026-12-26", "utf-8"): V-SAA-05
_MINUS = r"(?:(?<![^\s(\[=:,\"'])-(?=\d)|(?<![\s(\[=:,\"']-))"
_NUMBER = re.compile(r"(?:(?<![\w.$/<=&?])|(?<==)(?=-\d))(" + _MINUS + r"\d+(?:\.\d+)?)(?:\s?(" + _UNIT_RE + r")(?![\w]))?(?![\w.]*\w)", re.IGNORECASE)
_ANY_NUMBER = re.compile(r"(?<![\w.])(" + _MINUS + r"\d+(?:\.\d+)?)(?:\s?(" + _UNIT_RE + r")(?![\w]))?(?![\w.]*\w)", re.IGNORECASE)
_NEGATION = re.compile(r"(?<![\w-])(?:no|not|never|none|nor|neither|nothing|nobody|without|cannot|[a-z]+n['’]t|refuses?|forbidden"
                       r"|prohibited)(?![\w-])", re.IGNORECASE)
_CONDITION = re.compile(r"\b(?:if|when|whenever|unless|except|otherwise|by default|default)\b", re.IGNORECASE)
_NOT_A_NEGATION = re.compile(r"\b(?:not only|whether or not|if not|(?:do not|don['’]t|never) forget|(?:say|state|explain|tell \w+)s? "
                             r"that\b.*)", re.IGNORECASE)
_QUOTE = re.compile(r"`[^`]*`|\"[^\"]*\"|“[^”]*”|(?<!\w)'[^']{1,200}'(?!\w)")
# a refusal: what a ban on an input looks like in a Then ("the response is HTTP 400", "the form is rejected")
_REFUSED = re.compile(r"\b(?:refus\w*|reject\w*|den(?:y|ies|ied)|block(?:s|ed)?|forbidden|prohibited|4\d\d|(?:an|the) error"
                      r"|error (?:message|text)|invalid|fails?)\b", re.IGNORECASE)
_REFUSING = re.compile(r"\b(?:refus\w*|reject\w*|den(?:y|ies|ied)|block(?:s|ed)?|forbidden|prohibited)\b", re.IGNORECASE)
_BAN = re.compile(r"\b(?:cannot|can['’]t|can not|may not|not (?:be )?(?:allowed|permitted|able|possible)|(?:not|never|no|"
                              r"\w+n['’]t)(?: \w+)? (?:accept|"
                  r"allow|permit|let)\w*|not (?:be )?(?:empty|blank|null|negative|zero))\b(?!\s+(?:to\s+)?(?:be\s+)?(?:requir|need|ask|"
                              r"demand|reject|refus|block|den|fail))",
                  re.IGNORECASE)
# a rule about the product's data, whose breach is refused ("bookings must not overlap", "a name must not repeat"): the subject
# is no part of the product itself ("the service must not store passwords" is about what it does)
_RULE = re.compile(r"^\W*(?P<subject>(?:[\w'’-]+\s+){1,9}?)(?:must|shall|should|may)\s+(?:not|never)\s+(?:overlap|exceed|repeat|collide|conflict|"
                   r"clash|intersect|cross|duplicate|contain|include|have|end|start|begin|lie|fall|differ|see|read|edit|change|delete|open|book|vote|join|"
                   r"be\s+(?:empty|blank|null|negative|zero|in the (?:past|future)|the same|equal|identical|duplicated?|before|after|older|newer|"
                   r"longer|shorter|larger|smaller|higher|lower|more|less|earlier|later))\b", re.IGNORECASE)
_ITSELF = re.compile(r"\b(?:services?|systems?|apps?|applications?|servers?|apis?|pages?|programs?|products?|it|site|website|tool|responses?|answers?|"
                     r"requests?|ui|interface|process|log|logs|code|front\s*end|back\s*end|we)\b", re.IGNORECASE)
# markers of a subordinate clause: the CR-0021 conditions, and time clauses, which only matter to the polarity
_WHEN = re.compile(r"\b(?:if|when|whenever|unless|except|otherwise|in case|as (?:long|soon) as|after|before|until|while|where|because"
                   r"|(?<!only )(?<!at )once(?! (?:a|an|per|every|only)\b))\b", re.IGNORECASE)
# "whose end is not after its start", "that does not end after its start": a comparison, no time clause (V-VE-04)
_COMPARES = re.compile(r"\bnot\s+$|\b(?:that|which|who|whose)\s+[^,;:]*\b(?:not|never|\w+n['’]t)\s+(?:[\w\u00a4-]+\s+){0,2}$", re.IGNORECASE)
_LEAD_IN = re.compile(r"^\W*(?:(?:and|but|or|so|also|then|for|only|even)\b\W*)*$", re.IGNORECASE)
_AUX = (r"(?:is|are|was|were|has|have|had|does|do|did|must|shall|should|will|would|can|could|cannot|may|might|gets?|returns?|"
        r"answers?|responds?|receives?|shows?|sees?|displays?|fails?|gives?|leads?|results?|goes|stays?|remains?|\w+n['’]t)")
_FINITE = re.compile(r"\b" + _AUX + r"\b", re.IGNORECASE)
_DO = (r"(?:return|respond|reply|answer|show|display|print|send|reject|refuse|deny|use|create|delete|remove|add|store|save|write|"
       r"log|keep|redirect|hide|open|close|start|stop|give|list|notify|ask|exit|fail|do|don['’]t|never)")
_THEN = re.compile(r"(?:[:;]|\s[-–—]+\s|\bthen\b)|(?<=\w)\s+(?=" + _DO + r"\b(?!\s+(?:is|are|was|were|has)\b))"
                   r"|(?<=\w)\s+(?=(?:the (?:service|system|app|application|server|api|page|program|response|request)|it|we|you|they)"
                   r"\s+" + _AUX + r"\b)", re.IGNORECASE)
# a negated modifier of the subject or of a refused object: "a note that does not exist", "a request without a token"
# or whose list of cases ends in one: "a request whose `a` is missing, empty or not an integer"
_MODIFIER = re.compile(r"\b(?:(?:that|which|who|whose)\s+(?:[\w\u00a4-]+\s+){0,3}?(?:is|are|was|were|has|have|had)\s+(?:[\w\u00a4-]+,?\s+){1,12}?(?:or|and)\s+"
                       r"(?:not|no|never|without)|(?:that|which|who|whose)\s+(?:[\w\u00a4-]+\s+)?(?:(?:is|are|was|were|do|does|did|has|have|had|can|could|will"
                       r"|would|should|may|must)\s+(?:not|never|no)|cannot|never|\w+n['’]t|contains? no|carr(?:y|ies) no)|without|"
                       r"with (?:no|neither)|with (?:(?:an?|the|its) )?(?:[\w-]+ ){1,3}not (?=(?:after|before|(?:[a-z]+er|more|less) than)\b)|having no|(?<!is )(?<!are )(?<!was )(?<!were )(?<!be )(?<!do )(?<!does )(?<!did )"
                       r"(?<!must )(?<!may )(?<!can )(?<!should )(?<!shall )(?<!will )(?<!has )(?<!have )(?<!and )(?<!but )(?<!, )"
                       r"not (?=\w+(?:ed|in|ing|able|own|sent|set)\b))\b", re.IGNORECASE)
_ENDPOINT = re.compile(r"\b(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+[/\u00a4]\S*")
# a clause that says which subject is meant, with a negation somewhere in it: "whose a is missing, empty or not a number" (V-TB-06)
_WHICH = re.compile(r"\b(?:that|which|who|whose)\s+(?:[^\s,;:(]+\s+){0,4}?(?P<verb>" + _AUX + r")\b(?:\s+(?:not|never|no))?(?:\s+[^\s,;:(]+)?", re.IGNORECASE)
_ASKS = re.compile(r"\b(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\b(?=\s*(?:/|\u00a4))")        # "A GET /add whose ...": no verb
_GOES_ON = re.compile(r"\b(?:and|or|nor|but|(?:that|which|who|whose)(?:\s+[^\s,]+)?(?:\s+or\s+[^\s,]+)?)\s*$", re.IGNORECASE)
_IMPERATIVE = re.compile(r"^\W*(?:" + _DO + r"|build|make|provide|support|let|allow|include|put|render|export|play|track|"
                         r"record|calculate|convert)\b", re.IGNORECASE)
# limits: a comparator before the number ("shorter than 12", "at most 10") or after it ("12 or more")
_CMP = r"(?:more|greater|larger|longer|higher|bigger|later|older|heavier|slower)"
_CMP_LOW = r"(?:less|fewer|smaller|shorter|lower|earlier|younger|lighter|faster)"
_NOT_OVER = re.compile(r"\b(?:no|not|never)\s+(?:be\s+|(?:any)\s+)?" + _CMP + r"\s+than\b|\b(?:(?:must|may|shall|should|can|will|do|"
                       r"does)\s+(?:not|never)|cannot|never|\w+n['’]t)\s+(?:ever\s+)?(?:exceeds?|go over|be over|be above)\b",
                       re.IGNORECASE)
_NOT_UNDER = re.compile(r"\b(?:no|not|never)\s+(?:be\s+|(?:any)\s+)?" + _CMP_LOW + r"\s+than\b|\b(?:(?:must|may|shall|should|can|"
                        r"will|do|does)\s+(?:not|never)|cannot|never|\w+n['’]t)\s+(?:ever\s+)?(?:be (?:under|below)|(?:fall|go|drop)s? "
                        r"(?:under|below))\b", re.IGNORECASE)
_SIDES = (("max", False, re.compile(r"\b(?:at most|up to|within|maximum(?: \w+){0,2}?(?: of| is|:)?|max\.?|no later than)\W*$", re.I)),
          ("min", False, re.compile(r"\b(?:at least|minimum(?: \w+){0,2}?(?: of| is|:)?|min\.?)\W*$", re.I)),
          ("above", True, re.compile(r"\b(?:" + _CMP + r"(?: \w+)? than|over|above|beyond|exceed(?:s|ed|ing)?)(?: \w+)?\W*$", re.I)),
          ("below", True, re.compile(r"\b(?:" + _CMP_LOW + r"(?: \w+)? than|under|below)(?: \w+)?\W*$", re.I)))
_SIDES_AFTER = (("max", False, re.compile(r"^\W*(?:\w+\s+)?(?:or (?:less|fewer|shorter|smaller|lower|under)|at most|maximum|max)\b", re.I)),
                ("min", False, re.compile(r"^\W*(?:\w+\s+)?(?:or (?:more|longer|larger|higher|over)|at least|minimum|min)\b", re.I)))
_INSTEAD = re.compile(r"\W*(?:instead of|rather than)\b", re.IGNORECASE)
_PERMITS = re.compile(r"\b(?:allow\w*|let|lets|permit\w*|can|may|able|possible|works?)\b", re.IGNORECASE)
_OTHERWISE = re.compile(r"\botherwise\b", re.IGNORECASE)
_ONE_MORE = re.compile(r"\b(?:another|further|additional|extra|one more|\d*(?:1st|2nd|3rd|\dth)|(?:second|third|\w+(?:x|v|f|n|r|h|t)th))\b", re.I)
_LIMIT_WORD = re.compile(r"\b(?:limit|minimum|maximum|min|max|threshold)\b", re.IGNORECASE)
_DEFAULT = re.compile(r"\b(?:default|unset|not set|not given|not specified|omit(?:s|ted)?|missing|without|no|not|none|only)\b",
                      re.IGNORECASE)
_NUMBER_WORDS = {w: str(n) for n, w in enumerate(("two", "three", "four", "five", "six", "seven", "eight", "nine", "ten",
                                                  "eleven", "twelve"), 2)}
_NUMBER_WORD = re.compile(r"\b(?:" + "|".join(_NUMBER_WORDS) + r")\b", re.IGNORECASE)
_PLACEHOLDER = re.compile(r"<[A-Za-z_][\w .-]*>|\{[A-Za-z_]\w*\}|(?<=/):[A-Za-z_]\w*")
_NOT_A_PATH = re.compile(r"(?:and/or|either/or|he/she|she/he|his/her|him/her|s/he|yes/no|on/off|24/7|n/a|w/o)", re.IGNORECASE)
# two ordinary words with a slash ("read/write access", "km/h") are words, not a path (SW1-12); a folder's name or a word that
# says "folder" before it keeps the path
_WORD_PAIR = re.compile(r"[A-Za-z]+/[A-Za-z]+")
_FOLDERS = frozenset("src dist build bin lib app apps test tests doc docs static public assets data config configs etc out output outputs logs log "
                     "tmp var usr opt home www web client server api scripts tools images img css js media uploads exports reports templates "
                     "packages vendor target release releases node modules resources migrations fixtures examples".split())
_PATH_BEFORE = re.compile(r"\b(?:folder|directory|dir|file|path|package|module|branch|image|in|into|under|from|at|to|inside|named|called|run|open|see)"
                          r"\s+(?:the\s+)?$", re.IGNORECASE)
# names of technologies written like a file ("Node.js"): how the product is built, so a requirement's statement carries one too
_TECHNOLOGY = re.compile(r"(?:Node|Vue|Next|Nuxt|Express|Three|D3|React|Chart|Angular|Ember|Backbone|Moment|Alpine|P5|Nest|Socket|Paper|Fabric|Knockout|"
                         r"Meteor|Day|Phaser|Pixi|Babylon|Discord|Underscore|Require|Electron|Tensorflow|TensorFlow|Mathjax|MathJax)\.js")
_PAREN_ALT = re.compile(r"\s*\((or|unless|except|otherwise|if|when|default)\b([^)]*)\)", re.IGNORECASE)
_CLAUSE = re.compile(r",?\s+(?:and|but|while|whereas)\s+(?=\S)", re.IGNORECASE)
_STOP = {"the", "and", "with", "that", "this", "from", "into", "when", "once", "only", "other", "each", "every",
         "must", "shall", "should", "will", "have", "has", "for", "who", "which", "their", "them", "they", "then",
         "than", "also", "over", "under", "any", "all", "its", "are", "was", "were", "been", "being", "gets", "get",
         "set", "not", "never", "without", "none", "client", "service", "system", "request", "response", "user", "such",
         "there", "nothing", "nobody", "neither", "cannot", "does", "app"}
# verbs that say nothing about what a prohibition is about ("do not SEND sms", "must not USE ai")
_WEAK = {"send", "sends", "sent", "use", "uses", "used", "show", "shows", "shown", "store", "stores", "stored", "keep", "keeps",
         "make", "makes", "give", "gives", "display", "displays", "need", "needs", "want", "must", "contain", "contains"}
_FUNCTION = {"a", "an", "the", "is", "are", "be", "am", "was", "were", "been", "of", "to", "in", "on", "at", "by", "for", "and", "or",
             "if", "when", "it", "its", "as", "do", "does", "did", "has", "have", "had", "any", "no", "not", "none", "never", "such",
             "there", "that", "this", "than", "then", "so", "we", "you", "they", "he", "she", "i", "but", "with", "from", "must",
             "can", "may", "will", "shall", "should", "without", "cannot", "app", "one", "all", "my", "our", "your", "their",
             "set", "unset", "given", "provided", "present", "specified", "defined", "again", "yet", "just", "nothing", "neither"}


def enabled() -> bool:
    """Whether the request coverage pass is on (read at call time; the flag is this module's)."""
    return REQUEST_COVERAGE


def _norm(s: str) -> str:
    return _WS.sub(" ", str(s)).strip()


def statement_digest(text: str) -> str:
    return bytes_digest(_norm(text).encode())


def request_digest(text: str) -> str:
    return bytes_digest(str(text).encode())


def request_statements(text: str) -> list[dict[str, str]]:
    """The accepted request split into numbered statements [{id S<n>, text, digest}] (paragraphs and bullet lines,
    then sentences, then semicolons; whitespace normalised; empty pieces dropped)."""
    pieces: list[str] = []
    for block in re.split(r"\n\s*\n|\n(?=\s*(?:[-*•]|\d+[.)])\s)", str(text or "")):
        block = _BULLET.sub("", block)
        for sentence in _SENTENCE_END.split(_norm(block)):
            pieces += [p for p in (_norm(x) for x in sentence.split(";")) if p]
    return [{"id": f"S{n}", "text": t, "digest": statement_digest(t)} for n, t in enumerate(pieces, 1)]


def _number(n: str, unit: str | None) -> str:
    if not unit:
        return n
    u = unit.lower()
    return f"{n} {_UNIT_ALIASES.get(u, u)}"


def _words_with_slash(pair: str, before: str) -> bool:
    if re.fullmatch(r"[A-Za-z]{1,4}/(?:s|h|min|sec|day)", pair):                                  # km/h, MB/s
        return True
    return bool(_WORD_PAIR.fullmatch(pair)) and not {w.lower() for w in pair.split("/")} & _FOLDERS and not _PATH_BEFORE.search(before)


def statement_values(text: str) -> list[str]:
    """The explicit values of a text, in order, without duplicates: code spans, quoted strings, $VARIABLES, relative
    paths (dist/product.tar.gz), file names, URL paths (without the query), HTTP methods and numbers with their unit
    ("5 s", "8080")."""
    out: list[str] = []
    rest = str(text).replace("\u2212", "-")               # the minus sign of a typeset text

    def take(v: str) -> None:
        v = v.strip()
        if v and v not in out:
            out.append(v)
    for m in _CODE.finditer(rest):
        take(m.group(1))
    rest = _CODE.sub(" ", rest)
    for m in _QUOTED.finditer(rest):
        take(m.group(1))
    rest = _QUOTED.sub(" ", rest)
    for m in _VAR.finditer(rest):
        take("$" + m.group(1))
    rest = _VAR.sub(" ", rest)
    for m in _REL_PATH.finditer(rest):                    # dist/product.tar.gz
        if not _NOT_A_PATH.fullmatch(m.group(1).rstrip(".")) and not _words_with_slash(m.group(1).rstrip("."), rest[:m.start()]):
            take(m.group(1).rstrip("."))
    rest = _REL_PATH.sub(" ", rest)
    for m in _FILE.finditer(rest):
        take(m.group(1))
    rest = _FILE.sub(" ", rest)
    for m in _PATH.finditer(rest):
        take(m.group(1).split("?")[0].rstrip("."))
    rest = _PATH.sub(" ", rest)
    for m in _METHOD.finditer(rest):
        take(m.group(1))
    for m in _NUMBER.finditer(rest):
        take(_number(m.group(1), m.group(2)))
    return out


class _Reading(NamedTuple):
    main: str                    # the main clause: quoted text, conditions and negated subject modifiers left out
    conditions: tuple[str, ...]  # the CR-0021 conditions ("if the note does not exist"), as written
    leading: tuple[tuple[int, int], ...]    # spans of conditions before their main clause
    trailing: tuple[tuple[int, int], ...]
    modifiers: tuple[str, ...]   # negated modifiers of the subject ("that does not exist", "without a token")


def _mask(text: str) -> str:
    """`text` with its quoted strings and code spans blanked at the same length: they are data, never the statement's
    words ('shows "No tasks yet"' negates nothing)."""
    return _QUOTE.sub(lambda m: "\u00a4" * len(m.group(0)), text)


def _condition_end(m: str, start: int, leading: bool) -> int:
    """Where the subordinate clause that opens at `start` of the masked text ends. A leading one ends at the comma (or
    "then", or the verb of the main clause) before the main clause; a comma of a list inside it ("the title, body or
    id is missing", "is empty, too long, or blank") is not that comma. A trailing one ends before ", and ..."."""
    if not leading:
        x = re.compile(r",\s+(?=(?:and|but|then|within|otherwise)\b)", re.IGNORECASE).search(m, start)
        return x.start() if x else len(m)
    commas = [x.start() for x in re.finditer(r",(?=\s)", m[start:])]
    commas = [start + c for c in commas]
    k = 0
    while k + 1 < len(commas):
        seg = m[commas[k] + 1:commas[k + 1]]
        listed = not _FINITE.search(m[start:commas[k]]) and re.search(r"\b(?:or|and)\b.*\b(?:" + _AUX + r"|missing|exists?)\b", seg,
                                                                      re.IGNORECASE)
        if listed or re.match(r"\s*or\b", seg, re.IGNORECASE):
            k += 1
        elif any(re.match(r"\s*or\b", m[c + 1:], re.IGNORECASE) for c in commas[k + 1:-1]):
            k += 1
        else:
            break
    if commas:
        return commas[k]
    x = _THEN.search(m, min(len(m), start + 1 + len(re.match(r"\w+\s*\w*\s*\w*", m[start:]).group(0))))
    return x.start() if x else len(m)


@lru_cache(maxsize=4096)
def _reading(text: str) -> _Reading:
    """A statement read as main clause and conditions. When nothing but a condition is found, the whole text is the
    main clause (the check then falls back to the text as it stands)."""
    m = _mask(text)
    conds, lead, trail, out, pos, past = [], [], [], [], 0, 0
    while (x := _WHEN.search(m, max(pos, past))) is not None:
        if x.group(0).lower() in ("after", "before") and _COMPARES.search(m[pos:x.start()]):
            past = x.end()
            continue
        leading = bool(_LEAD_IN.match(m[pos:x.start()]))
        end = x.end() if x.group(0).lower() == "otherwise" else _condition_end(m, x.start(), leading)
        out.append(m[pos:x.start()])
        if _CONDITION.match(x.group(0)):
            conds.append(text[x.start():end])
        (lead if leading else trail).append((x.start(), end))
        pos = max(end, x.end())
    main = " ".join([*out, m[pos:]])
    if not re.search(r"\w", main):
        main = "" if conds else m
    mods = []
    x = _WHICH.search(main)
    before = _ASKS.sub("", main[:x.start()]) if x else ""
    if before.strip() and not _FINITE.search(before) and not _IMPERATIVE.match(before):
        then = _FINITE.search(main, x.end())               # the verb of the main clause: not one after "and", "or", "that"
        while then and _GOES_ON.search(main[x.start("verb"):then.start()]):
            then = _FINITE.search(main, then.end())
        clause = main[x.start():then.start()] if then else ""
        if _NEGATION.search(_plain_limits(clause)) and not re.search(r"[:;(|]", clause):
            mods.append(main[x.start():then.start()])
            main = main[:x.start()] + " " + main[then.start():]
    while (x := _MODIFIER.search(main)) is not None:
        before, own = main[:x.start()], re.compile(r"\s*\w+").match(main, x.end())
        plain = _ENDPOINT.sub("\u00a4", before)             # "GET /add with ..." starts with a name, not with a verb
        subject = before.strip() and not _FINITE.search(plain) and not _IMPERATIVE.match(plain)
        then = _FINITE.search(main, own.end() if own else x.end())
        if then and (stop := re.compile(r"[:;]\s").search(main, x.end(), then.start())):
            then = stop                                    # "a login without a password: the user gets a link": the clause ends there
        comma = re.compile(r",\s").search(main, x.end())
        if not before.strip(" ,"):                         # "Without a token, the service answers 401"
            cut = comma.start() if comma else then.start() if then else None
        elif subject and then:                             # "A note that does not exist gets HTTP 404"
            cut = then.start()
        elif re.search(r"\b(?:for|from|of|to)\s+(?:[\w-]+\s+){1,4}$", before) and x.group(0).lower() != "without" \
                or _REFUSING.search(before) and not _NEGATION.search(_REFUSING.sub("", before)):
            cut = comma.start() if comma else len(main)    # "404 for a note that does not exist", "reject names that ..."
        elif x.group(0).lower() == "without" and _PERMITS.search(before) and not _NEGATION.search(before):
            cut = comma.start() if comma else len(main)    # "allow guests to order without an account"
        else:
            break
        if cut is None:
            break
        mods.append(main[x.start():cut])
        main = main[:x.start()] + " " + main[cut:]
    return _Reading(main, tuple(conds), tuple(lead), tuple(trail), tuple(mods))


def _plain_limits(text: str) -> str:
    """"no more than" and "must not exceed" say "at most"; "not less than" says "at least": a limit, not a negation."""
    return _NOT_UNDER.sub("at least", _NOT_OVER.sub("at most", text))


def _negative(text: str) -> bool:
    """Whether the statement's main clause is negated."""
    return bool(_INSTEAD.match(str(text))) or bool(_NEGATION.search(_NOT_A_NEGATION.sub(" ", _plain_limits(_reading(str(text)).main))))


def _clauses(text: str) -> list[tuple[str, bool]]:
    """The coordinated clauses of a Then with each one's polarity."""
    t = str(text)
    m, out, pos = _mask(t), [], 0
    for x in [*re.finditer(r",?\s+(?:and|but|while|whereas)\s+|[,;]\s+|\s+(?=(?:instead of|rather than)\b)", m), None]:
        piece = t[pos:x.start() if x else len(t)]
        if piece.strip():
            out.append((piece, _negative(piece)))
        pos = x.end() if x else pos
    return out


def _stem(w: str) -> str:
    for end, by in (("ies", "y"), ("ing", ""), ("ed", ""), ("es", ""), ("s", ""), ("e", "")):
        if w.endswith(end) and len(w) - len(end) + len(by) >= 3:
            return w[:len(w) - len(end)] + by
    return w


def _words(text: str) -> list[str]:
    return re.findall(r"[^\W\d_][^\W\d_\-]*", _CODE.sub(" ", str(text)))


def _content_words(text: str) -> set[str]:
    """The stems of the words that carry content: four letters or more, or an acronym (AI, SMS); the short words when
    there is no other ("No ads.")."""
    words = _words(text)
    out = {w.lower() for w in words if len(w) >= 4 and w.lower() not in _STOP}
    out |= {w.lower() for w in words if 2 <= len(w) <= 3 and w.isupper() and w.lower() not in _FUNCTION and w != "HTTP"}
    out = out or {w.lower() for w in words if len(w) >= 2 and w.lower() not in _FUNCTION | _STOP}
    return {_stem(w) for w in out}


def _all_words(text: str) -> set[str]:
    """The stems a carrier offers for a match: every word that is not a function word, short ones included."""
    return {_stem(w.lower()) for w in _words(text) if len(w) >= 2 and w.lower() not in _FUNCTION}


def _subject_words(text: str) -> set[str]:
    """What a prohibition is about: its content words without the weak verbs ("do not send SMS" is about SMS)."""
    words = _content_words(text)
    return words - {_stem(w) for w in _WEAK} or words


def _split_clauses(text: str) -> list[str]:
    """Coordinated clauses that each carry a value; a negated clause beside a value ("200 and never ..."); negated list items
    ("no X, no Y and no Z"); a second result with its own condition ("..., or HTTP 404 when ..."). A condition before
    its main clause is never split."""
    masked = _mask(text)
    r = _reading(text)
    kept = lambda i: any(a <= i <= b for a, b in r.leading)                                              # noqa: E731
    inside = lambda i: kept(i) or any(a <= i < b for a, b in r.trailing)                                 # noqa: E731
    cuts: list[tuple[int, int, str]] = []
    neg = r"(?:no|not|never|without|nor)\b(?! (?:only|" + _CMP + r" than|" + _CMP_LOW + r" than))"
    for x in re.finditer(r",\s*(?:and\s+|but\s+|or\s+)?(?=" + neg + r")|\s+(?:and|but|nor)\s+(?=(?:no|never|not|without|does not|do not|"
                         r"must not|is not|are not|cannot|\w+n['’]t)\b(?! only))", masked, re.IGNORECASE):
        left = text[cuts[-1][1] if cuts else 0:x.start()]       # "X, not Y" with no value in X stays one negative part
        if not inside(x.start()) and len(left.split()) >= (1 if cuts else 2) and (_negative(left) or statement_values(left)):
            cuts.append((x.start(), x.end(), "polarity"))
    for x in re.finditer(r",?\s+(?=(?:instead of|rather than)\b)", masked, re.IGNORECASE):
        if not inside(x.start()) and statement_values(re.split(r"\b(?:if|when)\b", text[x.end():])[0]):
            cuts.append((x.start(), x.end(), "polarity"))
    for x in re.finditer(r",?\s+or\s+(?=[^,;]*\b(?:if|when|unless)\b)", masked, re.IGNORECASE):
        w = re.compile(r"\b(?:if|when|unless)\b", re.IGNORECASE).search(masked, x.end())
        if not inside(x.start()) and statement_values(text[:x.start()]) and statement_values(text[x.end():w.start()]):
            cuts.append((x.start(), x.end(), "result"))
    for x in _CLAUSE.finditer(masked):
        if not kept(x.start()) and not any(a <= x.start() <= b or a <= x.end() <= b for a, b, _k in cuts):
            cuts.append((x.start(), x.end(), "value"))
    out: list[str] = []
    pos, joined = 0, ""
    for a, b, kind in [*sorted(cuts), (len(text), len(text), "end")]:
        piece = text[pos:a]
        if joined and (not statement_values(piece) or not statement_values(out[-1])):
            out[-1] = f"{out[-1]}{joined}{piece}"
        else:
            out.append(piece)
        joined = "" if kind != "value" else " and " if " and " in text[a:b].lower() else text[a:b]
        pos = b
    return [p.strip().rstrip(".") if len(out) > 1 else p for p in out if p.strip()]


def request_parts(text: str) -> list[dict[str, Any]]:
    """The atomic parts of the request: [{id, statement, text, digest, values, conditional, negative}]."""
    out = []
    for s in request_statements(text):
        alts = [(_norm(f"{m.group(1)}{m.group(2)}"), True) for m in _PAREN_ALT.finditer(s["text"])]
        main = _norm(_PAREN_ALT.sub("", s["text"]))
        clauses: list[tuple[str, bool]] = []
        for c in _split_clauses(main):
            c = _norm(c).rstrip(".")
            m = re.search(r"\b(unless|except|otherwise|by default)\b", c, re.IGNORECASE)
            if m and m.start() > 0 and statement_values(c[:m.start()]):
                before = c[:m.start()].rstrip(", ")
                clauses += [(before, bool(_CONDITION.search(before))), (c[m.start():], True)]
            else:
                clauses.append((c, bool(_CONDITION.search(c))))
        n = 0
        for t, cond in clauses + alts:
            if not t:
                continue
            pid = f"{s['id']}.{chr(ord('a') + n)}"
            n += 1
            out.append({"id": pid, "statement": s["id"], "text": t, "digest": statement_digest(t),
                        "values": statement_values(t), "conditional": cond, "negative": _negative(t)})
    return out


# ----------------------------------------------------------------------------------------------- carriers
def _variants(value: str) -> list[str]:
    return [value, value[1:]] if value.startswith("$") else [value]


def placeholder_pattern(value: str) -> re.Pattern[str]:
    """A value with <x>, {x} or :x placeholders as a pattern: its fixed parts, and one non-empty segment for each."""
    out, pos = "", 0
    for m in _PLACEHOLDER.finditer(value):
        out += re.escape(value[pos:m.start()]) + r"(?:<[^<>\n]+>|[^\s/?#&\"'`]+)"
        pos = m.end()
    out += re.escape(value[pos:])
    return re.compile((r"(?<![\w/])" if value[:1] in "/" or value[:1].isalnum() else "") + out + r"(?![\w/])", re.IGNORECASE)


def _digits(text: str) -> str:
    """`text` with the number words two to twelve as digits ("five minutes" states 5 min)."""
    return _NUMBER_WORD.sub(lambda m: _NUMBER_WORDS[m.group(0).lower()], text.replace("\u2212", "-"))


def _number_spans(text: str, value: str) -> list[tuple[int, int]]:
    """Where `text` states the number `value` with its unit (positions in `_digits(text)`)."""
    num, _, unit = value.partition(" ")
    return [m.span() for m in _ANY_NUMBER.finditer(_digits(text))
            if m.group(1) == num and (not unit or _number(num, m.group(2)).partition(" ")[2] == unit)]


# the address of a server before a path: "http://localhost:8080/items", "localhost:8080/items"
_SERVER = re.compile(r"(?:://(?:[\w.-]+|\[[0-9a-f:]+\])(?::\d+)?|(?<![\w./-])[a-z][\w.-]*:\d+)$", re.IGNORECASE)


def _ends_there(value: str, before: str, after: str) -> bool:
    """FR-04-4: a value that begins or ends with a sign is a whole value too: "/items" is not stated by "/items/7" or "/api/items", "$HOST" not by
    "$HOSTNAME", "-5" not by "-50" or "-5.5". A file in a folder states the folder ("stored under /data": "/data/a.txt").
    LIMIT: so "GET /files" is carried by "GET /files/a.txt"."""
    if value[0] == "/" and re.match(r"(?:/[\w-]+)*/[\w-]*\.[a-z]\w{0,4}(?![\w/])", after[:300]):
        after = ""
    if re.search({"/": r"[\w$/]$", "$": r"[\w$]$", "-": r"\w$"}.get(value[0], r"[\w$]$" if value[0].isalnum() else r"(?!)"), before[-1:]) and not (value[0] == "/" and _SERVER.search(before[-300:])):
        return False
    return not re.match(r"[\w<{:]" if value == "/" else r"[\w-]|/[\w<{:]|\.\d" if re.search(r"\w$", value) else r"(?!)", after)


def _carries(text: str, value: str) -> bool:
    """Whole-token match; case-insensitive except for a $VARIABLE, whose name is matched exactly (environment
    variable names are case-sensitive, and the word "port" is not the variable PORT). A number with a unit is
    matched with any spelling of that unit ("5 s" = "5 seconds"); a value with a placeholder ("/notes/<id>") by its
    fixed parts with any one segment in the placeholder's place ("/notes/7", "/notes/{id}")."""
    if re.match(r"^\d", value):
        return bool(_number_spans(str(text), value))
    if _PLACEHOLDER.search(value) and re.search(r"\w", _PLACEHOLDER.sub("", value)):
        return bool(placeholder_pattern(value).search(str(text)))
    exact = value.startswith("$")
    low = str(text) if exact else str(text).casefold()
    for v in _variants(value):
        lv = v if exact else v.casefold()
        if re.match(r"^\w", lv) and re.search(r"\w$", lv):
            if re.search(r"(?<![\w$])" + re.escape(lv) + r"(?!\w)", low):
                return True
        elif any(_ends_there(lv, low[:m.start()], low[m.end():]) for m in re.finditer(re.escape(lv), low)):
            return True
    return False


def _same_kind_other(text: str, value: str) -> str | None:
    """Another value of the same kind as `value` in `text` (CHANGED_VALUE): the same number with another unit, or a
    number with the same digit count and unit; else None."""
    if not re.match(r"^\d", value):
        return None
    num, _, unit = value.partition(" ")
    for m in _ANY_NUMBER.finditer(str(text)):
        got = _number(m.group(1), m.group(2))
        gnum, _, gunit = got.partition(" ")
        if got == value:
            continue
        if gnum == num and unit and gunit and gunit != unit:
            return got
        if gnum != num and gunit == unit and len(num) >= 2 and len(gnum.split(".")[0]) == len(num.split(".")[0]):
            return got
    return None


def _limit_side(text: str, span: tuple[int, int]) -> tuple[str, bool] | None:
    """The comparator at a number: ("max" | "min" | "above" | "below", strict), or None ("exactly 2", "12 characters")."""
    t = _plain_limits(_digits(text)[:span[0]])
    for side, strict, rx in _SIDES:
        if rx.search(t):
            return side, strict
    for side, strict, rx in _SIDES_AFTER:
        if rx.search(_digits(text)[span[1]:]):
            return side, strict
    return None


def _limits(text: str) -> dict[str, str]:
    """value -> "max" | "min": the numbers a statement sets as a limit, with the side it allows. "At most 10" allows a
    maximum; so does a negated or refused "more than 10" ("never shows more than", "refuses files over")."""
    out: dict[str, str] = {}
    main = _reading(text).main
    neg = _negative(text) or bool(_REFUSING.search(main))
    for v in statement_values(text):
        if not re.match(r"^\d", v):
            continue
        for sp in _number_spans(main, v):
            side = _limit_side(main, sp)
            if side and not side[1]:
                out[v] = side[0]
            elif side and neg:
                out[v] = {"above": "max", "below": "min"}[side[0]]
    return out


_OPPOSITE = {"max": "min", "min": "max", "above": "below", "below": "above"}
_ALLOWS = {"max": "max", "below": "max", "min": "min", "above": "min"}       # a positive clause; a negated one: the other


def _limit_carried(c: Mapping[str, Any], value: str, allowed: str) -> bool | None:
    """Whether a carrier states the limit `value` with the side the request allows ("max": up to it, "min": from it):
    True, False (it states the opposite) or None (it has the number, but not on which side of it what is allowed)."""
    if c["kind"] != "criterion":
        sides = [_limit_side(c["then"], sp) for sp in _number_spans(c["then"], value)]
        if c["kind"] == "target":
            return False if any(x and _ALLOWS[x[0]] != allowed for x in sides) else True
        banned = [x[0] for x in sides if x and x[1]]        # a prohibition bans the forbidden side
        return False if banned and all(_ALLOWS[x] == allowed for x in banned) else True
    seen: list[bool | None] = []
    for clause, neg in c["clauses"]:
        for sp in _number_spans(clause, value):
            side = _limit_side(clause, sp)
            turned = neg != bool(_REFUSING.search(clause))
            if side is None:
                seen.append(None if turned else True)      # the boundary itself is what is observed
            else:
                seen.append((_ALLOWS[side[0]] == allowed) != (turned and side[1]))
    refused = bool(_REFUSED.search(_mask(c["then"]))) or c["negative"]
    for sp in _number_spans(c["gw"], value) if not seen else ():
        side = _limit_side(c["gw"], sp)
        if side is not None and side[1]:                   # "a password shorter than 12": it must be refused
            seen.append(_ALLOWS[side[0]] != allowed if refused else None if _ALLOWS[side[0]] != allowed else True)
        elif side is not None or _LIMIT_WORD.search(c["gw"]):
            seen.append(True)
        elif not refused:
            seen.append(True)                              # the boundary case is accepted
        else:                                              # refused: at the boundary itself, or at a value beyond it?
            num, _, unit = value.partition(" ")
            others = [float(m.group(1)) for m in _ANY_NUMBER.finditer(_digits(c["gw"])) if m.group(1) != num
                      and (not unit or not m.group(2) or _number("1", m.group(2)) == _number("1", unit))]
            beyond = any(o > float(num) if allowed == "max" else o < float(num) for o in others)
            seen.append(beyond or allowed == "max" and bool(_ONE_MORE.search(c["gw"])))
    return True if True in seen else False if False in seen else None


# V-PB-03: a Given/When that says the opposite of the request's condition ("the note does exist" for "does not exist", "with a
# token" for "without a token", "above 10" for "below 10") does not state it, whatever words they share
# (split only where another statement begins: "the title, body or id is missing" is one)
_CLAUSES = re.compile(r"[.;:]\s+|(?:,\s+(?:(?:and|but)\s+)?|\s+(?:and|but|while|then)\s+)"
                      r"(?=(?:(?!(?:and|or)\b)[\w$-]+\s+){1,3}(?:is|are|was|were|has|have|does|do|exists?|sends?)\b)", re.IGNORECASE)
_DENIES = re.compile(r"(?<![\w-])(?:no|not|never|none|without|cannot|[a-z]+n['’]t|unless|except)(?![\w-])", re.IGNORECASE)
_NO_WORD = frozenset({"any", "more", "longer", "yet", "than", "less", "valid", "another", "other", "already", "unless", "except", "while", "until"})
_BARE = frozenset({"given", "set", "sent", "provided", "present", "included", "supplied", "specified", "defined", "passed"})
_UP = (r"(?:over|above|beyond|after|(?:more|greater|longer|larger|higher|older|later|bigger|heavier)\s+than|exceed\w*|at\s+least|"
       r"no\s+(?:less|fewer|earlier)\s+than)")
_DOWN = (r"(?:under|below|before|within|(?:less|fewer|shorter|smaller|lower|younger|earlier|lighter)\s+than|at\s+most|up\s+to|"
         r"no\s+(?:more|later|longer)\s+than)")
_SIDE_BEFORE = re.compile(rf"(?<![\w-])(?:(?P<up>{_UP})|(?P<down>{_DOWN}))\s+(?:the\s+|a\s+|an\s+)?\W?$", re.IGNORECASE)


class _Said(NamedTuple):
    """One clause of a condition: is it denied, what the denial (or a word such as "missing") is about, and its words."""
    denied: bool
    about: set[str]
    words: set[str]
    bare: set[str]
    gone: bool                                              # said by "missing", "deleted", not by a "not"
    there: bool                                             # says that something is there ("exists", "is not missing")


_GONE = re.compile(r"(?<![\w-])(?:missing|absent|lack(?:s|ing)?|omit(?:s|ted)|unset|delet(?:es|ed)|removed|blank)(?![\w-])", re.IGNORECASE)
_THERE = re.compile(r"(?<![\w-])(?:exist(?:s|ing)?|present|given|set|available|provided|filled)(?![\w-])", re.IGNORECASE)


def _said(text: str) -> list[_Said]:
    out = []
    for clause in _CLAUSES.split(re.sub(r"(?<!\S)[`\"']?/\S*", " ", _mask(text))):       # a path names a place, it says nothing
        stems = lambda ws: {_stem(w) for w in ws if w not in _FUNCTION and w not in _NO_WORD and len(w) > 1}      # noqa: E731
        words = [w.lower() for w in _words(clause)]
        nots, gone = list(_DENIES.finditer(clause)), _GONE.search(clause)
        denied = (len(nots) + bool(gone)) % 2 == 1
        about = stems(w.lower() for w in _words(clause[nots[0].end():])) if nots else stems(words) if gone else set()
        if gone:
            about -= {_stem(gone.group(0).lower())}
        out.append(_Said(denied, about, stems(words), {w for w in words if w in _BARE}, bool(gone) and not nots,
                         not denied and bool(_THERE.search(clause) or gone and nots)))
    return out


_CASES = re.compile(r"(?P<head>\S*\s*\b(?:is|are|was|were)\s+)(?P<cases>[^.;:]*?(?:,|\bor\b)[^.;:]*?\b(?:not|no|never|without)\b[^.;:,]*)", re.IGNORECASE)


def _each_case(text: str) -> str:
    """"a is missing, empty or not an integer" is three cases, and only the last one is said with a "not"."""
    return _CASES.sub(lambda m: "; ".join(m["head"] + c for c in re.split(r",\s*(?:or\s+)?|\s+or\s+", m["cases"]) if c.strip()), text)


def _opposite_words(wanted: str, stated: str) -> bool:
    """`stated` affirms what `wanted` denies, or denies what it affirms, and nowhere says the same as it."""
    worse = same = False
    for w in _said(_each_case(wanted)):
        for x in _said(stated):
            bare = bool(w.bare & x.bare and (w.words & x.words or "$" in wanted and "$" in stated))
            if w.denied:
                if x.denied:
                    same |= bool(w.about & x.words) or bare
                else:
                    # "an empty title" is no title given
                    empty = "empty" in x.words - w.words
                    worse |= bool(w.about) and w.about <= x.words and (not w.gone or x.there) and not empty or bare
            elif x.denied:
                worse |= bool(x.about) and x.about <= w.words or bare
            else:                                           # the same thing affirmed: by more than its subject, or all of it
                same |= bool(w.words) and (w.words <= x.words or len(w.words & x.words) > 1) or bare
    return worse and not same


def _sides(text: str, value: str) -> set[str]:
    t = _digits(text)
    return {"up" if m["up"] else "down" for a, _ in _number_spans(text, value) if (m := _SIDE_BEFORE.search(t[:a]))}


def _opposite_side(wanted: str, stated: str, values: Iterable[str]) -> bool:
    """A number of the condition stated on its other side only ("above 10 units" for "below 10 units")."""
    return any((a := _sides(wanted, v)) and (b := _sides(stated, v)) and not a & b for v in values)


def _turned(part: Mapping[str, Any]):
    """Whether a carrier's Given/When states the opposite of the part's condition. A default ("the port defaults to 8080") has no
    condition clause whose opposite could be stated."""
    conds = [c for c in _reading(str(part["text"])).conditions if not re.match(r"\W*otherwise\b", c, re.IGNORECASE)]
    cond = " ".join(conds)
    return lambda c: bool(conds) and (_opposite_words(cond, c["given_when"]) or _opposite_side(cond, c["gw"], statement_values(cond)))


def _condition_check(part: Mapping[str, Any]):
    """For a conditional part: (does a criterion put the condition in its Given/When?, what the finding asks for). The
    condition is the clause the marker opens ("if the note is missing", "or $PORT when set"), not the result beside it:
    its values must be in the Given/When; with no value there, one of its content words must be; with neither ("when
    set"), the part's own values (the subject of the condition, $PORT) must be. A default ("by default", "if none is
    given") is met by a Given/When that says nothing was set, or has the values. An "otherwise" has no text of its own
    to look for: it is left to the reviewers (`undecided`)."""
    text = str(part["text"])
    conds = [c for c in _reading(text).conditions if not re.match(r"\W*otherwise\b", c, re.IGNORECASE)]
    bare = not conds and not re.search(r"\bdefault\b", _mask(text), re.IGNORECASE)
    if bare and _OTHERWISE.search(_mask(text)):
        return (lambda c: True), ""
    cond = " ".join(conds) if conds else "" if not bare else text
    # a trailing condition runs to the end of the text: a value after a comma in it may be the result's ("... if the
    # user is new, within 5 minutes"), so only its first clause must have its values in the Given/When
    vals = [v for c in conds or [cond] for v in statement_values(re.split(r",\s", c)[0])]
    turned = _turned(part)
    not_it = ", and not the opposite of the condition"
    marker = re.compile(r"^\W*\w+")
    words = {w for c in conds or [cond] for w in _content_words(marker.sub("", c))}        # not the marker word itself
    words -= {_stem(w) for w in _FUNCTION}
    words = words or {_stem(w.lower()) for c in conds for w in _words(marker.sub("", c)) if w.lower() not in _FUNCTION}
    if vals:
        return (lambda c: all(_carries(c["gw"], v) for v in vals) and not turned(c)), f"it must state {', '.join(vals)}{not_it}"
    if words:
        return (lambda c: bool(words & _all_words(c["gw"])) and not turned(c)), \
            f"it must use the request's words for it (one of: {', '.join(sorted(words))}){not_it}"
    default = not conds or _NEGATION.search(cond)
    return (lambda c: (all(_carries(c["gw"], v) for v in part["values"]) or bool(default and _DEFAULT.search(c["gw"]))) and not turned(c)), \
        "it must state the value there" + (", or that nothing was set" if default else "")


def _modifier_check(part: Mapping[str, Any]):
    """For a negated modifier of the subject ("a request without a token"): is it in the Given/When (one of its words)? A
    modifier of one item of a list of refused inputs belongs to that item's criterion only (_refused_items)."""
    if _refused_items(part):
        return (lambda c: True), ""
    want = [words for m in _reading(str(part["text"])).modifiers if (words := _content_words(re.sub(r"^\W*\w+", "", m)))]
    if not want:
        return (lambda c: True), ""
    mods = _reading(str(part["text"])).modifiers
    # "no key or a key that is not known": two cases, and a criterion is the opposite only when it is that of both
    either = [[m] if len(_DENIES.findall(m)) < 2 else re.split(r"\s+or\s+", m) for m in mods]
    return (lambda c: all(w & _all_words(c["gw"]) for w in want) and not any(
        all(_opposite_words(a, c["given_when"]) for a in m) and not _says_it(whole, c["given_when"]) for whole, m in zip(mods, either))), \
        "it must use the request's words for it (" + "; ".join(f"one of: {', '.join(sorted(w))}" for w in want) + ")"


def _says_it(modifier: str, given_when: str) -> bool:
    """Whether a Given/When has a negated modifier of the request word for word: that is no opposite of it."""
    plain = [" ".join(w for w in re.findall(r"[\w'’-]+|\u00a4+", _mask(t).lower()) if w not in ("is", "are", "that", "which", "who", "whose")) for t in (modifier, given_when)]
    return bool(plain[0]) and f" {plain[0]} " in f" {plain[1]} "


def _refused_items(part: Mapping[str, Any]) -> list[str]:
    """The negated modifiers of a list of refused inputs ("refuses with 400 a body that is not JSON, a body without `name` and a
    name longer than 80 characters"), or none when the part is no such list. Every item is a case of its own: each modifier
    needs a criterion, and the criterion of another item does not state it."""
    r = _reading(str(part["text"]))
    verb = _REFUSING.search(r.main)
    items = re.split(r",\s+(?:and\s+|or\s+)?|\s+(?:and|or)\s+", r.main[verb.end():]) if verb and r.modifiers else []
    return list(r.modifiers) if sum(bool(re.search(r"(?:^|\s)(?:an?|the|any|every|each)\s", f" {x} ")) for x in items) > 1 else []


def _negates(part: Mapping[str, Any], c: Mapping[str, Any]) -> bool:
    """Whether a carrier can carry a negative part: it is negated itself, or the part bans or refuses an input and the
    criterion's Then refuses it ("users cannot delete ..." -> HTTP 403). A ban on a demand ("must not require auth")
    is not carried by a refusal: the refusal is the reversal."""
    main = _reading(str(part["text"])).main
    rule = _RULE.match(_mask(str(part["text"])))
    ban = _BAN.search(main) or _REFUSING.search(main) or rule and not _ITSELF.search(rule["subject"])
    if c["negative"] or ban and _REFUSED.search(_mask(c["then"])):
        return True
    # "has no error": its field is null, empty or 0; "runs without an error": that, or the answer is a success (SW1-12). A
    # success alone does not show that an answer has no error field or lists no warnings.
    gone = {_stem(w) for m in _NONE_OF.finditer(_mask(main)) for w in _words(m["what"]) if w.lower() not in _FUNCTION}
    then = _mask(c["then"])
    if any(_stem(m["what"].lower()) in gone for m in _IS_ABSENT.finditer(then)):
        return True
    left = _IS_ABSENT.sub(" ", then)
    return bool(gone) and gone <= _FAILURES and bool(_WITHOUT.search(_mask(main))) and bool(_SUCCESS.search(then)) and not _REFUSED.search(left) and not gone & _all_words(left)


_NONE_OF = re.compile(r"(?<![\w-])(?:no|without(?: an?| any)?|not (?:have|contain|show|return)(?: an?| any)?)\s+(?P<what>[\w-]+)(?![\w-])", re.IGNORECASE)
_IS_ABSENT = re.compile(r"(?<![\w-])(?P<what>[A-Za-z][\w-]*)[`\"']?\s*(?:is|are|=|:)\s*(?:null|none|empty|absent|missing|false|zero|0|an? empty \w+|\[\]|\{\})"
                        r"(?![\w.])", re.IGNORECASE)
_FAILURES = {_stem(w) for w in ("error", "errors", "failure", "failures", "exception", "exceptions", "crash")}
_WITHOUT = re.compile(r"(?<![\w-])without(?:\s+(?:an?|any))?\s+[\w-]+", re.IGNORECASE)
_SUCCESS = re.compile(r"\b(?:HTTP|status(?: code)?(?: is)?|answers?|returns?)\s+2\d\d\b|\bstatus (?:is|=) [`\"']?ok\b", re.IGNORECASE)


# the value of a rule shown by its result (SW1-12)
_DATE = re.compile(r"(?<![\w-])(\d{4})-(\d\d)-(\d\d)(?:[T ](\d\d):(\d\d)(?::(\d\d))?)?(?![\w-])")
_CLOCK = re.compile(r"(?<![\w:.-])([01]?\d|2[0-3]):([0-5]\d)(?![\w:])")
_CALENDAR_UNIT = re.compile(r"^\s*(weeks?|months?|years?|days?|nights?)\b", re.IGNORECASE)


def _shown_by_dates(c: Mapping[str, Any], value: str, text: str) -> bool:
    """A criterion that states two dates or times exactly the period apart carries it: "expires after 30 days" with a booking of
    2026-01-01 and expires_on 2026-01-31. Another end date does not."""
    from datetime import datetime, timedelta
    num, _, unit = value.partition(" ")
    if c["kind"] != "criterion" or not num.isdigit():
        return False
    n = int(num)
    if not unit:
        spans = _number_spans(text, value)
        m = _CALENDAR_UNIT.match(_digits(text)[spans[0][1]:]) if spans else None
        unit = m[1].lower().rstrip("s") if m else ""
    step = {"days": 86400, "night": 86400, "week": 604800, "h": 3600, "min": 60, "s": 1}.get(unit)
    if step is None and unit not in ("month", "year") or not n:
        return False
    ends: dict[str, list[datetime]] = {"gw": [], "then": []}
    for where, found in ends.items():
        for m in _DATE.finditer(c[where]):
            try:
                found.append(datetime(*(int(x or 0) for x in m.groups())))
            except ValueError:
                continue
        if unit in ("h", "min"):
            found += [datetime(2000, 1, 1, int(m[1]), int(m[2])) for m in _CLOCK.finditer(_DATE.sub(" ", c[where]))]

    def later(a: datetime) -> datetime | None:
        if step is not None:
            return a + timedelta(seconds=step * n)
        months = a.month - 1 + n * (12 if unit == "year" else 1)
        try:
            return a.replace(year=a.year + months // 12, month=months % 12 + 1)
        except ValueError:
            return None
    return any(later(a) == b or later(b) == a for a in ends["gw"] + ends["then"] for b in ends["then"])


def _beside_the_limit(c: Mapping[str, Any], value: str, text: str, limits: Mapping[str, str]) -> bool:
    """A rule that REFUSES what lies beyond a limit ("a title longer than 80 characters is refused") is shown by the first
    value beyond it (81) and a refusal. A rule that allows up to a limit is not: 80 itself must then be accepted."""
    num, _, unit = value.partition(" ")
    if c["kind"] != "criterion" or value not in limits or not num.isdigit() or not _REFUSING.search(_reading(text).main):
        return False
    beyond = str(int(num) + (1 if limits[value] == "max" else -1))
    return bool(_REFUSED.search(_mask(c["then"]))) and bool(_number_spans(c["gw"], f"{beyond} {unit}".strip()))


def _polarity_right(part: Mapping[str, Any], c: Mapping[str, Any], value: str, limits: Mapping[str, str]) -> bool:
    """Whether a carrier that has `value` has it with the part's polarity. A limit is judged by its side; where the carrier
    does not show the side, a limit stated with a negation ("must not exceed 5 MB") needs a negated or refusing carrier."""
    negated = part["negative"] or value in limits and bool(_NEGATION.search(_reading(str(part["text"])).main))
    if value in limits:
        got = _limit_carried(c, value, limits[value])
        if got is not None and (got or negated or c["kind"] != "criterion" or any(
                _number_spans(t, value) for t, _n in c["clauses"])):
            return got
    if c["kind"] == "target":
        return True
    if negated:
        return _negates(part, c) or any(_carries(c["text"], v) and _limit_carried(c, v, side) for v, side in limits.items())
    if _REFUSING.search(_reading(str(part["text"])).main):                      # "rejects names over 50 characters"
        return True
    if c["kind"] == "prohibition":
        return False
    here = [n for t, n in c["clauses"] if _carries(t, value)]
    return not all(here) if here else not (c["clauses"] and c["clauses"][0][1])


def _carriers(req: Mapping[str, Any]) -> list[dict[str, Any]]:
    """What can carry a facet in one requirement: each criterion (given/when kept apart from then), each prohibition
    (negative) and an NFR target."""
    out = []
    says = str(req.get("statement") or "")
    for c in req.get("acceptance_criteria") or []:
        if isinstance(c, Mapping):
            gw = f"{c.get('given', '')} {c.get('when', '')}"
            then = str(c.get("then", ""))
            out.append({"statement": says, "ref": str(c.get("id") or req.get("id")), "kind": "criterion", "gw": gw,
                        "given_when": f"{c.get('given') or ''}. {c.get('when') or ''}", "then": then,
                        "text": f"{gw} {then}", "clauses": _clauses(then), "negative": any(n for _t, n in _clauses(then)),
                        "key": (_norm(gw).lower(), _norm(then).lower())})
    for p in req.get("prohibitions") or []:
        rule = p.get("rule", "") if isinstance(p, Mapping) else str(p)
        ref = p.get("id") if isinstance(p, Mapping) else None
        out.append({"statement": says, "ref": str(ref or req.get("id")), "kind": "prohibition", "gw": "", "given_when": "", "then": rule, "text": rule,
                    "clauses": [(rule, True)], "negative": True, "key": None})
    if req.get("target"):
        t = str(req.get("target"))
        out.append({"statement": says, "ref": f"{req.get('id')}.target", "kind": "target", "gw": "", "given_when": "", "then": t, "text": t,
                    "clauses": [(t, _negative(t))], "negative": _negative(t), "key": None})
    return out


def _cited(refs: Iterable[Any], parts: Mapping[str, Mapping[str, Any]], statements: Mapping[str, Mapping[str, str]],
           by_statement: Mapping[str, list[str]]) -> tuple[set[str], list[str]]:
    """(part ids cited, stale-citation messages) for a list of K5 sourceLocators."""
    cited, stale = set(), []
    for r in refs or ():
        if not isinstance(r, Mapping) or r.get("source_id") != REQUEST_SOURCE_ID:
            continue
        sid = str(r.get("value") or "")
        if sid in parts:
            want, ids = parts[sid]["digest"], [sid]
        elif sid in statements:
            want, ids = statements[sid]["digest"], by_statement.get(sid, [])
        else:
            stale.append(f"{sid or '(no value)'} is not a part or statement of the accepted request")
            continue
        if r.get("excerpt_digest") not in (None, want):
            stale.append(f"{sid} cited with an excerpt_digest that is not its digest (the request changed?)")
            continue
        cited.update(ids)
    return cited, stale


def requirement_reading(r: Mapping[str, Any]) -> dict[str, Any]:
    """What the report records of a requirement it read: id, version and a digest of the content it judged."""
    return {"id": str(r.get("id")), "version": r.get("version"),
            "binding": record_digest({k: thaw(r.get(k)) for k in ("id", "version", "statement", "priority",
                                                                  "acceptance_criteria", "prohibitions",
                                                                  "source_refs", "target", "clarifications")})}


# V-H3-01: names of which a product has one or the other, so that naming only another one contradicts the request ("stored in
# SQLite" for PostgreSQL, "answers XML" for JSON, "5 EUR" for 5 USD). Closed lists on purpose. LIMIT: that two other words mean
# different things ("the oldest first" for "the newest first") is a judgement the reviewers and the owner make, not this check.
_FAMILIES: tuple[dict[str, str], ...] = (
    {"PostgreSQL": r"postgres(?:ql)?", "MySQL": r"mysql", "MariaDB": r"mariadb", "SQLite": r"sqlite3?", "MongoDB": r"mongo(?:db)?",
     "Redis": r"redis", "DynamoDB": r"dynamodb", "Cassandra": r"cassandra", "Firestore": r"firestore"},
    {"JSON": r"json", "XML": r"xml", "YAML": r"ya?ml", "CSV": r"csv", "TSV": r"tsv", "PDF": r"pdf", "TOML": r"toml",
     "Excel": r"xlsx?|excel", "Protobuf": r"protobuf|protocol\s+buffers?"},
    {"EUR": r"eur|euros?", "USD": r"usd|(?:us\s+)?dollars?", "GBP": r"gbp", "CHF": r"chf", "JPY": r"jpy|yen", "INR": r"inr|rupees?",
     "CAD": r"cad", "AUD": r"aud", "SEK": r"sek", "PLN": r"pln"},
    {"Celsius": r"celsius|\u00b0\s?c", "Fahrenheit": r"fahrenheit|\u00b0\s?f"},
    {"kilometres": r"km|kilomet(?:er|re)s?", "miles": r"miles?"},
)
_FAMILY_RES = tuple({name: re.compile(rf"(?<![A-Za-z])(?:{rx})(?![A-Za-z])", re.IGNORECASE) for name, rx in f.items()} for f in _FAMILIES)


def _named(text: str, family: Mapping[str, re.Pattern[str]]) -> set[str]:
    return {name for name, rx in family.items() if rx.search(text)}


_TAKEN = re.compile(r"\b(?:accept|tak|read|import|enter|upload|pars|receiv|load|submit|typ)(?:s|e|es|ed|en|ing)?\b", re.IGNORECASE)
_KEPT = re.compile(r"\b(?:stor|keep|kept|sav|persist|databas)(?:s|e|es|ed|ing)?\b", re.IGNORECASE)
_EXITS = re.compile(r"\bexit(?:s|ed)?\s+(?:with\s+)?(?:(?:code|status)\s+)?(?:is\s+)?[1-9]", re.IGNORECASE)
_ONLY = re.compile(r"\b(?:only|exclusively|nothing but|solely)\b", re.IGNORECASE)


_GIVES = re.compile(r"\b(?:answer|return|respond|show|display|export|print|writ|send|download|output|convert|deliver)(?:s|e|es|ed|en|ing)?\b", re.IGNORECASE)
# what a Then says of a thing that was taken in ("the price is stored"). V-ZD-04: that something is shown, listed or appears says nothing about
# the thing: a page shown again, a frame that appears and the entries from before are how a refusal looks ...
_DONE = re.compile(r"^(.*?)\b(?:is|are|was|were|has been|have been|gets?)\s+(?:(?:then|now|also|\w+ly)\s+)?(stored|saved|imported|accepted|created)\b", re.IGNORECASE)
_EXIT_0 = re.compile(r"\bexit(?:s|ed)?\s+(?:with\s+)?(?:(?:code|status)\s+)?(?:is\s+)?0\b", re.IGNORECASE)
_REQUEST = re.compile(r"\b(?:GET|HEAD|POST|PUT|PATCH|DELETE)\b\s*(?:`|\"|')?/", re.IGNORECASE)
# ... and of one that was not, or that may not have been: a message about it, a state that stays as it was
_NOT_SAID = re.compile(r"\b(?:message|error|warning|hint|notice|dialog|alert|explanation|reason|help|problem|invalid|wrong|unsupported|unknown|stay|stays|remains?|"
                       r"unchanged|same|as before|still|abort\w*|cancel\w*|stop\w*|disabled|nothing|empty|only|zero|ignored|skipped|left out|fail\w*|old|previous|log|logs|protocol|audit\w*|history|quarantine\w*|refused|rejected|unavailable|0 [a-z]+ (?:is|are|was|were)|not (?:available|supported|accepted|allowed|taken|read|imported|possible|valid))\b", re.IGNORECASE)
_BEFORE = re.compile(r"\b(?:old|older|former|previous|backup|legacy|migrat\w*)\b", re.IGNORECASE)
_FETCHES = re.compile(r"\b(?:GET|HEAD|DELETE)\b\s*(?:`|\"|')?/|\baccept\s*:", re.IGNORECASE)
_ANYTHING = {_stem(w) for w in ("api", "service", "app", "application", "system", "client", "user", "tool", "server", "accept", "only", "run", "send", "with", "post", "put")}


def _denies(clauses: Iterable[tuple[str, bool]]) -> bool:
    """Whether a clause denies something else than an error or a message: "nothing is stored", but not "no error is shown"."""
    return any(negated and not _NOT_SAID.search(re.sub(r"\b(?:nothing|zero|empty|only)\b", " ", t, flags=re.IGNORECASE)) for t, negated in clauses)


def _was_taken(then: str, about: str, brought: str) -> bool:
    """Whether a Then certainly says that the input was taken: the request of the When (``brought``) is answered with a 2xx status or exit
    code 0, or something is said to be stored, or the very thing it brought to be accepted or created; and nothing beside it speaks of an error, a message or a state that stays, denies
    anything but such a word ("no error is shown"), or quotes a text."""
    from asmh.req.constraints import named_statuses
    then = re.sub(r"\bwithout (?:an?y? )?(?:errors?|warnings?|problems?|messages?)\b", "", then, flags=re.IGNORECASE)
    clauses = _clauses(_mask(then))
    # V-XAA-05: "HTTP 200 with a body that says that the format is not supported", 'exit code 0 and the line "skipped: a.xlsx"'
    if _denies(clauses) or any(not negated and _NOT_SAID.search(t) for t, negated in clauses) or _QUOTE.search(then):
        return False
    if statuses := named_statuses(then, about):
        return all(n[0] == "2" for n in statuses) and not _REQUEST.search(then)      # a later "GET /notes answers HTTP 200" is another request
    return any(not negated and (_EXIT_0.search(t) or (m := _DONE.search(t)) and (
        m[2].lower() in ("stored", "saved", "imported") or _all_words(m[1]) & _all_words(brought) - _ANYTHING)) for t, negated in clauses)


def _other_choice(part: Mapping[str, Any], carriers: Sequence[Mapping[str, Any]], request_text: str) -> tuple[str, str, str, bool] | None:
    """(what the part names, what a citing requirement names in its place, its ref, whether that is certain), or None. In its place: no
    citing criterion (then: no statement) names what the part does, and the request names the other one nowhere. A criterion names it
    with its Then: a Given or When may bring the other one on purpose, and a Then that refuses it ("an XML body: HTTP 415") is
    the request's own rule (V-TA-01). It is no such case when the part says what is taken in ("accepts only JSON") and the Then takes
    the other one, when the product keeps its data in another store, or when a refusal answers in another format (V-VE-03).

    Only a CERTAIN contradiction is a finding (V-XB-04): the Then says that the other one was taken ("HTTP 201", "the price is stored"),
    in a criterion about the same thing. Whatever a Then says in other words ("the list stays empty", "the import is aborted") is a
    question to the person who reviews the requirements."""
    from asmh.req.constraints import refused_outcome
    ask = None
    for family in _FAMILY_RES:
        wanted = _named(str(part["text"]), family)
        if not wanted:
            continue
        asked = _named(request_text, family)
        names = {w for n in family for w in _all_words(n)} | _ANYTHING
        for c in (c for c in carriers if c["kind"] == "criterion"):
            refused, brought = refused_outcome(c["then"], c["text"]) or bool(_EXITS.search(c["then"])), _named(_mask(c["gw"]), family)
            was_taken = _was_taken(c["then"], c["text"], c["gw"])
            if wanted & _named(str(c["text"]), family) or _negative(c["then"]) and _denies(_clauses(_mask(c["then"]))) and not refused and not was_taken:
                continue
            taken = brought if not refused and (_TAKEN.search(part["text"]) or _KEPT.search(part["text"]) and _KEPT.search(c["gw"])) else set()
            answered = {n for n in _named(_mask(c["then"]), family) - brought if refused and not _negative(c["then"])}
            exclusive = _ONLY.search(part["text"]) or not any(wanted & _named(str(o["text"]), family) for o in carriers)
            if exclusive and (other := (taken | answered) - asked):
                same = _ONLY.search(part["text"]) or (_content_words(part["text"]) - names) & (_all_words(c["gw"]) - names)
                sure = answered - asked or was_taken and same and not _BEFORE.search(c["gw"]) and not (
                    _FETCHES.search(c["gw"]) and not _KEPT.search(part["text"]))
                got = " or ".join(sorted(wanted)), " and ".join(sorted(other)), str(c["ref"]), bool(sure)
                if sure:
                    return got
                ask = ask or got
        for says in ("text", "statement"):                   # what the criteria say counts before what the statement claims
            if any(wanted & _named(str(c[says]), family) for c in carriers):
                break
            for c in carriers:
                if says == "text" and c["kind"] == "criterion" and refused_outcome(c["then"], c["text"]):
                    continue
                named = _named(str(c["then" if says == "text" else says]), family)
                if other := named - asked:
                    # what the input is called again in the Then, or the format of an answer where the part says what is taken in
                    sure = says == "statement" or c["kind"] != "criterion" or (bool(other - _named(c["gw"], family)) or _was_taken(c["then"], c["text"], c["gw"])) and (
                        not _TAKEN.search(part["text"]) or bool(_GIVES.search(part["text"])))
                    got = " or ".join(sorted(wanted)), " and ".join(sorted(other)), str(c["ref"]), sure
                    if sure:
                        return got
                    ask = ask or got
    return ask


# ----------------------------------------------------------------------------------------------- the report
def coverage_report(request_text: str, requirements: Sequence[Mapping[str, Any]],
                    assumptions: Iterable[Mapping[str, Any]] = (), entries: Iterable[Mapping[str, Any]] = (),
                    resolutions: Mapping[str, Mapping[str, Any]] | None = None, *, request_id: str = "") -> dict:
    """The coverage report. `requirements`: the project's non-derived DRAFT/PROPOSED/APPROVED requirement data, each
    with `id`; `assumptions`: the elicitation reports' assumptions (they never cover; a part they cite is named in
    its MISSING finding); `entries`: the reports' ambiguities and conflicts ({id, names, status}); `resolutions`:
    part id -> owner-granted resolution {decision, entry, record} (resolutions_of)."""
    stmts = {s["id"]: s for s in request_statements(request_text)}
    parts = request_parts(request_text)
    by_id = {p["id"]: p for p in parts}
    by_stmt: dict[str, list[str]] = {}
    for p in parts:
        by_stmt.setdefault(p["statement"], []).append(p["id"])
    resolutions = {k: thaw(v) for k, v in (resolutions or {}).items()}
    findings: list[dict[str, str]] = []

    def find(kind: str, part: str, msg: str) -> None:
        findings.append({"kind": kind, "part": part, "message": f"{kind}: {msg}"})
    citing: dict[str, list[dict]] = {p: [] for p in by_id}
    for r in requirements:
        cited, stale = _cited(r.get("source_refs"), by_id, stmts, by_stmt)
        for x in stale:
            find("STALE_CITATION", "", f"{r.get('id')} source_refs: {x}")
        for pid in cited:
            citing[pid] += _carriers(r)
    asm_cites: dict[str, list[str]] = {p: [] for p in by_id}
    for a in assumptions:
        cited, stale = _cited(a.get("source_refs"), by_id, stmts, by_stmt)
        for x in stale:
            find("STALE_CITATION", "", f"assumption {a.get('id')} source_refs: {x}")
        for pid in cited:
            asm_cites[pid].append(str(a.get("id")))
    blocking: dict[str, list[str]] = {p: [] for p in by_id}
    for e in entries:
        for name in e.get("names") or ():
            for pid in ([name] if name in by_id else by_stmt.get(name, [])):
                res = resolutions.get(pid)
                if e.get("status") == "OPEN" or res is None or res.get("entry") != e.get("id"):
                    blocking[pid].append(str(e.get("id")))
    rows = []
    for p in parts:
        pid, text = p["id"], p["text"]
        row = {"id": pid, "text": text, "digest": p["digest"], "values": p["values"], "conditional": p["conditional"],
               "negative": p["negative"], "citing": [], "status": "COVERED"}
        rows.append(row)
        res = resolutions.get(pid)
        if blocking[pid]:
            row["status"] = "UNRESOLVED"
            why = "" if RESOLUTION_CURRENT is not None else "; no owner resolution reader composed"
            find("UNRESOLVED", pid, f"{pid} is named by {', '.join(sorted(set(blocking[pid])))} in the elicitation "
                 f"report and the owner has not resolved it (only the project owner can{why}): \"{text}\"")
            continue
        if res is not None and res.get("decision") == "EXCLUDE":
            row.update(status="EXCLUDED_BY_OWNER", resolution=res.get("record"))
            continue
        carriers = citing[pid]
        row["citing"] = sorted({c["ref"] for c in carriers})
        if not carriers:
            row["status"] = "MISSING"
            note = (f" (assumption {', '.join(asm_cites[pid])} cites it, but an assumption never covers an explicit "
                    "request part: a requirement must carry it, or the owner must resolve it)") if asm_cites[pid] else ""
            find("MISSING", pid, f"{pid} is cited by no requirement{note}: \"{text}\"")
            continue
        n0, undecided = len(findings), []
        cond_ok, cond_ask = _condition_check(p) if p["conditional"] else (lambda c: True, "")
        mods_ok, mods_ask = _modifier_check(p)
        for m in _refused_items(p):
            words = _content_words(re.sub(r"^\W*\w+", "", m)) or {_stem(v.lower()) for v in statement_values(m)}
            if words and not any(c["kind"] != "criterion" or words & _all_words(c["gw"]) | {w for w in words if _carries(c["gw"], w)}
                                 for c in carriers):
                find("MISSING", pid, f"{pid} lists a refused input that no citing criterion has in its Given/When: \"{m.strip()}\" (one of: "
                     f"{', '.join(sorted(words))}): \"{text}\"")
        limits = _limits(text)
        for v in p["values"]:
            holders = [c for c in carriers if _carries(c["text"], v)]
            right = [c for c in holders if _polarity_right(p, c, v, limits)]
            placed = [c for c in right if c["kind"] != "criterion" or cond_ok(c) and mods_ok(c)
                      and (v in limits or not _opposite_side(text, c["text"], [v]))]
            if placed:
                continue
            if _TECHNOLOGY.fullmatch(v) and any(_carries(c["statement"], v) and _negative(c["statement"]) == p["negative"] for c in carriers):
                continue                                   # no test sees what the product is built with; the requirement says it
            if not holders and any((_shown_by_dates(c, v, text) or _beside_the_limit(c, v, text, limits)) and cond_ok(c) and mods_ok(c)
                                   for c in carriers):
                continue
            other = next((o for c in carriers if (o := _same_kind_other(c["text"], v))), None)
            if holders and not right:
                find("REVERSED", pid, f"{pid} value {v} is carried only with the opposite polarity "
                     f"({', '.join(c['ref'] for c in holders)}): \"{text}\"" + (
                         f" (it is a limit: state it in the Then as {'at most' if limits[v] == 'max' else 'at least'} {v}, or show "
                         f"that {v} is accepted and a value beyond it is not)" if v in limits else ""))
            elif right:
                find("MISSING", pid, f"{pid} value {v} is carried ({', '.join(c['ref'] for c in right)}) but not "
                     f"under its condition: the condition must be in the Given/When of that criterion"
                     + "".join(f"; {x}" for x in (cond_ask, mods_ask) if x) + f": \"{text}\"")
            elif other is not None:
                find("CHANGED_VALUE", pid, f"{pid} value {v} is carried as {other} by a citing requirement: \"{text}\""
                     + (f" (a case at {other} does not state the limit: name {v} too)" if v in limits else ""))
            else:
                find("MISSING", pid, f"{pid} value {v} is in no criterion, prohibition or target of a requirement "
                     f"citing it: \"{text}\"")
        if not p["values"]:
            words = _subject_words(text) if p["negative"] else _content_words(text)
            about = [c for c in carriers if words & _all_words(c["text"])]
            if p["negative"]:
                same = [c for c in about if _negates(p, c)]
                object_ = {_stem(w) for m in _NONE_OF.finditer(_mask(_reading(text).main)) for w in _words(m["what"])} & words or words
                opposite = [c for c in carriers if not _negates(p, c) and object_ & _all_words(c["then"])]
                if not same:
                    find("REVERSED" if opposite else "MISSING", pid,
                         f"{pid} is a prohibition and no citing requirement has a prohibition or negated criterion about "
                         f"it" + (f" (stated positively by {', '.join(c['ref'] for c in opposite)})" if opposite else "")
                         + f": \"{text}\"")
            else:
                stated = _content_words(_reading(text).main) if re.search(r"\w{2}", _reading(text).main) else words
                exact = {w.lower() for w in _words(_reading(text).main)}         # a scope exclusion reverses by its own words
                opposite = [c for c in carriers if c["negative"] and any(
                    n and (stated & _all_words(t) if c["kind"] == "criterion" else
                           stated & {_stem(w) for w in exact & {x.lower() for x in _words(t)}}) for t, n in c["clauses"])]
                same = [c for c in about if not c["negative"] or any(
                    not n and (c not in opposite or words & _all_words(t)) for t, n in c["clauses"])]
                refusing = _REFUSING.search(_reading(text).main)
                if opposite and not same and not refusing:
                    find("REVERSED", pid, f"{pid} is stated positively but its citing requirements negate it "
                         f"({', '.join(c['ref'] for c in opposite)}): \"{text}\"")
                elif (mods_ask or p["conditional"] and _NEGATION.search(_mask(" ".join(_reading(text).conditions)))) and not any(
                        c["kind"] != "criterion" or c["negative"] or cond_ok(c) and mods_ok(c) for c in about):
                    find("MISSING", pid, f"{pid} is carried but not under its condition: the condition must be in the Given/When "
                         f"of a citing criterion" + "".join(f"; {x}" for x in (cond_ask, mods_ask) if x) + f": \"{text}\"")
                elif p["conditional"] and about and all(c["kind"] == "criterion" and _turned(p)(c) for c in about):
                    find("MISSING", pid, f"{pid} is carried only under the opposite of its condition ({', '.join(c['ref'] for c in about)}): "
                         f"\"{text}\"")
        if not p["negative"] and (choice := _other_choice(p, carriers, request_text)):
            if choice[3]:
                find("CHANGED_VALUE", pid, f"{pid} says {choice[0]} and a citing requirement says {choice[1]} in its place ({choice[2]}): name "
                     f"{choice[0]} in the Then of a criterion: \"{text}\"")
            else:
                undecided.append(f"the request says {choice[0]} and {choice[2]} names {choice[1]}: read whether {choice[2]} shows that {choice[1]} is "
                                 "not taken in its place; the check does not know its words")
        if p["conditional"] and _OTHERWISE.search(_mask(text)):
            undecided.append("\"otherwise\" is the opposite of the condition before it: read whether the citing criteria's "
                             "Given/When say that; the check does not")
        if undecided:
            row["undecided"] = "; ".join(undecided)
        seen: dict[str, tuple[str, str]] = {}
        for c in carriers:
            if c["key"] is None:
                continue
            gw, then = c["key"]
            if gw in seen and seen[gw][1] != then:
                find("CONTRADICTION", pid, f"{pid}: {seen[gw][0]} and {c['ref']} have the same Given/When and a "
                     f"different Then: \"{text}\"")
            seen.setdefault(gw, (c["ref"], then))
        if len(findings) > n0:
            row["status"] = "FINDINGS"
    return {"request_id": request_id, "request_digest": request_digest(request_text), "parts": rows,
            "requirements": sorted((requirement_reading(r) for r in requirements), key=lambda x: x["id"]),
            "resolutions": dict(sorted(resolutions.items())), "findings": findings,
            "verdict": "FAIL" if findings else "PASS"}


def coverage_findings(request_text: str, requirements: Sequence[Mapping[str, Any]],
                      assumptions: Iterable[Mapping[str, Any]] = (), entries: Iterable[Mapping[str, Any]] = (),
                      resolutions: Mapping[str, Mapping[str, Any]] | None = None) -> list[str]:
    """The findings' messages (empty = every part is covered or excluded by the owner)."""
    return [f["message"] for f in coverage_report(request_text, requirements, assumptions, entries,
                                                  resolutions)["findings"]]


# ----------------------------------------------------------------------------------------------- committed state
def _get(view: Any, entity_type: str, entity_id: str) -> Any:
    """One projection from a ReadView (projection) or a listing-only view (projections)."""
    one = getattr(view, "projection", None)
    if one is not None:
        return one(entity_type, entity_id)
    return next((p for p in view.projections(entity_type) if p.entity_id == entity_id), None)


def accepted_request(view: Any, project_id: str) -> tuple[str, str] | None:
    """(request record id, text) of the project's current ACCEPTED request (the one its request_ref names)."""
    from asmh.req.intake import accepted_request_problem
    pj = _get(view, "project", project_id)
    if pj is None:
        return None
    ref = dict(pj.data.get("request_ref") or {})
    rec = _get(view, "record:project_request", str(ref.get("artifact_id", ""))) if ref.get("artifact_id") else None
    if rec is None or accepted_request_problem(project_id, pj.data, rec):
        return None
    text = rec.data.get("text")
    return (rec.entity_id, str(text)) if text else None


def accepted_request_text(view: Any, project_id: str) -> str | None:
    got = accepted_request(view, project_id)
    return got[1] if got else None


def earlier_requests(view: Any, project_id: str) -> dict[str, str]:
    """The requests of the project that a person accepted before the present one (K2 P15), as {id: digest of the text}. Empty in the first round."""
    pj = _get(view, "project", project_id)
    if pj is None or not pj.data.get("change_request"):
        return {}
    now = (pj.data.get("request_ref") or {}).get("artifact_id")
    return {p.entity_id: request_digest(str(p.data.get("text"))) for p in view.projections("record:project_request")
            if p.data.get("project_id") == project_id and p.data.get("status") == "ACCEPTED" and p.entity_id != now}


def of_earlier_request(earlier: Mapping[str, str], report: Mapping[str, Any] | None) -> bool:
    """Whether a coverage report was made for one of the `earlier` requests, in its exact text."""
    rid = (report or {}).get("request_id")
    return rid in earlier and earlier[rid] == (report or {}).get("request_digest")


def project_requirements(view: Any, project_id: str, *,
                         replaced_by: tuple[str, ...] = ("DRAFT", "PROPOSED", "APPROVED")) -> list[dict[str, Any]]:
    """The project's non-derived DRAFT/PROPOSED/APPROVED requirements the request is judged against. A version that a
    newer live version supersedes is left out: the set is what the spec will be once that version replaces it, so a
    report made while v2 is pending still describes the project after Q04 supersedes v1 (B's FR-GT-05 composed test:
    v2's SPEC approval otherwise went STALE at its own Q04). `replaced_by`: the states of a successor that replace
    its predecessor (the approved-set view passes ("APPROVED",): a pending v2 does not remove an approved v1).
    What was approved for an earlier request is left out too: it cites that request, was judged against it, and stays in force as it is; the
    present request says what is added or changed. A new version of it belongs to the present request."""
    live = [p for p in sorted(view.projections("requirement"), key=lambda p: p.entity_id)
            if p.data.get("project_id") == project_id and not p.data.get("derived_from")
            and p.state in ("DRAFT", "PROPOSED", "APPROVED")]
    replaced = {p.data.get("supersedes") for p in live if p.data.get("supersedes") and p.state in replaced_by}
    earlier = earlier_requests(view, project_id)
    return [{**thaw(p.data), "id": p.entity_id} for p in live if p.entity_id not in replaced
            and not (p.state == "APPROVED" and of_earlier_request(earlier, (p.data.get("review") or {}).get("coverage")))]


def project_reports(view: Any, project_id: str, *, every_request: bool = False) -> list[dict[str, Any]]:
    """The project's recorded elicitation reports, in submission order: of the runs that worked on the present request, because the parts a report
    names are numbered for its request. `every_request`: also of the ones before."""
    earlier = {} if every_request else earlier_requests(view, project_id)

    def before(p: Any) -> bool:
        t = _get(view, "task", str(p.data.get("task_id"))) if earlier else None
        return t is not None and ((t.data.get("authorization_basis") or {}).get("request_ref") or {}).get("artifact_id") in earlier
    reps = sorted((p for p in view.projections("record:elicitation_report") if p.data.get("project_id") == project_id and not before(p)),
                  key=lambda p: (p.data.get("submitted_seq", 0), p.entity_id))
    return [thaw(p.data).get("report") or {} for p in reps]


def report_entries(reports: Sequence[Mapping[str, Any]]) -> tuple[list[dict], list[dict]]:
    """(assumptions, entries) with the latest version of each id across the reports: entries are ambiguities
    (names = affects) and conflicts (names = between), with id, status and resolution text."""
    asm: dict[str, Any] = {}
    ent: dict[str, Any] = {}
    for r in reports:
        for a in r.get("assumptions") or []:
            asm[a["id"]] = a
        for a in r.get("ambiguities") or []:
            ent[f"ambiguity {a['id']}"] = {"id": f"ambiguity {a['id']}", "names": list(a.get("affects") or ()),
                                          "status": a.get("status"), "resolution": a.get("resolution", "")}
        for c in r.get("conflicts") or []:
            ent[f"conflict {c['id']}"] = {"id": f"conflict {c['id']}", "names": list(c.get("between") or ()),
                                         "status": c.get("status"), "resolution": c.get("resolution", "")}
    return list(asm.values()), list(ent.values())


def resolution_record(*, project_id: str, request_id: str, request_text: str, part: Mapping[str, Any],
                      entry: Mapping[str, Any]) -> dict[str, Any]:
    """The record an owner resolution approval binds: the part (id, digest), the request digest and the entry's
    proposed resolution. A resolution text starting "EXCLUDE" proposes to exclude the part; any other one clarifies
    it (a requirement must then still carry the part)."""
    text = str(entry.get("resolution") or "")
    return {"project_id": project_id, "request_id": request_id, "request_digest": request_digest(request_text),
            "part": part["id"], "part_digest": part["digest"], "entry": entry["id"],
            "decision": "EXCLUDE" if text.strip().upper().startswith("EXCLUDE") else "CLARIFY", "text": text}


_RESOLUTION_KEYS = ("project_id", "request_id", "request_digest", "part", "part_digest", "entry", "decision", "text")


def resolution_binds_digest(record: Mapping[str, Any]) -> str:
    """What the owner's ASK approval of a resolution binds (its binds_digest)."""
    return record_digest({k: record.get(k) for k in _RESOLUTION_KEYS})


def resolution_id(record: Mapping[str, Any]) -> str:
    import hashlib
    from asmh.core.api import new_id
    h = hashlib.sha256(resolution_binds_digest(record).encode()).digest()
    return new_id("art", ms=int.from_bytes(h[10:16], "big"), rand=h[:10])


def request_resolution_binds(view: Any, resolution_id: str) -> dict[str, Any] | None:
    """Binds provider for subject type request_resolution (A composes it; the owner's ASK approval binds this): the
    digest of the record (part id and digest, request id and digest, entry, decision, text). None (stale: the approval is not current) when the record
    is missing, the project's accepted request changed, or the part's text changed."""
    p = _get(view, f"record:{RESOLUTION_RECORD}", resolution_id)
    if p is None:
        return None
    r = thaw(p.data)
    pid = str(r.get("project_id"))
    got = accepted_request(view, pid)
    if got is None or r.get("request_digest") != request_digest(got[1]) or r.get("request_id") != got[0]:
        return None
    part = next((x for x in request_parts(got[1]) if x["id"] == r.get("part")), None)
    if part is None or part["digest"] != r.get("part_digest"):
        return None
    # one digest over the record, which holds the request digest and the part digest: the shape A's ApprovalsPort
    # requests ({"artifact_digests": [<C digest>]}), so the approval's binds equal these exactly
    return {"artifact_digests": [resolution_binds_digest(r)]}


def resolutions_of(view: Any, project_id: str, request_text: str, *, current: Any = None) -> dict[str, dict[str, Any]]:
    """part id -> the owner's resolution in force: a record:request_resolution of this project for the current
    request and part digests whose owner ASK approval is current by `current(view, project_id, resolution_id) ->
    (ok, why)`, which is B's ApprovalGuards.owner_resolution_current (owner role, human, unexpired, binds equal;
    composed by A through asmh.req.api.compose_resolution_reader). Fail closed: with no reader composed, no
    resolution counts ("no owner resolution reader composed"), so every named part stays UNRESOLVED."""
    if current is None:
        return {}
    check = current
    parts = {p["id"]: p for p in request_parts(request_text)}
    rdig = request_digest(request_text)
    out: dict[str, dict[str, Any]] = {}
    for p in sorted(view.projections(f"record:{RESOLUTION_RECORD}"), key=lambda x: x.entity_id):
        r = thaw(p.data)
        part = parts.get(str(r.get("part")))
        if (r.get("project_id") != project_id or part is None or r.get("request_digest") != rdig
                or r.get("part_digest") != part["digest"] or not check(view, project_id, p.entity_id)[0]):
            continue
        out[part["id"]] = {"decision": r["decision"], "entry": r["entry"], "record": p.entity_id,
                           "text": r.get("text", "")}
    return out


RESOLUTION_CURRENT: Any = None      # B's ApprovalGuards.owner_resolution_current, set by the composition (A)


def project_report(view: Any, project_id: str) -> dict | None:
    """The coverage report over committed state, or None when the pass is off or there is no accepted request."""
    if not REQUEST_COVERAGE:
        return None
    got = accepted_request(view, project_id)
    if got is None:
        return None
    rid, text = got
    asm, ent = report_entries(project_reports(view, project_id))
    return coverage_report(text, project_requirements(view, project_id), asm, ent,
                           resolutions_of(view, project_id, text, current=RESOLUTION_CURRENT), request_id=rid)


def approved_report(view: Any, project_id: str) -> dict | None:
    """The coverage report over the project's APPROVED (non-derived) requirements only: the specification as approved,
    which is what the specification gate (P03/P04), DESIGN and P07 build on (run 41: two of nine requirements were
    approved while the other seven, which carried the HTTP 400, GET /health, $PORT and build.sh statements, stayed
    DRAFT; the drafted set covered the request, the approved one did not). None when the pass is off. A project with
    no accepted request gets a report with one UNRESOLVED finding (fail closed: coverage cannot be shown)."""
    if not REQUEST_COVERAGE:
        return None
    got = accepted_request(view, project_id)
    if got is None:
        return {"request_id": None, "findings": [{"kind": "UNRESOLVED", "part": "",
                                                  "message": "UNRESOLVED: the project has no accepted request, so "
                                                             "request coverage of the approved specification cannot be "
                                                             "shown"}], "parts": [], "verdict": "FAIL"}
    rid, text = got
    everyone = project_requirements(view, project_id, replaced_by=("APPROVED",))
    approved_ids = {p.entity_id for p in view.projections("requirement") if p.state == "APPROVED"}
    approved = [r for r in everyone if r["id"] in approved_ids]
    asm, ent = report_entries(project_reports(view, project_id))
    res = resolutions_of(view, project_id, text, current=RESOLUTION_CURRENT)
    rep = coverage_report(text, approved, asm, ent, res, request_id=rid)
    stmts = {s_["id"]: s_ for s_ in request_statements(text)}
    parts = request_parts(text)
    by_id = {p_["id"]: p_ for p_ in parts}
    by_stmt: dict[str, list[str]] = {}
    for p_ in parts:
        by_stmt.setdefault(p_["statement"], []).append(p_["id"])
    pending: dict[str, set[str]] = {}
    for r in everyone:
        if r["id"] not in approved_ids and _carriers(r):
            for part in _cited(r.get("source_refs"), by_id, stmts, by_stmt)[0]:
                pending.setdefault(part, set()).add(str(r["id"]))
    for f in rep["findings"]:
        open_refs = sorted(pending.get(f.get("part"), ()))
        if f["kind"] == "MISSING" and open_refs:
            f["message"] += (f" (only requirements not yet APPROVED carry it: {', '.join(open_refs)}; they must be "
                             "submitted and approved, or the owner must resolve the part)")
            f["pending"] = open_refs
    return rep


def approved_findings(view: Any, project_id: str) -> list[str]:
    """The findings of approved_report: empty only when every applicable request part is carried by an APPROVED
    requirement or resolved by the owner (CR-0021 condition 8). Empty when the pass is off."""
    rep = approved_report(view, project_id)
    return [f["message"] for f in rep["findings"]] if rep else []


def project_findings(view: Any, project_id: str) -> list[str]:
    rep = project_report(view, project_id)
    return [f["message"] for f in rep["findings"]] if rep else []


def pending_changes(view: Any, project_id: str) -> frozenset[str]:
    """The proposed next versions of requirements that are approved: until one is approved itself, the approved one stays in force and
    the proposal changes nothing (CR-0083 clauses 3 and 5, V-TA-03)."""
    mine = [p for p in view.projections("requirement") if p.data.get("project_id") == project_id]
    approved = {p.entity_id for p in mine if p.state == "APPROVED"}
    return frozenset(p.entity_id for p in mine if p.state in ("DRAFT", "PROPOSED") and p.data.get("supersedes") in approved)


def requirements_in_force(view: Any, project_id: str) -> list[dict[str, Any]]:
    """`project_requirements` without the pending changes: the approved version stays, the one that would replace it is left out."""
    pending = pending_changes(view, project_id)
    return [r for r in project_requirements(view, project_id, replaced_by=("APPROVED",)) if r["id"] not in pending]


def report_stale(view: Any, project_id: str, report: Mapping[str, Any], *, of_approved: bool = False) -> str | None:
    """Why a coverage report no longer describes committed state (CR-0021 section 10), or None: the accepted request
    changed, a requirement it read changed or left, one it did not read appeared, or the resolutions changed.
    `of_approved`: the report is bound by the approval of an APPROVED requirement; a pending change of one is then no change of
    what is in force (V-TA-03, CR-0083 clauses 3 and 5), as long as it is not approved."""
    if of_approved and of_earlier_request(earlier_requests(view, project_id), report):
        return None                                                 # approved for the request of an earlier round, which this report describes
    got = accepted_request(view, project_id)
    if got is None:
        return "the project has no accepted request"
    if report.get("request_digest") != request_digest(got[1]):
        return "the accepted request changed since the coverage report"
    reqs = sorted((requirement_reading(r) for r in project_requirements(view, project_id)), key=lambda x: x["id"])
    read = list(thaw(report.get("requirements")) or [])
    if reqs != read and not (of_approved and read == sorted((requirement_reading(r) for r in requirements_in_force(view, project_id)),
                                                            key=lambda x: x["id"])):
        return "the requirements changed since the coverage report"
    if resolutions_of(view, project_id, got[1], current=RESOLUTION_CURRENT) != dict(thaw(report.get("resolutions")) or {}):
        return "the owner resolutions changed since the coverage report"
    return None


def parts_text(request_text: str) -> str:
    """The numbered statements and parts as the elicitation agent sees them, with digests and facets."""
    lines = []
    st = {s["id"]: s for s in request_statements(request_text)}
    last = None
    for p in request_parts(request_text):
        if p["statement"] != last:
            s = st[p["statement"]]
            lines.append(f"{s['id']} (excerpt_digest {s['digest']}): {s['text']}")
            last = p["statement"]
        facets = []
        if p["values"]:
            facets.append("values: " + ", ".join(p["values"]))
        r = _reading(p["text"])
        if p["conditional"]:
            facets.append("condition/default" + (f" ({'; '.join(r.conditions)})" if r.conditions else "")
                          + ": it goes in the Given/When of the criterion, its result in the Then")
        if r.modifiers:
            facets.append(f"condition ({'; '.join(' '.join(m.split()) for m in r.modifiers)}): it goes in the Given/When of the "
                          "criterion")
        if p["negative"]:
            facets.append("negative: a prohibition, or a criterion whose Then is negated")
        lines.append(f"  {p['id']} (excerpt_digest {p['digest']}): {p['text']}"
                     + (f"\n      {'; '.join(facets)}" if facets else ""))
    return "\n".join(lines)


statements_text = parts_text

__all__ = ["approved_findings", "approved_report", "DECISIONS", "FINDING_KINDS", "REQUEST_COVERAGE", "REQUEST_SOURCE_ID", "LOCATOR_KIND",
           "RESOLUTION_RECORD", "RESOLUTION_SUBJECT", "accepted_request", "accepted_request_text", "coverage_findings",
           "coverage_report", "enabled", "parts_text", "project_findings", "project_report", "project_requirements",
           "report_entries", "report_stale", "request_digest", "request_parts", "request_statements",
           "RESOLUTION_CURRENT", "request_resolution_binds", "requirement_reading", "resolution_binds_digest", "resolution_id", "resolution_record", "resolutions_of",
           "statement_digest", "statement_values", "statements_text"]


def carrier_refs(req: Mapping[str, Any]) -> list[str]:
    """The refs a coverage report's `citing` lists for this requirement (its criteria, prohibitions and target): what
    a context item uses to show only the request parts this requirement carries (cp21 scale preflight)."""
    return sorted({c["ref"] for c in _carriers(req)})


def open_questions(report: Mapping[str, Any] | None) -> list[dict[str, str]]:
    """What the check leaves to the person who reviews the requirements: {part, text, question} of each row it could not decide."""
    return [{"part": str(r["id"]), "text": str(r["text"]), "question": str(r["undecided"])} for r in (report or {}).get("parts") or () if r.get("undecided")]
