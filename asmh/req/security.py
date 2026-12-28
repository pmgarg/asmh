"""Whether a requirement is security-relevant: what is certain, what the rule proposes, and the answer that counts (VER-06, CR-0084;
FR-VR-05, LLD C13.4 level 3; owner's choice C of Dec 27 2026).

Every requirement has an answer "security-relevant: yes or no, and why" before it is approved. The frozen requirement record (K5) has no
field for it, so the answer is part of the requirement's independent review (C06.7), for the exact content that the review covers:

* :func:`certain`: a security characteristic, the data class SECRET or CUSTOMER_DATA, HTTP 401, 403 or 407. Nobody's "no" takes these back.
* :func:`proposal`: the rule's own answer, from `certain` and from a fixed list of ENGLISH words (_TOPICS). It misses many ordinary
  sentences and every other language, and a word can mean something else. So a person decides: the review packet shows each proposal, and
  the signed decision carries the answers. A proposed "yes" is signed as shown or corrected. A "no" exists only when the signer gives it
  with a reason of their own (DEC28, CR-0084 clause 4): a "no" that the rule proposed and nobody answered is no answer, which counts as YES.
* :func:`answer_in_force`: the answer recorded with the decided review that covers the requirement's present content. None means that
  there is none, which counts as YES (asmh/verify/security_relevance.py).

A development run has no signature: there the record says that the rule answered (``by`` RULE), and no qualified path accepts such a
review (signed_review.qualified_problems). What it trusts: committed requirements and review records; no agent writes a review."""
from __future__ import annotations

import re
from typing import Any, Iterable, Mapping

from asmh.core.api import thaw
from asmh.req.constraints import named_statuses

RULE, PERSON = "RULE", "PERSON"
_UNSEEN = "the rule sees no sign of it, but it knows only a list of English words: please check"

# ISO/IEC 25010 security and its sub-characteristics (a NON_FUNCTIONAL requirement names one)
SECURITY_CHARACTERISTICS = ("security", "confidentiality", "integrity", "non-repudiation", "accountability",
                            "authenticity", "resistance")
SENSITIVE_CLASSES = frozenset({"SECRET", "CUSTOMER_DATA"})

_WHO = r"(?:users?|customers?|members?|employees?|persons?|people|visitors?|clients?|tenants?|accounts?|owners?|admins?|administrators?|managers?|editors?|authors?|staff|guests?|students?|patients?|subscribers?|teams?)"
_CONTACT = r"(?:e-?mails?(?: address(?:es)?)?|(?:tele)?phone numbers?|mobile numbers?|(?:home |postal |street |private |billing |delivery |shipping )?address(?:es)?|birthdays?)"
_KEEPS = r"(?:stor|keep|sav|collect|record|ask|export|shar|hold)(?:e?s|ed|ing|e)?"
_SECRET_KEY = r"(?:tokens?|(?:access |private |signing |secret |x-\w+-?)?keys?|pins?)"
_TOPICS = (
    ("authentication", re.compile(
        r"\b(?:(?<!the )(?<!a )(?<!this )(?<!each )log(?:s|ged|ging)?[- ]?(?:in|out|on|off)(?! (?:(?:the|an?|its|one|json|plain)\s+)*(?:console|terminal|(?:[\w-]+ )?files?|format|json|text|utc|order))|logins?|logouts?|sign(?:s|ed|ing)?[- ](?:in|out|on|up)(?! the (?!app|site|service|account))|password\w*|passphrases?|passcodes?|passkeys?|"
        r"authenticat\w+|two[- ]factor|multi[- ]factor|2fa|mfa|totp|one[- ]time (?:codes?|passwords?)|single sign[- ]on|sso|oauth2?|oidc|openid|saml|jwts?|"
        r"api[- ]keys?|credentials?|(?:with|without|valid|invalid|expired|missing) (?:an? |the |its )?(?:valid )?tokens?|(?:access|bearer|refresh|reset|auth|session|security|csrf|xsrf) tokens?|csrf|xsrf|"
        r"session (?:cookies?|ids?|expir\w+|timeouts?|ends)|(?:user|login) sessions?|httponly|same-?site|"
        r"(?:tokens?|keys?) (?:in|from|as) (?:the |an? |its )?(?:[\w-]+ )?(?:environment|headers?|cookies?|keychain|key ?ring)|(?:the|an?) " + _SECRET_KEY + r" (?:in|from) the request|"
        r"(?:never|not) (?:print|log|show|reveal|expose)(?:s|ed)? (?:the |an? |any |its )?" + _SECRET_KEY + r"|(?:prints?|logs|shows?|reveals?|exposes?) no " + _SECRET_KEY + r"|"
        r"(?:needs?|requires?|expects?|checks?|sends?) (?:the |an? |its )?(?:access |valid )?(?:key|token) (?:for|with|in|on) (?:the |every |each |an? |its )?(?:headers?|requests?|calls?)|"
        r"(?:an?|the|two|their|its) accounts? (?:for|after)[^.;]{0,30}\b(?:failed|wrong)|locks? (?:out )?(?:(?:the|an?|out|this|that|every|user) )*(?:accounts?|users?)|accounts? (?:is|are|gets?|stays?) (?:un)?locked|"
        r"(?:failed|wrong|unsuccessful) (?:sign[- ]?in |login |password |pin )attempts?|"
        r"(?:invitation|invite|shar(?:e|ing)|activation|confirmation|verification|magic|private|unguessable) (?:links?|codes?|urls?))\b", re.IGNORECASE)),
    ("authorization", re.compile(
        r"\b(?:authori[sz](?:ation|es?|ed|ing)|unauthori[sz]ed|permissions?|privileges?|access (?:control|rights?|is denied|denied|polic(?:y|ies))|"
        r"role[- ]based|rbac|acls?|(?:user|admin|administrator|editor|viewer|manager) roles?(?! of an? (?:word|verb|noun|sentence|term))|"
        r"(?:another|other|different|foreign|someone else['’]s|somebody else['’]s) (?:" + _WHO + r")['’]?s?(?!\w)|"
        r"only (?:(?:the|an?|its|their) )?(?:(?!one|two|three|a few)[a-z-]+ )?" + _WHO + r"(?: (?:who|that|with|of)\b[^.;]{0,60}?)? (?:can|may|is|are|sees?|gets?|has|have|must)|"
        r"only (?:sees?|gets?|lists?|shows?|returns?|changes?|deletes?|edits?)[^.;]{0,40}\bown|"
        + _WHO + r"\b[^.;]{0,60}?\b(?:only [^.;]{0,25}(?:their|its|his|her|the|your|my) own|(?:their|its|his|her|your|my) own [a-z -]{0,30}only)|"
        r"(?:sees?|reads?|edits?|changes?|deletes?|opens?|views?|manages?|access(?:es)?) only [^.;]{0,40}\b(?:their|his|her) own|"
        r"(?:admins?|administrators?|moderators?|superusers?|supervisors?) (?:can|may|must|alone)|(?:for|to|by) (?:the )?(?:admins?|administrators?|moderators?|superusers?)(?: only)?|"
        r"data of (?:one|an?|each|every) (?:tenant|customer)[^.;]{0,30}\b(?:never|not|separate\w*|isolat\w*|invisible))\b", re.IGNORECASE)),
    ("sensitive data", re.compile(
        r"\b(?:encrypt\w*|decrypt\w*|cryptograph\w*|secrets?(?! (?:ingredients?|santa|numbers?|words?|levels?|doors?|messages? of the game|recipes?|agents?|rooms?|missions?))|private keys?|(?:credit|debit|payment|bank) cards?|card numbers?|cvv|cvc|ibans?|bank accounts?|"
        r"(?:personal|personally identifiable|sensitive|confidential|medical|health|patient|biometric) (?:data|information|details|records?|histor(?:y|ies))|"
        r"" + _WHO + r"['’]s? (?:own )?(?:[a-z-]+ (?:and |or ))?" + _CONTACT + r"|(?:their|his|her) (?:own )?" + _CONTACT + r"|" + _CONTACT + r" of (?:(?:the|each|every|all|an?|its|their) )*" + _WHO + r"|"
        r"" + _KEEPS + r"\b[^.;]{0,40}?\b(?:e-?mail address(?:es)?|(?:tele)?phone numbers?|(?:home|postal|private|billing|delivery|shipping) address(?:es)?|birthdays?)|"
        r"home address(?:es)?|salar(?:y|ies)|payrolls?|wages|payslips?|diagnos[ei]s|prescriptions?|religion|ethnicit\w+|sexual orientation|"
        r"(?:tax|identity|id|passport|national insurance) (?:cards?|numbers?)|(?:gps|live|exact|current|user) locations? of|"
        r"payments?|refunds?|pay(?:s|ing)? (?:(?:the|an?|for|by|with|their|its|his|her|one|every|online|in) ?)+|privacy|data protection|cookie consent|right to (?:erasure|be forgotten)|"
        r"pii|gdpr|hipaa|pci|social security|ssn|passports?|dates? of birth|medical|patients?)\b", re.IGNORECASE)),
    ("protection against an attack", re.compile(
        r"\b(?:(?:sql|command|code|script|html|header) injections?|injection attacks?|xss|cross[- ]site|path traversal|directory traversal|ssrf|"
        r"vulnerabilit\w+|malicious|attackers?|(?:dos|ddos|replay|timing|dictionary|injection|cyber) attacks?|brute[- ]force|sandbox\w*|saniti[sz]\w+|security|tls|digital(?:ly)? sign\w*|tamper\w*|audit (?:logs?|trails?)|hmac|"
        r"(?:paths?|files?|names?|links?|symlinks?)\b[^.;]{0,40}\b(?:outside|leaves?|leaving|escapes?|escaping)\b[^.;]{0,25}\b(?:folders?|director(?:y|ies)|root|workspace|repository|tree)|"
        r"unsigned (?:updates?|packages?|releases?|requests?|webhooks?|plugins?|files?|images?)|(?:input|comments?|texts?) (?:is|are) (?:always )?escaped|(?:html|markup|script|shell)[- ]?(?:escap|quot)(?:es|ed|ing)|only (?:in|into|inside|within|below) the (?:[a-z]+ )?(?:folder|directory)[^.;]{0,20}\b(?:refused|rejected)|escap(?:e|es|ed|ing) (?:(?:the|all|any|every|user|special) )*(?:html|markup|scripts?|tags?|user input|shell|comments?)|"
        r"(?:never|not) (?:(?:run|rendered|interpreted|executed|treated|shown|parsed) )?as (?:html|markup|code|scripts?|a command)|"
        r"(?:verif(?:y|ies|ied)|checks?|validates?|refuses?|rejects?|wrong|invalid|missing|bad|forged) [^.;]{0,50}?(?<!function )(?<!function's )(?<!method )(?<!type )(?<!call )signatures?|"
        r"(?:update|package|release|webhook|request|message|payload|firmware|image|binary|artifact|bundle|archive|plugin|download|certificate)s?\b[^.;]{0,25}\b(?:un)?signed|"
        r"compar\w+[^.;]{0,40}\bconstant[- ]time|constant[- ]time compar\w+|(?:change|alter|reach|become|break|enter)s?[^.;]{0,20}\b(?:sql|query|shell|command line)|"
        r"parameteri[sz]ed (?:quer(?:y|ies)|statements?)|prepared statements?|binds? (?:every|each|all|the|its) (?:values?|parameters?|inputs?))\b", re.IGNORECASE)))
# a user who already signed in is who acts, not what the change is about; "no login is needed" says that there is none
_ACTOR = re.compile(r"(?<!not )(?<!non-)(?<!un)\b(?:logged[- ]in|signed[- ]in|authenticated|authori[sz]ed|registered)[- ](?=" + _WHO + r"\b)", re.IGNORECASE)
_NONE_OF_IT = re.compile(
    r"\b(?:no|without|never (?:needs?|asks? for|requires?)|(?:does|do|is|are|must|shall|should|will|need) not (?:need|require|ask for|have|use)|(?:does|do|must|should|wo)n['’]t (?:need|require|ask for|have|use)|"
    r"needs? no|requires? no|has no|have no|not)\s+(?:be\s+)?(?:(?:any|an?|kind of|sort of|form of|user)\s+)*"
    r"(?:log(?:s|ged|ging)?[- ]?(?:in|on)|logins?|sign(?:ing|ed)?[- ](?:in|up)|passwords?|authentication|authenticated|authori[sz]ation|credentials?|api[- ]keys?|permissions?|"
    r"user accounts?|encryption|security|user sessions?)(?:\s*(?:,\s*(?:or|and|nor)?|or|and|nor)\s+(?:(?:any|an?|no|user)\s+)*(?:logins?|passwords?|authentication|authori[sz]ation|"
    r"accounts?|credentials?|api[- ]keys?|permissions?|encryption|sessions?|roles?))*\b"
    r"|\b(?:logins?|passwords?|authentication|authori[sz]ation|encryption|security|user accounts?)\s+(?:(?:is|are)\s+)?(?:out of scope|not (?:needed|required|"
    r"part of|in scope|planned)|not? longer needed)\b", re.IGNORECASE)
# "a request without a token is refused": who lacks it is turned away, which is the access control itself
_TURNED_AWAY = re.compile(r"\b(?:refus\w*|reject\w*|den(?:y|ies|ied)|cannot|can['’]?t|can not|(?:may|must|is|are) not|blocked|forbidden|errors?|only|unless|until)\b", re.IGNORECASE)


_A_STATUS = r"(?:an?\s+|the\s+)?(?:HTTP\s+)?(?:status\s+(?:code\s+)?)?[1-5]\d\d\b"
_DENIED = re.compile(rf"\b(?:not|never|neither|no|instead of|rather than|without)\s+(?:with\s+)?{_A_STATUS}(?:\s*(?:,\s*(?:or|and|nor)?|/|or|and|nor)\s*{_A_STATUS})*", re.IGNORECASE)


def spoken(text: Any) -> str:
    return " ".join(re.sub(r"[_/`\"“”]+", " ", str(text or "")).split())


def security_topic(text: Any) -> tuple[str, str] | None:
    """(topic, the words) a text is about, or None. ``text``: what a requirement demands, never a test or a builder's note."""
    said = _ACTOR.sub("", spoken(text))
    t = " . ".join(p if _TURNED_AWAY.search(_NONE_OF_IT.sub(" ", p)) else _NONE_OF_IT.sub(" ", p) for p in re.split(r"[.;](?:\s+|$)", said))
    for topic, rx in _TOPICS:
        m = rx.search(t)
        if m:
            return topic, m[0]
    return None


def requirement_text(data: Mapping[str, Any], wanted: set[str] | None = None) -> list[str]:
    """What the requirement demands (``wanted``: of these criteria only). Not the Given: "a logged-in user" there is who acts."""
    out = [str(data.get("title") or ""), str(data.get("statement") or "")]
    for c in data.get("acceptance_criteria") or ():
        if isinstance(c, Mapping) and (wanted is None or c.get("id") in wanted):
            out += [str(c.get("when") or ""), str(c.get("then") or "")]
    return out + [str(p.get("rule") or "") for p in data.get("prohibitions") or () if isinstance(p, Mapping)]



def certain(rid: str, data: Mapping[str, Any], parent: Mapping[str, Any] | None = None, wanted: set[str] | None = None) -> str | None:
    """Why the requirement is security-relevant whatever anybody answers, or None. ``wanted``: these criteria only."""
    for which, d in ((f"requirement {rid}", data), (f"the parent of requirement {rid}", parent)):
        words = str((d or {}).get("quality_characteristic") or "").lower().replace("_", "-")
        hit = next((c for c in SECURITY_CHARACTERISTICS if c in words), None)
        if hit:
            return f"{which} has quality characteristic {hit}"
    if data.get("data_class") in SENSITIVE_CLASSES:
        return f"requirement {rid} has data class {data['data_class']}"
    for c in data.get("acceptance_criteria") or ():
        if isinstance(c, Mapping) and (wanted is None or c.get("id") in wanted):
            # V-XAA-03: "200 for the owner and 403 for anybody else" shows the refusal too; only a status that is denied is left out
            then = _DENIED.sub(" ", str(c.get("then") or ""))
            shown = [n for n in named_statuses(then, f"{c.get('given')} {c.get('when')} {then}") if n in ("401", "403", "407")]
            if shown:
                return f"criterion {c['id']} shows HTTP {shown[0]} (authentication or authorization)"
    return None


def by_words(rid: str, data: Mapping[str, Any], wanted: set[str] | None = None) -> str | None:
    """What the words of the requirement say, or None: a guess that a person's answer overrules."""
    for text in requirement_text(data, wanted):
        got = security_topic(text)
        if got:
            return f"requirement {rid} is about {got[0]} (\"{got[1]}\")"
    return None


def proposal(rid: str, data: Mapping[str, Any], parent: Mapping[str, Any] | None = None) -> dict[str, Any]:
    """The rule's answer for one requirement: {requirement, relevant, why, fixed}. ``fixed``: certain, so a "no" is refused."""
    sure = certain(rid, data, parent)
    why = sure or by_words(rid, data)
    return {"requirement": rid, "relevant": why is not None, "why": why or _UNSEEN, "fixed": sure is not None}


def corrected(proposals: Iterable[Mapping[str, Any]], corrections: Mapping[str, Mapping[str, Any]] | None = None, *, by: str = PERSON) -> dict[str, dict[str, Any]]:
    """{requirement: {relevant, why}}: each "yes" as proposed, and what the person answers. A proposed "no" that the person does not answer is
    left out: silence is no determination (the requirement then counts as security-relevant). An answer names a requirement of the review and
    its reason, and never takes back what is certain. ``by`` RULE: a development run, where every proposal is recorded as the rule's.
    Raises ValueError with what to do instead."""
    shown = {str(p["requirement"]): p for p in proposals}
    given = {str(k): v for k, v in dict(corrections or {}).items()}
    if extra := sorted(set(given) - set(shown)):
        raise ValueError(f"security answers for {extra}: not a requirement of this review")
    out = {}
    for rid, p in shown.items():
        if by == PERSON and rid not in given and p.get("relevant") is False:
            continue
        x = given.get(rid, p)
        if x.get("relevant") is False and p.get("fixed"):
            raise ValueError(f"{rid} is security-relevant whatever is answered ({p['why']}); if that is wrong, fail the requirement and have it revised")
        out[rid] = {"relevant": x.get("relevant"), "why": " ".join(str(x.get("why") or "").split())[:500]}
    if why := answers_problem(out, shown, by=by):
        raise ValueError(why)
    return out


def answers_problem(answers: Any, members: Iterable[str], *, by: str = PERSON) -> str | None:
    """Why the security answers of a decision may not stand, or None. A requirement without an answer is allowed: it counts as yes. A person's
    "no" that only repeats the rule's sentence is not the person's own reason."""
    if not isinstance(answers, Mapping) or set(answers) - set(members):
        return "the security answers are not a list of the requirements of this review"
    bad = sorted(str(r) for r, x in answers.items() if not isinstance(x, Mapping) or not isinstance(x.get("relevant"), bool)
                 or not isinstance(x.get("why"), str) or not x["why"].strip())
    if bad:
        return f"a security answer is yes or no with a reason: {bad}"
    echoed = sorted(str(r) for r, x in answers.items() if by == PERSON and not x["relevant"] and _UNSEEN in " ".join(x["why"].split()))
    return f"a \"no\" needs the person's own reason, not the rule's sentence: {echoed}" if echoed else None


def answer_in_force(view: Any, project_id: str, rid: str, data: Mapping[str, Any]) -> dict[str, Any] | None:
    """{relevant, why, by, who} recorded for exactly the present content of the requirement, or None: no decided review names it, the
    review covered other content, or it was decided before answers were recorded."""
    from asmh.req.records import spec_binding
    from asmh.req.review import QUALITY_RECORD
    ptr = data.get("quality_review")
    r = view.projection(f"record:{QUALITY_RECORD}", str(ptr.get("review_id"))) if isinstance(ptr, Mapping) else None
    rec = thaw(r.data) if r is not None else {}
    if rec.get("project_id") != project_id or rec.get("status") != "DECIDED" or not isinstance(rec.get("security"), Mapping):
        return None
    if [e.get("spec_binding") for e in rec.get("set") or () if e.get("id") == rid] != [spec_binding(data)]:
        return None
    got, by = rec["security"].get(rid), PERSON if rec.get("security_by") == PERSON else RULE
    if got is None or answers_problem({rid: got}, [rid], by=by):
        return None
    return {**got, "by": by, "who": (rec.get("reviewer") or {}).get("id")}
