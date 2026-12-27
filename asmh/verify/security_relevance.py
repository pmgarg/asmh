"""VER-06 (owner decision 7, Dec 27 2026): which change is "security-relevant" for level 3 (LLD C13.4; FR-VR-05).

"Define a deterministic security-relevance trigger based on affected security requirements, trust boundaries, sensitive data,
authentication, authorization and affected threat-model interfaces. Retain the HIGH/CRITICAL risk trigger for every profile. Do not
automatically run mutation testing on every unrelated web-app task or exclude non-web security-sensitive tasks."

The HIGH/CRITICAL trigger is in ``service.select_levels`` and does not ask this module. A change (the criteria a task or a system
run verifies) is security-relevant, in ANY profile and with or without a threat model, when one of these holds:

1. security requirement: a requirement of its criteria, or the requirement it derives from, has an ISO/IEC 25010 security
   characteristic, or is about an attack or a protection against one.
2. authentication or authorization: a criterion shows HTTP 401, 403 or 407, or the requirement, its criteria's When and Then, its
   prohibitions are about signing in, credentials, permissions or access of one user to another's things.
3. sensitive data: the requirement's data class is SECRET or CUSTOMER_DATA, its text is about secrets, encryption, payment,
   health or personal data, or it names an asset that a threat model in force rates HIGH. MEDIUM alone is no trigger.
4. trust boundary or security-relevant interface: the change affects an interface at which a model in force has a flow over a trust
   boundary or an abuse case, WHATEVER the rating of the data there (owner's choice C, Dec 27 2026: "an affected security requirement,
   trust boundary, authentication or authorization mechanism, sensitive-data operation or security-relevant interface must trigger
   Level 3 verification regardless of risk rating"; "MEDIUM-risk data classification alone does not").

An interface that ALL obligations of the design share ("api") does not tell one task from another, and level 3 is not for "every
unrelated web-app task" (decision 7): there, and where the design does not use the model's interface names, 4 holds when the change
names an asset that is at the boundary, of any rating. A change that covers the whole design affects every interface of it.

The name of an interface ("IF-LOGIN") is a label and not a trigger of its own; a "no" says when a name points that way.

What it trusts: the requirement, the design and the threat model as committed records. A builder writes none of them. What it
does not see (V-UA-03): 1 to 3 read a fixed list of ENGLISH words and phrases (_TOPICS). A sentence that says a security matter in
other words, or in another language, and that no reviewer rated, is missed. The reason of a "no" is recorded with the attempt, and
the task's risk class HIGH selects level 3 whatever this module says."""
from __future__ import annotations

import re
from typing import Any, Iterable, Mapping

# ISO/IEC 25010 security and its sub-characteristics (a NON_FUNCTIONAL requirement names one)
SECURITY_CHARACTERISTICS = ("security", "confidentiality", "integrity", "non-repudiation", "accountability",
                            "authenticity", "resistance")
SENSITIVE_CLASSES = frozenset({"SECRET", "CUSTOMER_DATA"})
_IDENTITY_STRIDE = {"SPOOFING": "authentication", "ELEVATION_OF_PRIVILEGE": "authorization"}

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
_COMMON = frozenset({"data", "record", "records", "information", "info", "list", "lists", "details", "detail", "content", "contents", "user", "users", "file",
                     "files", "entry", "entries", "item", "items", "table", "database", "store", "stored", "system", "service", "application", "value",
                     "values", "with", "from", "their", "this", "that", "page", "pages", "name", "names", "other"})


def _spoken(text: Any) -> str:
    return " ".join(re.sub(r"[_/`\"“”]+", " ", str(text or "")).split())


def security_topic(text: Any) -> tuple[str, str] | None:
    """(topic, the words) a text is about, or None. ``text``: what a requirement demands, never a test or a builder's note."""
    said = _ACTOR.sub("", _spoken(text))
    t = " . ".join(p if _TURNED_AWAY.search(_NONE_OF_IT.sub(" ", p)) else _NONE_OF_IT.sub(" ", p) for p in re.split(r"[.;](?:\s+|$)", said))
    for topic, rx in _TOPICS:
        m = rx.search(t)
        if m:
            return topic, m[0]
    return None


def _names(text: str, asset: Mapping[str, Any]) -> str | None:
    """A word of the asset's name that the text says (singular or plural)."""
    def stem(w: str) -> str:
        return re.sub(r"(?:ies|y)$", "i", w) if re.search(r"(?:ies|y)$", w) else re.sub(r"(?<!s)s$", "", w)
    said = {stem(w) for w in re.findall(r"[^\W\d_]{4,}", _spoken(text).lower())}
    return next((w for w in re.findall(r"[^\W\d_]{4,}", _spoken(f"{asset.get('name')} {asset.get('id')}").lower())
                 if w not in _COMMON and stem(w) in said), None)


def _requirement_text(data: Mapping[str, Any], wanted: set[str]) -> list[str]:
    """What the requirement demands of these criteria. Not the Given: "a logged-in user" there is who acts."""
    out = [str(data.get("title") or ""), str(data.get("statement") or "")]
    for c in data.get("acceptance_criteria") or ():
        if c.get("id") in wanted:
            out += [str(c.get("when") or ""), str(c.get("then") or "")]
    return out + [str(p.get("rule") or "") for p in data.get("prohibitions") or () if isinstance(p, Mapping)]


def _by_requirement(rid: str, data: Mapping[str, Any], parent: Mapping[str, Any] | None, wanted: set[str]) -> str | None:
    from asmh.req.api import named_statuses
    for which, d in ((f"requirement {rid}", data), (f"the parent of requirement {rid}", parent)):
        words = str((d or {}).get("quality_characteristic") or "").lower().replace("_", "-")
        hit = next((c for c in SECURITY_CHARACTERISTICS if c in words), None)
        if hit:
            return f"{which} has quality characteristic {hit}"
    if data.get("data_class") in SENSITIVE_CLASSES:
        return f"requirement {rid} has data class {data['data_class']}"
    for c in data.get("acceptance_criteria") or ():
        if c.get("id") in wanted:
            names = named_statuses(c.get("then"), f"{c.get('given')} {c.get('when')} {c.get('then')}")
            shown = [n for n in names if n in ("401", "403", "407") and not re.search(rf"\bnot\s+(?:an?\s+)?(?:HTTP\s+)?{n}\b", str(c["then"]))]
            if shown and not any(n[0] == "2" for n in names):            # "200, not 401 or 403" shows a success
                return f"criterion {c['id']} shows HTTP {shown[0]} (authentication or authorization)"
    for text in _requirement_text(data, wanted):
        got = security_topic(text)
        if got:
            return f"requirement {rid} is about {got[0]} (\"{got[1]}\")"
    return None


def _model_interfaces(models: Iterable[Mapping[str, Any]]) -> tuple[dict[str, str], dict[str, list[Mapping]], set[str]]:
    """(interface -> why it is security-relevant, interface -> the assets there, every interface the models name)."""
    why: dict[str, str] = {}
    assets: dict[str, list[Mapping]] = {}
    known: set[str] = set()
    for tm in models:
        every = {a["id"]: a for a in tm["assets"]}
        known |= {i["id"] for i in tm["interfaces"]}
        for f in tm["data_flows"]:
            if f.get("interface") and f["crosses"]:
                carried = [every[a] for a in sorted(set(f.get("assets") or ()) & set(every), key=lambda a: (every[a].get("sensitivity") != "HIGH", a))]
                assets.setdefault(f["interface"], []).extend(carried)
                why.setdefault(f["interface"], f"carries {carried[0]['name'] if carried else 'data'} over the trust boundary {f['crosses'][0]}")
        for a in tm["abuse_cases"]:
            if a.get("interface"):
                asset = every.get(a.get("asset"))
                if asset:
                    assets.setdefault(a["interface"], []).append(asset)
                about = _IDENTITY_STRIDE.get(a["stride"]) or f"an abuse of {asset['name'] if asset else 'it'}"
                why.setdefault(a["interface"], f"has the abuse case {a['id']} ({about})")
    return why, assets, known


def relevance(requirements: Mapping[str, Mapping[str, Any]], criteria: Iterable[str], *, comp: Mapping[str, Any] | None,
              models: Iterable[Mapping[str, Any]], interfaces: Iterable[str] = (),
              parents: Mapping[str, Mapping[str, Any]] | None = None) -> tuple[bool, str]:
    """(security-relevant, why or why not). ``requirements``: id -> data of the requirements of ``criteria``; ``parents``: id ->
    data of the requirement each derives from; ``comp``: the design compilation in force; ``interfaces``: those the task names."""
    wanted = set(criteria or ())
    for rid, data in sorted(requirements.items()):
        hit = _by_requirement(rid, data, (parents or {}).get(rid), wanted)
        if hit:
            return True, hit
    none = "no security requirement, authentication, authorization or sensitive data in its requirements"
    obligations = list((comp or {}).get("test_obligations") or ())
    mine = [o for o in obligations if wanted & set(o.get("criteria") or ())]
    affected = {i: f"obligation {o['id']} covers" for o in reversed(mine) for i in o.get("interfaces") or ()}
    affected.update({str(i): "the task names" for i in interfaces or () if i not in affected})
    described = {i["id"]: i for i in (comp or {}).get("interfaces") or () if i.get("id")}
    for i, how in sorted(affected.items()):
        got = security_topic(f"{i} . {(described.get(i) or {}).get('name') or ''}")
        if got:                                             # a label says no more: every task may pass a page called "login"
            none += f"; interface {i} is named after {got[0]}, which its requirements do not mention"
    models = list(models)
    if not models:
        return False, f"{none}; the project has no threat model"
    said = " ".join(t for d in requirements.values() for t in _requirement_text(d, wanted))

    def about(assets: Iterable[Mapping[str, Any]]) -> tuple[str, str] | None:
        return next(((a["name"], w) for a in assets for w in [_names(said, a)] if w), None)

    def otherwise(reason: str) -> tuple[bool, str]:
        """No interface decides it: an operation on data rated HIGH counts by itself."""
        held = about(a for tm in models for a in tm["assets"] if a.get("sensitivity") == "HIGH")
        return (True, f"the change is about {held[0]} (\"{held[1]}\"), which the threat model rates HIGH") if held else (False, reason)
    if comp is None and not affected:
        return otherwise(f"{none}; no design in force, so no interface was compared with the threat model")
    why, assets, known = _model_interfaces(models)
    others = [o for o in obligations if not wanted & set(o.get("criteria") or ())]
    for i, how in sorted(affected.items()):
        if i not in why:
            continue
        shared = bool(others) and all(i in (o.get("interfaces") or ()) for o in others)
        if not shared:
            return True, f"{how} interface {i} of the threat model, which {why[i]}"
        if named := about(assets.get(i, ())):
            return True, f"{how} interface {i} of the threat model and the change is about {named[0]} (\"{named[1]}\")"
        none += f"; interface {i} of the threat model is shared by every obligation of the design and the change names no asset at it"
    designed = set(described) | {i for o in obligations for i in o.get("interfaces") or ()}
    missing, unknown = sorted(set(why) - designed), sorted(set(affected) - known)
    if missing and unknown:
        if not others:
            return True, (f"{affected[unknown[0]]} interface {unknown[0]}, which the threat model does not name; its interfaces {missing} are not in "
                          "the design and the change covers the whole design")
        if named := about(a for i in missing for a in assets.get(i, ())):
            return True, (f"{affected[unknown[0]]} interface {unknown[0]}, which the threat model does not name while its interfaces {missing} are not "
                          f"in the design, and the change is about {named[0]} (\"{named[1]}\")")
        none += f"; the design does not use the threat model's interface names {missing}, and the change names no asset at them"
    return otherwise(f"{none}, and no interface it affects is one at which the threat model has a flow over a trust boundary or an abuse case")


__all__ = ["SECURITY_CHARACTERISTICS", "relevance", "security_topic"]
