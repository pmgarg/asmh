"""Draft.6 (P17 v4 §5-§8; FR-RL-01, LLD C19.5): deterministic dependency admission. Pure function over a registry VIEW that the
controller fetched from the approved registry or proxy (never from the agent's proposal). Decision precedence DENY > ASK > ALLOW; any
unknown registry fact is ASK (fail closed, never ALLOW)."""
import re

def normalise(ecosystem, name):
    n = str(name or "").strip()
    if ecosystem == "pypi": return re.sub(r"[-_.]+", "-", n).lower()          # PEP 503
    return n.lower()


def _dist1(a, b):
    if a == b: return False
    if abs(len(a) - len(b)) > 1: return False
    if len(a) == len(b):
        d = [i for i in range(len(a)) if a[i] != b[i]]
        return len(d) == 1 or (len(d) == 2 and d[1] == d[0] + 1 and a[d[0]] == b[d[1]] and a[d[1]] == b[d[0]])
    s, l = (a, b) if len(a) < len(b) else (b, a)
    return any(l[:i] + l[i + 1:] == s for i in range(len(l)))


def admit(dep, view, policy):
    """dep: {ecosystem, registry, name, version, sha256, install_scripts}. view: registry facts for the normalised name or None.
    policy: {registries, licences, known_hallucinated, popular, approved_stack, module_map, min_age_days, allow_install_scripts}.
    Returns {decision, reasons, events}."""
    deny, ask, ev = [], [], []
    eco = dep.get("ecosystem"); n = normalise(eco, dep.get("name"))
    if dep.get("registry") not in (policy.get("registries") or ()): deny.append(f"registry {dep.get('registry')!r} is not approved")
    mm = {normalise(eco, k): v for k, v in (policy.get("module_map") or {}).items()}
    if view is None or not view.get("exists"):
        if n in mm: deny.append(f"{n!r} is a module name; the distribution is {mm[n]!r} (P17 §7: module and package names differ); propose that name")
        else: deny.append(f"package {n!r} does not exist in the registry"); ev.append("HALLUCINATED_PACKAGE")
        return {"decision": "DENY", "reasons": deny, "events": ev}
    if view.get("malicious_history") or view.get("security_placeholder") or any(str(i).startswith("MAL-") for i in view.get("osv_ids") or ()):
        deny.append("name has a malicious-package record or is a registry security placeholder (P17 §8.4)")
    if view.get("malicious_history") is None or view.get("osv_ids") is None: ask.append("malware history unknown")
    if n in {normalise(eco, x) for x in policy.get("known_hallucinated") or ()}:
        ask.append("name is on the known-hallucination list: it exists now but may have been registered after models invented it (P17 §8)"); ev.append("HALLUCINATED_NAME_REGISTERED")
    stack = {normalise(eco, x) for x in policy.get("approved_stack") or ()}
    if n not in stack and any(_dist1(n, normalise(eco, p)) for p in policy.get("popular") or ()): ask.append("within edit distance 1 of a popular package (typosquat suspicion)")
    age = view.get("first_publish_age_days")
    if not isinstance(age, (int, float)) or isinstance(age, bool): ask.append("package age unknown")
    elif age < policy.get("min_age_days", 30): ask.append(f"first published {age} days ago (< {policy.get('min_age_days', 30)})")
    ver = (view.get("versions") or {}).get(str(dep.get("version")))
    if ver is None: deny.append(f"version {dep.get('version')!r} is not published (a pinned, existing version is required)")
    else:
        if not dep.get("sha256") or dep.get("sha256") != ver.get("sha256"): deny.append("integrity hash missing or differs from the registry's")
        if ver.get("licence") not in (policy.get("licences") or ()): deny.append(f"licence {ver.get('licence')!r} not in the allowlist")
        hv = [v for v in ver.get("vulns") or () if v.get("severity") in ("HIGH", "CRITICAL")]
        if hv: deny.append("pinned version has a known HIGH/CRITICAL vulnerability" + (f"; pin a fixed version ({sorted({str(v['fixed_in']) for v in hv if v.get('fixed_in')})})" if any(v.get("fixed_in") for v in hv) else "; no fix exists: only a scoped exception approval can admit it"))
        if ver.get("vulns") is None: ask.append("vulnerability data unknown")
        if ver.get("install_scripts") and not policy.get("allow_install_scripts"): deny.append("install scripts present and not allowed")
    dec = "DENY" if deny else "ASK" if ask else "ALLOW"
    return {"decision": dec, "reasons": deny + ask, "events": ev}
