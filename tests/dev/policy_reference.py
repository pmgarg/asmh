"""Reference evaluators for the v3 policy documents (test-only). They interpret the policy documents' own lists and
rule ids, so a decision test fails if a document drops a rule or changes its meaning. Not a product component: the
production admission and deployment verifiers are built in later phases (FR-RL-01, FR-RL-03)."""
import re

RANK = {"PERMITTED": 4, "ASSESSMENT_REQUIRED": 3, "UNKNOWN": 2, "PROHIBITED": 1, "NO_PERMISSION": 1}
_TOKEN = re.compile(r"\s*(\(|\)|[A-Za-z0-9.+\-:]+)")
_SPDX_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9.+\-]*")


class Unparseable(Exception):
    pass


def _tokens(expr):
    pos, out = 0, []
    expr = expr.strip()
    while pos < len(expr):
        m = _TOKEN.match(expr, pos)
        if not m or m.end() == pos:
            raise Unparseable(expr)
        out.append(m.group(1))
        pos = m.end()
    return out


def licence_outcome(policy, profile, expr, recorded_refs=()):
    lic = policy["licences"]
    prof = lic["profiles"][profile]
    exc = lic.get("exceptions")                # v4: exceptions by their actual terms

    def term(name):
        if name in lic["permitted_everywhere"]:
            return "PERMITTED"
        if name in lic["no_permission"]:
            return "NO_PERMISSION"
        if name in prof["prohibited"]:
            return "PROHIBITED"
        if name in prof["assessment_required"]:
            return "ASSESSMENT_REQUIRED"
        if name.startswith("LicenseRef-"):
            return "ASSESSMENT_REQUIRED" if exc is not None and name in recorded_refs else "UNKNOWN"
        if not _SPDX_ID.fullmatch(name):
            return "UNKNOWN"
        return "ASSESSMENT_REQUIRED"            # other known SPDX ids

    if not expr:
        return "UNKNOWN"
    try:
        toks = _tokens(expr)
    except Unparseable:
        return "UNKNOWN"
    pos = [0]

    def peek():
        return toks[pos[0]] if pos[0] < len(toks) else None

    def take():
        t = peek()
        if t is None:
            raise Unparseable(expr)
        pos[0] += 1
        return t

    def primary():
        t = take()
        if t == "(":
            v = disj()
            if take() != ")":
                raise Unparseable(expr)
            return v
        if t in ("AND", "OR", "WITH", ")"):
            raise Unparseable(expr)
        v = term(t)
        if peek() == "WITH":
            take()
            e = take()
            if e in ("(", ")", "AND", "OR", "WITH"):
                raise Unparseable(expr)
            if exc is not None:
                if e in exc["restricting"]:
                    r = term(e)
                    v = v if RANK[v] <= RANK[r] else r
                elif e not in exc["permission_adding"]:
                    v = "UNKNOWN"
        return v

    def conj():
        v = primary()
        while peek() == "AND":
            take()
            w = primary()
            v = v if RANK[v] <= RANK[w] else w
        return v

    def disj():
        v = conj()
        while peek() == "OR":
            take()
            w = conj()
            v = v if RANK[v] >= RANK[w] else w
        return v

    try:
        v = disj()
        if peek() is not None:
            raise Unparseable(expr)
    except Unparseable:
        return "UNKNOWN"
    return v


SAFE = {"exists": True, "source": "approved", "malicious": False, "module_name_given": False, "licence": "MIT",
        "resolved_exact": True, "lockfile_verified": True, "integrity": "match", "install_scripts": False,
        "scripts_approved": False, "vulnerability": "none", "publisher": "verified", "known_hallucination": False,
        "risk_signal": False, "unmodelled": False, "manifest_verified": True}


def vulnerability_fact(sources):
    """v4: all approved advisory sources; a source answering None has no data. Worst finding wins; None if no
    approved source could establish the fact (UNKNOWN)."""
    answers = [s["result"] for s in sources if s.get("approved") and s.get("result") is not None]
    if not answers:
        return None
    return "high" if "high" in answers else "none"


def decide(policy, profile, recorded_refs=(), vulnerability_sources=None, **over):
    """(decision, [rule ids]) for a dependency described by facts; None means UNKNOWN, 'NOT_APPLICABLE' as given."""
    f = {**SAFE, **over}
    if vulnerability_sources is not None:
        f["vulnerability"] = vulnerability_fact(vulnerability_sources)
    deny_ids = {d["id"] for d in policy["deny"]}
    ask_ids = {a["id"] for a in policy["ask"]}
    deny, ask = [], []
    if f["exists"] is False:
        deny.append("NONEXISTENT")
    if f["source"] not in ("approved", "ingested"):
        deny.append("UNAPPROVED_SOURCE")
    if f["malicious"] is True:
        deny.append("MALICIOUS")
    if f["module_name_given"]:
        deny.append("MODULE_NAME_SUBSTITUTION")
    if not (f["resolved_exact"] and f["lockfile_verified"]):
        deny.append("UNPINNED")
    if f["integrity"] is None:
        deny.append("NO_INTEGRITY")
    elif f["integrity"] == "mismatch":
        deny.append("INTEGRITY_MISMATCH")
    if f["install_scripts"] is True and not f["scripts_approved"]:
        deny.append("UNAUTHORISED_INSTALL_SCRIPT")
    if f["vulnerability"] == "high":
        deny.append("VULNERABLE")
    if f["unmodelled"] and not f["manifest_verified"]:
        deny.append("UNMODELLED_UNVERIFIED")
    lic = licence_outcome(policy, profile, f["licence"], recorded_refs)
    if lic in ("PROHIBITED", "NO_PERMISSION"):
        deny.append("LICENCE_NOT_PERMITTED")
    elif lic == "ASSESSMENT_REQUIRED":
        ask.append("LICENCE_ASSESSMENT")
    unknown = [k for k in ("exists", "malicious", "vulnerability", "publisher", "install_scripts") if f[k] is None]
    if lic == "UNKNOWN":
        unknown.append("licence")
    if unknown:
        ask.append("UNKNOWN_FACT")
    if f["known_hallucination"] and f["exists"]:
        ask.append("KNOWN_HALLUCINATION_NOW_EXISTS")
    if f["risk_signal"]:
        ask.append("RISK_SIGNAL")
    assert set(deny) <= deny_ids and set(ask) <= ask_ids, (deny, ask)
    if deny:
        return "DENY", deny
    if ask:
        return "ASK", ask
    return "ALLOW", []


def installs(decision, reasons, scoped_review=False):
    """Whether installation may proceed: ALLOW, or ASK resolved by a scoped review for reviewable reasons only."""
    if decision == "ALLOW":
        return True
    if decision == "ASK" and scoped_review:
        return set(reasons) <= {"KNOWN_HALLUCINATION_NOW_EXISTS", "RISK_SIGNAL"}
    return False


# ---------------------------------------------------------------- trust policy
def accept_record(policy, r):
    """Conjunctive record acceptance (trust policy v3 verification rule 1)."""
    signers = policy["record_signers"].get(r.get("predicate"))
    if not signers or r.get("signer") not in signers:
        return False
    if r["predicate"] == "urn:asmh:predicate:typed-record:v1" and r.get("artifact_schema") not in \
            policy["typed_record_schemas"]:
        return False
    return bool(r.get("schema_valid") and r.get("signature_valid") and r.get("subject") == r.get("used_for")
                and not r.get("revoked"))


def verified_build_level(policy, provenance, qualified):
    """Level from the qualified-builder register only; self-declared fields are ignored."""
    q = qualified.get(provenance.get("builder_id"))
    if not q or provenance.get("signer") != q["signer"] or provenance.get("build_type") != q["build_type"]:
        return 0
    return q["level"]


def deploy_ok(policy, stage, artifact, provenance, attestations, qualified, workflow):
    for pred in policy["release_attestations"]["required_per_artifact"]:
        rec = attestations.get(pred)
        if not rec or not accept_record(policy, {**rec, "used_for": artifact}):
            return False, f"missing or invalid {pred}"
    vuln = attestations["https://cosign.sigstore.dev/attestation/vuln/v1"]
    if vuln.get("age_hours", 1e9) > 24 or vuln.get("db_age_hours", 1e9) > 24:
        return False, "stale vulnerability report"
    if attestations["https://cyclonedx.org/bom"].get("build_id") != provenance.get("build_id"):
        return False, "SBOM not from the build that produced the artifact"
    if verified_build_level(policy, provenance, qualified) < policy["slsa"]["min_build_level"][stage]:
        return False, "build level below minimum"
    if not re.fullmatch(r"[0-9a-f]{40}|sha256:[0-9a-f]{64}", provenance.get("workflow_ref", "")) or \
            provenance["workflow_ref"] != workflow["revision"]:
        return False, "workflow not bound to the approved immutable revision"
    if provenance.get("external_parameters") != workflow["external_parameters"]:
        return False, "unexpected external parameters"
    return True, ""
