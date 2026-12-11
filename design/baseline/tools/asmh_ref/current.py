"""One resolver for CURRENT evidence (structural, 9 Dec 2026; root cause of review rounds 18 to 20: RV18-J02-a, RV19-J06-a, RV20-J02-a,
RV18-J04-a, RV19-J04-a, RV20-J04-a). Each guard used to pick 'the current record' itself, with its own key and its own idea of which
record counts, so a newer negative record, a changed input or a record filed under another key could be skipped.

Rules, for every evidence type listed in RESOLVED:
  1. A record is keyed on a digest of EVERYTHING the decision it supports depends on (KEYS below).
  2. The LATEST record with that key decides, whatever its outcome: a newer negative result is never skipped for an older positive one.
  3. A record whose key does not match the decision's current inputs never counts (a changed input means 'no current evidence').
  4. Writers may refuse an attempt without a record only when the attempt cannot name its key (WRITER_REFUSALS, STR-18); once the key is
     known, a failing precondition is recorded (INVALID_RUN) before the refusal and the record survives the refusal's rollback (round 21).
Guards and decision functions read these types ONLY through this module (structural test STR-16 scans kernel.py and predicates.py)."""
from . import semantic as S

RESOLVED = ("architecture-basis", "architecture-comparison", "feasibility-check", "judge-calibration-report", "product-validation-session",
            "integration-verification")
KEYS = {
    "architecture-basis": "the latest FROZEN basis (one per project)",
    "architecture-comparison": "the compilation digest it assessed (any alternative)",
    "feasibility-check": "(constraint id, digest of the constraint's definition in the basis, compilation digest or design fingerprint)",
    "judge-calibration-report": "(canonical rubric family, canonical judge identity: provider, model, version, prompt digest)",
    "product-validation-session": "(subject, stage), then bound to the active manifest, the requirements digest and the environment",
    "integration-verification": "(merge request), then bound to candidate, target revision and prospective tree",
}


def _latest(K, typ, pred):
    xs = [x for x in K.arts(typ) if pred(x)]
    return xs[-1] if xs else None


def basis(K):
    return _latest(K, "architecture-basis", lambda x: x["status"] == "FROZEN")


def comparison(K, comp_digest):
    return _latest(K, "architecture-comparison", lambda x: any((al.get("compilation") or {}).get("digest") == comp_digest for al in x["record"].get("alternatives") or []))


def feasibility(K, cid, constraint, comp_digest, fingerprint):
    cdef = S.digest(constraint) if isinstance(constraint, dict) else None
    if comp_digest is None or cdef is None: return None
    return _latest(K, "feasibility-check", lambda a: a["record"].get("constraint_id") == cid and a["record"].get("constraint_digest") == cdef and
                   (a["record"].get("compilation_digest") == comp_digest or (fingerprint is not None and a["record"].get("design_fingerprint") == fingerprint)))


def feasibility_matches(K, a, cid, constraint, comp_digest, fingerprint):
    """Is artifact `a` a feasibility check under the same key (used when an alternative cites a check)?"""
    cdef = S.digest(constraint) if isinstance(constraint, dict) else None
    return a["type"] == "feasibility-check" and comp_digest is not None and cdef is not None and a["record"].get("constraint_id") == cid and \
        a["record"].get("constraint_digest") == cdef and (a["record"].get("compilation_digest") == comp_digest or (fingerprint is not None and a["record"].get("design_fingerprint") == fingerprint))


def any_feasibility(K, cid):
    return any(a["record"].get("constraint_id") == cid for a in K.arts("feasibility-check"))


def judge_report(K, family, ident):
    return _latest(K, "judge-calibration-report", lambda a: K._family(a["record"]["rubric_family"]) == family and K._judge_identity(a["record"]["judge"]) == ident)


def product_session(K, subject, stage):
    return _latest(K, "product-validation-session", lambda x: x["record"]["binding"]["artifact"] == str(subject) and x["record"]["stage"] == stage)


def product_sessions_by_stage(K, subject):
    out = {}
    for x in K.arts("product-validation-session"):
        if x["record"]["binding"]["artifact"] == subject: out[x["record"]["stage"]] = x
    return out


def integration(K, mr_aid):
    return _latest(K, "integration-verification", lambda x: x["record"]["merge_request"] == mr_aid)


def integration_for_tree(K, tree):
    # review round 21 (RV21-J07-a): the LATEST record for the tree decides (rule 2), not the first
    return _latest(K, "integration-verification", lambda x: x["record"].get("tree") == tree)


def current_basis_is(K, basis_id):
    """Review round 21 (RV21-J02-b): a decision that names a basis by id may use it only when it is the current frozen basis."""
    b = basis(K)
    return b if b is not None and b["id"] == basis_id else None


def cited_feasibility_is_current(K, a, cur):
    """Review round 21 (RV21-J07-a): a feasibility check cited by id counts only when it IS the current (latest) check of its key."""
    return isinstance(a, dict) and a.get("type") == "feasibility-check" and cur is not None and a["id"] == cur["id"]


# Review round 21, structural: every refusal in a writer of a resolved type is classified. KEY: the attempt cannot name the key of the
# evidence (nothing current can be superseded by it); RECORDED: the attempt is recorded (Kernel._record_refused_attempt) before the refusal;
# POSITIVE_ONLY: only a positive result is refused, a negative one is recorded; DEFINITION: the refused input would itself define a new key
# (a basis), and the earlier definition stays current. STR-18 checks that every `raise` in these writers is listed here.
WRITER_REFUSALS = {
    "verify_integration": ["KEY: no frozen, verified candidate to bind"],
    "validate_product": ["KEY: unknown stage", "KEY: no current runtime manifest", "KEY: no authorised production deployment of the subject",
                         "KEY: no confirmed staging deployment of the subject"],
    "calibrate_judge": ["KEY: no rubric family or judge configuration", "RECORDED: precondition failures (INVALID_RUN)",
                        "POSITIVE_ONLY: a passing result on reused or stale items"],
    "revoke_judge_calibration": ["KEY: not a calibration report"],
    "freeze_architecture_basis": ["DEFINITION: constraint ids", "DEFINITION: duplicate ids", "DEFINITION: constraint target", "DEFINITION: weights"],
    "record_feasibility_check": ["KEY: no design compilation", "KEY: constraint id form", "KEY: constraint not in the current basis"],
    "compare_architectures": ["KEY: not the current frozen basis", "KEY: basis frozen for other criteria", "KEY: weights not the basis's"],
}
