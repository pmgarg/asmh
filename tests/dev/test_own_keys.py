"""CR-0170 (proposed): the keys of people who only label (LABELLER) and of an expert who only decides on a replay (EXPERT). Beside
test_label_operations.py and test_controller_science.py: what such a key can never sign, and who can hold one. (AT-FR-VR-18, AT-FR-VR-20)"""
from __future__ import annotations

import ast
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

import asmh
from asmh.core.api import PolicyDenied, ValidationError, new_id
from asmh.evals import reviewers as REV
from asmh.policy import waiver_authority as WA
from tests.dev.owner_signing import owner_key, owner_register, signed_operation

OWN = {"LABELLER": ("CALIBRATION_LABELS", "answer"), "EXPERT": ("REPLAY_DECISION", "decide")}
PRJ = "prj_01ARZ3NDEKTSV4RRFFQ69G5FAV"


# ------------------------------------------------------------------------------------------------ what such a key signs
def _file(role, capability, operation, **more):
    at = datetime.now(timezone.utc) - timedelta(minutes=1)
    return signed_operation({"capability": capability, "operation": operation, "projects": [PRJ], "decision_ref": "x", "nonce": new_id("evt"), "granted_at": at.isoformat(),
                             "expires_at": (at + timedelta(hours=1)).isoformat(), **({} if "target" in more else {"target": {"a": "b"}}), **more}, key=owner_key(f"own-{role.lower()}", role))


@pytest.mark.parametrize("role", sorted(OWN))
def test_at_fr_vr_18_the_two_keys_sign_their_one_operation_and_no_other(role):
    """AT-FR-VR-18, AT-FR-VR-20: every operation, attestation, project key order and log anchor recovery of an owner is refused from such a key, whichever is added later."""
    assert {k: set(v) for k, v in WA.OPERATION_SIGNERS.items()} == {c: {r} for r, (c, _) in OWN.items()}     # what is not named is an owner's: waivers too
    trust, tried = owner_register(owner_key(f"own-{role.lower()}", role)[0]), 0
    ask = WA.owner_operation_authorizer(trust)
    for capability, operations in WA.OWNER_OPERATIONS.items():
        for operation in operations:
            env = _file(role, capability, operation)
            request = {"capability": capability, "operation": operation, "project": PRJ, "target": {"a": "b"}}
            if (capability, operation) == OWN[role]:
                assert ask(env, request)["decided_by"] == f"own-{role.lower()}"
                continue
            check = ask
            if capability == WA.PROJECT_KEY_CONTROL:
                check, request = WA.project_key_authorizer(trust), {**request, "plane": None, "prior": None}
            with pytest.raises(PolicyDenied, match=f"key only, not '{role}'"):
                check(env, request)
            tried += 1
    for capability, operations in WA.ATTESTATIONS.items():
        for operation in operations:
            with pytest.raises(PolicyDenied, match=f"key only, not '{role}'"):
                WA.verify_attestation(_file(role, capability, operation), trust, capability=capability, project=PRJ, now=datetime.now(timezone.utc), operation=operation)
    head = {"events": 1, "seq": 1, "hash": "x"}
    with pytest.raises(PolicyDenied, match=f"key only, not '{role}'"):
        WA.log_anchor_recovery_authorizer(trust)(_file(role, WA.LOG_ANCHOR_RECOVERY, "adopt", head=head),
                                                 {"capability": WA.LOG_ANCHOR_RECOVERY, "operation": "adopt", "store_id": PRJ, "head": head})
    assert tried >= 25


@pytest.mark.parametrize("role", sorted(OWN))
def test_at_fr_vr_18_a_signed_answer_counts_for_one_sheet_one_project_and_one_purpose(role):
    """AT-FR-VR-18, AT-FR-VR-20: the same file, held against another target, another project or the other operation, is refused."""
    capability, operation = OWN[role]
    other = next(v for k, v in OWN.items() if k != role)
    ask, env = WA.owner_operation_authorizer(owner_register(owner_key(f"own-{role.lower()}", role)[0])), _file(role, capability, operation)
    good = {"capability": capability, "operation": operation, "project": PRJ, "target": {"a": "b"}}
    assert ask(env, good)["decided_by"] == f"own-{role.lower()}"
    for change, says in (({"target": {"a": "c"}}, "names target"), ({"target": {}}, "names target"), ({"project": PRJ[:-1] + "W"}, "not exactly project"),
                         ({"capability": other[0], "operation": other[1]}, "authorization is for")):
        with pytest.raises(PolicyDenied, match=says):
            ask(env, {**good, **change})


def test_no_other_reader_of_signatures_takes_the_two_roles():
    """AT-FR-VR-18, AT-FR-VR-20: approvals, protocols, releases, reviews, held-out suites and evidence each name the roles whose signature they take. In the
    whole product only the register, the program that reads its entries from the governance branch (it checks no signature) and the table of signed operations name these two; "EXPERT" is also the name of a way to score a rubric's leaf."""
    root, named = Path(asmh.__file__).parent, {}
    for f in sorted(root.rglob("*.py")):
        for n in ast.walk(ast.parse(f.read_text(encoding="utf-8"))):
            word = n.value if isinstance(n, ast.Constant) else n.id if isinstance(n, ast.Name) else n.attr if isinstance(n, ast.Attribute) else None
            if word in OWN:
                named.setdefault(word, set()).add(str(f.relative_to(root)))
    register = {"evals/reviewers.py", "policy/waiver_authority.py", "security/register_source.py"}
    assert named["LABELLER"] == register
    assert named["EXPERT"] - {"schemas/models/artifacts/scientific_replay_record_schema.py"} == register | {
        "sched/owner_operations.py", "verify/scientific/replay.py", "verify/scientific/rubric.py"}, named["EXPERT"]
    for f in ("sched/owner_operations.py", "verify/scientific/replay.py", "verify/scientific/rubric.py"):                  # there it is the way to score, never a key's role
        lines = [x for x in (root / f).read_text(encoding="utf-8").splitlines() if '"EXPERT"' in x]
        assert lines and all(any(k in x for k in ('["scoring_rule"] == "EXPERT"', '"scoring_rule": "EXPERT"', 'FORMS = ')) for x in lines), lines


def test_who_can_hold_the_two_keys():
    """AT-FR-VR-18, AT-FR-VR-20: no builder, no evaluation service, one active key for one identity and role."""
    for role in OWN:
        for who in ("asmh-eval-operator", "asmh-evaluation-service", sorted(REV.BUILDER_IDENTITIES)[0]):
            with pytest.raises(PolicyDenied):
                owner_key(who, role)
        with pytest.raises(ValidationError, match="separate signers"):
            owner_register(owner_key("sam", role)[0], owner_key("sam", REV.EVALUATION_SERVICE)[0])
