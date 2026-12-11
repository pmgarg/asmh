"""S0.1.4 (NFR-SE-07): every clause row has an owner and a requirement link. Builder tests."""
import json
import pathlib

import yaml

ROOT = pathlib.Path(__file__).resolve().parents[2]
MAP = yaml.safe_load((ROOT / "governance/security/compliance-map.yaml").read_text())
REQS = {r["req_id"] for r in json.loads((ROOT / "implementation/baseline-inventory.json").read_text())["requirements"]}
SSDF_1_1 = ("PO.1.1 PO.1.2 PO.1.3 PO.2.1 PO.2.2 PO.2.3 PO.3.1 PO.3.2 PO.3.3 PO.4.1 PO.4.2 PO.5.1 PO.5.2 PS.1.1 PS.2.1 "
            "PS.3.1 PS.3.2 PW.1.1 PW.1.2 PW.1.3 PW.2.1 PW.4.1 PW.4.2 PW.4.4 PW.5.1 PW.6.1 PW.6.2 PW.7.1 PW.7.2 PW.8.1 "
            "PW.8.2 PW.9.1 PW.9.2 RV.1.1 RV.1.2 RV.1.3 RV.2.1 RV.2.2 RV.3.1 RV.3.2 RV.3.3 RV.3.4").split()


def rows():
    return [r for k in ("ssdf", "owasp_agentic", "trust_zones") for r in MAP[k]]


def test_every_row_has_owner_and_known_requirement():
    for r in rows():
        assert str(r.get("owner", "")).strip(), r["id"]
        assert r.get("reqs") and set(r["reqs"]) <= REQS, (r["id"], set(r["reqs"]) - REQS)


def test_ssdf_tasks_complete_and_unique():
    ids = [r["id"] for r in MAP["ssdf"]]
    assert ids == SSDF_1_1                                    # all 42 active SSDF 1.1 tasks, in order, no duplicates


def test_owasp_agentic_top10_complete():
    assert [r["id"] for r in MAP["owasp_agentic"]] == [f"ASI{i:02d}" for i in range(1, 11)]


def test_trust_zones_complete():
    assert [r["id"] for r in MAP["trust_zones"]] == [f"Z{i}" for i in range(7)]


def test_no_overstated_status():
    for r in MAP["ssdf"] + MAP["owasp_agentic"]:
        s = r["status"]
        assert s.split()[0] in ("SPEC", "PHASE0", "ADOPTER", "SPEC;"), (r["id"], s)
        assert not any(w in s.upper() for w in ("COMPLIANT", "CERTIFIED", "RUNTIME_VERIFIED", "ACCEPTED")), r["id"]
