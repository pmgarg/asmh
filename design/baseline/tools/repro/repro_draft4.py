"""Reproduce the final-audit cases (J01, J02, J04, J05, J06) on the UNCHANGED draft.4 package. Usage: python3 tools/repro/repro_draft4.py <path to unpacked draft.4 package>"""
import sys, copy, json
root = sys.argv[1]; sys.path.insert(0, root + "/tools"); sys.path.insert(0, __import__("os").path.dirname(__import__("os").path.abspath(__file__)))
from asmh_ref import semantic as S
from asmh_ref.negatives import upto
from j01_cases import CASES
out = []
for n, o, nw, d in CASES: out.append((n, S.schema_compat(o, nw, d), "reproduced" if S.schema_compat(o, nw, d) == "COMPATIBLE" else "not reproduced"))
# J02: alternative with no test obligations and a FAILED mandatory encryption feasibility record
s = upto(root, "design"); K = s.K
comp = copy.deepcopy(K.current_compilation()["record"]); comp["test_obligations"] = []
dims = [{"dimension": d_, "value": 0.9, "evidence": [s.adr], "method": "ESTIMATED"} for d_ in S.ARCH_DIMENSIONS]
try:
    ac = K.compare_architectures([{"name": "no-tests-no-encryption", "compilation": comp, "dimensions": dims, "feasibility": [{"constraint_id": "C-ENC", "verdict": "FAIL", "evidence": []}]}])
    r = K.art[ac]; out.append(("J02 no tests + failed mandatory encryption", (r["record"]["selected"], r["status"], r["record"]["satisfaction"]), "reproduced" if r["record"]["selected"] else "not reproduced"))
except Exception as e: out.append(("J02", f"refused: {e}"[:200], "not reproduced"))
# J04: pass, then a failing requalification of the same judge configuration
s = upto(root, "design"); K = s.K
a1 = s.calibrate("j04"); a2 = s.calibrate("j04", fp=20, fn=20)
out.append(("J04 failed requalification", (K.art[a1]["status"], K.art[a2]["status"], K.judge_calibrated("j04")), "reproduced" if K.judge_calibrated("j04") else "not reproduced"))
# J05: pruned subtask, supported claim referencing it -> SUFFICIENT
plan = {"level": 2, "unknowns": ["U-LAT"], "ephemeral_rubric": [{"id": "E1", "gap_type": "NONE"}],
        "subtasks": [{"id": "ST-1", "question": "Does Postgres meet p95 < 50 ms?", "type": "SEARCH", "status": "PRUNED", "depends_on": [], "addresses": ["U-LAT"]},
                     {"id": "ST-9", "question": "synthesis", "type": "SYNTHESIS", "status": "SUCCEEDED", "depends_on": [], "addresses": []}]}
led = {"claims": [{"id": "CLM-1", "statement": "The algorithm is implemented in Python", "status": "SUPPORTED", "materiality": "DECISIVE", "subtask_ids": ["ST-1"]}]}
o = S.derive_outcome(plan, led, True); out.append(("J05 unrelated claim on a pruned subtask", o, "reproduced" if o == "SUFFICIENT" else "not reproduced"))
# J06: C1 realised by A and B; C1 tested only on A; B has an unrelated C2 test
comp = {"interfaces": [{"id": "IF-A", "realises": ["C1"]}, {"id": "IF-B", "realises": ["C1", "C2"]}],
        "test_obligations": [{"id": "TO-1", "tier": 2, "criteria": ["C1"], "interfaces": ["IF-A"], "level": "CONTRACT", "contract": {"assertions": ["a"]}},
                             {"id": "TO-2", "tier": 2, "criteria": ["C2"], "interfaces": ["IF-B"], "level": "CONTRACT", "contract": {"assertions": ["a"]}}],
        "implementation_order": [{"step": 1, "interfaces": ["IF-A", "IF-B"]}], "events": [], "call_edges": [], "data_flows": []}
d = S.derive_coverage(comp, ["C1", "C2"]); out.append(("J06 joint responsibility", d["verdict"], "reproduced" if d["verdict"] == "COMPLETE" else "not reproduced"))
for x in out: print(json.dumps(x, default=str))
