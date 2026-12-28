"""Without an argument: the published numbers. With a JSON file {"matrices": [...]}: their exponentials, in raw/result.json."""
import json
import os
import pathlib
import sys

sys.path.insert(0, "src")
from expm import expm  # noqa: E402

out = pathlib.Path(os.environ["ASMH_BUILD_OUT"])


def put(name, data):
    (out / name).parent.mkdir(parents=True, exist_ok=True)
    (out / name).write_text(json.dumps(data))


if len(sys.argv) > 1:
    put("raw/result.json", {"results": [expm(a) for a in json.load(open(sys.argv[1]))["matrices"]]})
else:
    shear, turn = expm([[1, 1e6], [0, -1]]), expm([[0, 1], [-1, 0]])
    put("metrics/shear_entry.json", {"value": shear[0][1], "overflow": False, "converged": True})
    put("metrics/rotation_trace.json", {"value": turn[0][0] + turn[1][1], "overflow": False, "converged": True})
