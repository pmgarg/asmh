#!/usr/bin/env python3
"""Drop the incomplete last line that a crash or a full disk left in a file with one record per line (a trial register, the access log of
the sealed store). Only what follows the last line end goes: that line was never acknowledged. It is kept in <file>.torn. A file whose
lines are all whole is not touched, and a changed or missing line in the middle is not repaired: the reader's hash chain still refuses it.

After the repair of a trial register: a dropped start line means that the trial did not begin (start it again); a dropped finish line
means that the trial is still open (finish it again with the same record); a dropped seal is written again.

  repair_line_log.py FILE
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from asmh.core.line_log import repair  # noqa: E402

if __name__ == "__main__":
    if len(sys.argv) != 2 or sys.argv[1].startswith("-"):
        sys.exit(__doc__)
    torn = repair(sys.argv[1])
    print(f"dropped an incomplete last line of {len(torn)} bytes, kept in {sys.argv[1]}.torn" if torn else "every line is whole: nothing changed")
