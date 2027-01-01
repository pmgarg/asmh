"""The finished trials of a comparison, on disk the moment each one ends (P0A-01; LLD C17.3).

A report is written when the last trial has ended. Without this file a fault in the middle (the host, the grader, a full disk) lost every
paid trial before it. With it, the same comparison started again takes the finished trials from here and runs only the others.

One line per trial, flushed before the trial counts as finished. The first line binds the file to the comparison: its tasks with their
digests and admitted tests, configurations, model, budget, trials, environment and grading. The admission signatures are left out, since
an ephemeral authority signs anew at each start. Each line carries the digest of all before it, so a line changed, dropped or moved in the
middle is refused. Lines missing at the end are not seen here: the executor finds the usage log of such a trial and does not run it again.
What the file is trusted for: it lies beside report.json and whoever can write one can write the other, so it proves no more than that
report does. A trial whose loss ended the run is taken back by a line `reopened` when the run goes on (tools/baseline_folder.py). The guest and the tested code reach neither. A comparison on a sealed set is run once and is never resumed."""
from __future__ import annotations

import fcntl
import json
import threading
from dataclasses import fields
from pathlib import Path
from typing import Any, Mapping

from asmh.core.api import ValidationError, line_log, record_digest, thaw


class TrialJournal:
    def __init__(self, path: Path, of: Mapping[str, Any]):
        self.path, self.of = Path(path), record_digest(dict(of))
        self.done: dict[tuple[str, str, int], dict] = {}
        self._lock = threading.Lock()
        self._last = ""
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._file = open(self.path, "a+b")                     # noqa: SIM115 - held, with its lock, as long as the comparison runs
        try:
            fcntl.flock(self._file, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            raise ValidationError(f"another process runs the comparison of {self.path}") from None
        self._file.seek(0)
        raw = self._file.read()
        whole = raw[:raw.rfind(b"\n") + 1]                      # a line is written with its end: what follows the last one was cut off
        self._file.truncate(len(whole))
        for n, line in enumerate(whole.splitlines(), start=1):
            try:
                rec = json.loads(line)
                said = rec.pop("digest")
            except (ValueError, KeyError, AttributeError, TypeError):
                raise ValidationError(f"{self.path.name} line {n} is not a line of a trial journal") from None
            if said != record_digest({"after": self._last, "line": rec}):
                raise ValidationError(f"{self.path.name} line {n} is changed or not in its place")
            self._last = said
            if n == 1:
                if rec != {"comparison": self.of}:
                    raise ValidationError(f"{self.path.name} belongs to another comparison (other tasks, tests, configurations, budget, "
                                          "environment or grading): use what the first command named, with its whole budget and not what is "
                                          "left of it, or a new folder")
            else:
                if "reopened" in rec:
                    self.done.pop(tuple(rec["reopened"]), None)
                    continue
                self.done[(rec["configuration"], rec["task"], rec["trial"])] = rec["result"]
        if not whole:
            self._write({"comparison": self.of})

    def _write(self, rec: dict) -> None:
        said = record_digest({"after": self._last, "line": rec})
        line = json.dumps({**rec, "digest": said}, sort_keys=True).encode()
        line_log.append_line(self._file, line)
        self._last = said

    def add(self, key: tuple[str, str, int], result: Any) -> None:
        rec = {"configuration": key[0], "task": key[1], "trial": key[2],
               "result": {f.name: thaw(getattr(result, f.name)) for f in fields(result)}}
        with self._lock:
            self._write(json.loads(json.dumps(rec)))
            self.done[key] = rec["result"]

    def reopen(self, key: tuple[str, str, int], why: str) -> None:
        """A finished trial counts as not run again, by a line of its own. Only one that the infrastructure lost: a result is never undone."""
        with self._lock:
            if key not in self.done:
                return                                         # it never ended, or this was done before
            if self.done[key]["status"] != "INFRA_FAILURE":
                raise ValidationError(f"{self.path.name}: trial {key} has a result ({self.done[key]['status']}) and is not run again")
            self._write({"reopened": list(key), "why": why})
            del self.done[key]

    def close(self) -> None:
        self._file.close()


__all__ = ["TrialJournal"]
