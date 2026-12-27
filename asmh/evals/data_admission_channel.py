"""The owner's file channel for a project's signed data admission (CR-0025, CR-0029; review finding SW4-07).

``<directory>/<project>/packet.json`` is what the owner signs on their own machine (``tools/reviewer_cli.py data-admission
--packet``); the signed file goes back beside it as ``admission.json``. ``admit`` hands it to the plane's one admission method
(``ControlPlane.admit_project_data``), which verifies it against the plane's reviewer register and the committed project. A
refused file is moved aside with its reason and the wait goes on; without a valid one in time nothing is admitted and the
caller stops before its first model call.

What it trusts: only what the plane trusts. The files are untrusted, and so is the packet: the plane derives every bound field
(project, request, repository, phase, profile) itself.
"""
from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any, Callable, Mapping

from asmh.core.api import PolicyDenied, Unavailable, ValidationError
from asmh.evals.review_files import move_aside, refuse_aside, settling, write_json_atomic

PACKET_FILE = "packet.json"
SIGNED_FILE = "admission.json"
REFUSAL_FILE = "refused.txt"


class DataAdmissionChannel:
    def __init__(self, directory: Any, *, provenance: str, dataset: Mapping[str, Any], wait_s: float,
                 poll_s: float = 10.0, clock: Callable[[], float] = time.monotonic,
                 sleep: Callable[[float], None] = time.sleep, log: Callable[[str], None] = print):
        self.dir, self.provenance, self.dataset = Path(directory), provenance, dict(dataset)
        self.wait_s, self.poll_s, self.clock, self.sleep, self.log = float(wait_s), float(poll_s), clock, sleep, log

    def admit(self, cp: Any, project_id: str) -> dict[str, Any]:
        """The project's verified admission: the committed one, or the owner's file once it arrives."""
        problems = cp.data_admission_problems(project_id)
        if not problems:
            return cp.data_admission(project_id)
        if cp.data_admission_recorded(project_id):
            raise PolicyDenied("; ".join(problems))              # an admission is written once: no file replaces it
        d = self.dir / project_id
        write_json_atomic(d / PACKET_FILE, cp.data_admission_packet(project_id, provenance=self.provenance,
                                                                    dataset=self.dataset))
        self.log(f"OWNER DATA ADMISSION NEEDED: sign {d / PACKET_FILE} (tools/reviewer_cli.py data-admission) and put the "
                 f"signed file at {d / SIGNED_FILE}")
        deadline = self.clock() + self.wait_s
        while True:
            if self._take(cp, project_id, d):
                return cp.data_admission(project_id)
            if self.clock() >= deadline:
                raise Unavailable(f"no valid signed data admission of {project_id} within {self.wait_s:.0f} s")
            self.sleep(self.poll_s)

    def _take(self, cp: Any, project_id: str, d: Path) -> bool:
        f = d / SIGNED_FILE
        try:
            raw, mtime = f.read_bytes(), f.stat().st_mtime
        except FileNotFoundError:
            return False
        try:
            signed = json.loads(raw)
        except (ValueError, RecursionError) as e:
            if not settling(f, raw, mtime):                       # else still being copied
                refuse_aside(f, raw, f"{f.name} refused: {e}", d / REFUSAL_FILE)
                self.log(f"DATA ADMISSION REFUSED: {str(e)[:500]}")
            return False
        try:                                                      # a whole file needs no waiting, whatever its date (V-XE-05)
            if not isinstance(signed, dict):
                raise ValueError("not a signed statement")
            cp.admit_project_data(project_id, signed)
        except (ValueError, RecursionError, PolicyDenied, ValidationError) as e:
            refuse_aside(f, raw, f"{f.name} refused: {e}", d / REFUSAL_FILE)
            self.log(f"DATA ADMISSION REFUSED: {str(e)[:500]}")
            return False
        move_aside(f, raw, "applied")
        return True


__all__ = ["DataAdmissionChannel", "PACKET_FILE", "SIGNED_FILE"]
