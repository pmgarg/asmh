"""The QA person's channel for a signed performance or HTTP timing calibration (owner decision 9 of 2026-12-24; CR-0022; FR-VR-36;
S2.7.5).

The QA person measures the baseline on the benchmark machine and signs the record with ``tools/calibrate_performance.py measure`` and
``sign`` (for the check of a whole product with ``--product-session``, CR-0105); the operator places the signed file in ``<dir>/<project>/performance/``, beside the owner's signed files
(``ControlPlane.requirement_review_dir``). The ``performance_calibrations`` maintenance job hands each file to the project's
:class:`~asmh.verify.performance_calibration.PerformanceCalibrations` once (a record of ``tools/calibrate_http_timing.py``, told by its
format, to their ``http``: each register accepts its own format, signature namespace and keys only): a registered file is moved aside as ingested, a refused one
with its reason beside it and in ``refused.txt``.

What is trusted: only the QA signature (an ACTIVE key of the protected QA signer register, role QA, its own signature namespace) and what
``register`` re-derives (values from the samples; this machine, image, harness and time; newer than the one in force). The directory and
the file are untrusted: whoever can write there can only deliver a record that a QA person signed for this machine. An agent has no path
here: no proposal kind, no mount and no B2 endpoint reaches the directory.

A file waits, unread, while the project's verification plane is not composed. A fault of this host (no container engine to name the image)
is raised to the job runner and the file stays: only the record itself can make it refused."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Callable

from asmh.core.api import AsmhError, Unavailable, ValidationError
from asmh.verify.api import HTTP_TIMING_FORMAT

JOB, FOLDER, REFUSED = "performance_calibrations", "performance", "refused.txt"
MAX_BYTES = 8 << 20                     # every sample of every run, with room to spare


class PerformanceCalibrationFiles:
    def __init__(self, cp: Any, root: Any, *, log: Callable[[str], None] = lambda s: None):
        self.cp, self.root, self.log = cp, Path(root), log

    def directory(self, project_id: str) -> Path:
        return self.root / project_id / FOLDER

    def step(self, project_id: str) -> list[str]:
        from asmh.evals.api import move_aside, refuse_aside
        d, out = self.directory(project_id), []
        files = [f for f in sorted(d.glob("*.json")) if f.is_file() and not f.is_symlink()] if d.is_dir() else []
        port = self.cp.calibration_ports.get(project_id)
        if port is None:
            return [f"waiting {f.name}: the project's verification plane has no calibration register" for f in files]
        for f in files:
            with f.open("rb") as h:
                raw = h.read(MAX_BYTES + 1)
            try:
                doc = self._read(raw)
                body = doc.get("body")
                http = isinstance(body, dict) and body.get("format") == HTTP_TIMING_FORMAT
                digest = port.taker(body, http).register(doc)
            except Unavailable:
                raise
            except (AsmhError, ValueError, TypeError, RecursionError) as e:      # what a file can hold; never a host fault
                if len(raw) > MAX_BYTES:
                    raw = f.read_bytes()
                refuse_aside(f, raw, f"performance calibration {f.name} refused: {e}", d / REFUSED)
                self.log(f"PERFORMANCE CALIBRATION REFUSED: {f.name}: {e}")
                out.append(f"refused {f.name}: {e}"[:500])
                continue
            move_aside(f, raw, "ingested")
            out.append(f"registered {f.name}: {digest}")
        return out

    @staticmethod
    def _read(raw: bytes) -> dict[str, Any]:
        if len(raw) > MAX_BYTES:
            raise ValidationError(f"the file is larger than {MAX_BYTES} bytes")
        doc = json.loads(raw.decode("utf-8"))
        if not isinstance(doc, dict):
            raise ValidationError("not a signed calibration ({body, body_digest, signature})")
        return doc


def register_jobs(cp: Any, jobs: Any, project_id: str, every: float) -> None:
    if cp.requirement_review_dir is not None:
        jobs.register(JOB, every, lambda: PerformanceCalibrationFiles(cp, cp.requirement_review_dir).step(project_id))


__all__ = ["FOLDER", "JOB", "PerformanceCalibrationFiles", "register_jobs"]
