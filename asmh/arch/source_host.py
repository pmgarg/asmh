"""The readers of source files in a process of their own (S2.4.1; LLD C10.2): a tracked file is untrusted, and the control plane must
stay responsive whatever it holds.

``SourceReader`` starts one short-lived Python process per file (`python -I`, empty environment, the file on its standard input, the answer
as JSON on its standard output). The process limits itself before it reads a byte of the file: CPU_SECONDS of processor time, MEMORY of address space,
no files written; the caller kills it after WALL_SECONDS whatever it does, and spends at most ``seconds`` on all files of one request. What
ends at a limit is a Reading without text whose doubt says so: the owner is asked, nothing is guessed.

Answers are kept by the digest of the bytes, the kind of file and the question, so one file is read once however often the control plane
steps. A file that ran out of processor time or memory is not tried again; one that ran out of wall time (a busy machine) is after
RETRY_SECONDS. RULE for callers: never call it while a store transaction or read is open.

It guards against exhaustion, not against a flaw of the interpreter: the process has the user and the network of the control plane."""
from __future__ import annotations

import hashlib
import json
import subprocess
import sys
import threading
import time
from collections import OrderedDict
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from asmh.arch.api_spec import parse_spec, spec_doubts
from asmh.arch.compiler import spec_catalogue
from asmh.arch.source_text import Reading, is_pdf, read_source, suffix, uncommented

CPU_SECONDS, WALL_SECONDS, REQUEST_SECONDS, RETRY_SECONDS = 30, 45, 120, 600
MEMORY, MAX_ANSWER = 1 << 30, 24_000_000             # bytes; an answer is text and where it stands
MAX_INTERFACES = 4_000_000                          # characters of the interfaces of one specification
CACHED, CACHED_BYTES = 4_096, 96_000_000
TOO_MUCH = "the controller's reader gave up on the file: it needs more time or memory than it is given"
NO_TIME = "the files of this request took all the time the controller gives them, and this one was not read"
_ROOT = str(Path(__file__).resolve().parents[2])
_START = "import sys; sys.path[:0] = sys.argv[1].split('\\n'); from asmh.arch.source_host import main; main()"


@dataclass(frozen=True)
class SourceFile:
    """One file as read: ``reading``; when asked for as a specification also ``document`` (None: it is none, ``spec_doubts`` say why),
    what its interfaces leave out, and the interfaces it declares (C10.15)."""
    reading: Reading
    stated: Reading | None = None                       # the text without its comments and hidden parts, when it has any
    document: Any = None
    spec_doubts: tuple[str, ...] = ()
    interfaces: tuple = ()


def read_file(path: str, body: bytes, code: bool, spec: bool) -> dict[str, Any]:
    """What the process answers. ``spec`` True asks for the specification too."""
    r = read_source(path, body, code)
    out: dict[str, Any] = {"text": r.text, "doubts": r.doubts, "lines": r.lines, "spots": r.spots}
    if r.text is not None and not is_pdf(body) and (plain := uncommented(path, r.text)) != r.text:
        out["stated"] = plain
    if spec:
        doc, why = parse_spec(path, body)
        out.update(document=doc, spec_doubts=why)
        if doc is not None:
            out.update(interfaces=spec_catalogue(doc), spec_doubts=(*why, *spec_doubts(doc)))
            if len(json.dumps(out["interfaces"])) > MAX_INTERFACES:
                out.update(document=None, interfaces=[], spec_doubts=("the specification declares more than the controller reads",))
    return out


def main() -> None:
    """The reading process: the question and the limits (one line of JSON), then, limited, the bytes of the file."""
    import resource
    ask = json.loads(sys.stdin.buffer.readline())           # written by SourceReader, not by the file
    resource.setrlimit(resource.RLIMIT_CPU, (ask["cpu"], ask["cpu"]))
    resource.setrlimit(resource.RLIMIT_AS, (ask["memory"], ask["memory"]))
    resource.setrlimit(resource.RLIMIT_FSIZE, (0, 0))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    answer = json.dumps(read_file(ask["path"], sys.stdin.buffer.read(), ask["code"], ask["spec"])).encode()
    if len(answer) > MAX_ANSWER:
        sys.exit(3)
    sys.stdout.buffer.write(answer)


_cache: "OrderedDict[tuple, tuple[float | None, int, SourceFile]]" = OrderedDict()       # (kept until, size, answer)
_lock, _slots = threading.Lock(), threading.BoundedSemaphore(2)


def _kept(key: tuple) -> SourceFile | None:
    with _lock:
        got = _cache.get(key)
        if got is None or got[0] is not None and got[0] < time.monotonic():
            return None
        _cache.move_to_end(key)
        return got[2]


def _keep(key: tuple, until: float | None, size: int, answer: SourceFile) -> SourceFile:
    with _lock:
        _cache[key] = (until, size, answer)
        while len(_cache) > CACHED or len(_cache) > 1 and sum(x[1] for x in _cache.values()) > CACHED_BYTES:
            _cache.popitem(last=False)
    return answer


class SourceReader:
    """Reads the files of one request (a submission, a step, a context), within ``seconds`` in all."""

    def __init__(self, seconds: float = REQUEST_SECONDS) -> None:
        self.end = time.monotonic() + seconds

    def __call__(self, path: str, body: bytes, *, code: bool = False, spec: bool = False) -> SourceFile:
        key = (suffix(path), code, spec, hashlib.sha256(body).hexdigest())
        if (got := _kept(key)) is not None:
            return got
        ask = json.dumps({"path": "file" + key[0], "code": code, "spec": spec, "cpu": CPU_SECONDS, "memory": MEMORY}).encode() + b"\n"
        left = self.end - time.monotonic()
        if left <= 0 or not _slots.acquire(timeout=left):
            return SourceFile(Reading(None, (NO_TIME,)), spec_doubts=(NO_TIME,))
        try:
            left = max(0.1, self.end - time.monotonic())
            r = subprocess.run([sys.executable, "-I", "-c", _START, _ROOT], input=ask + body, capture_output=True, timeout=min(left, WALL_SECONDS), env={}, cwd="/")
        except subprocess.TimeoutExpired:                    # run() has killed it
            if left < WALL_SECONDS:
                return SourceFile(Reading(None, (NO_TIME,)), spec_doubts=(NO_TIME,))
            return _keep(key, time.monotonic() + RETRY_SECONDS, 0, SourceFile(Reading(None, (TOO_MUCH,)), spec_doubts=(TOO_MUCH,)))
        finally:
            _slots.release()
        if r.returncode:                                     # 3: its own word on this file; any other end may be the machine's, so it is read again
            return _keep(key, None if r.returncode == 3 else time.monotonic() + RETRY_SECONDS, 0, SourceFile(Reading(None, (TOO_MUCH,)), spec_doubts=(TOO_MUCH,)))
        d = json.loads(r.stdout)
        return _keep(key, None, len(r.stdout), SourceFile(
            Reading(d["text"], tuple(d["doubts"]), tuple(map(tuple, d["lines"])), tuple(map(tuple, d["spots"]))),
            Reading(d["stated"]) if d.get("stated") is not None else None, d.get("document"), tuple(d.get("spec_doubts") or ()), tuple(d.get("interfaces") or ())))


__all__ = ["NO_TIME", "SourceFile", "SourceReader", "TOO_MUCH", "main", "read_file"]
