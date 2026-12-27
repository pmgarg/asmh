"""What a person reads of the verification controller's own files before signing: a protected test whose review is left to them, the packet of the
qualification test review. Run by the owner as root from the installed copy, never from a folder of the runner's account (V-XDD-03):

  cd / && sudo /opt/asmh-zones/venv/bin/python -I -B -m asmh.verify.controller_reading               # what waits here, each with its digest
  cd / && sudo /opt/asmh-zones/venv/bin/python -I -B -m asmh.verify.controller_reading t_0123456789ab     # that test
  cd / && sudo /opt/asmh-zones/venv/bin/python -I -B -m asmh.verify.controller_reading question-t_0123456789ab     # a question about it
  cd / && sudo /opt/asmh-zones/venv/bin/python -I -B -m asmh.verify.controller_reading packet prj_...    # the review packet, unchanged

The directory comes from the deployment of the services (root's file), so nothing the runner's account wrote says which file is read. An agent wrote
the tests: control characters are shown as text. The digest is the ``body_digest`` in what the person signs; the plane checks it again."""
from __future__ import annotations

import argparse
import contextlib
import os
import re
import stat
import sys
from pathlib import Path
from typing import Any, Iterator, Mapping, Sequence

from asmh.core.api import AsmhError, NotFound, PolicyDenied, bytes_digest, screen
from asmh.security import api as S
from asmh.verify.controller_bodies import PACKET_FILE, QUESTION_FILE

READ = "cd / && sudo /opt/asmh-zones/venv/bin/python -I -B -m asmh.verify.controller_reading"      # what the plane tells the person to type
HANDLE = re.compile(r"t_[0-9a-f]{12}")
MAX_BYTES = 64_000_000
GONE = (": the service takes a text away once nothing in it is asked any more, when the owner revoked or destroyed the project's keys, and when its "
        "period ended. A running trial that still asks something of it has it written again; without an argument this command lists what waits")


def _read(path: Path) -> bytes:
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as f:
        if not stat.S_ISREG(os.fstat(f.fileno()).st_mode):
            raise PolicyDenied(f"{path.name} is not a file")
        raw = f.read(MAX_BYTES + 1)
    if len(raw) > MAX_BYTES:
        raise PolicyDenied(f"{path.name} is larger than {MAX_BYTES} bytes")
    return raw


def waiting(entry: Mapping[str, Any]) -> Iterator[tuple[str, str, Path]]:
    """(project, test, ``question-`` and its test, or ``packet``, file) of everything written for a person; names that are neither are left out."""
    review = Path(entry["state"]) / "review"
    for d in sorted(review.iterdir()) if review.is_dir() else ():
        if not S.PROJECT_ID.fullmatch(d.name) or d.is_symlink() or not d.is_dir():
            continue
        for f in sorted(d.iterdir()):
            if f.name == PACKET_FILE:
                yield d.name, "packet", f
            elif f.suffix == ".txt" and HANDLE.fullmatch(f.stem):
                yield d.name, f.stem, f
            elif HANDLE.fullmatch(h := f.stem.rpartition("-")[2]) and f.name == QUESTION_FILE.format(h):          # FR-05-1
                yield d.name, f"question-{h}", f


def shown(raw: bytes) -> str:
    """The text for a terminal: every control character but the line end and the tab as its code, so a test cannot draw over what is shown."""
    return screen.on_screen(raw.decode("utf-8", "backslashreplace"))


def main(argv: Sequence[str] | None = None, out: Any = None) -> int:
    ap = argparse.ArgumentParser(description="Read a protected test or a review packet of the verification controller (as root)")
    ap.add_argument("what", nargs="?", help="the test (t_...), question-t_..., or: packet")
    ap.add_argument("project", nargs="?", help="with packet: the project (prj_...)")
    ap.add_argument("--deployment", default=str(S.DEPLOYMENT))
    a, out = ap.parse_args(argv), out or sys.stdout
    try:
        S.refuse_foreign_code_as_root()
        found = list(waiting(S.deployment(a.deployment)["controller"]))
        if a.what is None:
            for project, name, f in found:
                with contextlib.suppress(FileNotFoundError):         # answered since the folder was read
                    print(f"{project}  {name}  {bytes_digest(_read(f)) if HANDLE.fullmatch(name) else ''}".rstrip(), file=out)
            if not found:
                print("nothing waits here for your reading", file=out)
            return 0
        rows = [x for x in found if x[1] == a.what and a.project in (None, x[0])]
        if not rows:
            raise NotFound(f"no {a.what!r} waits here" + (f" of {a.project!r}" if a.project else "") + GONE)
        if len(rows) > 1:
            raise PolicyDenied(f"{a.what} waits for {', '.join(r[0] for r in rows)}: name the project too")
        (project, name, f), = rows
        try:
            raw = _read(f)
        except FileNotFoundError:
            raise NotFound(f"{a.what} of {project} does not wait here any more{GONE}") from None
        if name == "packet":
            out.write(raw.decode("utf-8"))
        elif name.startswith("question-"):
            print(f"{name} of {project}\n{'-' * 72}\n{shown(raw)}", file=out)
        else:
            print(f"{name} of {project}\nbody_digest: {bytes_digest(raw)}\nCompare it with the body_digest you sign.\n{'-' * 72}\n{shown(raw)}", file=out)
    except (AsmhError, OSError, UnicodeDecodeError) as e:
        print(f"refused: {e}", file=sys.stderr)
        return 1
    return 0


__all__ = ["HANDLE", "main", "shown", "waiting"]


if __name__ == "__main__":
    sys.exit(main())
