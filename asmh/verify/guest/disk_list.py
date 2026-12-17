"""CR-0022 (APPROVED 2026-12-17 02:17 UTC): the controller's listing of a candidate's working directory. NOT imported by
ASMH: it runs as a trusted program next to the candidate, never inside the candidate's process, and prints one JSON
document on stdout:

  python3 -I disk_list.py ROOT [MAX_ENTRIES] [MAX_HASH_BYTES]

  {"entries": {relative path: {"type": "file"|"dir"|"symlink"|"other", "size": int, "sha256": hex|null}},
   "complete": bool, "problems": [str]}

The Docker executor runs it in a trusted maintenance container that mounts the directory read-only; the microVM guest
agent runs it after it stopped the service. Rules: never follows a symlink (lstat; a symlink's digest is the digest of
its target text), never descends into a symlinked directory, paths are POSIX relative to ROOT. A directory that cannot
be read, a file that cannot be read, or more than MAX_ENTRIES entries / MAX_HASH_BYTES hashed bytes makes the listing
incomplete (``complete`` false, the reason in ``problems``); the entries found so far are still reported, so a created
path the controller did see is never hidden by one it could not read.
"""
import hashlib
import json
import os
import stat
import sys

MAX_ENTRIES = 10000
MAX_HASH_BYTES = 256 * 1024 * 1024


def listing(root, max_entries=MAX_ENTRIES, max_hash_bytes=MAX_HASH_BYTES):
    entries, problems = {}, []
    hashed = 0
    stack = [""]
    while stack:
        rel = stack.pop()
        here = os.path.join(root, rel) if rel else root
        try:
            names = sorted(os.listdir(here))
        except OSError as e:
            problems.append(f"directory {rel or '.'} cannot be read ({type(e).__name__})")
            continue
        for n in names:
            p = f"{rel}/{n}" if rel else n
            if len(entries) >= max_entries:
                problems.append(f"more than {max_entries} entries")
                return {"entries": entries, "complete": False, "problems": problems}
            full = os.path.join(root, p)
            try:
                st = os.lstat(full)
            except OSError as e:
                problems.append(f"{p} cannot be examined ({type(e).__name__})")
                continue
            if stat.S_ISLNK(st.st_mode):
                try:
                    target = os.readlink(full)
                except OSError as e:
                    problems.append(f"symlink {p} cannot be read ({type(e).__name__})")
                    entries[p] = {"type": "symlink", "size": st.st_size, "sha256": None}
                    continue
                entries[p] = {"type": "symlink", "size": st.st_size,
                              "sha256": hashlib.sha256(os.fsencode(target)).hexdigest()}
            elif stat.S_ISDIR(st.st_mode):
                entries[p] = {"type": "dir", "size": 0, "sha256": None}
                stack.append(p)
            elif stat.S_ISREG(st.st_mode):
                digest = None
                if hashed + st.st_size > max_hash_bytes:
                    problems.append(f"more than {max_hash_bytes} bytes to hash (at {p})")
                else:
                    try:
                        h = hashlib.sha256()
                        with open(full, "rb", buffering=0) as f:
                            for chunk in iter(lambda: f.read(1 << 20), b""):
                                h.update(chunk)
                        digest = h.hexdigest()
                        hashed += st.st_size
                    except OSError as e:
                        problems.append(f"file {p} cannot be read ({type(e).__name__})")
                entries[p] = {"type": "file", "size": st.st_size, "sha256": digest}
            else:
                entries[p] = {"type": "other", "size": 0, "sha256": None}
    return {"entries": entries, "complete": not problems, "problems": problems}


def main(argv):
    root = argv[1]
    max_entries = int(argv[2]) if len(argv) > 2 else MAX_ENTRIES
    max_hash = int(argv[3]) if len(argv) > 3 else MAX_HASH_BYTES
    if not os.path.isdir(root) or os.path.islink(root):
        out = {"entries": {}, "complete": False, "problems": [f"{root} is not a directory"]}
    else:
        out = listing(root, max_entries, max_hash)
    sys.stdout.write(json.dumps(out, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
