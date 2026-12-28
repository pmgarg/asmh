"""CR-0022 (APPROVED 2026-12-17 02:17 UTC): a controller view of the candidate's disk in black-box tests.

A protected BLACK_BOX test of an obligation whose contract declares ``expected.side_effects`` carries a structured
``disk`` expectation (the protected-test overlay, next to CR-0020's ``launch``)::

    {"scope": "working_directory", "start": "empty" | "candidate",
     "created": [glob], "changed": [glob], "removed": [glob], "allow_other": false}

Only for such a test the trusted controller gives the candidate a separate writable working directory (``WORK_DIR``,
size-capped; the candidate's code stays read-only at /ws): empty, or a copy of the candidate tree. After the test's
driver finished it STOPS the candidate (writes at shutdown count), lists the directory with its own program
(asmh/verify/guest/disk_list.py, never in the candidate's process) and diffs it with the start listing. The diff is a
CONTROLLER_OBSERVED observation; the test PASSes only if the driver PASSed AND the diff meets the expectation
(:func:`judge`). Neither the candidate nor the driver sees or writes the observation.

Globs: relative POSIX paths, ``fnmatch`` patterns (``*`` ``?`` ``[..]``) per path segment and a ``**`` segment for any
number of segments; no leading ``/``, no ``..`` or empty segment. Each glob of a class must match at least one observed
path of that class; with ``allow_other`` false every observed path of a class must match one of that class's globs.
"0 new files" is ``created: []`` (and ``changed: []``, ``removed: []``).

What it proves (owner condition 1, 2): the FINAL state of the working directory compared with its initial state, nothing
more. Every observation says ``"observes": "final_state"``. A file written and removed again during the run, an attempted
write that failed, or persistence anywhere outside the working directory is NOT observed; a criterion about those stays
with other verification or human review (the TEST_REVIEW judges whether the expectation captures the criterion).

Equivalence (condition 9): both executors run the same listing program (asmh/verify/guest/disk_list.py) as a trusted
process with root read access after every candidate process ended; Docker evidence stays CONTAINER_NOT_MICROVM
(development), never microVM qualification.

Code identity (condition 3): the candidate's code always runs from its read-only copy at /ws: an argument of the service
command naming a candidate file by a relative path is made absolute under /ws for either ``start``, so a writable copy
(``start: candidate``) is data the product may change, never the code that runs.

Fields (conditions 7, 8):

* per test (``CheckResult.disk_observation``): ``{observes, source, test_digest, start_digest, end_digest, created,
  changed, removed, complete, problems}``; ``start_digest`` / ``end_digest`` = ``record_digest`` of the controller's
  initial and final listings; ``source`` names the trusted lister (``docker_maintenance_container`` |
  ``microvm_guest_agent``); ``complete`` false = incomplete, oversized, unreadable or unauthenticated (never PASS).
* per obligation (obligation-set observed entry and each signed record): ``disk_expectation_digest`` (normalised
  expectation, also bound in the TEST_REVIEW with the body), ``disk_observation`` = ``{evidence_id, candidate,
  obligation_id, disk_expectation_digest, complete, tests: [per-test observations by test_digest]}`` (the evidence id
  derives from the verification attempt, so an observation cannot be replayed for another attempt or candidate),
  ``disk_observation_digest`` = ``record_digest(disk_observation)`` and, on the signed record, ``disk_snapshots`` =
  ``[{test_digest, start_digest, end_digest}]``.
"""
from __future__ import annotations

import re

import fnmatch
from pathlib import Path, PurePosixPath
from typing import Any, Iterable, Mapping

from asmh.core.api import record_digest, says_none

CR = "CR-0022"
SCOPES = ("working_directory",)
STARTS = ("empty", "candidate")
CLASSES = ("created", "changed", "removed")
SOURCES = ("docker_maintenance_container", "microvm_guest_agent")      # the trusted listers
WORK_DIR = "/work"
WORK_MIB = 64
MAX_GLOBS = 64
MAX_GLOB_LEN = 256
LIST_MAX_ENTRIES = 10000
LIST_MAX_HASH_BYTES = 32 * 1024 * 1024
GUEST_SCRIPT = Path(__file__).resolve().parent / "guest" / "disk_list.py"

_GLOB = {"type": "string", "minLength": 1, "maxLength": MAX_GLOB_LEN}
DISK_SCHEMA = {
    "type": "object", "additionalProperties": False, "required": ["scope", "start"],
    "properties": {"scope": {"enum": list(SCOPES)}, "start": {"enum": list(STARTS)},
                   **{c: {"type": "array", "items": dict(_GLOB), "maxItems": MAX_GLOBS, "uniqueItems": True}
                      for c in CLASSES},
                   "allow_other": {"type": "boolean"}},
}


def side_effects(obligation: Mapping | None) -> list[str]:
    """The ``contract.expected.side_effects`` a design obligation declares (empty: none; an entry that only says "none" is left out)."""
    c = obligation.get("contract") if isinstance(obligation, Mapping) else None
    e = c.get("expected") if isinstance(c, Mapping) else None
    v = e.get("side_effects") if isinstance(e, Mapping) else None
    return [str(x) for x in v if not says_none(x)] if isinstance(v, (list, tuple)) else []


# Checkpoint 19 CP19-03: what kind of effect a declared side effect is. Only WORKING_DIRECTORY effects are observed by
# the controller's final-state view of the candidate's working directory (CR-0022 condition 2); every other class needs
# a verification route phase 1 does not have and escalates as a verifier capability gap. Unclassifiable text is a gap
# too (fail closed): the design must say where the effect happens.
SIDE_EFFECT_CLASSES = ("WORKING_DIRECTORY", "DATABASE", "NETWORK", "TRANSIENT", "BROAD_PERSISTENCE", "PROCESS_STATE",
                       "UNCLASSIFIED")
_SE_WORDS = {
    "DATABASE": ("database", "sqlite", "sql", "postgres", "mysql", "mongo", "redis", " table", " row", " rows",
                 "transaction", " db ", " db.", "datastore", "data store", "schema migration", ".db", ".sqlite"),
    "NETWORK": ("network", "http request", "outbound", "external service", "external api", "webhook", "email", "e-mail",
                "socket", "upload", "notif", "sends ", "send a", "posts to", "calls the", "remote", "message queue",
                " bus", "publish"),
    "TRANSIENT": ("temporar", "transient", "tmp", "temp file", "temp dir", "intermediate", "during the", "while ",
                  "then delet", "then remov", "cleaned up", "scratch"),
    "PROCESS_STATE": ("in memory", "in-memory", "environment variable", "log line", "stdout", "stderr", "logs ",
                      "exit code", "signal"),
    "BROAD_PERSISTENCE": ("anywhere", "any location", "outside the working", "home directory", "~/", "/tmp", "/var",
                          "/etc", "system-wide", "the filesystem", "the file system", "on disk", "any disk",
                          "persistent storage", "no data is persisted", "nothing is persisted", "nothing is stored",
                          "persist", "stored", "storage", "cache"),
}
_WD_WORDS = ("working directory", "working dir", "work dir", "workdir", "cwd", "current directory",
             "current working directory", "its directory", "the product directory")
_REL_PATH = re.compile(r"(?<![/~\w])(?:[\w*<>{}.-]+/)+[\w*<>{}.-]+|(?<![/~\w])[\w*<>{}-]+\.(?:json|csv|txt|log|yaml|yml|"
                       r"xml|md|ini|toml|cfg|out|dat|html?|pdf|png|jpe?g|svg|ics|zip|gz|jsonl|ndjson|bak)\b")


_ESCAPES = re.compile(r"(?:^|[\s'\"(/=:])\.\.(?:/|\\|[\s'\")]|$)")
_OUTSIDE_WORDS = ("parent directory", "parent folder", "sibling directory", "above the working", "outside its directory",
                  "outside the product directory")


# SW1-11: what a file is CALLED and what is written INTO it are not where the effect happens. For a named relative file (not a
# database, lock or temporary file) its name, the thing put into it ("appends the logs of each call to") and the description of its content
# ("with one row per note") are set aside; whatever else the text says keeps its class.
_PUTS = r"(?:writ\w+|sav\w+|append\w*|stor(?:e|es|ed|ing)|export\w*|dump\w*|add(?:s|ed|ing)?|cop(?:y|ies|ied|ying)|creat\w+|keep\w*|record\w*)"
_NEXT = r"(?:(?:and|then|but)\s+(?:(?:then|also|it)\s+)?\w+s\b|[.,;](?:\s|$)|(?:in|into|to|on|at)\s+(?:the|its)\s)"
_OBJECT = re.compile(rf"\b({_PUTS})\s+(?:(?!{_NEXT})\S+\s+){{1,10}}?(?=(?:to|into|in|as)\s+named-file\b)")
_CONTENT = re.compile(rf"\bnamed-file\s+(?:with|containing|holding|listing|that\s+(?:lists|holds|contains))\s+(?:(?!{_NEXT})\S+\s+)*")


def _file_effect(t: str) -> str:
    """`t` (lower-cased) with its named files' names, objects and content descriptions replaced by a neutral word."""
    def neutral(m: re.Match) -> str:
        return m.group(0) if re.search(r"\.(?:db|db3|sqlite3?|mdb|lock|tmp|temp|part)$", m.group(0)) else "named-file"
    named = _REL_PATH.sub(neutral, t)
    return _CONTENT.sub("named-file ", _OBJECT.sub(r"\1 it ", named)) if "named-file" in named else t


# V-P1B-03: the two ways to say an effect for certain. A file effect: `creates|changes|removes PATH in the working directory`, whatever the
# path is called (not a database, lock or temporary file, whose final state shows too little). Any other effect: its class in front
# (`DATABASE: one row is added to notes`). Every other sentence is judged by its words, and the words alone never ask the owner.
OTHER_EFFECTS = tuple(c for c in SIDE_EFFECT_CLASSES if c not in ("WORKING_DIRECTORY", "UNCLASSIFIED"))
_FILE_EFFECT = re.compile(r"(?:creates|changes|removes) (?![/~])(\S+) in the working directory\.?")
_SHOWS_TOO_LITTLE = re.compile(r"\.(?:db|db3|sqlite3?|mdb|lock|tmp|temp|part)$")
FILE_EFFECT_FORM = "`creates PATH in the working directory` (or `changes`, `removes`; PATH relative, `<name>` for a part that varies)"


def file_effect(text: str) -> bool:
    """The entry is a file effect in the certain form."""
    m = _FILE_EFFECT.fullmatch(" ".join(str(text).split()))
    return m is not None and not _ESCAPES.search(m.group(1)) and "://" not in m.group(1) and not _SHOWS_TOO_LITTLE.search(m.group(1).lower())


def declared_class(text: str) -> str | None:
    """The class an entry names in front of its text (`DATABASE: ...`); None: it names none."""
    name, colon, what = str(text).strip().partition(":")
    return name if colon and what.strip() and name in OTHER_EFFECTS else None


def side_effect_class(text: str) -> str:
    """The class of one declared side effect (``SIDE_EFFECT_CLASSES``). WORKING_DIRECTORY needs the effect to name the
    working directory or a relative file path, and no word of another class (a "data.db" in the working directory is a
    DATABASE effect: a final file listing does not observe its rows). The words are looked for outside the name and the
    content of a named file (_file_effect). What an entry says in a certain form (file_effect, declared_class) is taken as it is said."""
    if said := declared_class(text) or ("WORKING_DIRECTORY" if file_effect(text) else None):
        return said
    t = " " + " ".join(str(text).lower().split()) + " "
    about = _file_effect(t)
    for cls in ("DATABASE", "NETWORK", "TRANSIENT", "PROCESS_STATE"):
        if any(w in about for w in _SE_WORDS[cls]):
            return cls
    wd = any(w in t for w in _WD_WORDS) or bool(_REL_PATH.search(t))
    absolute = bool(re.search(r"(?:^|\s)(?:/|~)[\w.]", t))
    if _ESCAPES.search(t) or any(w in t for w in _OUTSIDE_WORDS):      # CP20-03: a relative path that leaves the dir
        return "BROAD_PERSISTENCE"
    if wd and not absolute and not any(w in t for w in ("anywhere", "outside the working", "system-wide")):
        return "WORKING_DIRECTORY"
    if any(w in t for w in _SE_WORDS["BROAD_PERSISTENCE"]) or absolute:
        return "BROAD_PERSISTENCE"
    return "UNCLASSIFIED"


def side_effect_problems(obligation: Mapping | None, *, declared: bool | None = None) -> list[str]:
    """Why the controller's working-directory view cannot verify each declared side effect (empty: every one is a
    WORKING_DIRECTORY effect). One entry per unsupported effect, naming its class. `declared`: only the effects whose class the entry names
    itself (True: the capability gap to escalate), or only those judged by their words (False: the design's author says it for certain)."""
    out = []
    for e in side_effects(obligation):
        c = side_effect_class(e)
        if c != "WORKING_DIRECTORY" and declared in (None, declared_class(e) is not None):
            out.append(f"side effect {e[:120]!r} {'is' if declared_class(e) else 'reads as'} a {c} effect; phase 1 observes only files in the candidate's working "
                       "directory (final state, CR-0022), so it needs a verification route phase 1 does not have")
    return out


def unsaid_effects(obligation: Mapping | None) -> list[str]:
    """The entries that `side_effect_problems(declared=False)` is about: only their words say what kind of effect they are."""
    return [e for e in side_effects(obligation) if side_effect_class(e) != "WORKING_DIRECTORY" and declared_class(e) is None]


def disk_expectation(rec: Mapping) -> dict | None:
    """The test's disk expectation, normalised (every key, defaults filled); None when the test carries none."""
    d = rec.get("disk") if isinstance(rec, Mapping) else None
    if d is None:
        return None
    if not isinstance(d, Mapping):
        return {"invalid": True}
    return {"scope": d.get("scope"), "start": d.get("start"),
            **{c: list(d.get(c) or []) for c in CLASSES}, "allow_other": bool(d.get("allow_other", False))}


def glob_problem(g: Any) -> str | None:
    if not isinstance(g, str) or not g or len(g) > MAX_GLOB_LEN:
        return f"glob {g!r} must be a non-empty string of at most {MAX_GLOB_LEN} characters"
    if g.startswith("/") or "\\" in g or "\x00" in g or "\n" in g:
        return f"glob {g!r} must be a relative POSIX path"
    segs = g.split("/")
    if any(s in ("", ".", "..") for s in segs):
        return f"glob {g!r} has an empty, '.' or '..' segment"
    if any("**" in s and s != "**" for s in segs):
        return f"glob {g!r}: '**' must be a whole segment"
    return None


def disk_expectation_problems(rec: Mapping) -> list[str]:
    """Why the test's ``disk`` expectation is not admissible (empty: it is, or the test has none)."""
    if not isinstance(rec, Mapping) or rec.get("disk") is None:
        return []
    d = rec["disk"]
    if not isinstance(d, Mapping):
        return [f"{CR}: disk must be an object"]
    out = []
    if rec.get("mode") != "BLACK_BOX":
        out.append(f"{CR}: a disk expectation is only for BLACK_BOX tests (the controller observes the candidate's disk)")
    extra = sorted(set(d) - set(DISK_SCHEMA["properties"]))
    if extra:
        out.append(f"{CR}: unknown disk keys {extra}")
    if d.get("scope") not in SCOPES:
        out.append(f"{CR}: disk scope must be one of {list(SCOPES)}")
    if d.get("start") not in STARTS:
        out.append(f"{CR}: disk start must be one of {list(STARTS)}")
    if "allow_other" in d and not isinstance(d["allow_other"], bool):
        out.append(f"{CR}: disk allow_other must be true or false")
    for c in CLASSES:
        v = d.get(c, [])
        if not isinstance(v, list) or len(v) > MAX_GLOBS:
            out.append(f"{CR}: disk {c} must be a list of at most {MAX_GLOBS} globs")
            continue
        if len(set(map(str, v))) != len(v):
            out.append(f"{CR}: disk {c} repeats a glob")
        out += [f"{CR}: disk {c}: {p}" for p in map(glob_problem, v) if p]
    return out


def disk_expectation_digest(rec_or_disk: Mapping | None) -> str | None:
    """Digest of the normalised expectation of a test record (or of a ``disk`` object itself); None without one."""
    if rec_or_disk is None:
        return None
    d = disk_expectation(rec_or_disk if "disk" in rec_or_disk else {"disk": rec_or_disk})
    return record_digest(d) if d is not None else None


def glob_match(glob: str, path: str) -> bool:
    gs, ps = glob.split("/"), path.split("/")

    def m(i: int, j: int) -> bool:
        if i == len(gs):
            return j == len(ps)
        if gs[i] == "**":
            return any(m(i + 1, k) for k in range(j, len(ps) + 1))
        return j < len(ps) and fnmatch.fnmatchcase(ps[j], gs[i]) and m(i + 1, j + 1)
    return m(0, 0)


def _entries(listing: Mapping | None) -> dict | None:
    if not isinstance(listing, Mapping) or not isinstance(listing.get("entries"), Mapping):
        return None
    return dict(listing["entries"])


def diff(start: Mapping, end: Mapping) -> tuple[dict, list[str]]:
    """({created, changed, removed: [{path, type, size, sha256}]}, [paths whose change cannot be decided])."""
    a, b = _entries(start) or {}, _entries(end) or {}
    row = lambda p, e: {"path": p, "type": e.get("type"), "size": e.get("size"), "sha256": e.get("sha256")}
    created = [row(p, b[p]) for p in sorted(set(b) - set(a))]
    removed = [row(p, a[p]) for p in sorted(set(a) - set(b))]
    changed, undecided = [], []
    for p in sorted(set(a) & set(b)):
        x, y = a[p], b[p]
        if x.get("type") != y.get("type") or x.get("size") != y.get("size"):
            changed.append(row(p, y))
        elif y.get("type") in ("file", "symlink"):
            if x.get("sha256") is None or y.get("sha256") is None:
                undecided.append(p)
            elif x["sha256"] != y["sha256"]:
                changed.append(row(p, y))
    return {"created": created, "changed": changed, "removed": removed}, undecided


def judge(disk: Mapping, start: Mapping | None, end: Mapping | None, *, source: str | None = None,
          test_digest: str | None = None) -> tuple[str, str, dict | None]:
    """(PASS | FAIL | UNVERIFIABLE, reason, observation) of a disk expectation against the controller's listings.
    A path the controller saw that the expectation does not allow is a FAIL (product) even when the listing is
    incomplete; a required path not seen, or any doubt left by an incomplete, oversized, unreadable or unauthenticated
    listing (``source`` not a trusted lister), is UNVERIFIABLE (verifier); never PASS on doubt."""
    d = disk_expectation({"disk": disk})
    if d is None or d.get("invalid") or disk_expectation_problems({"disk": disk, "mode": "BLACK_BOX"}):
        return "UNVERIFIABLE", f"{CR}: the disk expectation is not admissible", None
    if _entries(start) is None or _entries(end) is None:
        return "UNVERIFIABLE", f"{CR}: the controller could not list the candidate's working directory", None
    ch, undecided = diff(start, end)
    trusted = source in SOURCES
    complete = bool(start.get("complete")) and bool(end.get("complete")) and not undecided and trusted
    obs = {"observes": "final_state", "source": source, "test_digest": test_digest,
           "start_digest": record_digest(dict(start)), "end_digest": record_digest(dict(end)), **ch,
           "complete": complete,
           "problems": sorted(set(list(start.get("problems") or []) + list(end.get("problems") or [])
                                  + [f"{p}: content could not be compared" for p in undecided]
                                  + ([] if trusted else [f"listing source {source!r} is not a trusted lister"])))[:20]}
    bad, missing = [], []
    for c in CLASSES:
        seen = [r["path"] for r in ch[c]]
        if not d["allow_other"]:
            named = [p for p in seen if any(glob_match(g, p) for g in d[c])]
            # FR-05-2: a file is not created without its folder; a new folder with nothing in it that was expected is a change of its own
            needed = {str(q) for p in named for q in PurePosixPath(p).parents} if c == "created" else set()
            bad += [f"{c} {r['path']}" for r in ch[c] if r["path"] not in named and not (r["type"] == "dir" and r["path"] in needed)]
        missing += [f"{c} {g}" for g in d[c] if not any(glob_match(g, p) for p in seen)]
    if bad:
        return "FAIL", f"{CR}: the working directory has unexpected changes: {bad[:8]}", obs
    if not complete:
        return "UNVERIFIABLE", f"{CR}: the controller's listing is incomplete: {obs['problems'][:3]}", obs
    if missing:
        return "FAIL", f"{CR}: expected changes did not happen: {missing[:8]}", obs
    return "PASS", "", obs


def observation_digest(observation: Mapping) -> str:
    """``disk_observation_digest``: the digest of an obligation's disk observation (see the module doc)."""
    return record_digest(dict(observation))


def obligation_disk(obligation_id: str, results: Iterable[Any], *, evidence_id: str,
                    candidate: str) -> dict | None:
    """The obligation-level disk fields for its observation and signed records, from its level 2 results
    (CheckResult-like: ``disk``, ``disk_observation``): ``{disk_expectation_digest, disk_observation,
    disk_observation_digest, disk_snapshots}``; None when no test of it declares a disk expectation. Bound to the
    evidence id (derived from the verification attempt) and the candidate commit. Every test of an obligation observes
    the same expectation (admission keeps it so; a mix is refused here too)."""
    rs = [r for r in results if getattr(r, "disk", None) or getattr(r, "disk_observation", None) is not None]
    if not rs:
        return None
    exp = {getattr(r, "disk", None) for r in rs}
    if len(exp) != 1 or None in exp:
        from asmh.core.api import ValidationError
        raise ValidationError(f"obligation {obligation_id}: its tests observed different disk expectations ({CR})")
    tests = sorted((dict(r.disk_observation) if getattr(r, "disk_observation", None) is not None
                    else {"test_digest": None, "complete": False, "problems": ["no observation"]} for r in rs),
                   key=lambda o: str(o.get("test_digest")))
    obs = {"evidence_id": evidence_id, "candidate": candidate, "obligation_id": obligation_id,
           "disk_expectation_digest": next(iter(exp)), "complete": all(t.get("complete") is True for t in tests),
           "tests": tests}
    return {"disk_expectation_digest": next(iter(exp)), "disk_observation": obs,
            "disk_observation_digest": observation_digest(obs),
            "disk_snapshots": [{"test_digest": t["test_digest"], "start_digest": t["start_digest"],
                                "end_digest": t["end_digest"]} for t in tests
                               if t.get("test_digest") and t.get("start_digest") and t.get("end_digest")]}


def service_command_for(argv: Iterable[str], disk: Mapping | None, workspace: Path, code_dir: str = "/ws") -> list[str]:
    """The service command as the controller runs it with this disk expectation: the working directory is the writable
    one, so an argument naming a file or directory of the candidate by a relative path is made absolute under
    ``code_dir`` (the candidate's read-only code), for ``start: empty`` (the files are not there) and ``start:
    candidate`` (the writable copy is data, never the code that runs; owner condition 3). Options and absolute paths
    are kept; nothing else is rewritten."""
    argv = [str(a) for a in argv]
    d = disk_expectation({"disk": disk}) if disk is not None else None
    if not d:
        return argv
    root = Path(workspace).resolve()
    out = []
    for a in argv:
        if a and not a.startswith(("-", "/")) and ".." not in PurePosixPath(a).parts:
            p = (root / a)
            try:
                inside = p.resolve().is_relative_to(root)
            except OSError:
                inside = False
            if inside and (p.is_file() or p.is_dir()):
                out.append(f"{code_dir}/{PurePosixPath(a).as_posix()}")
                continue
        out.append(a)
    return out


__all__ = ["CLASSES", "CR", "DISK_SCHEMA", "GUEST_SCRIPT", "SCOPES", "SOURCES", "STARTS", "WORK_DIR", "WORK_MIB", "diff",
           "disk_expectation", "disk_expectation_digest", "disk_expectation_problems", "glob_match", "judge",
           "obligation_disk", "observation_digest", "service_command_for", "side_effects"]
