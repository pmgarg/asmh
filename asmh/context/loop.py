"""Loop detector and stuck caps (S1.8.3; FR-CX-03; LLD C12.3; P22 App C, P26 R18).

Fingerprint = sha256(tool name || canonical JSON of the arguments) over a sliding window of the last 20 calls.
The third identical fingerprint in the window queues a warning that is injected at the START of the next model turn
(warnings appended to tool output are ignored by models, P22 App C); the fourth suspends the run with reason
LOOP_DETECTED. Progress (CR-0075, owner decision 16): identical calls count together only while the work is in the same state, so
edit, test, edit, test ... is not a loop. The state is what the files of the work say (:class:`WorkState`): blank space, comments, caches,
reports and logs are no state, so a trivial edit counts as standing still. Going back is no progress either: the same call made each time
the run comes back to a state it had left is counted over the whole run, not only the window (:meth:`LoopDetector._returned`). The runtime
sees the files. The control plane sees only the calls and judges the change by its text (:func:`change_of`): new for the whole run, more
than blank space and comments, in a file of the work. A change only of docstrings, of numbers in prose or of the run's own notes may
change an approved contract or what the program does, and may also be a counter ("attempt 7"); nothing in the text tells the two apart.
It is therefore progress (DEC28), but at most ``PROSE_STEPS`` times while everything else stays as it is, so a counter hides no loop
(:meth:`LoopDetector._known_state`). That limit is for changes nobody has classified. A change that something other than the agent's word
shows to be material ends the count and is never discarded: a command that now gives another result (:meth:`LoopDetector.observe_result`), or
a change of an approved contract that the control plane accepted (:meth:`LoopDetector.established`). Identical changes are counted like any other call. The limits on tokens, wall clock, retries and rework hold whatever the detector says. Also suspended: 3 consecutive
malformed model responses (MALFORMED_RESPONSES) and a run whose wall clock exceeds its cap (WALL_CLOCK_CAP). The detector is
deterministic code; no model call decides a loop.
"""
from __future__ import annotations

import hashlib
import os
import re
import stat
import threading
import time
from collections import Counter, deque
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any, Callable, Mapping

from asmh.core.interfaces import AsmhError, canonical_json, new_id

WINDOW = 20
WARN_AT = 3
SUSPEND_AT = 4
MAX_MALFORMED = 3
PROSE_STEPS = 3          # new versions of docstrings, prose numbers and notes that are progress while nothing shows what they change
# the proposals whose acceptance changes an approved contract or design of the task: the control plane judged them, not the agent
CONTRACT_KINDS = frozenset({"interface_contract.update", "constraint.add", "design_compilation.submit", "task_graph.update"})
PROGRESS_STEP = "loop_progress"                      # the runtime's word to the control plane that a command's result changed
FILE_CHANGES = frozenset({"write", "edit", "write_file", "edit_file"})     # the runtime's names and the registered ones
# FR-13-7: a scan stops where its own word stands again, as the search goes on from there: linear, and the same answer
_SHELL_WRITE = re.compile(
    r"\b(?:sed|perl)\s(?:(?:(?!\b(?:sed|perl)\s)[^|;&\n])*\s)?-(?:\w*i|-in-place)|\b(?:patch|tee|cp|mv|rm|ln|install|touch)\s"
    r"|\bgit\s+(?:apply|am|checkout|restore|revert|reset|cherry-pick|mv|rm|stash)\b"
    r"|(?<![\d&>=-])>{1,2}\s*(?!/dev/)[\w./~$\"']"
    r"|write_text|write_bytes|writeFile|open\((?:(?!open\()[^)])*,\s*(?:mode\s*=\s*)?['\"][wax+]")


@dataclass(frozen=True)
class LoopVerdict:
    action: str                 # CONTINUE | WARN | SUSPEND
    reason: str | None = None
    fingerprint: str | None = None
    count: int = 0


def shell_write(args: Mapping[str, Any]) -> bool:
    """The call is a shell command that writes files: as the runtime names it (`command`) or as the control plane sees it (`argv`)."""
    argv = args.get("argv")
    command = args.get("command") if argv is None else argv[-1] if isinstance(argv, (list, tuple)) and argv else None
    return isinstance(command, str) and _SHELL_WRITE.search(command) is not None


def fingerprint(tool: str, args: Mapping[str, Any]) -> str:
    return "sha256:" + hashlib.sha256(tool.encode() + b"\x00" + canonical_json(dict(args))).hexdigest()


# what a run writes beside its work, never a state of it: caches, logs, what a test command reports, a finished build, its own notes
_NO_WORK_DIRS = frozenset({".git", ".asmh", "node_modules", "__pycache__", ".pytest_cache", ".mypy_cache", ".ruff_cache", ".cache", ".venv", "venv", "htmlcov",
                           ".nyc_output"})
_NO_WORK_TOP = frozenset({"tmp", "logs", "dist", "coverage"})               # only at the top: src/logs is a source folder
_NO_WORK_FILES = re.compile(r"\.(?:log|tmp|temp|pyc|swp|bak|orig|rej|pid)$|~$|^nohup\.out$|^\.coverage"
                            r"|^(?:junit|coverage|test[-_]?results?)[\w.-]*\.(?:xml|json|info)$", re.I)
_OWN_NOTES = re.compile(r"^(?:my[-_ ]?)?(?:notes?|to-?do|progress|scratch(?:pad)?|attempts?|journal|work-?log)(?:\.(?:md|rst|txt))?$", re.I)

# how a kind of file writes a comment. A string is matched first, so what only looks like a comment inside one is left alone. Written by
# an agent and read inside a permission decision: what is never closed runs to the end of the text, so every pattern stays linear
_QUOTED = r""""(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])*'|\\."""
_LONG = r"""(?>"{3}(?:\\.|[^\\])*?(?:"{3}|\Z)|'{3}(?:\\.|[^\\])*?(?:'{3}|\Z))"""
_BLOCK = r"/\*.*?(?:\*/|\Z)"
_HASHES = re.compile(rf"(?P<said>{_QUOTED})|(?:^|(?<=[\s;]))\#(?!!)[^\n]*", re.M)
_PYTHON = re.compile(rf"(?P<said>{_LONG}|{_QUOTED})|\#(?!!)[^\n]*", re.S)
_SLASHES = re.compile(rf"(?P<said>{_QUOTED}|`(?:\\.|[^`\\])*(?:`|\Z))|{_BLOCK}|(?<!:)//[^\n]*", re.S)
_BLOCKS = re.compile(rf"(?P<said>{_QUOTED})|{_BLOCK}", re.S)
_DASHES = re.compile(rf"(?P<said>{_QUOTED})|{_BLOCK}|--[^\n]*", re.S)
_TAGS = re.compile(r"(?P<said>(?!))|<!--.*?(?:-->|\Z)", re.S)
_COMMENTS = {**dict.fromkeys((".sh", ".bash", ".rb", ".pl", ".toml", ".yaml", ".yml", ".cfg", ".ini", ".conf", ".mk", ".r", ".tf", ".graphql", ".cmake"), _HASHES),
             ".py": _PYTHON, ".css": _BLOCKS, ".sql": _DASHES,
             **dict.fromkeys((".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".c", ".h", ".cc", ".cpp", ".hpp", ".cxx", ".java", ".go", ".rs", ".cs",
                              ".kt", ".swift", ".scala", ".scss", ".less", ".php", ".proto"), _SLASHES),
             **dict.fromkeys((".html", ".htm", ".xml", ".svg", ".vue", ".svelte", ".md"), _TAGS)}
_FREE_SPACE = frozenset({_PYTHON, _SLASHES})                                 # space between two signs says nothing there
_HASH_NAMES = re.compile(r"^(?:Dockerfile|Containerfile|Makefile|\.env)\b|^(?:requirements|constraints)[\w.-]*\.(?:txt|in)$|^CMakeLists\.txt$", re.I)
_PROSE = frozenset({".md", ".rst", ".adoc"})
_PROSE_NAMES = re.compile(r"^(?:README|LICEN[CS]E|CHANGELOG|CHANGES|AUTHORS|CONTRIBUTING|NOTICE)$", re.I)
_DOCSTRING = re.compile(rf"(?<![(\[{{,=+%\\:])(?P<gap>\n|\A|^[ \t]*(?:(?:async[ ]+)?def\b|class\b|\))[^\n]*:[ \t]*\n)[ \t]*[rRuU]?{_LONG}[ \t]*(?=\n|\Z)", re.M)
MAX_TEXT, MAX_FILES = 1 << 20, 20_000


_READS_ITS_TEXT = re.compile(r"__doc__|\bgetdoc\(|^[ \t]*>>>[ \t]", re.M)          # the program or doctest reads the docstrings (or the page)


def of_the_work(path: str) -> bool:
    p = PurePosixPath(path)
    return not (_NO_WORK_DIRS & set(p.parts[:-1]) or (len(p.parts) > 1 and p.parts[0] in _NO_WORK_TOP) or _NO_WORK_FILES.search(p.name))


def own_note(path: str) -> bool:
    p = PurePosixPath(path)
    return len(p.parts) == 1 and _OWN_NOTES.match(p.name) is not None


def _rule_of(path: str) -> re.Pattern | None:
    p = PurePosixPath(path)
    if _HASH_NAMES.match(p.name) or (not p.suffix and not _PROSE_NAMES.match(p.name)):
        return _HASHES
    return _COMMENTS.get(p.suffix.lower())


def _is_prose(path: str) -> bool:
    p = PurePosixPath(path)
    return p.suffix.lower() in _PROSE or _PROSE_NAMES.match(p.name) is not None


def _two_readings(path: str) -> bool:
    """The kinds of file for which ``exact`` makes a difference."""
    return _is_prose(path) or own_note(os.path.normpath(path)) or _rule_of(path) is _PYTHON


def meaning(path: str, text: str, *, exact: bool = False) -> str:
    """`text` of a file without what changes nothing: comments, blank lines, space at the end or inside a line (the indentation stays). A
    Python file's docstrings and the numbers in prose are left out too unless ``exact``, or the file itself reads them (`__doc__`, a
    doctest). A value anywhere else is a change, whatever the file is called."""
    rule, prose = _rule_of(path), _is_prose(path)
    exact = exact or (prose or rule is _PYTHON) and _READS_ITS_TEXT.search(text) is not None
    if rule is not None:
        text = "".join(_said_in(rule, _DOCSTRING.sub(r"\g<gap>", text) if rule is _PYTHON and not exact else text))
    if prose and not exact:
        text = re.sub(r"\d+", "0", text)
    lines = (re.sub(r"(?<=\S)[ \t]+", " ", x.rstrip()) for x in text.splitlines())
    return "\n".join(x for x in lines if x.strip())


def _said_in(rule: re.Pattern, text: str):
    """The pieces of `text` that are no comment; strings as they stand, the code between them without idle space."""
    at = 0
    for m in rule.finditer(text):
        yield _tight(rule, text[at:m.start()])
        yield m.group("said") or ""
        at = m.end()
    yield _tight(rule, text[at:])


def _tight(rule: re.Pattern, code: str) -> str:
    return re.sub(r"(?<=[^\s\w])[ \t]+(?=\S)|(?<=\S)[ \t]+(?=[^\s\w])", "", code) if rule in _FREE_SPACE else code


def change_of(args: Mapping[str, Any], *, exact: bool = False) -> tuple | None:
    """What a write or edit call changes, as far as its own text says it: None when that is nothing of the work. ``exact``: docstrings,
    numbers in prose and the run's own notes count too (:func:`meaning`)."""
    path = os.path.normpath(str(args.get("path") or ""))
    if not of_the_work(path) or own_note(path) and not exact:
        return None
    if isinstance(args.get("old"), str) and isinstance(args.get("new"), str):
        old, new = meaning(path, args["old"], exact=exact), meaning(path, args["new"], exact=exact)
        return None if old == new else (path, old, new)
    if isinstance(args.get("content"), str):
        return path, meaning(path, args["content"], exact=exact)
    edits = args.get("edits")
    if isinstance(edits, (list, tuple)) and all(isinstance(e, (list, tuple)) and len(e) == 3 for e in edits):
        return path, tuple((e[0], e[1], meaning(path, str(e[2]), exact=exact)) for e in edits)
    return path, canonical_json(dict(args)).decode()


# what a command's result says about the program. Times, addresses, digests and names of temporary files change by themselves; a line that the
# run wrote itself (a traceback shows the docstring of the test) is the agent's word, and so is all that a command shows that only prints files
_ITSELF = re.compile(r"\b(?:0x)?(?=[0-9a-f]*\d)[0-9a-f]{6,}\b|\btmp\w+|\d+", re.I)
_TALLY = re.compile(r"\b(\d+) (passed|passing|failed|failing|failures?|errors?|skipped|xfailed|xpassed)\b|\b(failures|errors|fail|pass)[=: ]+(\d+)", re.I)
_LINE_HEAD = re.compile(r"^(?:[\w./-]{1,200}+:(?:0:)?|0[:|]?(?= )|[>E+| -])*+\s*")
_ONLY_SHOWS = frozenset("awk cat cd cut diff echo egrep export file find git grep head less ls md5sum more nl od printf pwd rg sed sha1sum sha256sum "
                        "sort stat strings tail tree true wc xxd".split())


def _bare(line: str) -> str:
    return " ".join(_LINE_HEAD.sub("", _ITSELF.sub("0", line).strip()).split())


def _texts(value: Any):
    if isinstance(value, str):
        yield value
    elif isinstance(value, (list, tuple, Mapping)):
        for v in value.values() if isinstance(value, Mapping) else value:
            yield from _texts(v)


def _runs_something(command: str) -> bool:
    """The command starts a program of its own, not only tools that print what files say."""
    firsts = (re.match(r"\s*(?:\w+=\S*\s+)*([\w./-]+)", x) for x in re.split(r"&&|\|\||[;\n]", command))
    return any(m and m[1].rsplit("/", 1)[-1] not in _ONLY_SHOWS for m in firsts)


class WorkState:
    """What the files under `roots` say, as two digests in one text: ``<without docstrings, prose numbers and own notes>:<with them>``
    (:func:`meaning`). A file is read again only where it changed. None: too many files to tell."""

    def __init__(self, *roots: Path | str):
        self.roots = [str(r) for r in roots]
        self._known: dict[str, tuple[tuple, tuple[str, str]]] = {}

    def _said(self, full: str, rel: str, st: os.stat_result) -> tuple[str, str]:
        key = (st.st_mtime_ns, st.st_ctime_ns, st.st_size, st.st_ino)
        if (had := self._known.get(full)) and had[0] == key:
            return had[1]
        fd = os.open(full, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as f:
            data = f.read(MAX_TEXT + 1)
        if len(data) > MAX_TEXT:
            said = (f"size {st.st_size} {hashlib.sha256(data).hexdigest()}",) * 2
        else:
            try:
                text = data.decode("utf-8")
                plain = meaning(rel, text).encode()
                both = [plain, meaning(rel, text, exact=True).encode() if _two_readings(rel) else plain]
            except UnicodeDecodeError:
                both = [data, data]
            said = tuple(hashlib.sha256(x).hexdigest() for x in both)
        self._known[full] = (key, said)
        return said

    def digest(self) -> str | None:
        rows: tuple[list[str], list[str]] = ([], [])
        for n, root in enumerate(self.roots):
            for d, dirs, files in os.walk(root):
                dirs[:] = sorted(x for x in dirs if x not in _NO_WORK_DIRS)
                for name in files:
                    full = os.path.join(d, name)
                    rel = os.path.relpath(full, root)
                    if not of_the_work(rel):
                        continue
                    if len(rows[1]) >= MAX_FILES:
                        return None
                    st = None
                    try:
                        st = os.lstat(full)
                        said = ((os.readlink(full),) * 2 if stat.S_ISLNK(st.st_mode) else
                                self._said(full, rel, st) if stat.S_ISREG(st.st_mode) else ("special",) * 2)
                    except OSError as e:                              # unreadable for the run itself, or gone since the listing
                        said = (type(e).__name__,) * 2
                    for exact in (1,) if own_note(rel) else (0, 1):
                        rows[exact].append(f"{n}/{rel}\0{said[exact]}\0{st.st_mode & 0o111 if st else 0}")
        return ":".join(hashlib.sha256("\n".join(sorted(r)).encode("utf-8", "surrogateescape")).hexdigest() for r in rows)


class LoopDetector:
    def __init__(self, *, window: int = WINDOW, wall_clock_cap_s: float | None = None,
                 clock: Callable[[], float] = time.monotonic):
        if window < SUSPEND_AT:
            raise ValueError("window must hold at least four calls")
        self._window: deque[str] = deque(maxlen=window)
        self._clock = clock
        self._t0 = clock()
        self._cap = wall_clock_cap_s
        self._malformed = 0
        self._pending: list[str] = []
        self._warned: set[str] = set()
        self._changes: set[str] = set()              # the fingerprints seen that change a file
        self._made: set[tuple] = set()               # what those changes were (change_of), for the whole run
        self._shell_writes: set[str] = set()         # the shell commands seen that write files
        self._state: str | None = None               # the state of the work at the last call
        self._comings: Counter[str] = Counter()      # state -> how often the run came to it
        self._made_at: dict[str, set[int]] = {}      # a call in one state -> at which of its comings it was made
        self._prose: dict[str, list[str]] = {}       # state without prose -> its versions with prose that count as states of their own
        self._limit: dict[str, int] = {}             # ... and how many of them, raised each time one is shown to be material
        self._at: tuple[str, str] | None = None      # the state at the last call, as (without prose, with it)
        self._own: set[str] = set()                  # the lines the run wrote itself, which prove nothing when a command shows them
        self._results: dict[str, set[str]] = {}      # a command -> the results it has given
        self._heard: set[str] = set()                # without the files: the results the runtime named
        self._prose_steps = 0                        # without the files: changes of prose alone that were progress since the last other one
        self._again = 0                              # without the files: changes made before that were made again since the last new one
        self.suspended: LoopVerdict | None = None

    def _suspend(self, v: LoopVerdict) -> LoopVerdict:
        self.suspended = v
        return v

    def _known_state(self, state: str) -> str:
        """The state that counts. Versions that differ only in docstrings, prose numbers or own notes are states of their own up to
        ``PROSE_STEPS`` after the first, or after the last one that was shown to be material; all further ones are one state together."""
        core, sep, exact = state.partition(":")
        self._at = (core, exact) if sep else None
        if not sep:
            return state
        versions, limit = self._prose.setdefault(core, []), self._limit.get(core, PROSE_STEPS + 1)
        if exact not in versions and len(versions) < limit:
            versions.append(exact)
        return f"{core}:{exact if exact in versions else f'more than {limit}'}"

    def established(self) -> bool:
        """Something other than the agent's word shows that the last changes are material: they are progress whatever their number, and the
        count of unclassified ones starts anew. True when there were such changes."""
        if self._at is not None:
            core, exact = self._at
            versions = self._prose.setdefault(core, [])
            counted = len(versions) > 1 or exact not in versions
            if exact not in versions:
                versions.append(exact)
            self._limit[core] = len(versions) + PROSE_STEPS
            return counted
        counted, self._prose_steps = self._prose_steps > 0, 0
        if counted:
            self._new_start()
        return counted

    def observe_result(self, command: str, output: str, exit_code: int | None) -> str | None:
        """The result of a command the run made. Its digest when it shows progress the limit must not discard: the same command gave only
        other results before in this run (:meth:`established`). None: nothing new, or nothing that proves anything."""
        if self.suspended or not _runs_something(command):
            return None
        tally = sorted({" ".join(x for x in m.groups() if x).lower() for m in _TALLY.finditer(output)})
        lines = sorted({_bare(x) for x in output.splitlines()} - self._own)
        said = "sha256:" + hashlib.sha256(canonical_json([exit_code, tally, lines])).hexdigest()
        had = self._results.setdefault(command, set())
        new = bool(had) and said not in had
        had.add(said)
        return said if new and self.established() else None

    def hear_result(self, call: Any, result: Any) -> bool:
        """Without the files: the runtime says that `call` (a fingerprint) gave a result it had not given before. It counts for a call this
        detector saw, and each result once."""
        if self.suspended or call not in self._window or not isinstance(result, str) or result in self._heard:
            return False
        self._heard.add(result)
        return self.established()

    def _new_start(self) -> None:
        self._window = deque((x for x in self._window if x in self._changes), maxlen=self._window.maxlen)
        self._warned &= self._changes
        self._again = 0
        self._made_at.clear()

    def _new_change(self, args: Mapping[str, Any]) -> tuple[bool, bool]:
        """(the change is new for the run, it changes more than prose), as far as the call's own text says it."""
        change = exact = change_of(args)
        if _two_readings(str(args.get("path") or "")):
            exact = change_of(args, exact=True)
        new = change is not None and ("", change) not in self._made
        if new:
            self._prose_steps = 0
        elif exact is not None and ("exact", exact) not in self._made and self._prose_steps < PROSE_STEPS:
            self._prose_steps += 1
            new = True
        self._made |= {(k, x) for k, x in (("", change), ("exact", exact)) if x is not None}
        return new, change is not None

    def _returned(self, fp: str, coming: int) -> int:
        """At how many comings to this state (now the `coming`th) the call was made: over the whole run, because a cycle of many states, or
        one with reads between, is longer than the window. A call made often during one stay is the window's matter."""
        seen = self._made_at.setdefault(fp, set())
        seen.add(coming)
        return len(seen)

    def observe_tool_call(self, tool: str, args: Mapping[str, Any], state: str | None = None) -> LoopVerdict:
        """`state`: the state of the work before the call (WorkState.digest), None where it is not seen."""
        if self.suspended:
            return self.suspended
        wall = self.check_wall_clock()
        if wall.action == "SUSPEND":
            return wall
        fp = fingerprint(tool, args)
        by_tool, by_shell = tool in FILE_CHANGES, tool not in FILE_CHANGES and shell_write(args)
        if by_tool:
            self._changes.add(fp)
        returned = 0
        if state is not None and (by_tool or by_shell):
            self._own |= {_bare(x) for text in _texts(args) for x in text.splitlines()}
        if state is not None:
            state = self._known_state(state)
            if state != self._state:
                self._state = state
                self._comings[state] += 1
            if not by_tool:
                fp = f"{fp}@{state}"
                returned = self._returned(fp, self._comings[state])
        else:
            new, ours = self._new_change(args) if by_tool else (False, False)
            if new or (by_shell and fp not in self._shell_writes):
                self._new_start()
            elif ours or by_shell:
                self._again += 1
            if not by_tool and not by_shell and self._again:
                returned = self._returned(fp, self._again)
            if by_shell:
                self._shell_writes.add(fp)
        self._window.append(fp)
        n = max(Counter(self._window)[fp], returned)
        if n >= SUSPEND_AT:
            return self._suspend(LoopVerdict("SUSPEND", "LOOP_DETECTED", fp, n))
        if n == WARN_AT and fp not in self._warned:
            self._warned.add(fp)
            self._pending.append(f"[asmh reminder] You have called {tool} with identical arguments {n} times in the "
                                 f"last {self._window.maxlen} calls, or each time you came back to the same state of the work, without progress. Change approach; a fourth "
                                 f"identical call suspends the run.")
            return LoopVerdict("WARN", "REPEATED_CALL", fp, n)
        return LoopVerdict("CONTINUE", None, fp, n)

    def observe_model_response(self, *, well_formed: bool) -> LoopVerdict:
        if self.suspended:
            return self.suspended
        self._malformed = 0 if well_formed else self._malformed + 1
        if self._malformed >= MAX_MALFORMED:
            return self._suspend(LoopVerdict("SUSPEND", "MALFORMED_RESPONSES", None, self._malformed))
        return LoopVerdict("CONTINUE")

    def check_wall_clock(self) -> LoopVerdict:
        if self._cap is not None and self._clock() - self._t0 > self._cap:
            return self._suspend(LoopVerdict("SUSPEND", "WALL_CLOCK_CAP"))
        return LoopVerdict("CONTINUE")

    def turn_preamble(self) -> list[str]:
        """Reminders to inject at the start of the next model turn; each is delivered once."""
        out, self._pending = self._pending, []
        return out


# ----------------------------------------------------------------------------------- control-plane monitor
LOOP_ACTOR = {"id": "asmh-loop-monitor", "kind": "service"}
WARNING_RECORD = "loop_warning"


class RunLoopMonitor:
    """The control plane's own loop detection on the B2 permission path (every tool call of a run passes there),
    so the runtime cannot hide a loop: one detector per run, the same thresholds as the runtime-side detector.

    * third identical call: a durable `record:loop_warning` (one hash-chained event + projection) naming the run,
      task, fingerprint and count;
    * fourth: the task's K2 T07 (trigger suspend.requested, reason loop.detected) under the task's CURRENT lease
      token, coupling R05 (run SUSPENDED); T07's own effects release the lease and open the escalation. T07 needs a
      checkpoint at the current task version (checkpoint_current): the `checkpoint(run_id)` port (A's
      CheckpointStore.write) is called first. If the engine refuses T07 the refusal is in the event log
      (request.rejected) and the call is still denied.
    Malformed-response and wall-clock caps stay runtime-side (the control plane does not see model turns)."""

    def __init__(self, engine: Any, *, window: int = WINDOW, ids: Callable[[], str] | None = None,
                 checkpoint: Callable[[str], Any] | None = None):
        self.engine, self._window, self._checkpoint = engine, window, checkpoint
        self._ids = ids or (lambda: new_id("evt"))
        self._detectors: dict[str, LoopDetector] = {}
        self._lock = threading.Lock()

    def observe(self, *, run_id: str, task_id: str, project_id: str, tool: str,
                params: Mapping[str, Any]) -> LoopVerdict:
        """`verdict` then `record` (the verdict's durable effects) in the calling thread."""
        v = self.verdict(run_id=run_id, tool=tool, params=params)
        self.record(v, run_id=run_id, task_id=task_id, project_id=project_id, tool=tool)
        return v

    def verdict(self, *, run_id: str, tool: str, params: Mapping[str, Any]) -> LoopVerdict:
        """The loop verdict of one call from the run's in-memory detector only (no store access: the K1 250 ms
        permission decision is taken from it; cold review 4 N4-05). Detector updates are atomic across threads."""
        with self._lock:
            d = self._detectors.setdefault(run_id, LoopDetector(window=self._window))
            return d.observe_tool_call(tool, params)

    def telemetry(self, run_id: str, spans: Any) -> None:
        """The steps by which the run's authenticated runtime says that a command's result changed (:meth:`LoopDetector.hear_result`)."""
        for s in spans:
            a = s.get("attributes") or {}
            if s.get("name") == "asmh.tool" and a.get("asmh.tool.name") == PROGRESS_STEP:
                with self._lock:
                    if (d := self._detectors.get(run_id)) is not None:
                        d.hear_result(a.get(f"{PROGRESS_STEP}.call"), a.get(f"{PROGRESS_STEP}.result"))

    def accepted(self, run_id: str, kind: str) -> None:
        """The control plane accepted the run's proposal: one that changes an approved contract is established progress."""
        with self._lock:
            if kind in CONTRACT_KINDS and (d := self._detectors.get(run_id)) is not None:
                d.established()

    def record(self, v: LoopVerdict, *, run_id: str, task_id: str, project_id: str, tool: str) -> None:
        """The durable effects of a verdict: the WARN record, or the checkpoint and T07 of a LOOP_DETECTED suspension
        (several transactions: the composition runs this serialized with the control plane's other mutations)."""
        if v.action == "WARN":
            self.engine.put_record(WARNING_RECORD, self._ids(),
                                   {"run_id": run_id, "task_id": task_id, "tool": tool, "fingerprint": v.fingerprint,
                                    "count": v.count, "reason": v.reason, "injected": "next_turn_start"},
                                   project_id=project_id, actor=LOOP_ACTOR,
                                   idempotency_key=f"loop-warn:{run_id}:{v.fingerprint}")
        elif v.action == "SUSPEND" and v.reason == "LOOP_DETECTED":
            self._suspend(run_id, task_id, project_id, v)

    def _suspend(self, run_id: str, task_id: str, project_id: str, v: LoopVerdict) -> None:
        from asmh.core.api import Command     # control-plane only: the runtime image imports this module without it
        with self.engine.store.read() as u:
            task = u.projections.get("task", task_id)
        if task is None or task.state != "RUNNING" or task.data.get("current_run_id") != run_id:
            return                                     # the run no longer holds the task: nothing to suspend
        try:
            if self._checkpoint is not None:
                self._checkpoint(run_id)
                with self.engine.store.read() as u:
                    task = u.projections.get("task", task_id)
            self.engine.transition(Command("task", task_id, "T07", task.version, LOOP_ACTOR,
                                           f"loop-suspend:{run_id}:{v.fingerprint}", project_id,
                                           guard_inputs={"suspend_reason": "loop.detected"},
                                           payload={"trigger": "suspend.requested", "reason": "LOOP_DETECTED",
                                                    "fingerprint": v.fingerprint, "count": v.count, "run_id": run_id},
                                           fencing_token=task.data.get("lease_token")))
        except AsmhError:
            pass                                       # logged by the engine (request.rejected); the call is denied
