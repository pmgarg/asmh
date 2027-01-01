"""The separated grader (P0EV-01, owner decision 31; FR-VR-01, FR-VR-15, FR-VR-16): run in the grader container, never imported by ASMH.

Two processes. The TEST process (uid 10001) holds pytest, the hidden tests, the assertions and the report. The CANDIDATE process
(uid 10002, forked before anything of the candidate is imported) holds the candidate's modules and nothing else: it cannot read the
hidden tests (a directory of the test process' own, mode 0700, filled from standard input), write the report, signal or trace the
test process. It answers requests over two pipes, as asmh/verify/inproc_runner.py does for the protected tests of a product; this
file adds what the hidden tests of the evaluation corpus need besides plain data.

What the test process believes of the candidate: only the values it returns, as data of the exact standard types, and three facts about
its own objects that Python answers inside the candidate's process (which object it is, `isinstance`, the parameters of a function).
A candidate object compared with a value is a failed test, so nothing of the candidate's ever answers a comparison. A value of a class derived
from a standard type that keeps its == (a `str` enum, a NamedTuple, an OrderedDict) is data too: this side compares it and answers the questions of the standard type from it (V-P0-01, V-QAA-02, V-QAA-03). What a
method that the class wrote itself returns is the candidate's word, so it may be data, never a yes or no. An audit hook of a
hidden test hears the events the candidate's process reports about itself, and that process could hide one. So a run of tests that
listen is `sealed` (V-UC-05): the kernel ends the candidate's process at the first program it starts, connection it opens or file it
writes, whatever it says about it. What is left to its own word is that it evaluated text inside itself, which reaches nothing.
Text that the standard library compiles to make a class (`dataclass`, `NamedTuple`) is no event of the candidate's (V-WC-01).
What the test process refuses, because it would bring the candidate's code or files into it: starting a program, running text or a code
object that is not the interpreter's or the tests' own, loading a pickle or a module from the workspace. A test that asks for one fails,
also when it swallows the refusal, so a test that cannot be judged from outside is never passed.

Usage: python -P -s /grader/separate_grader.py <pythonpath, ':' between, relative to /ws> <pytest args...>   < tar of the hidden tests"""
import ast
import collections
import contextlib
import dataclasses
import datetime
import decimal
import doctest
import fractions
import importlib.machinery
import importlib.util
import inspect
import io
import json
import os
import signal
import sys
import tarfile
import types
import typing
import unittest

sys.path.insert(0, "/grader")
import inproc_runner as base  # noqa: E402

sys.path.remove("/grader")

TEST_UID, CANDIDATE_UID = 10001, 10002
TESTS = "/ws/_asmh_hidden_tests"
STREAM = {"write", "writelines", "flush", "read", "readline", "readlines", "getvalue", "seek", "tell", "truncate", "isatty", "closed",
          "close", "encoding", "errors", "newlines", "readable", "writable", "seekable"}
MAX_EVENTS = 50_000
# V-WC-01: a data class, a named tuple and a type written as text make the standard library compile text of its own while a class is made:
# (file, function) -> its variable that holds that text. Any other text compiled there is the product's (V-YC-01: `Row._make(map(eval, cells))`
# evaluates inside collections, `namedtuple("Row", map(eval, names))` even inside the very function)
CLASS_MAKERS = {(dataclasses.__file__, "_create_fn"): "txt", (collections.__file__, "namedtuple"): "code",
                (typing.__file__, "ForwardRef.__init__"): "arg_to_compile"}
STARTED = b"asmh-grader-started\n"                   # said before any candidate code: a container without it never ran
SEALED = os.environ.pop("ASMH_SEALED", "") == "1"
MAX_ASKS = int(os.environ.pop("ASMH_MAX_ASKS", 20_000))   # requests of one test: a count, so that a test always ends the same way
MAX_SECONDS = float(os.environ.pop("ASMH_MAX_SECONDS", 0))   # and, where the controller says so, its time (0: the whole run's)


class Refused(BaseException):
    """The test asked for something that would run the candidate's code in the test process."""


# ------------------------------------------------------------------ values both sides carry
def _pack(v, enc):
    """The tagged form of a standard value that JSON has no word for; None: not such a value."""
    t = type(v)
    if v is datetime.timezone.utc:
        return {"$t": "utc"}
    if t is datetime.timezone:
        return {"$t": "timezone", "v": [enc(v.utcoffset(None)), v.tzname(None)]}
    if t is datetime.timedelta:
        return {"$t": "timedelta", "v": [v.days, v.seconds, v.microseconds]}
    if t is datetime.date:
        return {"$t": "date", "v": [v.year, v.month, v.day]}
    if t is datetime.time:
        return {"$t": "time", "v": [v.hour, v.minute, v.second, v.microsecond, enc(v.tzinfo), v.fold]}
    if t is datetime.datetime:
        return {"$t": "datetime", "v": [v.year, v.month, v.day, v.hour, v.minute, v.second, v.microsecond, enc(v.tzinfo), v.fold]}
    if t is decimal.Decimal:
        return {"$t": "decimal", "v": str(v)}
    if t is fractions.Fraction:
        return {"$t": "fraction", "v": [v.numerator, v.denominator]}
    if t is range:
        return {"$t": "range", "v": [enc(x) for x in (v.start, v.stop, v.step)]}
    if t is complex:
        return {"$t": "complex", "v": [repr(v.real), repr(v.imag)]}
    if t is inspect.Signature:
        return {"$t": "signature", "v": [[p.name, p.kind.name, None if p.default is p.empty else [enc(p.default)]]
                                          for p in v.parameters.values()]}
    if t is dataclasses.Field and v._field_type is dataclasses._FIELD:
        return {"$t": "field", "v": v.name}
    if v is Ellipsis or v is NotImplemented:
        return {"$t": "singleton", "v": repr(v)}
    return None


def _unpack(d, dec):
    t, v = d["$t"], d.get("v")
    if t == "utc":
        return datetime.timezone.utc
    if t == "int":
        return int(str(v), 16)
    if t == "timezone":
        return datetime.timezone(dec(v[0]), str(v[1]))
    if t == "timedelta":
        return datetime.timedelta(*(int(x) for x in v))
    if t == "date":
        return datetime.date(*(int(x) for x in v))
    if t in ("time", "datetime"):
        *numbers, tz, fold = v
        return getattr(datetime, t)(*(int(x) for x in numbers), tzinfo=dec(tz), fold=int(fold))
    if t == "decimal":
        return decimal.Decimal(str(v))
    if t == "fraction":
        return fractions.Fraction(int(v[0]), int(v[1]))
    if t == "range":
        return range(*(int(dec(x)) for x in v))
    if t == "complex":
        return complex(float(v[0]), float(v[1]))
    if t == "signature":
        return inspect.Signature([inspect.Parameter(str(n), inspect._ParameterKind[k], default=inspect.Parameter.empty if x is None
                                                    else dec(x[0])) for n, k, x in v])
    if t == "field":
        f = dataclasses.field()
        f.name, f._field_type = str(v), dataclasses._FIELD
        return f
    if t == "singleton":
        return {"Ellipsis": Ellipsis, "NotImplemented": NotImplemented}[v]
    return base._decode_tagged(d, dec)


def _plain(v, enc, depth):
    """`v` for the pipe when it is plain or standard data, else None in a list of nothing."""
    if depth > base.MAX_DEPTH:
        raise ValueError("value nested too deeply")
    t = type(v)
    if v is None or t in (bool, str) or (t is int and v.bit_length() < 4096):
        return [v]
    if t is int:
        return [{"$t": "int", "v": hex(v)}]          # longer than the interpreter turns into decimal text
    if t is float:
        return [v if base.math.isfinite(v) else {"$t": "float", "v": repr(v)}]
    if t is bytes:
        return [{"$t": "bytes", "v": v.hex()}]
    if t is list:
        return [[enc(x, depth + 1) for x in v]]
    if t in (tuple, set, frozenset):
        return [{"$t": t.__name__, "v": [enc(x, depth + 1) for x in v]}]
    if t is dict:
        return [{"$t": "dict", "v": [[enc(k, depth + 1), enc(x, depth + 1)] for k, x in v.items()]}]
    packed = _pack(v, lambda x: enc(x, depth + 1))
    return [] if packed is None else [packed]


def _again(cls, of, v):
    """The value `v` of the standard type `of`, or of a class derived from it, as one of `cls`."""
    if of is datetime.timedelta:
        return of.__new__(cls, v.days, v.seconds, v.microseconds)
    if of is datetime.date:
        return of.__new__(cls, v.year, v.month, v.day)
    if of is datetime.time:
        return of.__new__(cls, v.hour, v.minute, v.second, v.microsecond, v.tzinfo, fold=v.fold)
    if of is datetime.datetime:
        return of.__new__(cls, v.year, v.month, v.day, v.hour, v.minute, v.second, v.microsecond, v.tzinfo, fold=v.fold)
    return of.__new__(cls, v)


FIXED = {**base.FIXED, **{t: lambda v, t=t: _again(t, t, v) for t in (datetime.datetime, datetime.date, datetime.time, datetime.timedelta,
                                                                    decimal.Decimal, fractions.Fraction)}}


def made_by_library(frame, source):
    """Whether `source` is the text that the standard library itself puts together to make a class or a type."""
    own = frame.f_locals.get(CLASS_MAKERS.get((frame.f_code.co_filename, frame.f_code.co_qualname)))
    return is_text(source, own) or reads_a_builtin(frame, source)


def is_text(source, own):
    """The event carries what is compiled as bytes or as text."""
    return type(own) is str and source in (own, own.encode(errors="surrogatepass"))


BUILTINS = (types.BuiltinFunctionType, types.WrapperDescriptorType, types.MethodDescriptorType, types.ClassMethodDescriptorType)


def reads_a_builtin(frame, source):
    """V-YCC-02: `inspect.signature` of something written in C parses the text of its parameters that Python itself carries, and a data class
    without a docstring asks for that of `object`. Only for such a text as it is: `inspect` folds a sum in it, so any other could compute."""
    call = frame.f_back
    if frame.f_code.co_qualname != "parse" or frame.f_code.co_filename != ast.__file__ or call is None \
            or (call.f_code.co_filename, call.f_code.co_qualname) != (inspect.__file__, "_signature_fromstr"):
        return False
    obj, text = call.f_locals.get("obj"), call.f_locals.get("s")
    fixed = type(obj) in BUILTINS or type(obj) is type and not obj.__flags__ & 1 << 9                # no class that Python code made
    return fixed and type(text) is str and text == obj.__text_signature__ and is_text(source, call.f_locals.get("program"))


# ------------------------------------------------------------------ the candidate's side
class Candidate(base._Derives):
    """Serves the test process' requests. Whatever runs here may do what it likes with this object: the test process takes data only."""

    fixed = FIXED

    def __init__(self, rfd, wfd):
        self.rfd, self.wfd = rfd, wfd
        self.refs, self.ids = {}, {}                 # number -> object of the candidate's; id(object) -> number
        self.given = {}                              # id(object made here for one of the test's) -> (its number there, the object)
        self.spaces, self.events, self.watching = {}, [], False

    def ref(self, obj, depth=0):
        rid = self.ids.get(id(obj))
        if rid is None:
            rid = self.ids[id(obj)] = len(self.refs) + 1
            self.refs[rid] = obj
        kind = "module" if isinstance(obj, types.ModuleType) else "class" if isinstance(obj, type) else \
            "tzinfo" if isinstance(obj, datetime.tzinfo) else "callable" if callable(obj) else "object"
        out = {"$t": "ref", "id": rid, "kind": kind,
               "name": f"{getattr(obj, '__module__', '') or ''}.{getattr(obj, '__qualname__', type(obj).__qualname__)}"}
        if isinstance(obj, type) and issubclass(obj, BaseException):
            out["exc"] = self.exception(obj)
        return {**out, **self.derived(obj, depth)}

    def exception(self, cls):
        if cls.__module__ == "builtins":
            return {"name": f"builtins.{cls.__qualname__}"}
        return {"name": f"{cls.__module__}.{cls.__qualname__}", "id": self.numbered(cls),
                "bases": [self.exception(b) for b in cls.__bases__ if issubclass(b, BaseException)]}

    def numbered(self, obj):
        if id(obj) not in self.ids:
            self.ids[id(obj)] = len(self.refs) + 1
            self.refs[self.ids[id(obj)]] = obj
        return self.ids[id(obj)]

    def enc(self, v, depth=0):
        self.count_part()
        if id(v) in self.given:
            return {"$t": "yours", "id": self.given[id(v)][0]}
        out = _plain(v, self.enc, depth)
        return out[0] if out else self.ref(v, depth)

    def dec(self, v):
        if isinstance(v, list):
            return [self.dec(x) for x in v]
        if not isinstance(v, dict):
            return v
        if v["$t"] == "ref":
            return self.refs[v["id"]]
        if v["$t"] == "std":
            return _standard(v["m"], v["q"])
        if v["$t"] == "mine":
            made = _unpack(v["as"], self.dec) if "as" in v else {"tzinfo": GivenZone, "path": GivenPath}.get(v["kind"], Given)()
            if isinstance(made, Given):
                vars(made).update(_of=self, _number=v["id"])
            self.given[id(made)] = (v["id"], made)
            return made
        return _unpack(v, self.dec)

    def back(self, req):
        """Ask the test process about an object of its own that the candidate was handed."""
        base._send(self.wfd, {"back": req})
        while "op" in (rep := self.heard()):          # the test's own code uses the candidate while it answers
            self.reply(rep)
        if "err" in rep:
            kind = getattr(base.builtins, rep["err"]["name"], None)
            if not (isinstance(kind, type) and issubclass(kind, BaseException)):
                kind = type(rep["err"]["name"], (Exception,), {})
            raise kind(rep["err"]["msg"])
        return self.dec(rep["ok"])

    def heard(self):
        req = base._recv(self.rfd)
        return os._exit(0) if req is None else req

    def hear(self, event, args):
        if event == "compile" and made_by_library(sys._getframe(1), args[0]):
            return                                    # the product evaluated nothing
        if self.watching and len(self.events) < MAX_EVENTS:
            self.watching = False
            try:
                self.events.append([event, [a if type(a) in (str, int, bool, type(None)) and len(str(a)) < 4000 else repr(a)[:200]
                                            for a in args]])
            finally:
                self.watching = True

    def answer(self, req):
        op = req["op"]
        if op == "import":
            for name in req["gone"]:
                sys.modules.pop(name, None)
            return self.ref(importlib.import_module(req["name"]))
        if op == "watch":
            if not self.events and not self.watching:
                sys.addaudithook(self.hear)
            self.watching = True
            return None
        if op == "example":
            return self.example(req)
        target = self.refs[req["ref"]]
        args = [self.dec(a) for a in req.get("args", ())]
        if op == "getattr":
            if args[0] == "__signature__" and callable(target) and not hasattr(target, "__signature__"):
                return self.enc(inspect.signature(target))
            return self.enc(getattr(target, args[0]))
        if op == "call":
            return self.enc(target(*args, **{k: self.dec(a) for k, a in req["kwargs"].items()}))
        if op == "value":
            return self.value(target)
        if op == "special":
            return self.enc(getattr(type(target), args[0])(target, *args[1:]))
        if op == "isinstance":
            return isinstance(args[0], target)
        if op == "contains":
            return bool(args[0] in target)
        simple = {"iter": iter, "next": next, "len": len, "str": str, "repr": repr, "setattr": setattr, "delattr": delattr,
                  "getitem": lambda o, k: o[k], "setitem": lambda o, k, v: o.__setitem__(k, v), "delitem": lambda o, k: o.__delitem__(k),
                  "enter": lambda o: type(o).__enter__(o), "leave": lambda o: type(o).__exit__(o, None, None, None)}
        return self.enc(simple[op](target, *args))

    def example(self, req):
        """One example of a doctest: what it prints, or the exception's last line."""
        space = self.spaces.setdefault(req["space"], {"__name__": "__main__"})
        if req["globs"] is not None:
            space.update({k: self.dec(v) for k, v in req["globs"].items()})
        out, show = io.StringIO(), sys.displayhook
        sys.displayhook = lambda v: v is None or print(repr(v))
        try:
            with contextlib.redirect_stdout(out):
                exec(compile(req["source"], "<example>", "single"), space)  # noqa: S102 - the candidate's own text in its own process
        except Exception as e:  # noqa: BLE001
            return [out.getvalue(), f"{type(e).__qualname__}: {e}\n"]
        finally:
            sys.displayhook = show
        return [out.getvalue(), None]

    def reply(self, req):
        try:
            reply = {"ok": self.answer(req)}
        except BaseException as e:  # noqa: BLE001 - everything the candidate raises is reported as data
            reply = {"err": {**self.exception(type(e)), "msg": str(e)[:2000]}}
            with contextlib.suppress(Exception):
                args = [self.enc(a) for a in e.args]
                json.dumps(args)
                reply["err"]["args"] = args
        if self.events:
            reply["events"], self.events = self.events, []
        try:
            base._send(self.wfd, reply)
        except (ValueError, TypeError) as e:
            base._send(self.wfd, {"err": {"name": "builtins.ValueError", "msg": f"unencodable reply: {e}"}})


class Given:
    """An object of the test's, in the candidate's process: every use of it is asked back."""

    def __getattr__(self, name):
        if name.startswith("_"):
            raise AttributeError(name)
        return self._of.back({"op": "getattr", "id": self._number, "name": name})

    def __call__(self, *args, **kwargs):
        return self._of.back({"op": "call", "id": self._number, "args": [self._of.enc(a) for a in args],
                              "kwargs": {k: self._of.enc(a) for k, a in kwargs.items()}})

    def __iter__(self):
        return self._of.back({"op": "iter", "id": self._number})

    def __next__(self):
        return self._of.back({"op": "next", "id": self._number})


class GivenPath(Given):
    def __fspath__(self):
        raise ValueError("a path that a test hands to the product is an object of the test's: hand it over as text, `str(path)`")


class GivenZone(Given, datetime.tzinfo):
    def utcoffset(self, dt):
        return self.__getattr__("utcoffset")(dt)

    def dst(self, dt):
        return self.__getattr__("dst")(dt)

    def tzname(self, dt):
        return self.__getattr__("tzname")(dt)


# ------------------------------------------------------------------ what a sealed candidate may not do, by the kernel (V-UC-05)
# system call numbers of (x86_64, aarch64); None: the machine has no such call
_WRITES = os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND
_ENDS = {"execve": (59, 221), "execveat": (322, 281), "fork": (57, None), "vfork": (58, None), "connect": (42, 203), "bind": (49, 200),
         "ptrace": (101, 117), "process_vm_writev": (311, 271), "io_uring_setup": (425, 425), "openat2": (437, 437), "creat": (85, None),
         "unlink": (87, None), "unlinkat": (263, 35), "rename": (82, None), "renameat": (264, 38), "renameat2": (316, 276),
         "mkdir": (83, None), "mkdirat": (258, 34), "rmdir": (84, None), "link": (86, None), "linkat": (265, 37), "symlink": (88, None),
         "symlinkat": (266, 36), "mknod": (133, None), "mknodat": (259, 33), "truncate": (76, 45), "chmod": (90, None),
         "fchmodat": (268, 53), "seccomp": (317, 277)}
_MACHINES = {"x86_64": (0, 0xC000003E), "aarch64": (1, 0xC00000B7)}


def _seal():
    """End this process, by a filter of the kernel that nothing in it can take off, at the first call of `_ENDS`, a file opened for
    writing, an internet socket, and a new process (a thread is none). Refuses (exit 71) where the filter cannot be put on."""
    import ctypes
    import struct
    column, arch = _MACHINES.get(os.uname().machine, (None, None))
    if column is None:
        os._exit(71)
    end, deny, fine = 0x80000000, 0x00050000 | 38, 0x7FFF0000          # kill the process; "no such call"; allow
    load = lambda at: (0x20, 0, 0, at)  # noqa: E731
    out = lambda what: (0x06, 0, 0, what)  # noqa: E731
    number, arch_at, first, second, third = 0, 4, 16, 24, 32            # of struct seccomp_data; an argument's low half
    code = [load(arch_at), (0x15, 1, 0, arch), out(end), load(number), (0x35, 0, 1, 0x40000000), out(end)]
    for numbers in _ENDS.values():
        if numbers[column] is not None:
            code += [(0x15, 0, 1, numbers[column]), out(end)]

    def when(nr, *check):
        if nr is not None:
            code.extend([(0x15, 0, len(check), nr), *check])
    when((435, 435)[column], out(deny))                                 # clone3: its flags cannot be read, the C library then uses clone
    when((56, 220)[column], load(first), (0x45, 1, 0, 0x00010000), out(end), out(fine))                    # clone: threads only
    when((2, None)[column], load(second), (0x45, 0, 1, _WRITES), out(end), out(fine))                      # open
    when((257, 56)[column], load(third), (0x45, 0, 1, _WRITES), out(end), out(fine))                       # openat
    when((41, 198)[column], load(first), (0x15, 2, 0, 2), (0x15, 1, 0, 10), out(fine), out(end))           # socket: IPv4, IPv6
    code.append(out(fine))
    raw = b"".join(struct.pack("=HBBI", *line) for line in code)
    held = ctypes.create_string_buffer(raw, len(raw))

    class Program(ctypes.Structure):
        _fields_ = [("len", ctypes.c_ushort), ("filter", ctypes.c_void_p)]
    libc = ctypes.CDLL(None, use_errno=True)
    program = Program(len(code), ctypes.addressof(held))
    if libc.prctl(38, 1, 0, 0, 0) or libc.prctl(22, 2, ctypes.byref(program), 0, 0):       # NO_NEW_PRIVS; SECCOMP_MODE_FILTER
        os._exit(71)


def _standard(module, name):
    """A function or class of the standard library, by name: each side has its own."""
    if module.split(".")[0] not in sys.stdlib_module_names:
        raise TypeError("not of the standard library")
    return getattr(importlib.import_module(module), name)


# ------------------------------------------------------------------ the tests' side
class Tests:
    """The test process' end of the pipes: turns the candidate's answers into data and handles."""

    def __init__(self, wfd, rfd):
        self.wfd, self.rfd = wfd, rfd
        self.handles, self.raised = {}, {}           # the candidate's number -> handle; -> exception class made here
        self.numbers = {}                            # id(exception class made here) -> the candidate's number
        self.given, self.known = {}, {}              # number -> object of the tests' that the candidate may use; id(object) -> number
        self.listeners, self.spaces, self.asks, self.guard, self.lost = [], 0, 0, Guard(), False

    def heard(self):
        """The candidate's next message. A wait that was cut short leaves half a conversation: nothing is asked after it."""
        whole = False
        try:
            rep = base._recv(self.rfd)
            whole = True
            return rep
        finally:
            self.lost = self.lost or not whole

    def late(self, *_):
        """The test in the main thread waits for something that never comes, as one that lets two of its threads meet (V-UC-04)."""
        self.guard.refuse(f"more than {MAX_SECONDS:g} seconds in one test")

    def timed(self, item):
        """Around the call of a test."""
        signal.setitimer(signal.ITIMER_REAL, MAX_SECONDS, 5 if MAX_SECONDS else 0)
        try:
            return (yield)
        finally:
            signal.setitimer(signal.ITIMER_REAL, 0)

    def ask(self, op, ref=None, *args, **more):
        self.count()
        if self.lost:
            raise RuntimeError("the conversation with the candidate process was cut short")
        base._send(self.wfd, {"op": op, "ref": ref, "args": [self.enc(a) for a in args], **more})
        while True:
            rep = self.heard()
            if not isinstance(rep, dict):            # a test that forgives every exception does not forgive this: what it asked was not done (FR-10-3)
                self.guard.refuse("the candidate's process ended")
            if "back" not in rep:
                break
            base._send(self.wfd, self.serve(rep["back"]))
        for event, args in rep.get("events", ()):
            for hook in self.listeners:
                hook(str(event), tuple(args))
        if "err" in rep:
            err = rep["err"]
            cls = self.exception(err)
            try:
                raise cls(*(self.dec(a) for a in err["args"])) if "args" in err else cls(str(err["msg"]))
            except (TypeError, ValueError) as e:
                if isinstance(e, cls):
                    raise
                raise base.with_text(cls, str(err["msg"])) from None
        return self.dec(rep["ok"])

    def count(self):
        self.asks += 1
        if self.asks > MAX_ASKS:
            self.guard.refuse(f"more than {MAX_ASKS} requests in one test")

    def part(self, sub_test):
        """`TestCase.subTest`: a test past its count ends here. Its parts swallow the refusal, and a report of each of a thousand
        parts took all the time of a run (V-UC-04)."""
        def subTest(case, *args, **kwargs):
            if self.asks > MAX_ASKS:
                self.count()
            return sub_test(case, *args, **kwargs)
        return subTest

    def exception(self, d):
        module, _, name = str(d["name"]).rpartition(".")
        if module == "builtins":
            cls = getattr(base.builtins, name, None)
            if not (isinstance(cls, type) and issubclass(cls, BaseException)) or cls is KeyboardInterrupt:
                return RuntimeError                  # a candidate does not end the tests' session
            return cls
        if d["id"] not in self.raised:
            bases = [self.exception(b) for b in d["bases"]] or [Exception]
            bases = [Exception if b is BaseException else b for b in bases]
            cls = self.raised[d["id"]] = type(name or "CandidateError", tuple(dict.fromkeys(bases)), {"__module__": module or "candidate", "__getattr__": base.no_field})
            self.numbers[id(cls)] = d["id"]
        return self.raised[d["id"]]

    def dec(self, v):
        if isinstance(v, list):
            return [self.dec(x) for x in v]
        if not isinstance(v, dict):
            return v
        if v["$t"] == "yours":
            return self.given[v["id"]]
        if v["$t"] != "ref":
            return _unpack(v, self.dec)
        if "exc" in v:
            return self.exception(v["exc"])
        at = (v["id"], json.dumps(v.get("value")))   # the same object while its data is the same
        if at not in self.handles:
            self.handles[at] = base.handle_of(Zone if v["kind"] == "tzinfo" else Handle, self, v, FIXED, _again)
        return self.handles[at]

    def special(self, rid, name, *args):
        return self.ask("special", rid, name, *args)

    def value(self, rid):
        return self.ask("value", rid)

    def enc(self, v, depth=0):
        if isinstance(v, (base.RemoteObject, base.Value)):
            return {"$t": "ref", "id": object.__getattribute__(v, "_rid")}
        if isinstance(v, Module):
            return {"$t": "ref", "id": v.__dict__["_rid"]}
        if id(v) in self.numbers:
            return {"$t": "ref", "id": self.numbers[id(v)]}
        out = _plain(v, self.enc, depth)
        if out and type(v) is not datetime.timezone:
            return out[0]
        if isinstance(v, (type, types.FunctionType, types.BuiltinFunctionType)) and getattr(v, "__module__", None):
            module, name = v.__module__, v.__qualname__
            if module.split(".")[0] in sys.stdlib_module_names and getattr(sys.modules.get(module), name, None) is v:
                return {"$t": "std", "m": module, "q": name}
        if isinstance(v, (types.ModuleType, types.CodeType, types.FrameType)):
            raise TypeError(f"cannot pass a {type(v).__name__} to candidate code")
        if id(v) not in self.known:
            self.known[id(v)] = len(self.given) + 1
            self.given[self.known[id(v)]] = v
        mine = {"$t": "mine", "id": self.known[id(v)], "kind": "tzinfo" if isinstance(v, datetime.tzinfo) else "path" if isinstance(v, os.PathLike) else "object"}
        return {**mine, "as": out[0]} if out else mine

    def serve(self, req):
        """The candidate uses an object a test handed to it: a function, an iterator, a stream, or an object of a class the tests define."""
        try:
            self.count()
            v, op = self.given[req["id"]], req["op"]
            own = type(v).__module__ in OWN and not isinstance(v, type)
            if op == "getattr":
                name = str(req["name"])
                if name.startswith("_") or not (own or (isinstance(v, io.IOBase) and name in STREAM)):
                    raise AttributeError(name)
                out = getattr(v, name)
            elif op == "call" and (own or isinstance(v, (types.FunctionType, types.MethodType, types.BuiltinMethodType, type))):
                out = v(*(self.dec(a) for a in req["args"]), **{str(k): self.dec(a) for k, a in req["kwargs"].items()})
            elif op == "iter" and hasattr(type(v), "__iter__"):
                out = iter(v)
            elif op == "next" and hasattr(type(v), "__next__"):
                out = next(v)
            else:
                raise TypeError(f"a {type(v).__name__} of the tests is not for {op}")
            return {"ok": self.enc(out)}
        except (Exception, Refused) as e:  # noqa: BLE001 - the candidate sees its name and words
            return {"err": {"name": type(e).__name__, "msg": str(e)[:2000]}}

    def listen(self, hook):
        self.listeners.append(hook)
        self.ask("watch")


def _of(handle):
    return object.__getattribute__(handle, "_remote"), object.__getattribute__(handle, "_rid")


def _asks(op, kind=None):
    def method(self, *args):
        remote, rid = _of(self)
        out = remote.ask(op, rid, *args)
        if kind is not None and not isinstance(out, kind):
            raise TypeError(f"{op}() of a candidate object is not {kind.__name__}")
        return out
    return method


class Handle(base.RemoteObject):
    """An object of the candidate's. It is no value: comparing, ordering, hashing and truth are refused (as in inproc_runner)."""

    __slots__ = ()
    __getattr__, __setattr__, __delattr__ = _asks("getattr"), _asks("setattr"), _asks("delattr")
    __iter__, __next__, __getitem__ = _asks("iter"), _asks("next"), _asks("getitem")
    __setitem__, __delitem__, __contains__ = _asks("setitem"), _asks("delitem"), _asks("contains", bool)
    __len__, __str__, __instancecheck__, __enter__ = _asks("len", int), _asks("str", str), _asks("isinstance", bool), _asks("enter")
    __doc__ = property(lambda self: self.__getattr__("__doc__"))

    def __exit__(self, *exc):
        remote, rid = _of(self)
        remote.ask("leave", rid)

    def __call__(self, *args, **kwargs):
        remote, rid = _of(self)
        return remote.ask("call", rid, *args, kwargs={k: remote.enc(a) for k, a in kwargs.items()})

    __eq__ = __ne__ = __lt__ = __le__ = __gt__ = __ge__ = __bool__ = __hash__ = base._refuse


def _zone(name, kind):
    def method(self, dt):
        out = self.__getattr__(name)(dt)
        if out is not None and type(out) is not kind:
            raise TypeError(f"{name}() of a candidate time zone is not {kind.__name__}")
        return out
    return method


class Zone(Handle, datetime.tzinfo):
    """A time zone of the candidate's: a datetime that carries it is a datetime, with the offsets the candidate answers."""

    __slots__ = ()
    utcoffset, dst, tzname = _zone("utcoffset", datetime.timedelta), _zone("dst", datetime.timedelta), _zone("tzname", str)


class Module(base.RemoteModule):
    def __getattr__(self, name):
        if name.startswith("__") and name.endswith("__") and name not in ("__all__", "__version__", "__author__"):
            raise AttributeError(name)
        return self.__dict__["_remote"].ask("getattr", self.__dict__["_rid"], name)

    def __setattr__(self, name, value):
        if isinstance(value, Module) or (name.startswith("__") and name.endswith("__")):
            super().__setattr__(name, value)         # the import system's own
        else:
            self.__dict__["_remote"].ask("setattr", self.__dict__["_rid"], name, value)

    def __delattr__(self, name):
        self.__dict__["_remote"].ask("delattr", self.__dict__["_rid"], name)


class Finder(base._Finder):
    """The candidate's modules by name. A module the test process dropped is dropped there too before the next import."""

    had: set = set()

    def find_spec(self, name, path=None, target=None):
        """The candidate's module; also from a test inside the package it tests, by its relative name (`from ..ansi import Fore`)."""
        inside = name.removeprefix(os.path.basename(TESTS) + ".")
        if inside != name and any(os.path.exists(os.path.join(TESTS, *inside.split(".")) + end) for end in ("", ".py")):
            return None
        return super().find_spec(inside) and importlib.machinery.ModuleSpec(name, self, is_package=True)

    def create_module(self, spec):
        gone = {n for n in self.had if n not in sys.modules}
        self.had -= gone
        ref = self.remote.ask("import", name=spec.name.removeprefix(os.path.basename(TESTS) + "."), gone=sorted(gone))
        self.had.add(spec.name)
        m = Module(spec.name)
        m.__dict__.update(_remote=self.remote, _rid=_of(ref)[1], __path__=[], __doc__=None)
        with contextlib.suppress(AttributeError):
            m.__dict__["__file__"] = str(ref.__file__)
        return m


# ------------------------------------------------------------------ what the test process never does
OWN: set = set()                                     # the names of the test modules
LIBRARY = os.path.dirname(os.__file__)               # of the grader's image, read-only
MAKES_CODE = tuple(f"{LIBRARY}/{n}" for n in ("collections/__init__.py", "dataclasses.py", "enum.py", "typing.py", "types.py",
                                              "site-packages/_pytest/"))
STARTS = {"subprocess.Popen", "os.system", "os.exec", "os.posix_spawn", "os.spawn", "os.fork", "os.forkpty", "pty.spawn",
          "ctypes.dlopen", "pickle.find_class"}


class Guard:
    """Refuses, while tests run, what would bring the candidate's code into the test process; and fails the test that asked."""

    remote = None

    def __init__(self):
        self.on, self.refused = False, []

    def __call__(self, event, args):
        if not self.on:
            return
        why = None
        if event in STARTS:
            why = event
        elif event == "open" and self.outside(args[0]) and self.loads():
            why = f"loading of {args[0]}"
        elif event in ("exec", "code.__new__") and not self.trusted(args[0]):
            why = f"{event} of {getattr(args[0], 'co_filename', 'a code object')}"
        elif event == "import" and len(args) > 1 and args[1] and self.outside(str(args[1])):
            why = f"import of {args[1]}"
        if why:
            self.refuse(why)

    def refuse(self, why):
        if why not in self.refused:
            self.refused.append(why)
        raise Refused(f"refused in the test process: {why}")

    @staticmethod
    def outside(path):
        """Whether `path` is a file of the workspace that is not the tests' own, so one the candidate can write."""
        path = os.fsdecode(path) if isinstance(path, (str, bytes)) else ""
        at = os.path.realpath(path) if not path.startswith("<") else ""          # "<string>" is no file
        return at.startswith("/ws/") and not at.startswith(TESTS + "/")

    @staticmethod
    def loads():
        """Whether what opens a file is the import system or pytest's own loader. The place it reads from decides, not the name in the
        code it finds there: that name is written by whoever wrote the file (V-UC-02)."""
        f, seen = sys._getframe(2), 0
        while f is not None and seen < 6:
            if f.f_code.co_filename.startswith(("<frozen importlib", "<frozen zipimport", "<frozen runpy", f"{LIBRARY}/site-packages/_pytest/assertion/")):
                return True
            f, seen = f.f_back, seen + 1
        return False

    def trusted(self, code):
        caller = sys._getframe(2).f_code.co_filename
        return caller.startswith(("<frozen importlib", *MAKES_CODE)) and not self.outside(getattr(code, "co_filename", ""))

    def pytest_collection_modifyitems(self, session, items):
        OWN.update(i.module.__name__ for i in items if getattr(i, "module", None))

    def judged(self, item=None, call=None, collector=None):
        """Around the making of a report (one hook for a test and for the collection of a module): what asked for a refused thing has
        failed, whatever it did with the refusal."""
        report = yield
        if self.refused:
            report.outcome, report.longrepr = "failed", f"refused in the test process: {', '.join(self.refused)}"
            self.refused.clear()
        if collector is not None or call.when == "teardown":
            self.remote.asks = 0
        return report


def examples(remote):
    """doctest's runner: the text of an example is the candidate's, so the candidate's process runs it and this one compares."""

    def run(self, test, compileflags=None, out=None, clear_globs=True):
        remote.spaces += 1
        globs = {k: remote.enc(v) for k, v in test.globs.items() if not k.startswith("__")}
        failed = 0
        for ex in test.examples:
            flags = self.optionflags
            for flag, on in ex.options.items():
                flags = flags | flag if on else flags & ~flag
            if flags & doctest.SKIP:
                continue
            printed, error = remote.ask("example", space=remote.spaces, globs=globs, source=ex.source)
            globs = None
            want, got = (ex.want, printed) if error is None else (ex.exc_msg, error)
            failed += want is None or not self._checker.check_output(want, str(got), flags)
        self.tries += len(test.examples)
        self.failures += failed
        return doctest.TestResults(failed, len(test.examples))
    return run


def _installed(name):
    spec = importlib.util.find_spec(name)
    return spec is not None and not (spec.origin or "").startswith("/ws/") and (spec.origin is not None or not any(
        str(p).startswith("/ws") for p in spec.submodule_search_locations or ()))


def _drop(uid):
    os.setgroups([])
    os.setgid(uid)
    os.setuid(uid)
    if (os.getuid(), os.geteuid()) != (uid, uid):
        os._exit(70)


def main():
    pythonpath = [p for p in sys.argv[1].split(":") if p]
    os.write(1, STARTED)                             # the candidate's process has no way to this output
    os.umask(0o022)
    ask_r, ask_w = os.pipe()
    rep_r, rep_w = os.pipe()
    if os.fork() == 0:
        try:
            nothing = os.open(os.devnull, os.O_RDWR)
            for fd in (0, 1, 2):
                os.dup2(nothing, fd)
            os.closerange(max(ask_r, rep_w, nothing) + 1, 256)
            os.close(ask_w)
            os.close(rep_r)
            _drop(CANDIDATE_UID)
            os.chdir("/ws")
            sys.argv = [""]
            sys.path[:0] = [os.path.join("/ws", p) for p in pythonpath]
            side = Candidate(ask_r, rep_w)
            if SEALED:
                _seal()
            while True:
                side.reply(side.heard())
        finally:
            os._exit(0)
    os.close(ask_r)
    os.close(rep_w)
    _drop(TEST_UID)
    with tarfile.open(fileobj=sys.stdin.buffer, mode="r|") as tar:
        tar.extractall(TESTS, filter="data")
    for d, _, _ in os.walk(TESTS):
        os.chmod(d, 0o500)
    os.makedirs("/out/res", mode=0o755)
    import pytest
    import _pytest.python  # noqa: F401
    import ctypes  # noqa: F401 - opening a library is refused while tests run, and freezegun imports these two
    import uuid  # noqa: F401
    remote = Tests(ask_w, rep_r)
    own = {n.removesuffix(".py") for n in os.listdir(TESTS) if n.endswith(".py") or (os.path.isdir(os.path.join(TESTS, n)) and any(
        f.endswith(".py") and f != "__init__.py" for f in os.listdir(os.path.join(TESTS, n))))}
    sys.path.append(TESTS)                           # `from tests.helpers import x` is the tests' own, never the candidate's
    # a name that a library of the grader's image has stays the library's (V-UC-06), as in inproc_runner
    tops = {t for t in base._candidate_tops(pythonpath) if t not in sys.modules and not _installed(t)} - own - {os.path.basename(TESTS)}
    sys.meta_path.insert(0, Finder(remote, tops))
    guard, hook = remote.guard, sys.addaudithook
    guard.remote = remote
    around = pytest.hookimpl(wrapper=True, tryfirst=True)
    guard.pytest_runtest_makereport = around(lambda item, call: (yield from guard.judged(item, call)))
    guard.pytest_make_collect_report = around(lambda collector: (yield from guard.judged(collector=collector)))
    guard.pytest_runtest_call = around(lambda item: (yield from remote.timed(item)))
    signal.signal(signal.SIGALRM, remote.late)
    doctest.DocTestRunner.run = examples(remote)
    unittest.TestCase.subTest = remote.part(unittest.TestCase.subTest)
    hook(guard)

    def listen(f):
        hook(f)
        remote.listen(f)
    sys.addaudithook = listen
    guard.on = True
    code = pytest.main([*sys.argv[2:], "--junitxml=/out/res/junit.xml"], plugins=[guard])
    guard.on = False
    os._exit(int(code))


if __name__ == "__main__":
    main()
