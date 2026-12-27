"""Trusted in-process test runner (S1.9.7; FR-VR-16, LLD C13.1 candidate_in_process profile).

This file is NOT imported by ASMH: the verifier mounts it read-only into the in-process execution container and runs it
as the container's entry point. It is the integrity half of the "one-way structured output channel".

Inside one container (network none, read-only root, no persistence, per-criterion lifetime):

* the PARENT process (uid 0 with only CAP_SETUID/CAP_SETGID, never anything else) runs pytest on the protected test
  files and writes the JUnit report into /out/res (owned by uid 0, mode 0755);
* the CHILD process drops to uid 10001 before it imports any candidate code, and serves requests over two pipes: import a
  module, read an attribute, call a function, iterate, take a length. Only plain data crosses back: exact builtin types
  (None, bool, int, float, str, bytes, list, tuple, dict, set, frozenset), tagged; any other value is an opaque handle on
  which the parent allows attribute access, calls, iteration and len, but refuses equality, ordering, hashing and truth
  (a candidate-defined __eq__ or __bool__ never decides a test). A value of a class derived from one of these types that
  keeps its == (a `str` enum, a NamedTuple, an OrderedDict) brings its plain data along: the parent compares that data
  itself and asks the candidate only for what the class adds (V-P0-01).

The candidate therefore never runs in the process that executes the assertions and writes the report: it cannot patch
pytest, rewrite the test functions, overwrite the report (other uid, no CAP_DAC_OVERRIDE) or signal the parent (no
CAP_KILL). The protected tests see the candidate's modules through import proxies (``import calc``, ``from calc import
mul``); exceptions raised by candidate code come back as the builtin exception class, or as a stable synthetic subclass
of the builtin bases for a candidate-defined exception class. Anything the proxy cannot carry fails the test (never
passes it).

Usage: python -P -s /runner/inproc_runner.py <pythonpath colon list relative to /ws> <pytest args...>
"""
import builtins
import collections
import importlib.abc
import importlib.machinery
import json
import math
import operator
import os
import struct
import sys
import types

CHILD_UID = 10001
MAX_MSG = 16 * 1024 * 1024
MAX_DEPTH = 64


# ------------------------------------------------------------------ framing
def _send(fd, obj):
    data = json.dumps(obj, separators=(",", ":"), allow_nan=False).encode()
    if len(data) > MAX_MSG:
        data = json.dumps({"err": {"name": "MemoryError", "bases": ["MemoryError"], "msg": "reply too large"}}).encode()
    os.write(fd, struct.pack(">I", len(data)))
    view = memoryview(data)
    while view:
        n = os.write(fd, view)
        view = view[n:]


def _recv(fd):
    head = _read_exact(fd, 4)
    if head is None:
        return None
    (n,) = struct.unpack(">I", head)
    if n > MAX_MSG:
        raise RuntimeError("message too large")
    body = _read_exact(fd, n)
    if body is None:
        return None
    return json.loads(body)


def _read_exact(fd, n):
    buf = b""
    while len(buf) < n:
        chunk = os.read(fd, n - len(buf))
        if not chunk:
            return None
        buf += chunk
    return buf


# ------------------------------------------------------------------ value encoding (child side)
def _builtin_bases(cls):
    return [c.__name__ for c in cls.__mro__ if c.__module__ == "builtins" and issubclass(c, BaseException)]


# V-P0-01: the standard types of which a derived value is still data -> its plain value, read past every method the class may have changed
FIXED = {str: str.__str__, int: int.__int__, float: float.__float__, bytes: lambda v: bytes.__getitem__(v, slice(None)),
         tuple: lambda v: tuple.__getitem__(v, slice(None)), frozenset: lambda v: frozenset(frozenset.__iter__(v))}
CHANGING = {collections.OrderedDict: lambda v: dict(collections.OrderedDict.items(v)), collections.Counter: lambda v: dict(dict.items(v)),
            collections.defaultdict: lambda v: dict(dict.items(v)), dict: lambda v: dict(dict.items(v)), list: lambda v: list.__getitem__(v, slice(None)), set: lambda v: set(set.__iter__(v))}
MAX_DERIVED = 100_000                    # parts of one derived value; a larger one stays a handle
_ADDED = ("__call__", "__next__", "__enter__", "__exit__")
# what Python itself calls on a value: a class may add one that its standard type has not (`__bool__` of a dict)
_OPERATORS = frozenset(n for t in (*FIXED, *CHANGING, complex, memoryview) for n in dir(t) if n.startswith("__")) | {
    *_ADDED, "__bool__", "__bytes__", "__fspath__", "__matmul__", "__rmatmul__", "__imatmul__", "__length_hint__", "__radd__", "__round__",
    *(f"__i{n}__" for n in ("add", "sub", "mul", "truediv", "floordiv", "mod", "pow", "lshift", "rshift", "and", "or", "xor"))}


def _owner(cls, name):
    return next((c for c in cls.__mro__ if name in vars(c)), None)


class _Derives:
    """The candidate's side of a derived value: which standard type it is, and which of that type's attributes its class changed."""

    fixed, changing, left = FIXED, CHANGING, None

    def base_of(self, cls):
        """(standard type, changed attributes), or None: no such type. A class with a `__getattribute__` of its own changed
        every one that is asked by name (an operator is not)."""
        known = self.__dict__.setdefault("_bases", {})
        if id(cls) not in known:
            of = next((c for c in cls.__mro__ if any(c is b for b in (*self.changing, *self.fixed))), None)
            every = of and not isinstance(vars(_owner(cls, "__getattribute__"))["__getattribute__"], types.WrapperDescriptorType)
            own = of and sorted(n for n in {*dir(of), *_OPERATORS} if _owner(cls, n) is not _owner(of, n) or every and not n.startswith("__"))
            known[id(cls)] = (cls, of and (of, own))
        return known[id(cls)][1]

    def derived(self, obj, depth):
        """What a handle carries besides: nothing for an object that is no derived value."""
        found = None if isinstance(obj, type) else self.base_of(type(obj))
        if found is None:
            return {}
        out = {"base": found[0].__name__, "own": found[1]}
        if found[0] in self.changing:
            return out
        if self.left is not None:
            return {**out, "value": self.enc(self.fixed[found[0]](obj), depth + 1)}
        self.left = MAX_DERIVED
        try:
            return {**out, "value": self.enc(self.fixed[found[0]](obj), depth + 1)}
        except ValueError:
            return {}
        finally:
            self.left = None

    def value(self, obj):
        of = self.base_of(type(obj))[0]
        return self.enc({**self.fixed, **self.changing}[of](obj))

    def count_part(self):
        if self.left is not None:
            self.left -= 1
            if self.left < 0:
                raise ValueError("too many parts")


class _Encoder(_Derives):
    def __init__(self):
        self.refs = {}

    def ref(self, obj, depth=0):
        rid = len(self.refs) + 1
        self.refs[rid] = obj
        kind = "module" if isinstance(obj, types.ModuleType) else "class" if isinstance(obj, type) else \
            "callable" if callable(obj) else "object"
        out = {"$t": "ref", "id": rid, "kind": kind,
               "name": f"{getattr(obj, '__module__', '') or ''}.{getattr(obj, '__qualname__', type(obj).__qualname__)}"}
        if isinstance(obj, type) and issubclass(obj, BaseException):
            out["exc_bases"] = _builtin_bases(obj)
        return {**out, **self.derived(obj, depth)}

    def enc(self, v, depth=0):
        self.count_part()
        if depth > MAX_DEPTH:
            raise ValueError("value nested too deeply")
        t = type(v)
        if v is None or t is bool or t is int or t is str:
            return v
        if t is float:
            return v if math.isfinite(v) else {"$t": "float", "v": repr(v)}
        if t is bytes:
            return {"$t": "bytes", "v": v.hex()}
        if t is list:
            return [self.enc(x, depth + 1) for x in v]
        if t is tuple:
            return {"$t": "tuple", "v": [self.enc(x, depth + 1) for x in v]}
        if t is set or t is frozenset:
            return {"$t": t.__name__, "v": [self.enc(x, depth + 1) for x in v]}
        if t is dict:
            return {"$t": "dict", "v": [[self.enc(k, depth + 1), self.enc(x, depth + 1)] for k, x in v.items()]}
        return self.ref(v, depth)

    def dec(self, v):
        if isinstance(v, list):
            return [self.dec(x) for x in v]
        if isinstance(v, dict):
            t = v.get("$t")
            if t == "ref":
                return self.refs[v["id"]]
            return _decode_tagged(v, self.dec)
        return v


def _decode_tagged(v, dec):
    t = v["$t"]
    if t == "float":
        return float(v["v"])
    if t == "bytes":
        return bytes.fromhex(v["v"])
    if t == "tuple":
        return tuple(dec(x) for x in v["v"])
    if t == "set":
        return set(dec(x) for x in v["v"])
    if t == "frozenset":
        return frozenset(dec(x) for x in v["v"])
    if t == "dict":
        return {dec(k): dec(x) for k, x in v["v"]}
    raise ValueError(f"unknown tag {t!r}")


def _serve(rfd, wfd, pythonpath):
    os.setgroups([])
    os.setgid(CHILD_UID)
    os.setuid(CHILD_UID)
    if os.getuid() != CHILD_UID or os.geteuid() != CHILD_UID:
        os._exit(70)
    os.chdir("/ws")
    sys.path[:0] = [os.path.join("/ws", p) for p in pythonpath]
    E = _Encoder()
    while True:
        req = _recv(rfd)
        if req is None:
            os._exit(0)
        try:
            op = req["op"]
            if op == "import":
                import importlib
                res = E.ref(importlib.import_module(req["name"]))
            else:
                target = E.refs[req["ref"]]
                if op == "getattr":
                    res = E.enc(getattr(target, req["name"]))
                elif op == "call":
                    args = [E.dec(a) for a in req["args"]]
                    kwargs = {k: E.dec(a) for k, a in req["kwargs"].items()}
                    res = E.enc(target(*args, **kwargs))
                elif op == "iter":
                    res = E.enc(list(iter(target)))
                elif op == "len":
                    res = E.enc(len(target))
                elif op == "value":
                    res = E.value(target)
                elif op == "special":
                    res = E.enc(getattr(type(target), req["name"])(target, *(E.dec(a) for a in req["args"])))
                elif op == "repr":
                    res = E.enc(repr(target)[:2000])
                else:
                    raise ValueError(f"unknown op {op!r}")
            reply = {"ok": res}
        except BaseException as e:          # noqa: BLE001 - everything the candidate raises is reported as data
            reply = {"err": {"name": f"{type(e).__module__}.{type(e).__qualname__}", "bases": _builtin_bases(type(e)),
                             "msg": str(e)[:2000]}}
        try:
            _send(wfd, reply)
        except (ValueError, TypeError) as e:
            _send(wfd, {"err": {"name": "builtins.ValueError", "bases": ["ValueError"], "msg": f"unencodable reply: {e}"}})


# ------------------------------------------------------------------ parent side: proxies
class _Remote:
    def __init__(self, wfd, rfd):
        self.wfd, self.rfd = wfd, rfd
        self.exc_types = {}

    def ask(self, req):
        _send(self.wfd, req)
        rep = _recv(self.rfd)
        if rep is None:
            raise RuntimeError("candidate process ended")
        if "err" in rep:
            raise self.exc_type(rep["err"]["name"], rep["err"]["bases"])(rep["err"]["msg"])
        return self.dec(rep["ok"])

    def exc_type(self, name, bases):
        mod, _, qual = name.rpartition(".")
        if mod == "builtins" and isinstance(getattr(builtins, qual, None), type) and issubclass(getattr(builtins, qual), BaseException):
            return getattr(builtins, qual)
        if name not in self.exc_types:
            bs = tuple(getattr(builtins, b) for b in bases if b not in ("BaseException", "object")
                       and isinstance(getattr(builtins, b, None), type)) or (Exception,)
            bs = tuple(b for b in bs if not any(b is not o and issubclass(o, b) for o in bs)) or (Exception,)
            try:
                self.exc_types[name] = type(qual or "CandidateError", bs, {"__module__": mod or "candidate"})
            except TypeError:
                self.exc_types[name] = type(qual or "CandidateError", (Exception,), {"__module__": mod or "candidate"})
        return self.exc_types[name]

    def enc(self, v, depth=0):
        """Arguments sent to the candidate: plain data or handles the candidate gave us; anything else is refused."""
        if depth > MAX_DEPTH:
            raise ValueError("argument nested too deeply")
        if isinstance(v, (RemoteObject, Value)):
            return {"$t": "ref", "id": object.__getattribute__(v, "_rid")}
        if isinstance(v, RemoteModule):
            return {"$t": "ref", "id": v.__dict__["_rid"]}
        t = type(v)
        if v is None or t in (bool, int, str):
            return v
        if t is float:
            return v if math.isfinite(v) else {"$t": "float", "v": repr(v)}
        if t is bytes:
            return {"$t": "bytes", "v": v.hex()}
        if t is list:
            return [self.enc(x, depth + 1) for x in v]
        if t is tuple:
            return {"$t": "tuple", "v": [self.enc(x, depth + 1) for x in v]}
        if t in (set, frozenset):
            return {"$t": t.__name__, "v": [self.enc(x, depth + 1) for x in v]}
        if t is dict:
            return {"$t": "dict", "v": [[self.enc(k, depth + 1), self.enc(x, depth + 1)] for k, x in v.items()]}
        raise TypeError(f"cannot pass a {t.__name__} to candidate code (plain data only)")

    def dec(self, v):
        if isinstance(v, list):
            return [self.dec(x) for x in v]
        if isinstance(v, dict):
            if v.get("$t") == "ref":
                if v.get("exc_bases") is not None:
                    return self.exc_type(v["name"], v["exc_bases"])
                return handle_of(RemoteObject, self, v, FIXED)
            return _decode_tagged(v, self.dec)
        return v

    def special(self, rid, name, *args):
        return self.ask({"op": "special", "ref": rid, "name": name, "args": [self.enc(a) for a in args]})

    def value(self, rid):
        return self.ask({"op": "value", "ref": rid})


def _refuse(*_a, **_k):
    raise TypeError("a candidate object is not a value: compare its plain attributes or return values instead")


class RemoteObject:
    __slots__ = ("_remote", "_rid", "_kind", "_name")

    def __init__(self, remote, rid, kind, name):
        object.__setattr__(self, "_remote", remote)
        object.__setattr__(self, "_rid", rid)
        object.__setattr__(self, "_kind", kind)
        object.__setattr__(self, "_name", name)

    def __getattr__(self, name):
        return object.__getattribute__(self, "_remote").ask({"op": "getattr", "ref": object.__getattribute__(self, "_rid"), "name": name})

    def __call__(self, *args, **kwargs):
        r = object.__getattribute__(self, "_remote")
        return r.ask({"op": "call", "ref": object.__getattribute__(self, "_rid"), "args": [r.enc(a) for a in args],
                      "kwargs": {k: r.enc(a) for k, a in kwargs.items()}})

    def __iter__(self):
        return iter(object.__getattribute__(self, "_remote").ask({"op": "iter", "ref": object.__getattribute__(self, "_rid")}))

    def __len__(self):
        n = object.__getattribute__(self, "_remote").ask({"op": "len", "ref": object.__getattribute__(self, "_rid")})
        if type(n) is not int:
            raise TypeError("len() of a candidate object is not an int")
        return n

    def __repr__(self):
        return f"<candidate {object.__getattribute__(self, '_kind')} {object.__getattribute__(self, '_name')}>"

    __eq__ = __ne__ = __lt__ = __le__ = __gt__ = __ge__ = __bool__ = __hash__ = __contains__ = _refuse


# ------------------------------------------------------------------ parent side: values of a derived type (V-P0-01)
_QUIET = frozenset("__new__ __init__ __doc__ __module__ __dict__ __class__ __init_subclass__ __subclasshook__ __reduce__ __reduce_ex__ "
                   "__getattribute__ __getnewargs__ __getstate__ __setattr__ __delattr__ __dir__ __sizeof__ __class_getitem__".split())
_YES_OR_NO = ("startswith", "endswith", "same_quantum")             # and every `is...`: what they say decides a test
_ITEM = ("get", "pop", "setdefault")
# what is read of a list, dict or set is answered from its data; what changes one is asked
_READS = frozenset("keys values items get count index union intersection difference symmetric_difference issubset issuperset isdisjoint "
                   "most_common elements total".split())
_SUMS = tuple(f"__{r}{n}__" for r in ("", "r") for n in ("add", "sub", "mul", "and", "or", "xor"))
_ASKED = ("__str__", "__repr__", "__format__", "__getitem__")
_PASSED_ON = ("__iter__", "__len__", *_ADDED)
_ORDER = ("__eq__", "__ne__", "__lt__", "__le__", "__gt__", "__ge__")


def _asked(name):
    def method(self, *args):
        return object.__getattribute__(self, "_remote").special(object.__getattribute__(self, "_rid"), name, *args)
    return method


def _defined(handle, name):
    return next((vars(c)[name] for c in handle.__mro__[:-1] if name in vars(c)), None)


def _yes_or_no(name):
    return name in _YES_OR_NO or name.startswith("is") and not name.startswith("iso")               # isoformat() is text


def _word(got, name):
    """What a method that the class made its own answered: data. A yes, a no or a class is refused, whatever the method was (V-QAA-02, V-PAA-01).
    A method that gives an item of a dict or list may give an object of the candidate's; from any other such an object can only be gone through,
    since what it says of itself would be the product's word again."""
    if isinstance(got, (bool, type, types.ModuleType)):
        _refuse()
    if name in _ITEM or not isinstance(got, RemoteObject) or hasattr(type(got), "_of"):
        return got

    def none(self, attr):
        raise AttributeError(attr)
    return _made(got, "__getattr__", none, {"__call__": _refuse, "__getitem__": _refuse, "__contains__": lambda self, x: x in list(self)})


def _made(handle, name, f, more=()):
    """The same object of the candidate's, on whose handle `name` is `f`."""
    kind = type(type(handle).__name__, (type(handle),), {"__slots__": (), "__module__": "candidate", name: f, **dict(more)})
    return kind(*(object.__getattribute__(handle, n) for n in RemoteObject.__slots__))


def _own(name, getattr_):
    """An attribute of the standard type that the class made its own. One that answers yes or no is refused without a look at what it is: the
    candidate says what it is. Any other is asked, and whatever comes back can be called for a `_word` only, not for more."""
    if _yes_or_no(name):
        return _refuse

    def ask(self):
        out = getattr_(self, name)
        if not callable(out):
            return out
        call = type(out).__call__
        if isinstance(out, RemoteObject):
            return _made(out, "__call__", lambda self, *args, **kwargs: _word(call(self, *args, **kwargs), name))
        return lambda *args, **kwargs: _word(call(out, *args, **kwargs), name)
    return property(ask)


def _others(own, getattr_):
    """`__getattr__` of a derived value: never a second way to a name that the class made its own, after an AttributeError of the first."""
    def get(self, name):
        if name in own:
            raise AttributeError(name)
        return getattr_(self, name)
    return get


class Value:
    """A value whose class the candidate derived from a standard type and that never changes. The data is this process' own object of that
    type, so nothing of the candidate's compares, orders, hashes or decides its truth; only what the class changed or added is asked."""

    def __copy__(self):
        return self

    def __deepcopy__(self, memo):
        return self

    def __setattr__(self, name, value):
        raise AttributeError(name)


def _value_type(handle, of, own, name):
    getattr_ = _defined(handle, "__getattr__")
    space = {"__module__": "candidate", "__getattr__": _others(own, getattr_), "__doc__": property(lambda self: getattr_(self, "__doc__"))}
    ask = _defined(handle, "__setattr__") or Value.__setattr__
    # a standard type written in Python (Fraction) sets its own while it is made
    space["__setattr__"] = lambda self, n, v: ask(self, n, v) if "_rid" in vars(self) else object.__setattr__(self, n, v)
    if _defined(handle, "__delattr__"):
        space["__delattr__"] = _defined(handle, "__delattr__")
    for n in own:
        if n in _ASKED:
            space[n] = _asked(n)
        elif n in _PASSED_ON:
            space[n] = _defined(handle, n) or _refuse
        elif n not in _QUIET and n.startswith("__"):
            space[n] = _refuse                                   # an order, a sum ... of the candidate's
        elif n not in _QUIET:
            space[n] = _own(n, getattr_)
    if "__len__" in own and not hasattr(of, "__bool__"):
        space["__bool__"] = _refuse                              # Python would take the truth from the class's own length
    return type(name, (Value, of), space)


def _shared_type(handle, of, own, name):
    """A list, dict or set of a derived type changes in the candidate's process, so it stays a handle; what a comparison needs is its data now."""
    def data(v):
        if not isinstance(v, RemoteObject) or not hasattr(type(v), "_of"):
            return v
        now = object.__getattribute__(v, "_remote").value(object.__getattribute__(v, "_rid"))
        kind = type(v)._of
        if type(now) is not (dict if issubclass(kind, dict) else kind):
            raise TypeError("the data of a candidate object is not of its type")
        return kind(None, now) if kind is collections.defaultdict else kind(now)

    def compare(n):
        return _refuse if n in own else lambda self, other: getattr(operator, n)(data(self), data(other))

    def read(n):
        return lambda self, *args, **more: getattr(data(self), n)(*map(data, args), **more)

    def join(n):
        """`cart + [3]` and `[3] + cart`: a value of the standard type, as without the class."""
        if n in own:
            return _refuse
        if n == "__radd__":
            return lambda self, other: data(other) + data(self)
        return lambda self, other: getattr(data(self), n)(data(other))

    def item(self, key):
        if type(key) is slice and "__getitem__" not in own:
            return data(self)[key]
        return at(self, key)
    getattr_ = _defined(handle, "__getattr__")
    at = _defined(handle, "__getitem__") or _asked("__getitem__")
    space = {"__slots__": (), "__module__": "candidate", "_of": of, "__class__": property(lambda self: of), "__hash__": _refuse, "__getitem__": item,
             **{n: compare(n) for n in _ORDER}, **{n: _asked(n) for n in ("__str__", "__repr__")},
             "__bool__": _refuse if own & {"__bool__", "__len__"} else lambda self: len(data(self)) > 0,
             "__getattr__": _others(own, getattr_),
             "__contains__": _refuse if "__contains__" in own else lambda self, x: x in data(self),
             **{n: _own(n, getattr_) if n in own else read(n) for n in dir(of) if not n.startswith("__") and (n in own or n in _READS)},
             **{n: join(n) for n in _SUMS if hasattr(of, n) or n == "__radd__" and of is list},
             **{n: _refuse for n in dir(of) if n.startswith("__i") and n[3:-2] in ("add", "sub", "mul", "and", "or", "xor")}}
    return type(name, (handle,), space)


_types = {}


def handle_of(handle, remote, d, fixed, make=None):
    """What stands for the candidate's object `d` here. The candidate names a standard type and what its class changed, and may lie: it then
    has the data it sent, compared as data, and is asked for more than it needs to be."""
    rid, kind, name = d["id"], str(d["kind"]), str(d["name"])
    of = next((c for c in (*CHANGING, *fixed) if c.__name__ == d.get("base")), None)
    if of is None:
        return handle(remote, rid, kind, name)
    own = frozenset(str(n) for n in d["own"]) & {*dir(of), *_OPERATORS}
    key = (handle, of, own, name)
    if key not in _types:
        _types[key] = (_shared_type if of in CHANGING else _value_type)(handle, of, own, name.rpartition(".")[2] or "Value")
    if of in CHANGING:
        return _types[key](remote, rid, kind, name)
    data = remote.dec(d["value"])
    if not isinstance(data, of) or isinstance(data, Value):
        raise TypeError("the data of a candidate object is not of its type")
    v = of.__new__(_types[key], data) if make is None else make(_types[key], of, data)
    vars(v).update(_remote=remote, _rid=rid, _kind=kind, _name=name)
    return v


class RemoteModule(types.ModuleType):
    def __getattr__(self, name):
        if name.startswith("__") and name.endswith("__"):
            raise AttributeError(name)
        return self.__dict__["_remote"].ask({"op": "getattr", "ref": self.__dict__["_rid"], "name": name})


class _Finder(importlib.abc.MetaPathFinder, importlib.abc.Loader):
    def __init__(self, remote, tops):
        self.remote, self.tops = remote, tops

    def find_spec(self, name, path=None, target=None):
        if name.split(".")[0] in self.tops:
            return importlib.machinery.ModuleSpec(name, self, is_package=True)
        return None

    def create_module(self, spec):
        m = RemoteModule(spec.name)
        ref = self.remote.ask({"op": "import", "name": spec.name})
        m.__dict__["_remote"] = self.remote
        m.__dict__["_rid"] = object.__getattribute__(ref, "_rid")
        m.__path__ = []
        return m

    def exec_module(self, module):
        return None


def _candidate_tops(pythonpath):
    tops = set()
    for p in pythonpath:
        d = os.path.join("/ws", p)
        try:
            names = os.listdir(d)
        except OSError:
            continue
        for n in names:
            if n.endswith(".py") and n[:-3].isidentifier():
                tops.add(n[:-3])
            elif n.isidentifier() and os.path.isdir(os.path.join(d, n)):
                tops.add(n)
    return tops - set(sys.stdlib_module_names) - {"pytest", "_pytest", "pluggy"}


def main():
    pythonpath = [p for p in sys.argv[1].split(":") if p]
    args = sys.argv[2:]
    os.umask(0o022)
    os.makedirs("/out/res", mode=0o755)
    req_r, req_w = os.pipe()
    rep_r, rep_w = os.pipe()
    pid = os.fork()
    if pid == 0:
        os.close(req_w)
        os.close(rep_r)
        try:
            _serve(req_r, rep_w, pythonpath)
        finally:
            os._exit(0)
    os.close(req_r)
    os.close(rep_w)
    remote = _Remote(req_w, rep_r)
    os.chdir("/")
    import importlib.util
    import pytest                       # pytest and everything it imports come from the runner image, never the candidate
    tops = {t for t in _candidate_tops(pythonpath) if t not in sys.modules and importlib.util.find_spec(t) is None}
    sys.meta_path.insert(0, _Finder(remote, tops))
    rc = pytest.main([*args, "--junitxml=/out/res/junit.xml"])
    os.close(req_w)
    sys.exit(int(rc))


if __name__ == "__main__":
    main()
