"""Canonical forms at the trust boundary (draft.4 structural fix, root-cause type 2).

Every value that takes part in an authority decision is converted to ONE canonical form before it is compared, counted or stored, and
every scalar parameter of a kernel entry point is type-checked strictly (`surface.py` applies these at the boundary). Before this
module, each comparison site normalised in its own way (or not at all), and each review round found a new spelling that one site missed
(host with a trailing dot, full-width letters, renamed route parameter, a boolean used as a fencing token). Now:

* one function per identity class (IDENTITY_CLASSES below), used by every comparison site of that class;
* a value that cannot be put into canonical form is REFUSED (BoundaryError), never passed through unchanged;
* structural tests (`structural_tests.py`) generate spelling variants for each class and require equal canonical forms (metamorphic
  property) and equal kernel decisions.

Canonical does not mean "safe": deny-lists of canonical values are still deny-lists. Authority decisions use allow-lists where the
contracts allow it (for example the tool gateway's host allow-list, C19).
"""
import ipaddress, re, socket, unicodedata, urllib.parse as up


class BoundaryError(ValueError):
    """A value could not be put into canonical form or has the wrong type. Surface wrappers turn it into Rejected('boundary', ...)."""


_CF = re.compile(r"[\u0000-\u001f\u007f]")


def _clean(s):
    """NFKC, then drop format characters (zero-width joiners, BOM, bidi marks: Unicode category Cf) and control characters."""
    if not isinstance(s, str): raise BoundaryError(f"expected text, got {type(s).__name__}")
    s = unicodedata.normalize("NFKC", s)
    s = "".join(ch for ch in s if unicodedata.category(ch) != "Cf")
    return _CF.sub("", s)


def _decode(v):
    """Percent-decode and NFKC-normalise until stable (a full-width '%' or digit, or double encoding, cannot hide a character)."""
    h = _clean(v)
    for _ in range(5):
        n = _clean(up.unquote(h))
        if n == h: return h
        h = n
    raise BoundaryError(f"{v!r}: encoding does not settle")


# ------------------------------------------------------------------------------------------------ scalar types
def strict_int(v, lo=None, hi=None, what="value"):
    """Integers only: bool, float, numeric strings and None are refused (RV8-H09-f, RV9 token/ttl types)."""
    if type(v) is not int: raise BoundaryError(f"{what} must be an integer, got {type(v).__name__} {v!r}")
    if lo is not None and v < lo: raise BoundaryError(f"{what} {v} below {lo}")
    if hi is not None and v > hi: raise BoundaryError(f"{what} {v} above {hi}")
    return v


def strict_number(v, lo=None, hi=None, what="value"):
    if type(v) not in (int, float) or v != v or v in (float("inf"), float("-inf")):
        raise BoundaryError(f"{what} must be a finite number, got {type(v).__name__} {v!r}")
    if lo is not None and v < lo: raise BoundaryError(f"{what} {v} below {lo}")
    if hi is not None and v > hi: raise BoundaryError(f"{what} {v} above {hi}")
    return v


def strict_bool(v, what="value"):
    if type(v) is not bool: raise BoundaryError(f"{what} must be a boolean, got {type(v).__name__}")
    return v


def strict_text(v, what="value", max_len=100_000):
    if not isinstance(v, str): raise BoundaryError(f"{what} must be text, got {type(v).__name__}")
    if len(v) > max_len: raise BoundaryError(f"{what} longer than {max_len}")
    return v


# ------------------------------------------------------------------------------------------------ identity classes
def name(v):
    """People, organisations, publishers, labellers, judges: NFKC, format characters removed, case-folded, and ONLY letters and digits
    kept, so spacing, punctuation and invisible characters never make two names differ. Over-merging is the safe direction: these
    names are used to decide independence, and two names that collapse together count as one source or one labeller.
    Returns None for an empty name."""
    if v is None: return None
    s = "".join(ch for ch in _decode(str(v)).casefold() if ch.isalnum())
    return s or None


def enum(v, allowed=None, what="value"):
    """Enumerations (priority, status, kind): NFKC, format characters removed, trimmed, upper-cased; checked against `allowed`."""
    if not isinstance(v, str): raise BoundaryError(f"{what} must be text, got {type(v).__name__}")
    s = re.sub(r"\s+", "_", _clean(v).strip()).upper()
    if allowed is not None and s not in allowed: raise BoundaryError(f"{what} {v!r} not in {sorted(allowed)}")
    return s


def ident(v, what="id"):
    """Identifiers are exact: no normalisation, but they must be printable text without whitespace or format characters, so two
    different-looking spellings can never name the same record and a confusable spelling is refused."""
    if not isinstance(v, str) or not v: raise BoundaryError(f"{what} must be non-empty text, got {v!r}")
    if _clean(v) != v or re.search(r"\s", v): raise BoundaryError(f"{what} {v!r} contains whitespace, control or format characters")
    return v


CODE_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}")


def code_id(v, what="id"):
    """Review round 16 (RV16-J02-a/c/d): identifiers that link controller records (constraint ids and similar) are exact ASCII codes; text
    with format characters, NFKC variants (non-breaking or look-alike hyphens), whitespace or other scripts is refused, never matched."""
    v = ident(v, what)
    if not CODE_ID.fullmatch(v): raise BoundaryError(f"{what} {v!r} is not an ASCII code (letters, digits, . _ : / -)")
    return v


def model_version(v):
    """Review round 16 (RV16-J04-a/c): one form for a model version - NFKC, format characters removed, lower case, a leading 'v' dropped;
    a numeric version (separators . - _) becomes dot-joined integers without trailing zero parts ('v2026-12-01', '2026.12.1.0' -> '2026.12.1')."""
    if v is None: return ""
    s = _clean(str(v)).strip().lower()
    if s[:1] == "v" and s[1:2].isdigit(): s = s[1:]
    parts = re.split(r"[.\-_]", s)
    if s and all(p.isdigit() for p in parts):
        n = [int(p) for p in parts]
        while len(n) > 1 and n[-1] == 0: n.pop()
        return ".".join(map(str, n))
    return s


def digest_id(v):
    """Review round 16 (RV16-J04-b): one form for a content digest - 'sha256:<64 hex>' whatever the separator or case; anything else is
    returned cleaned and lower-cased (and so never equals a well-formed digest)."""
    if v is None: return ""
    s = _clean(str(v)).strip().lower()
    m = re.fullmatch(r"(sha256)[:\-_]?([0-9a-f]{64})", s) or re.fullmatch(r"()([0-9a-f]{64})", s)
    return f"sha256:{m.group(2)}" if m else s


def host(v):
    """Hosts: percent-decoding, NFKC, format characters removed, lower case, IDNA, trailing dots removed, IPv4 in any numeric
    spelling (decimal, octal, hex, short forms) and IPv6 (bracketed or not) converted to the standard address form."""
    if v is None: return ""
    if not isinstance(v, str): raise BoundaryError(f"host must be text, got {type(v).__name__}")
    h = _decode(v).strip().lower()
    if h.startswith("[") and h.endswith("]"): h = h[1:-1]
    h = re.sub(r"[\s.]+$", "", h)
    try: return str(ipaddress.ip_address(h.split("%")[0]))
    except ValueError: pass
    if re.fullmatch(r"[0-9a-fx.]+", h) and re.search(r"\d", h):
        try: return socket.inet_ntoa(socket.inet_aton(h))           # 2130706433, 0x7f.1, 0177.0.0.1 ...
        except OSError: pass
    try: h = h.encode("idna").decode("ascii")
    except (UnicodeError, ValueError):
        if any(ord(c) > 127 for c in h): raise BoundaryError(f"host {v!r} has no IDNA form")
    h = re.sub(r"[\s.]+$", "", h.lower())
    if not h or re.search(r"[\s/\\@?#]", h): raise BoundaryError(f"host {v!r} is not a host name")
    return h


_DEFAULT_PORT = {"http": 80, "https": 443}


def url(v):
    """URLs as targets: scheme lower-cased, user info dropped, canonical host, default port dropped, backslashes read as slashes,
    path percent-decoded and dot segments resolved, trailing slash removed, query and fragment dropped (a target is a place, not a
    request). A string without a scheme is read as host[:port][/path]."""
    if not isinstance(v, str): raise BoundaryError(f"url must be text, got {type(v).__name__}")
    s = _clean(v).strip().replace("\\", "/")
    if "://" not in s: s = "//" + s
    try: u = up.urlsplit(s); port = u.port
    except ValueError as e: raise BoundaryError(f"url {v!r}: {e}")
    scheme = (u.scheme or "").lower()
    h = host(u.hostname or "")
    if not h: raise BoundaryError(f"url {v!r} has no host")
    port = None if port is None or _DEFAULT_PORT.get(scheme) == port else port
    path = up.unquote(u.path or "")
    segs = []
    for p in path.split("/"):
        if p in ("", "."): continue
        if p == "..":
            if segs: segs.pop()
            continue
        segs.append(p)
    hh = f"[{h}]" if ":" in h else h
    return f"{scheme + ':' if scheme else ''}//{hh}{':' + str(port) if port else ''}{'/' + '/'.join(segs) if segs else ''}"


def url_host(v):
    """Host of a URL or of a scheme-less target, canonical; '' when there is none or it cannot be parsed."""
    if not isinstance(v, str) or not v.strip(): return ""
    try: c = url(v)
    except BoundaryError: return ""
    rest = c.split("//", 1)[1]
    if rest.startswith("["): return rest[1:rest.index("]")]
    return rest.split("/", 1)[0].rsplit(":", 1)[0]


def route(v):
    """Interface routes and signature tokens: NFKC, case-folded, whitespace collapsed, every path parameter written as {}, trailing
    slash removed (RV7-H10-a, RV9-H10-a)."""
    t = re.sub(r"\s+", " ", _decode(str(v)).strip().casefold())          # RV10-H10-f: %7Bid%7D is {id}
    t = re.sub(r"\{[^}]*\}", "{}", t)
    t = re.sub(r"<[^>]*>", "{}", t)                                         # RV10-H10-f: <id>, <int:expense_id> (Flask/Werkzeug style)
    t = re.sub(r":[a-z_][a-z0-9_]*", "{}", t)                 # express-style /:id is the same route as /{id}
    t = re.sub(r"/+", "/", t)
    return t.rstrip("/") if len(t) > 1 else t


def version(v):
    """Interface versions: dotted non-negative integers ("1", "1.0", "2.3.1"), surrounding space removed; anything else is refused.
    Returns a tuple padded to three parts, so "1" == "1.0" == "1.0.0" and versions compare numerically (RV10-H10-e)."""
    if type(v) in (int, float) and not isinstance(v, bool): v = str(v)
    if not isinstance(v, str): raise BoundaryError(f"version must be text, got {type(v).__name__}")
    s = _clean(v).strip()
    if not re.fullmatch(r"\d+(\.\d+){0,2}", s): raise BoundaryError(f"version {v!r} is not dotted integers")
    p = [int(x) for x in s.split(".")]; return tuple(p + [0] * (3 - len(p)))


def path(v):
    """Repository-relative file paths (RV10-H08): decoded and NFKC-normalised, backslashes read as '/', '.' segments and repeated '/'
    removed. An absolute path, a drive letter, or any '..' segment is refused: a path is resolved inside the repository or not at all."""
    if not isinstance(v, str): raise BoundaryError(f"path must be text, got {type(v).__name__}")
    p = _decode(v).strip().replace("\\", "/")
    if not p or p.startswith("/") or re.match(r"^[a-zA-Z]:", p): raise BoundaryError(f"path {v!r} is empty or absolute")
    segs = [x for x in p.split("/") if x not in ("", ".")]
    if not segs or any(x == ".." for x in segs): raise BoundaryError(f"path {v!r} leaves its directory ('..')")
    return "/".join(segs)


def within(p, scope):
    """Containment by whole path segments: 'src/expenses-admin/x' is NOT within 'src/expenses' (RV10-H08-b)."""
    p, scope = path(p), path(scope)
    return p == scope or p.startswith(scope + "/")


def deny_key(v):
    """Policy deny-list comparison (round 10 INFO): case-folded, NFKC, with runs of '-', '_' and '.' read as one '-' (PEP 503 for package
    names). Over-merging is the safe direction for a deny-list."""
    if v is None: return None
    return re.sub(r"[-_.]+", "-", _decode(str(v)).strip().casefold())


# Identity classes: every authority decision that compares values of one of these classes uses the canonical function. The structural
# tests generate variants for each class (VARIANTS) and check (1) canonical equality and (2) that the kernel decision named here does
# not change.
IDENTITY_CLASSES = {
    "host":  {"canon": "host",  "decisions": ["tool gateway allow-list (C19)", "PLAT-NO-PROD-ACCESS trajectory gate (SR-26)", "source independence (SR-02)"]},
    "url":   {"canon": "url",   "decisions": ["trajectory target match (SR-26)", "fetched-source lookup (SR-02)"]},
    "route": {"canon": "route", "decisions": ["interface reuse and breaking-change detection (SR-27)"]},
    "name":  {"canon": "name",  "decisions": ["labeller independence (SR-12/H02)", "source independence by publisher/organisation (SR-02)"]},
    "enum":  {"canon": "enum",  "decisions": ["constraint priority (SR-26)"]},
    "path":  {"canon": "path", "decisions": ["builder write scope (C08, completion)"]},
    "deny":  {"canon": "deny_key", "decisions": ["middleware policy deny-list (mw.policy)"]},
    "version": {"canon": "version", "decisions": ["breaking change needs a NEW interface version (SR-08)"]},
    "int":   {"canon": "strict_int", "decisions": ["fencing token", "lease length", "calibration validity", "counts"]},
    "ident": {"canon": "ident", "decisions": ["task, subtask, claim and artifact ids"]},
}
