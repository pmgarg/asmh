"""Differential test of the schema checker against the DECLARED dialect (structural, 9 Dec 2026; root cause of review rounds 18 to 20:
RV18-J01-a to e, RV18-J07-a, RV19-J01-a, RV20-J01-a). The checker proves containment with Python's jsonschema and re, while JSON Schema
2020-12 prescribes ECMA-262 regular expressions and JSON numbers that most validators read as doubles. Each round found one more place
where the two differ. This test asks the declared dialect directly: tools/jsval/check.js runs ajv (JSON Schema 2020-12) and JavaScript
RegExp, with and without the u flag.

  R1  every pattern compat.safe_pattern accepts compiles in Python and in both JavaScript modes and matches exactly the same ASCII
      printable subjects (the only subjects compat decides a pattern on); patterns are generated from a wide token alphabet that includes the known traps.
  R2  for random schema pairs, every COMPATIBLE verdict survives ajv: no instance is valid under the contained schema and invalid under the
      containing one (instances from compat's candidates and random values, including large numbers and non-ASCII strings).
  R3  every BREAKING witness is confirmed by ajv.
If node or ajv is unavailable the test reports NOT_RUN, which counts as a failure (never as a pass)."""
import json, os, random, re, subprocess
from . import compat as CP

HERE = os.path.dirname(os.path.abspath(__file__)); JS = os.path.join(os.path.dirname(HERE), "jsval", "check.js")
TOKENS = ["a", "b", "z", "0", "9", "-", "_", ".", "^", "$", "|", "(", ")", "(?:", "*", "+", "?", "{2}", "{1,3}", "{2,}", "{,3}", "[a-c]", "[^ab]",
          "[0-9]", "[a\\-z]", "\\.", "\\-", "\\d", "\\w", "\\s", "\\b", "\\p{L}", "(?<n>", "(?=a)", "(?!a)", "\\1", "[]", "[^]", "}", "]", "*+", "++",
          "?+", " ", "/", "\\/", "\\^", "\\$", "\\\\", "\\(", "\\)", "\\[", "\\]", "\\{", "\\}", "\\*", "\\+", "\\?", "\\|", "é", "[[a]]", "a{", "{"]
SUBJ_CHARS = "ab z09-_./$^()[]{}*+?\\|"      # R1 claims agreement on ASCII printable subjects only (compat decides patterns only there); non-ASCII and line terminators go through R2, where they must never be decided


def node(tasks):
    p = subprocess.run(["node", JS], input=json.dumps(tasks), capture_output=True, text=True, cwd=os.path.dirname(JS), timeout=600)
    if p.returncode != 0: raise RuntimeError(p.stderr[:300])
    return json.loads(p.stdout)


def _py(pattern, subjects):
    try: r = re.compile(pattern)
    except Exception: return [None] * len(subjects)
    return [bool(r.search(s)) for s in subjects]


def regex_round(rng, n=6000):
    pats = []
    for _ in range(n):
        p = "".join(rng.choice(TOKENS) for _ in range(rng.randint(1, 7)))
        if CP.safe_pattern(p): pats.append(p)
    subs = ["".join(rng.choice(SUBJ_CHARS) for _ in range(rng.randint(0, 6))) for _ in range(60)] + ["", "a", "aa", "ab", "0", "a\n", "٣"]
    res = node([{"kind": "re", "pattern": p, "subjects": subs} for p in pats])
    bad = []
    for p, r in zip(pats, res):
        py = _py(p, subs)
        if None in py or None in r["u"] or None in r["nu"]: bad.append((p, "compile", py[:1], r["u"][:1], r["nu"][:1])); continue
        d = [s for s, a, b, c in zip(subs, py, r["u"], r["nu"]) if not (a == b == c)]
        if d: bad.append((p, "match", d[:3]))
    return len(pats), bad


def _schema(rng, depth=0, pats=()):
    k = rng.randint(0, 9 if depth < 2 else 6)
    big = [2 ** 53, 2 ** 53 + 1, 2 ** 53 - 1, -(2 ** 53), 1e300, 0.1, 0.3]
    if k == 0: return {}
    if k == 1: return {"type": rng.choice(["string", "integer", "number", "boolean", "null"])}
    if k == 2:
        lo, hi = sorted([rng.choice([-3, 0, 2, 5] + big), rng.choice([-3, 0, 2, 5] + big)])
        return {"type": rng.choice(["integer", "number"]), rng.choice(["minimum", "exclusiveMinimum"]): lo, rng.choice(["maximum", "exclusiveMaximum"]): hi}
    if k == 3: return {"type": "string", "pattern": rng.choice(list(pats) or ["^a$"])}
    if k == 4: return {"enum": [rng.choice(["a", "aa", "ab", "0", "٣", "é", 1, 2 ** 53 + 1, 0.5, True, None]) for _ in range(rng.randint(1, 3))]}
    if k == 5: return {"type": "string", "maxLength": rng.randint(0, 3), "pattern": rng.choice(list(pats) or ["a"])}
    if k == 6: return {"type": "integer", "multipleOf": rng.choice([1, 2, 3, 0.5])}
    if k == 7: return {"type": "array", "items": _schema(rng, depth + 1, pats)}
    if k == 8:
        props = {x: _schema(rng, depth + 1, pats) for x in rng.sample(["a", "b"], rng.randint(0, 2))}
        return {"type": "object", "properties": props, "required": sorted(rng.sample(sorted(props), rng.randint(0, len(props))))}
    return {"const": rng.choice(["a", 1, 2 ** 53, "٣"])}


def _instances(rng, A, B):
    xs = list(CP._candidates(A)) + list(CP._candidates(B))
    xs += [2 ** 53, 2 ** 53 + 1, 9007199254740993, 1e300, "٣", "é", "a\n", "aa", "ab", "", [2 ** 53], {"a": "٣"}, {"a": 2 ** 53 + 1}]
    seen, out = set(), []
    for x in xs:
        try: k = json.dumps(x, sort_keys=True)
        except Exception: continue
        if k not in seen: seen.add(k); out.append(x)
    return out[:250]


def schema_round(rng, n=1500):
    pats = [p for p in ("".join(rng.choice(TOKENS) for _ in range(rng.randint(1, 5))) for _ in range(400))][:60] + ["^a$", "^a+$", "^[a-c]*$", "a|b", "^\\d$", "^(?<x>a)$", "^a*+$"]
    pairs, tasks = [], []
    for _ in range(n):
        A, B = _schema(rng, 0, pats), _schema(rng, 0, pats)
        for d in ("INPUT", "OUTPUT"):
            v, w = CP.compare(A, B, d)
            outer, inner = (B, A) if d == "INPUT" else (A, B)
            if v == "COMPATIBLE":
                inst = _instances(rng, outer, inner); pairs.append(("C", A, B, d, inst))
                tasks += [{"kind": "valid", "schema": inner, "instances": inst}, {"kind": "valid", "schema": outer, "instances": inst}]
            elif v == "BREAKING":
                pairs.append(("B", A, B, d, [w])); tasks += [{"kind": "valid", "schema": inner, "instances": [w]}, {"kind": "valid", "schema": outer, "instances": [w]}]
    res = node(tasks); bad = []; nc = nb = 0
    for i, (k, A, B, d, inst) in enumerate(pairs):
        ri, ro = res[2 * i]["ok"], res[2 * i + 1]["ok"]
        if k == "C":
            nc += 1
            hit = [x for x, a, b in zip(inst, ri, ro) if a is True and b is not True]
            if hit or None in ri or None in ro: bad.append(("COMPATIBLE refuted by ajv", d, A, B, hit[:1] or "schema not compilable in ajv"))
        else:
            nb += 1
            if not (ri[0] is True and ro[0] is False): bad.append(("BREAKING witness not confirmed by ajv", d, A, B, inst[0]))
    return nc, nb, bad


def run(seed=20261209):
    rng = random.Random(seed)
    try:
        npats, rbad = regex_round(rng)
        nc, nb, sbad = schema_round(rng)
    except Exception as e:
        return {"status": "NOT_RUN", "error": f"{type(e).__name__}: {e}"[:300]}
    return {"status": "RUN", "safe_patterns": npats, "regex_disagreements": rbad[:5], "n_regex_bad": len(rbad),
            "compatible": nc, "breaking": nb, "schema_disagreements": sbad[:5], "n_schema_bad": len(sbad)}
