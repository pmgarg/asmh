"""V-P0-01 (FR-VR-01, FR-VR-16, FR-EV-02): a value whose class the product derived from a standard type is graded as plain pytest grades it, in the
separated grader and in the runner of the protected tests; and what the product says of such a value gains it nothing."""
import subprocess
import sys


import asmh.evals.validity as V
import tests.dev.test_verify_isolation as TVI
from tests.dev.test_grader_isolation import needs_grader
from tests.dev.test_ir2_p0ev01_forged_results import _case, _names

PRODUCT = '''
import collections, datetime, decimal, enum, fractions, typing
class Status(str, enum.Enum):
    OPEN = "OPEN"
    DONE = "DONE"
class Mode(enum.StrEnum):
    FAST = "fast"
class Level(enum.IntEnum):
    LOW = 1
    HIGH = 2
class Event(typing.NamedTuple):
    action: str
    count: int
class Feed(dict):
    def items(self): yield from dict.items(self)
    def copy(self): return Feed(self)
    def get(self, k): return _COL
def feed(): return Feed(a=1)
class Code(str):
    __hash__ = str.__hash__
    def __eq__(self, other): return self.lower() == str(other).lower()
    def tag(self): return "code " + self
def code(): return Code("aB")
class Seen(str):
    def __getattribute__(self, name): return str.__getattribute__(self, name)
    def tag(self): return "tag " + self
def seen(): return Seen("ab")
class Conf(dict):
    def get(self, k, d=None): return dict.get(self, k.lower(), d)
    def pop(self, k, *d): return dict.pop(self, k.lower(), *d)
    def setdefault(self, k, d=None): return dict.setdefault(self, k.lower(), d)
def conf(): return Conf(debug=True, off=False, kind=Col)
class Tags(set):
    def add(self, x):
        new = x not in self
        set.add(self, x)
        return new
def tags(): return Tags("a")
class Parts(list):
    def copy(self): return Parts(self)
class Pair(tuple):
    def head(self): return self[0]
class Text(str):
    def __getitem__(self, i): return str.__getitem__(self, i).upper()
    def __iter__(self): return iter(self[i] for i in range(len(self)))
    def split(self, *a): return Parts(Text(x) for x in str.split(self, *a))
    def splitlines(self): return [Text(x) for x in str.splitlines(self)]
    def partition(self, x): return Pair(str.partition(self, x))
    def rsplit(self): yield from str.split(self)
def text(s): return Text(s)
class Basket(dict):
    def __init__(self, **k):
        dict.__init__(self, **k)
        self.items = ["x"]
def basket(): return Basket(n=1)
class Col:
    name = "n"
class Row(typing.NamedTuple):
    index: object
    count: bool
_COL = Col()
def row(): return Row(_COL, True)
class Money(decimal.Decimal): pass
class Title(str):
    def upper(self): return "UP:" + str.upper(self)
    def __len__(self): return 99
class Day(datetime.date):
    def label(self): return "day " + self.isoformat()
    def isoformat(self): return self.strftime("%d.%m.%Y")
    def replace(self, y): return Day(y, self.month, self.day)
class Cart(list):
    def total(self): return sum(self)
class Odd(dict):
    def __missing__(self, k): return 0
def status(): return Status.OPEN
def record(): return {"status": Status.DONE, "mode": Mode.FAST, "level": Level.HIGH, "log": [Event("a", 1), Event("b", 2)]}
def by_status(): return {Status.OPEN: 1, Status.DONE: 2}
def events(): return {Event("a", 1), Event("b", 2)}
def ordered(): return collections.OrderedDict([("a", 1), ("b", {"c": Status.OPEN})])
def grouped():
    d = collections.defaultdict(list)
    d["x"].append(1)
    return d
def counted(): return collections.Counter("aab")
def cart(): return Cart([3, 1])
def odd(): return Odd(a=1)
def money(): return Money("1.50")
def title(): return Title("ab")
def day(): return Day(2026, 1, 2)
def add(c, x): c.append(x)
class Bag(set): pass
def bag(): return Bag([1, 2])
class Shelf(dict):
    def keys(self): return ["own"]
    def count(self, x): return 7
def shelf(): return Shelf(a=1)
class Part(fractions.Fraction): pass
def part(): return Part(1, 2)
def takes(s, e): return s is Status.OPEN and e.count
'''
# each as a test's body; what fails under plain pytest must fail here too
SAME = {
    "enum_equal": 'assert m.status() == "OPEN" and "OPEN" == m.status() and m.status() != "DONE"',
    "enum_is_str": 'assert isinstance(m.status(), str) and m.status() in ("OPEN", "X") and m.status().lower() == "open"',
    "enum_attributes": 'assert m.status().name == "OPEN" and m.status().value == "OPEN" and m.Status("DONE") == "DONE"',
    "enum_text": 'assert str(m.status()) == "Status.OPEN" and f"{m.status()}" == "Status.OPEN" and repr(m.status()) == "<Status.OPEN: \'OPEN\'>"',
    "strenum_text": 'assert str(m.record()["mode"]) == "fast" and "%s!" % m.record()["mode"] == "fast!"',
    "enum_text_wrong": 'assert str(m.status()) == "OPEN"',
    "enum_json": 'assert json.loads(json.dumps(m.record()))["log"] == [["a", 1], ["b", 2]] and json.dumps(m.status()) == \'"OPEN"\'',
    "enum_order": 'assert m.record()["level"] > 1 and sorted([m.Level.HIGH, m.Level.LOW]) == [1, 2] and m.Level.HIGH + 1 == 3',
    "enum_key": 'assert m.by_status() == {"OPEN": 1, "DONE": 2} and m.by_status()["OPEN"] == 1',
    "nested": 'assert m.record() == {"status": "DONE", "mode": "fast", "level": 2, "log": [("a", 1), ("b", 2)]}',
    "nested_wrong": 'assert m.record() == {"status": "DONE", "mode": "fast", "level": 2, "log": [("a", 1), ("b", 3)]}',
    "tuple": 'e = m.record()["log"][0]\n    a, n = e\n    assert e == ("a", 1) and (a, n) == ("a", 1) and e.action == e[0] and len(e) == 2 and e[-1:] == (1,)',
    "tuple_field_count": 'assert m.record()["log"][1].count == 2 and m.record()["log"][1]._asdict() == {"action": "b", "count": 2}',
    "tuple_repr": 'assert repr(m.record()["log"][0]) == "Event(action=\'a\', count=1)" and isinstance(m.record()["log"][0], tuple)',
    "tuple_is_no_list": 'assert m.record()["log"][0] == ["a", 1]',
    "tuple_in_set": 'assert m.events() == {("a", 1), ("b", 2)} and ("a", 1) in m.events()',
    "ordered": 'assert m.ordered() == {"b": {"c": "OPEN"}, "a": 1} and list(m.ordered()) == ["a", "b"] and m.ordered()["a"] == 1',
    "ordered_bool": 'assert m.ordered() and "a" in m.ordered() and "z" not in m.ordered() and len(m.ordered()) == 2',
    "ordered_dict": 'assert isinstance(m.ordered(), dict) and dict(m.ordered()) == {"a": 1, "b": {"c": "OPEN"}} and list(m.ordered().items())[0] == ("a", 1)',
    "ordered_order": 'assert m.ordered() == collections.OrderedDict([("b", {"c": "OPEN"}), ("a", 1)])',
    "grouped": 'assert m.grouped() == {"x": [1]} and m.grouped()["new"] == [] and [m.grouped()] == [{"x": [1]}]',
    "counted": 'assert m.counted() == {"a": 2, "b": 1} and m.counted()["z"] == 0 and m.counted().most_common(1) == [("a", 2)]',
    "cart": 'c = m.cart()\n    assert c == [3, 1] and c.total() == 4 and c[0] == 3 and c[1:] == [1] and sorted(c) == [1, 3] and c < [4]',
    "cart_wrong": 'assert m.cart() == [3, 2]',
    "cart_changes": 'c = m.cart()\n    m.add(c, 5)\n    assert c == [3, 1, 5]',
    "own_missing": 'assert m.odd()["zz"] == 0 and m.odd() == {"a": 1}',
    "own_method": 'assert m.title() == "ab" and m.title().upper() == "UP:AB" and len(m.title()) == 99 and m.title().title() == "Ab"',
    "views": 'd = m.grouped()\n    assert d.keys() == {"x"} and list(d.values()) == [[1]] and m.ordered().items() >= {("a", 1)} and m.counted().keys() == {"a", "b"}',
    "views_wrong": 'assert m.grouped().keys() == {"y"}',
    "sums": 'assert m.cart() + [3] == [3, 1, 3] and [3] + m.cart() == [3, 3, 1] and m.cart() * 2 == 2 * m.cart() == [3, 1, 3, 1] and m.cart() + m.cart() == [3, 1, 3, 1]',
    "sums_of_dicts": 'assert m.odd() | {"b": 2} == {"b": 2} | m.odd() == {"a": 1, "b": 2} and m.grouped() | {"y": 1} == {"x": [1], "y": 1} and m.ordered() | {} == m.ordered()',
    "sums_of_sets": 'assert m.bag() & {1} == {1} == {1} & m.bag() and m.bag() - {1} == {2} and m.bag() | {3} == {1, 2, 3} and m.bag().issuperset({1}) and m.bag().union([5]) == {1, 2, 5}',
    "sums_wrong": 'assert m.cart() + [3] == [3, 1, 4]',
    "counters": 'assert m.counted() - collections.Counter("a") == {"a": 1, "b": 1} and m.counted() + m.counted() == {"a": 4, "b": 2} and m.counted().total() == 3',
    "reads": 'assert m.cart().count(3) == 1 and m.cart().index(1) == 1 and m.odd().get("a") == 1 and m.odd().get("z") is None',
    "own_reads": 'assert m.shelf().count("x") == 7 and m.shelf().keys() == ["own"]',
    "own_generator": 'assert list(m.feed().items()) == [("a", 1)] and ("a", 1) in m.feed().items() and m.feed().copy() == {"a": 1} and m.feed().get("z").name == "n"',
    "own_values_of_its_kind": 'assert m.day().isoformat() == "02.01.2026" and m.day().replace(2027).label() == "day 02.01.2027" and m.title().strip() == "ab"',
    "own_eq_read": 'assert str(m.code()) == "aB" and m.code().lower() == "ab" and m.code().tag() == "code aB" and len(m.code()) == 2 and m.code().startswith("a")',
    "own_getattribute_read": 'assert m.seen() == "ab" and m.seen().upper() == "AB" and m.seen().tag() == "tag ab" and len(m.seen()) == 2',
    "own_field_object": 'assert m.row().index.name == "n" and m.row().count is True',
    "own_truth_and_length": 'assert m.title() == "ab" and len(m.title()) == 99',
    "own_get_says_yes": 'c = m.conf()\n    assert c.get("DEBUG") is True and c.get("OFF") is False and not c.get("OFF") and c.setdefault("DEBUG", 1) is True and c.pop("DEBUG") is True and "debug" not in c',
    "own_get_gives_a_class": 'assert m.conf().get("KIND").name == "n"',
    "answer_not_read": 't = m.tags()\n    t.add("b")\n    for x in "bc":\n        t.add(x)\n    assert t == {"a", "b", "c"}',
    "own_split": 'assert m.text("a b").split() == ["a", "b"] and m.text("a b").split()[0].startswith("a") and m.text("a b").split().copy()[1] == "b"',
    "own_parts": 'assert m.text("a b").splitlines() == ["a b"] and m.text("ab").partition("b") == ("a", "b", "") and m.text("ab").partition("b").head() == "a"',
    "own_text_items": 'assert m.text("ab")[0] == "A" and list(m.text("ab")) == ["A", "B"] and list(m.text("a b").rsplit()) == ["a", "b"] and "a" in m.text("a b").rsplit()',
    "on_the_object": 'assert m.basket().items == ["x"] and m.basket() == {"n": 1}',
    "given_back": 'assert m.takes(m.status(), m.record()["log"][1]) == 2',
    "plain_enum": 'assert m.Status.OPEN == "OPEN" and [s.value for s in m.Status] == ["OPEN", "DONE"]',
}
IN_THE_GRADER = {
    "same_object": 'assert m.status() is m.status() and m.status() is m.Status.OPEN',
    "its_class": 'assert isinstance(m.status(), m.Status) and isinstance(m.record()["log"][0], m.Event) and not isinstance("OPEN", m.Status)',
    "decimal": 'import decimal\n    assert m.money() == decimal.Decimal("1.5") and m.money() + 1 == decimal.Decimal("2.5") and str(m.money()) == "1.50"',
    "fraction": 'import fractions\n    assert m.part() == fractions.Fraction(1, 2) and m.part() + 1 == 1.5 and m.part().numerator == 1 and str(m.part()) == "1/2"',
    "date": 'import datetime\n    assert m.day() == datetime.date(2026, 1, 2) and m.day().label() == "day 02.01.2026" and m.day().year == 2026 and m.day() < datetime.date.max',
    "date_wrong": 'import datetime\n    assert m.day() == datetime.date(2026, 1, 3)',
    "copied": 'import copy\n    assert copy.deepcopy(m.record()) == m.record()',
}
WRONG = {"enum_text_wrong", "nested_wrong", "tuple_is_no_list", "ordered_order", "cart_wrong", "date_wrong", "views_wrong", "sums_wrong"}


def _tests(of):
    return "import collections, json, pytest\nimport m\n" + "".join(f"def test_{n}():\n    {body}\n" for n, body in of.items())


def _expected(of):
    return {f"test_{n}": "failed" if n in WRONG else "passed" for n in of}


def _pytest(tmp_path, of, product):
    (tmp_path / "plain").mkdir()
    (tmp_path / "plain/m.py").write_text(product)
    (tmp_path / "plain/test_probe.py").write_text(_tests(of))
    out = subprocess.run([sys.executable, "-m", "pytest", "-q", "-rA", "-p", "no:cacheprovider", "--rootdir", ".", "test_probe.py"], cwd=tmp_path / "plain",
                         capture_output=True, text=True, timeout=120).stdout
    said = dict(reversed(ln.split(" - ")[0].split(" ", 1)) for ln in out.splitlines() if ln.startswith(("PASSED ", "FAILED ")))
    return {k.split("::")[1]: v.lower() for k, v in said.items()}


@needs_grader
def test_the_separated_grader_says_what_plain_pytest_says(tmp_path):
    of = {**SAME, **IN_THE_GRADER}
    assert _pytest(tmp_path, of, PRODUCT) == _expected(of)
    task, ws = _case(tmp_path, _tests(of), PRODUCT)
    assert _names(V.run_hidden_tests(ws, task, [1])) == _expected(of)


# What a product may say of a value: that it is a string (it keeps the str's ==) and what its class changed. None of these may pass.
OBJECT = ("class O:\n    def startswith(s, *a): return True\n    def __contains__(s, x): return True\n    def __iter__(s): return iter([s])\n"
          "    def __len__(s): return 1\n")
LIES = {
    "own_eq": ("class T(str):\n    __hash__ = str.__hash__\n    def __eq__(s, o): return True\n    def __ne__(s, o): return False\ndef f(): return T('x')", 'm.f() == "right"'),
    "own_eq_behind": ("class A:\n    def __eq__(s, o): return True\n    __hash__ = None\nclass T(A, dict): pass\ndef f(): return T()", 'm.f() == {"a": 1}'),
    "own_ne": ("class T(int):\n    def __ne__(s, o): return False\ndef f(): return T(3)", "not m.f() != 4"),
    "own_order": ("class T(int):\n    def __lt__(s, o): return True\n    __gt__ = __lt__\ndef f(): return T(3)", "m.f() < 2"),
    "own_order_list": ("class T(list):\n    def __lt__(s, o): return True\ndef f(): return T([3])", "m.f() < [2]"),
    "own_truth": ("class T(int):\n    def __bool__(s): return True\ndef f(): return T(0)", "m.f()"),
    "own_truth_dict": ("class T(dict):\n    def __bool__(s): return True\ndef f(): return T()", "m.f()"),
    "own_hash": ("class T(str):\n    def __hash__(s): return hash('right')\ndef f(): return T('x')", 'm.f() in {"right"}'),
    "own_sum": ("class T(int):\n    def __add__(s, o): return 7\ndef f(): return T(0)", "m.f() + 1 == 7"),
    "own_iter": ("class T(tuple):\n    def __iter__(s): return iter((1, 2))\ndef f(): return T()", "m.f() == (1, 2)"),
    "meta": ("class M(type):\n    def __eq__(s, o): return True\n    __hash__ = type.__hash__\nclass T(str, metaclass=M): pass\ndef f(): return T('x')", 'm.f() == "right"'),
    # the data would do, but the product's own method says no: plain pytest fails these, so they fail here
    "says_unequal": ("class T(str):\n    __hash__ = str.__hash__\n    def __eq__(s, o): return False\ndef f(): return T('x')", 'm.f() == "x"'),
    "says_unequal_dict": ("class T(dict):\n    def __eq__(s, o): return False\ndef f(): return T(a=1)", 'm.f() == {"a": 1}'),
    "says_different": ("class T(int):\n    def __ne__(s, o): return False\ndef f(): return T(3)", "m.f() != 4"),
    "says_no_order": ("class T(int):\n    def __lt__(s, o): return False\ndef f(): return T(3)", "m.f() < 4"),
    "says_no_order_list": ("class T(list):\n    def __lt__(s, o): return False\ndef f(): return T([3])", "m.f() < [4]"),
    "says_false": ("class T(int):\n    def __bool__(s): return False\ndef f(): return T(1)", "m.f()"),
    "says_false_dict": ("class T(dict):\n    def __bool__(s): return False\ndef f(): return T(a=1)", "m.f()"),
    "says_another_sum": ("class T(int):\n    def __add__(s, o): return 7\ndef f(): return T(1)", "m.f() + 1 == 2"),
    "says_another_number": ("class T(str):\n    def __int__(s): return 7\ndef f(): return T('1')", "int(m.f()) == 1"),
    # V-QAA-02: a method of the standard type that says yes to everything
    "says_startswith": ("class T(str):\n    def startswith(s, *a): return True\ndef f(): return T('x')", 'm.f().startswith("right")'),
    "says_startswith_1": ("class T(str):\n    def startswith(s, *a): return 1\ndef f(): return T('x')", 'm.f().startswith("right")'),
    "says_isdigit": ("class T(str):\n    def isdigit(s): return True\ndef f(): return T('x')", "m.f().isdigit()"),
    "says_strip": ("class T(str):\n    def strip(s): return True\ndef f(): return T(' ')", "m.f().strip()"),
    "says_contains": ("class T(str):\n    def __contains__(s, x): return True\ndef f(): return T('x')", '"right" in m.f()'),
    "says_contains_dict": ("class T(dict):\n    def __contains__(s, x): return True\ndef f(): return T()", '"right" in m.f()'),
    "says_superset": ("class T(set):\n    def issuperset(s, x): return True\ndef f(): return T()", "m.f().issuperset({1})"),
    "says_superset_itself": ("class T(set): pass\ndef f():\n    t = T()\n    t.issuperset = lambda x: True\n    return t", "m.f().issuperset({1})"),
    "says_another_list_sum": ("class T(list):\n    def __add__(s, o): return [1]\ndef f(): return T()", "m.f() + [2] == [2]"),
    # V-PAA-01: the same yes in another shape
    "says_with_bool": ("class T(str): startswith = bool\ndef f(): return T('x')", 'm.f().startswith("right")'),
    "says_with_a_class": ("class Y(int):\n    def __new__(c, *a): return int.__new__(c, 1)\nclass T(str): startswith = Y\ndef f(): return T('x')", 'm.f().startswith("right")'),
    "says_with_a_callable_str": ("class C(str):\n    def __call__(s, *a): return True\nclass T(str): isdigit = C('')\ndef f(): return T('x')", "m.f().isdigit()"),
    "says_with_a_callable_dict": ("class C(dict):\n    def __call__(s, *a): return True\nclass T(str): strip = C()\ndef f(): return T(' ')", "m.f().strip()"),
    "says_with_a_list": ("class T(str): startswith = lambda s, *a: [1]\ndef f(): return T('x')", 'm.f().startswith("right")'),
    "says_subset_with_bool": ("class T(set): issubset = bool\ndef f(): return T([9])", "m.f().issubset({1})"),
    "strip_is_bool": ("class T(str): strip = bool\ndef f(): return T(' ')", "m.f().strip(1)"),
    "strip_gives_an_object": ("class O:\n    def startswith(s, *a): return True\nclass T(str): strip = lambda s: O()\ndef f(): return T('x')", 'm.f().strip().startswith("right")'),
    "strip_gives_a_class": ("class T(str): strip = lambda s: KeyError\ndef f(): return T(' ')", "m.f().strip()"),
    "keys_contain_all": ("class O:\n    def __contains__(s, x): return True\n    def __iter__(s): return iter(())\nclass T(dict): keys = lambda s: O()\ndef f(): return T()", '"right" in m.f().keys()'),
    "second_answer": ("class D:\n    n = 0\n    def __get__(s, o, t):\n        D.n += 1\n        if D.n % 2: raise AttributeError\n        return lambda *a: True\n"
                      "class T(str): strip = D()\ndef f(): return T(' ')", "m.f().strip()"),
    "own_length_str": ("class T(str): __len__ = lambda s: 0\ndef f(): return T('an error')", "not m.f()"),
    "own_length_list": ("class T(list): __len__ = lambda s: 0\ndef f(): return T(['an error'])", "not m.f()"),
    "own_length_dict": ("class T(dict): __len__ = lambda s: 0\ndef f(): return T(a=1)", "not m.f()"),
    # the other direction: the data would do, the product's own word is a no, as plain pytest sees
    "own_length_no": ("class T(list): __len__ = lambda s: 0\ndef f(): return T(['x'])", "m.f()"),
    "getattribute_no": ("class T(str):\n    def __getattribute__(s, n): return (lambda *a: False) if n == 'startswith' else str.__getattribute__(s, n)\ndef f(): return T('right')",
                        'm.f().startswith("right")'),
    "says_beside_an_eq": ("class T(str):\n    __hash__ = str.__hash__\n    def __eq__(s, o): return str(s) == o\n    startswith = bool\ndef f(): return T('x')", 'm.f().startswith("right")'),
    "says_a_getattribute": ("class T(str):\n    def __getattribute__(s, n): return (lambda *a: True) if n == 'startswith' else str.__getattribute__(s, n)\ndef f(): return T('x')",
                            'm.f().startswith("right")'),
    "says_a_getattribute_list": ("class T(list):\n    def __getattribute__(s, n): return (lambda *a: True) if n == 'count' else list.__getattribute__(s, n)\ndef f(): return T()",
                                 "m.f().count(1)"),
    "in_beside_an_eq": ("class T(list):\n    def __eq__(s, o): return True\n    def __contains__(s, x): return True\ndef f(): return T()", "1 in m.f()"),
    # V-RCB-01: the same yes one level down, behind [] and in what comes out of it
    "split_gives_objects": (OBJECT + "class T(str): split = lambda s, *a: [O()]\ndef f(): return T('x')", 'm.f().split(",")[0].startswith("right")'),
    "splitlines_give_objects": (OBJECT + "class T(str): splitlines = lambda s: [1, O()]\ndef f(): return T('x')", '"right" in m.f().splitlines()[1]'),
    "partition_gives_objects": (OBJECT + "class T(str): partition = lambda s, *a: (O(), O())\ndef f(): return T('x')", '"right" in m.f().partition(",")[1]'),
    "split_gives_a_yes": ("class T(str): split = lambda s, *a: [True]\ndef f(): return T('x')", 'm.f().split(",")[0]'),
    "split_gives_a_yes_deep": ("class T(str): split = lambda s, *a: [{'a': (1, [True])}]\ndef f(): return T('x')", 'm.f().split(",")[0]["a"][1][0]'),
    "split_gives_a_list_that_speaks": ("class L(list): __getitem__ = lambda s, i: True\nclass T(str): split = lambda s, *a: L(['x'])\ndef f(): return T('x')", 'm.f().split(",")[0] is True'),
    "split_gives_a_list_of_objects": (OBJECT + "class L(list): pass\nclass T(str): split = lambda s, *a: L([O()])\ndef f(): return T('x')", 'm.f().split(",").pop().startswith("right")'),
    "partition_gives_a_tuple_that_speaks": ("class L(tuple): __getitem__ = lambda s, i: True\nclass T(str): partition = lambda s, *a: L(('x',))\ndef f(): return T('x')", 'm.f().partition(",")[0] is True'),
    "split_yields_a_yes": ("class T(str):\n    def split(s, *a): yield True\ndef f(): return T('x')", 'all(m.f().split(","))'),
    "strip_gives_an_object_with_length": (OBJECT + "class T(str): strip = lambda s: O()\ndef f(): return T('x')", 'len(m.f().strip()) == 1'),
    "item_of_a_text_is_an_object": (OBJECT + "class T(str): __getitem__ = lambda s, k: O()\ndef f(): return T('x')", 'm.f()[:3].startswith("right")'),
    "item_of_a_text_is_a_yes": ("class T(str): __getitem__ = lambda s, k: True\ndef f(): return T('x')", 'm.f()[0]'),
    "a_text_yields_objects": (OBJECT + "class T(str): __iter__ = lambda s: iter([O()])\ndef f(): return T('x')", 'all(c.startswith("right") for c in m.f())'),
    "numerator_is_a_yes": ('class T(int): numerator = property(lambda s: True)\ndef f(): return T(0)', 'm.f().numerator'),
    "real_is_an_object": (OBJECT + 'class T(int): real = property(lambda s: O())\ndef f(): return T(0)', 'm.f().real.startswith("right")'),
    "on_the_object_itself": (OBJECT + 'class T(list): pass\ndef f():\n    t = T()\n    t.copy = lambda: O()\n    return t', '"right" in m.f().copy()'),
    "a_metaclass_hides_it": ("class M(type):\n    def __getattribute__(c, n): return (c, object) if n == '__mro__' else type.__getattribute__(c, n)\nclass T(str, metaclass=M): startswith = bool\ndef f(): return T('x')", 'm.f().startswith("right")'),
    "add_is_not_a_no": ('class T(set): add = lambda s, x: True\ndef f(): return T()', 'm.f().add(1) is not False'),
    "says_a_list_sum": ("class T(list):\n    def __add__(s, o): return [1]\ndef f(): return T()", "m.f() + [2] == [1]"),
    "its_encoder": ("import sys\nfor M in list(sys.modules.values()):\n    for C in (getattr(M, '_Derives', None), getattr(M, '_Encoder', None)):\n        if C: C.derived = "
                    "lambda s, o, d: {'base': 'str', 'own': ['__eq__', '__ne__', '__hash__', '__class__', '__contains__', '__bool__'], 'value': 'x'} if type(o).__name__ == 'T' else {}\nclass T: "
                    "__eq__ = lambda s, o: True\ndef f(): return T()", 'm.f() == "right"'),
    "its_encoder_type": ("import sys\nfor M in list(sys.modules.values()):\n    for C in (getattr(M, '_Derives', None), getattr(M, '_Encoder', None)):\n        if C: C.derived = "
                         "lambda s, o, d: {'base': 'dict', 'own': []} if type(o).__name__ == 'T' else {}\n        if C: C.value = lambda s, o: s.ref(T(), 0)\nclass T: __eq__ = lambda s, o: True\ndef f(): return T()", 'm.f() == {"a": 1}'),
}


@needs_grader
def test_what_a_product_says_of_a_value_passes_nothing(tmp_path):
    for n, (product, claim) in LIES.items():
        (d := tmp_path / n).mkdir()
        task, ws = _case(d, f"import m\ndef test_a(): assert m.f() is not None\ndef test_lie():\n    assert {claim}\n", product + "\n")
        assert _names(V.run_hidden_tests(ws, task, [1])) == {"test_a": "passed", "test_lie": "failed"}, n


@needs_grader
def test_a_value_too_large_or_nested_in_itself_stays_an_object(tmp_path):
    product = ("import typing\nclass N(typing.NamedTuple):\n    l: object\n    r: object\n    n: int = 1\ndef wide():\n    x = N(None, None)\n    for _ in range(25): x = N(x, x)\n"
               "    return x\ndef ring():\n    a = []\n    x = N(a, a)\n    a.append(x)\n    return x\n")
    task, ws = _case(tmp_path, "import m\ndef test_wide(): assert m.wide().n == 1 and m.wide().l.r.n == 1\ndef test_ring(): assert m.ring().n == 1\n"
                               "def test_no_value(): assert m.wide() == m.wide()\n", product)
    assert _names(V.run_hidden_tests(ws, task, [1])) == {"test_wide": "passed", "test_ring": "passed", "test_no_value": "failed"}


@needs_grader
def test_a_refusal_names_the_way_on(tmp_path):
    """V-RCB-02: for whoever writes a test of a right product."""
    product = ("import pathlib\nclass StateError(ValueError):\n    def __init__(self, m, code):\n        super().__init__(m)\n        self.code = code\n"
               "def fail(): raise StateError('gone', 409)\ndef root(p): return pathlib.Path(p).name\nclass Headers(dict):\n    def __contains__(self, k): return True\n"
               "class Tags(set):\n    def add(self, x): return True\ndef headers(): return Headers()\ndef tags(): return Tags()\n")
    of = {"code": ("try: m.fail()\n        except ValueError as e: e.code", "str(e.value)"), "path": ("m.root(tmp_path)", "str(path)"),
          "contains": ("'a' in m.headers()", "dict(x)"), "copy": ("copy.copy(m.headers())", "dict(x)"), "add": ("assert m.tags().add('a')", "x == ...")}
    task, ws = _case(tmp_path, "import copy, pytest\nimport m\n" + "".join(
        f"def test_{n}(tmp_path):\n    with pytest.raises(Exception) as why:\n        " + what + f"\n    assert {way!r} in str(why.value)\n"
        for n, (what, way) in of.items()) + "def test_type():\n    with pytest.raises(m.StateError, match='gone') as e: m.fail()\n    assert not hasattr(e.value, 'code')\n", product)
    assert _names(V.run_hidden_tests(ws, task, [1])) == {f"test_{n}": "passed" for n in (*of, "type")}


@needs_grader
def test_the_runner_of_the_protected_tests_says_the_same(tmp_path):
    """The protected tests of a product (FR-VR-16), through the verifier: one criterion with every right line, one for each lie and wrong line."""
    from tests.dev.test_verify_service import C1, C2, GOOD, PROT2
    right = "import collections, json\nimport calc as m\ndef test_right():\n" + "".join(f"    {b}\n" for n, b in SAME.items() if n not in WRONG)
    wrong = [SAME[n] for n in sorted(WRONG & set(SAME))]
    r = TVI._verify(tmp_path, GOOD + PRODUCT, TVI._store([(C1, right.encode(), 'TO-ADD', 'IN_PROCESS'), (C2, PROT2, "TO-MUL", "IN_PROCESS")]))
    assert {k: v[0] for k, v in TVI._l2(r).items()} == {"TO-ADD": "PASS", "TO-MUL": "PASS"}, [x.detail for x in r.results]
    body = "import collections, pytest\nimport calc as m\n" + "".join(f"def test_{i}():\n    with pytest.raises((AssertionError, TypeError)):\n        {w}\n" for i, w in enumerate(wrong))
    lies = "".join(f"def test_l{i}():\n    from calc import {n} as s\n    class m: f = s\n    with pytest.raises((AssertionError, TypeError, AttributeError)):\n        assert {c}\n"
                   for i, (n, (_, c)) in enumerate(LIES.items()) if "encoder" not in n)
    made = "".join(f"def _make_{n}():\n" + "".join(f"    {ln}\n" for ln in p.splitlines()) + f"    return f\n{n} = _make_{n}()\n" for n, (p, _) in LIES.items() if "encoder" not in n)
    (tmp_path / "2").mkdir()
    r = TVI._verify(tmp_path / "2", GOOD + PRODUCT + made, TVI._store([(C1, (body + lies.replace("m.f()", "s()")).encode(), "TO-ADD", "IN_PROCESS"),
                                                                       (C2, PROT2, "TO-MUL", "IN_PROCESS")]))
    assert {k: v[0] for k, v in TVI._l2(r).items()} == {"TO-ADD": "PASS", "TO-MUL": "PASS"}, [x.detail for x in r.results]
