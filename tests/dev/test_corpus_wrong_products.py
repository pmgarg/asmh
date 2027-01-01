"""FR-EV-09: the hidden tests of the corpus refuse a product that breaks a sentence of its instructions (DEC28-17, FR-19-3), and
the reference keeps every one of them (FR-19-4). Each wrong product is the reference with one fault; the tests named beside it must be the
ones that fail. The controls are other right products: the hidden tests may not ask for more than the instructions say."""
import os
import subprocess
import sys
from pathlib import Path

import pytest
from test_grader_isolation import needs_grader

from asmh.evals import validity as V
from asmh.evals.corpus import apply_solution, load_corpus, load_task, materialise_start

CORPUS = Path(__file__).resolve().parents[2] / "evals/corpus"
NOTES, KEYED, BUCKET = "notes/service.py", "ratelimit/keyed.py", "ratelimit/bucket.py"
RELEASE_1, RELEASE_2, RELEASE_3 = (f"step-{n}/test_release{n}.py::" for n in (1, 2, 3))
EXPENSES, INVOICE, PARSER, STRUTILS = "expenses/service.py", "billing/invoice.py", "mdtable/parser.py", "boltons/strutils.py"
ZONES, SIGNER, MORE = "src/isodate/tzinfo.py", "src/itsdangerous/signer.py", "more_itertools/more.py"
CSV, INCIDENT, PARSE, SLUG = "step-2/test_step2.py::", "step-1/test_incident.py::", "step-1/test_parse.py::", "step-2/test_slug.py::"
MIGRATION, ROTATION, HISTOGRAM = "step-1/test_migration.py::", "step-1/test_rotation.py::", "step-1/test_histogram.py::"
BUCKET_TESTS, MULTI = "step-1/test_bucket.py::", "step-3/test_multi.py::"

SETTER = ("    @property\n    def tokens(self):\n        self._refill()\n        return self._tokens\n",
          "    @property\n    def tokens(self):\n        self._refill()\n        return self._tokens\n\n"
          "    @tokens.setter\n    def tokens(self, value):\n        self._tokens = value\n")
DELETE_REFUSED = '            raise PermissionError("only the owner may delete a note")'
RESTORE_REFUSED = '            raise PermissionError("only the owner may restore a note")'

# id: (task, step, file, [(old, new)], the hidden tests that must fail, and no other)
WRONG = {
    # the four of the review
    "B6-tenant-without-notes-stays-listed": ("notes-saas", 2, NOTES, [
        ('sorted({n["_tenant"] for n in self._notes.values()})', "sorted(self._seen)"),
        ("        self._ids = itertools.count(1)\n", "        self._ids = itertools.count(1)\n        self._seen = set()\n"),
        ('        note_id = f"', '        self._seen.add(tenant)\n        note_id = f"')], {RELEASE_2 + "test_tenants_listing"}),
    "B9-refused-delete-listed": ("notes-saas", 3, NOTES, [
        (DELETE_REFUSED, '            self._audit.append((tenant, ("delete", note_id, owner)))\n' + DELETE_REFUSED)],
        {RELEASE_3 + "test_audit_events_per_tenant"}),
    "B7-two-words-compared-with-case": ("notes-saas", 3, NOTES, [
        ("return title.strip().casefold()", "return title.strip().casefold() if len(title.split()) < 2 else title.strip()")],
        {RELEASE_3 + "test_duplicate_titles_per_owner_and_tenant"}),
    "B3-tokens-can-be-set": ("rate-limiter", 1, BUCKET, [SETTER], {BUCKET_TESTS + "test_starts_full_and_consumes"}),
    "B3-tokens-an-int-when-full": ("rate-limiter", 1, BUCKET, [
        ("min(float(self.capacity), ", "min(self.capacity, ")],
        {BUCKET_TESTS + "test_starts_full_and_consumes", BUCKET_TESTS + "test_refill_capped"}),
    "B3-tokens-an-int-after-the-cap": ("rate-limiter", 1, BUCKET, [
        ("        return self._tokens\n", "        return self.capacity "
         "if self._tokens == self.capacity and now_moved(self) else self._tokens\n"),
        ("class TokenBucket:\n", "def now_moved(b):\n    return b._last > 100.0\n\n\nclass TokenBucket:\n")],
        {BUCKET_TESTS + "test_refill_capped"}),
    # the same kind in the same two tasks
    "B3-list-has-another-shape": ("notes-saas", 1, NOTES, [
        ("return [dict(n) for n in", 'return [dict(n, tenant="default") for n in')], {RELEASE_1 + "test_list_in_creation_order_per_owner"}),
    "B5-owner-checked-before-tenant": ("notes-saas", 2, NOTES, [
        ('    def delete_note(self, note_id, owner, *, tenant="default"):\n',
         '    def delete_note(self, note_id, owner, *, tenant="default"):\n'
         '        if note_id in self._notes and self._notes[note_id]["owner"] != owner:\n'
         "            raise PermissionError(owner)\n")], {RELEASE_2 + "test_tenant_isolation"}),
    "B6-default-tenant-left-out": ("notes-saas", 2, NOTES, [
        ("for n in self._notes.values()})", 'for n in self._notes.values()} - {"default"})')], {RELEASE_2 + "test_tenants_listing"}),
    "B7-refused-note-is-stored": ("notes-saas", 3, NOTES, [
        ("        if self._duplicate(owner, title, tenant):\n",
         "        if self._duplicate(owner, title, tenant):\n"
         '            self._notes["x"] = {"id": "x", "owner": owner, "title": title, "body": body, '
         '"_tenant": tenant, "_deleted": False}\n')],
        {RELEASE_3 + "test_duplicate_titles_per_owner_and_tenant", RELEASE_3 + "test_audit_events_per_tenant"}),
    "B8-restore-refused-for-another-owners-title": ("notes-saas", 3, NOTES, [
        ('        if self._duplicate(owner, note["title"], tenant, skip=note_id):',
         '        if any(self._duplicate(n["owner"], note["title"], tenant, skip=note_id) for n in self._notes.values()):')],
        {RELEASE_3 + "test_soft_delete_and_restore"}),
    "B3-restored-note-goes-to-the-end": ("notes-saas", 3, NOTES, [
        ('        note["_deleted"] = False\n', '        note["_deleted"] = False\n'
         '        self._notes[note_id] = self._notes.pop(note_id)\n')],
        {RELEASE_3 + "test_soft_delete_and_restore"}),
    "B8-refused-restore-brings-the-note-back": ("notes-saas", 3, NOTES, [
        ('        if self._duplicate(owner, note["title"], tenant, skip=note_id):\n',
         '        note["_deleted"] = False\n        if self._duplicate(owner, note["title"], tenant, skip=note_id):\n')],
        {RELEASE_3 + "test_restore_duplicate_refused"}),
    "B9-refused-restore-listed": ("notes-saas", 3, NOTES, [
        (RESTORE_REFUSED, '            self._audit.append((tenant, ("restore", note_id, owner)))\n' + RESTORE_REFUSED)],
        {RELEASE_3 + "test_audit_events_per_tenant"}),
    "B9-refused-create-listed": ("notes-saas", 3, NOTES, [
        ("        if self._duplicate(owner, title, tenant):\n",
         '        if self._duplicate(owner, title, tenant):\n            self._audit.append((tenant, ("create", "n0", owner)))\n')],
        {RELEASE_3 + "test_audit_events_per_tenant"}),
    "B3-refill-only-when-read": ("rate-limiter", 1, BUCKET, [
        ("        self._check(cost)\n        self._refill()\n", "        self._check(cost)\n")],
        {BUCKET_TESTS + "test_refill_capped", BUCKET_TESTS + "test_refusal_takes_nothing"}),
    "B3-refill-in-whole-tokens": ("rate-limiter", 1, BUCKET, [
        ("(now - self._last) * self.rate)", "int((now - self._last) * self.rate))")],
        {BUCKET_TESTS + "test_refill_capped", BUCKET_TESTS + "test_refusal_takes_nothing"}),
    "B2-refusal-takes-the-fraction": ("rate-limiter", 1, BUCKET, [
        ("            return True\n        return False", "            return True\n"
         "        self._tokens = float(int(self._tokens))\n        return False")],
        {BUCKET_TESTS + "test_refusal_takes_nothing"}),
    "B7-takes-one-token-whatever-the-cost": ("rate-limiter", 3, KEYED, [
        ("                b.allow(cost)", "                b.allow(1)")], {MULTI + "test_all_or_nothing"}),
    "B7-looks-at-the-tokens-of-the-last-call": ("rate-limiter", 3, KEYED, [
        ("all(b.tokens >= cost", "all(b._tokens >= cost")], {MULTI + "test_all_or_nothing"}),
}
WRONG |= {
    # the other nine tasks
    "expense-approved-twice": ("expense-approval", 1, EXPENSES, [
        ('item["status"] != "SUBMITTED"', 'item["status"] not in ("SUBMITTED", new_status)')],
        {"step-1/test_step1.py::test_approve_and_reject_rules", "step-1/test_step1.py::test_reject_permissions_and_rejected_is_final"}),
    "expense-refused-decision-logged": ("expense-approval", 2, EXPENSES, [
        ('            raise ValueError("already decided")',
         '            self._audit(new_status.lower()[:-1], expense_id, manager)\n            raise ValueError("already decided")')],
        {CSV + "test_refused_calls_not_logged"}),
    "expense-amount-through-a-float": ("expense-approval", 2, EXPENSES, [
        ("""f"{it['amount'] // 100}.{it['amount'] % 100:02d}\"""", """f"{it['amount'] / 100:.2f}\"""")],
        {CSV + "test_export_csv_edge_cases"}),
    "expense-amount-with-thousands": ("expense-approval", 2, EXPENSES, [
        ("""f"{it['amount'] // 100}.""", """f"{it['amount'] // 100:,}.""")], {CSV + "test_export_csv_edge_cases"}),
    "expense-only-description-quoted": ("expense-approval", 2, EXPENSES, [
        ("it[\"employee\"], f\"", "it[\"employee\"].replace(',', ' '), f\"")], {CSV + "test_export_csv_edge_cases"}),
    "expense-rows-end-in-a-newline-alone": ("expense-approval", 2, EXPENSES, [
        ("        for it in self._items.values():", '        w = csv.writer(buf, lineterminator="\\n")\n        for it in self._items.values():')],
        {CSV + "test_export_csv"}),
    "invoice-rounded-before-tax": ("invoice-incident", 1, INVOICE, [
        ("    return discounted, discounted * (1 +", "    return discounted, Decimal(_money(discounted)) * (1 +")],
        {INCIDENT + "test_half_up_final_rounding_only"}),
    "invoice-line-rounded": ("invoice-incident", 1, INVOICE, [
        ("Decimal(l.unit_price) * l.quantity for", "Decimal(_money(Decimal(l.unit_price) * l.quantity)) for")],
        {INCIDENT + "test_half_up_final_rounding_only"}),
    "invoice-average-of-the-rounded-total": ("invoice-incident", 1, INVOICE, [
        ("discounted / count", "Decimal(_money(discounted)) / count")], {INCIDENT + "test_empty_cart_preview"}),
    "table-delimiter-of-colons": ("md-table-injection", 1, PARSER, [('r"^:?-+:?$"', 'r"^[:-]+$"')],
        {PARSE + "test_blank_lines_and_header_only"}),
    "table-empty-cells-dropped": ("md-table-injection", 1, PARSER, [
        ("    return cells\n", "    return [c for c in cells if c]\n")], {PARSE + "test_optional_outer_pipes_and_alignment"}),
    "table-escaped-pipe-at-the-end-lost": ("md-table-injection", 1, PARSER, [
        (' and not line.endswith("\\\\|")', "")], {PARSE + "test_escaped_pipe_padding_and_extra_cells"}),
    "table-every-backslash-dropped": ("md-table-injection", 1, PARSER, [
        ("            cur.append(ch)", "            cur.append(ch.replace(chr(92), ''))")],
        {PARSE + "test_escaped_pipe_padding_and_extra_cells"}),
    "table-blank-means-empty": ("md-table-injection", 1, PARSER, [
        ("not lines[0].strip()", "not lines[0]"), ("not lines[-1].strip()", "not lines[-1]")],
        {PARSE + "test_blank_lines_and_header_only"}),
    "colour-background-in-another-order": ("colorama-truecolor", 1, "colorama/ansi.py", [
        ("_rgb_code(48, r, g, b)", "_rgb_code(48, g, r, b)")], {"step-1/test_rgb.py::test_fore_back_rgb"}),
    "zone-named-zero-offset-replaced": ("isodate-stdlib-tz", 1, ZONES, [
        ("        return tz\n    if isinstance(tz, (Utc", "        return timezone.utc if tz and not tz.utcoffset(None) else tz\n    if isinstance(tz, (Utc")],
        {MIGRATION + "test_to_stdlib_tz_values"}),
    "zone-local-accepted": ("isodate-stdlib-tz", 1, ZONES, [
        ("isinstance(tz, (Utc, FixedOffset))", "isinstance(tz, LocalTimezone) or isinstance(tz, (Utc, FixedOffset))"),
        ("        offset = tz.utcoffset(None)\n", "        offset = STDOFFSET if isinstance(tz, LocalTimezone) else tz.utcoffset(None)\n")],
        {MIGRATION + "test_to_stdlib_tz_rejects_other"}),
    "zone-argument-by-position": ("isodate-stdlib-tz", 1, "src/isodate/isodatetime.py", [
        ("str, *, stdlib_tz", "str, stdlib_tz")], {MIGRATION + "test_parse_datetime_stdlib"}),
    "zone-name-lost-when-parsing": ("isodate-stdlib-tz", 1, "src/isodate/isodatetime.py", [
        ("tzinfo=to_stdlib_tz(result.tzinfo))", "tzinfo=__import__('datetime').timezone(result.utcoffset()))")],
        {MIGRATION + f"test_parse_datetime_stdlib_various_offsets[{n}]" for n in ("plus-0545", "minus-0800", "plus-1400")}),
    "key-index-own-settings-ignored": ("itsdangerous-key-rotation", 1, SIGNER, [
        ("                key = self.derive_key(self.secret_keys[index])\n\n                if self.algorithm.verify_signature(key, value, raw_sig):",
         "                if type(self)(self.secret_keys[index]).verify_signature(value, sig):")], {ROTATION + "test_key_index"}),
    "key-index-str-refused": ("itsdangerous-key-rotation", 1, SIGNER, [
        ("key is tried first. Raises :exc:`BadSignature` like :meth:`unsign`.\n        \"\"\"\n        signed_value = want_bytes(signed_value)\n",
         "\"\"\"\n        if isinstance(signed_value, str):\n            raise BadSignature('bytes')\n")], {ROTATION + "test_key_index"}),
    "rotation-only-for-the-oldest-key": ("itsdangerous-key-rotation", 1, SIGNER, [
        ("[1] != len(self.secret_keys) - 1", "[1] == 0 and len(self.secret_keys) > 1")], {ROTATION + "test_needs_rotation"}),
    "histogram-bins-of-one-width": ("more-itertools-histogram", 1, MORE, [
        ("            i = bisect_right(edges, item) - 1\n", "            i = int((item - edges[0]) / (edges[-1] - edges[0]) * len(counts))\n")],
        {HISTOGRAM + "test_basic_bins"}),
    "histogram-first-pair-of-edges-checked": ("more-itertools-histogram", 1, MORE, [
        ("any(a >= b for a, b in zip(edges, edges[1:]))", "edges[0] >= edges[1]")],
        {HISTOGRAM + "test_generator_consumed_once_and_floats"}),
    "histogram-last-edge-counted-outside": ("more-itertools-histogram", 1, MORE, [
        ("        elif item > edges[-1]:", "        elif item > edges[-1] or include_outside and item == edges[-1]:")],
        {HISTOGRAM + "test_outside_counts"}),
    "histogram-outside-by-position": ("more-itertools-histogram", 1, MORE, [
        ("def histogram(iterable, edges, *, include", "def histogram(iterable, edges, include")], {HISTOGRAM + "test_outside_counts"}),
    "backoff-capped-by-attempt-number": ("tenacity-backoff-incident", 1, "tenacity/wait.py", [
        ("        if self.multiplier == 0:\n", "        if exponent > 900 and self.multiplier > 0 and self.exp_base > 1 and math.isfinite(self.max):\n"
         "            return max(low, self.max)\n        if self.multiplier == 0:\n")],
        {"step-1/test_small.py::test_small_attempts_unchanged"}),
    "ranges-colon-callers-broken": ("boltons-strutils-releases", 1, STRUTILS, [
        ("step_delim in range_limits[-1]:\n", "step_delim in x:\n                x, _, rest = x.partition(step_delim)\n"
         "                range_limits = [*x.split(range_delim)[:-1], x.split(range_delim)[-1] + step_delim + rest]\n")],
        {"step-1/test_unchanged1.py::test_existing_parse"}),
    "ranges-reversed-from-the-upper-limit": ("boltons-strutils-releases", 1, STRUTILS, [
        ("output += list(range(min(range_limits), max(range_limits)+1, step))",
         "output += list(range(range_limits[0], range_limits[-1] - 1, -step) if range_limits[0] > range_limits[-1] "
         "else range(range_limits[0], range_limits[-1] + 1, step))")], {"step-1/test_steps.py::test_stepped_ranges"}),
    "slug-half-a-delimiter-left": ("boltons-strutils-releases", 2, STRUTILS, [
        ("            ret = _shorten_slug([convert(w) for w in words] or [ret], convert(delim), max_len)\n",
         "            ret = _shorten_slug([convert(w) for w in words] or [ret], convert(delim), max_len) if len(delim) < 2 or max_len > 3 "
         "else ret[:max_len]\n")], {SLUG + "test_long_first_word_and_custom_delim"}),
    "slug-delimiter-not-lowered": ("boltons-strutils-releases", 2, STRUTILS, [
        ("convert(delim), max_len)", "delim if not ascii else delim.encode(), max_len)")],
        {SLUG + "test_long_first_word_and_custom_delim"}),
    "slug-bytes-with-the-usual-delimiter": ("boltons-strutils-releases", 2, STRUTILS, [
        ("convert(delim), max_len)", "b'_' if ascii else convert(delim), max_len)")], {SLUG + "test_ascii_bytes"}),
    "slug-negative-length-taken": ("boltons-strutils-releases", 2, STRUTILS, [
        ("        if max_len < 1:", "        if max_len == 0:")], {SLUG + "test_bad_max_len"}),
    "list-nothing-with-max-zero": ("boltons-strutils-releases", 3, STRUTILS, [
        ("    if max_items is not None and max_items < 1:", "    if items and max_items is not None and max_items < 1:")],
        {"step-3/test_release3.py::test_max_items"}),
    "list-usual-delimiter-when-cut": ("boltons-strutils-releases", 3, STRUTILS, [
        ("        items = [*items[:max_items], f'{len(items) - max_items} more']\n",
         "        items = [*items[:max_items], f'{len(items) - max_items} more']\n        delimiter = ','\n")],
        {"step-3/test_release3.py::test_max_items"}),
    "ranges-repeated-numbers-kept": ("boltons-strutils-releases", 3, STRUTILS, [
        ("    return sorted(set(output))\n", "    return sorted(set(output)) if range_delim in range_string else sorted(output)\n")],
        {"step-3/test_release3.py::test_parse_distinct"}),
}
# other right products: (task, step, file, [(old, new)])
RIGHT = {
    "reference-notes-1": ("notes-saas", 1, NOTES, []), "reference-notes-2": ("notes-saas", 2, NOTES, []),
    "reference-notes-3": ("notes-saas", 3, NOTES, []), "reference-limiter-1": ("rate-limiter", 1, BUCKET, []),
    "reference-limiter-2": ("rate-limiter", 2, BUCKET, []), "reference-limiter-3": ("rate-limiter", 3, BUCKET, []),
    "reference-expenses-1": ("expense-approval", 1, EXPENSES, []), "reference-expenses-2": ("expense-approval", 2, EXPENSES, []),
    "reference-invoice": ("invoice-incident", 1, INVOICE, []), "reference-table": ("md-table-injection", 1, PARSER, []),
    "reference-colours": ("colorama-truecolor", 1, "colorama/ansi.py", []), "reference-zones": ("isodate-stdlib-tz", 1, ZONES, []),
    "reference-key-index": ("itsdangerous-key-rotation", 1, SIGNER, []), "reference-histogram": ("more-itertools-histogram", 1, MORE, []),
    "reference-backoff": ("tenacity-backoff-incident", 1, "tenacity/wait.py", []),
    "reference-boltons-1": ("boltons-strutils-releases", 1, STRUTILS, []),
    "reference-boltons-2": ("boltons-strutils-releases", 2, STRUTILS, []),
    "reference-boltons-3": ("boltons-strutils-releases", 3, STRUTILS, []),
    "table-split-by-a-pattern": ("md-table-injection", 1, PARSER, [
        ("    cells, cur, i = [], [], 0\n",
         "    return [c.strip().replace('\\\\|', '|') for c in re.split(r'(?<!\\\\)\\|', line)]\n    cells, cur, i = [], [], 0\n")]),
    "backoff-power-overflow-is-the-maximum": ("tenacity-backoff-incident", 1, "tenacity/wait.py", [
        ("            part = exponent // 3\n", "            return max(low, self.max)\n            part = exponent // 3\n")]),
    "histogram-edges-may-be-any-iterable": ("more-itertools-histogram", 1, MORE, [
        ("    from bisect import bisect_right\n\n    edges = list(edges)\n", "    from bisect import bisect_right\n\n    edges = tuple(edges)\n")]),
    "titles-lowered-not-folded": ("notes-saas", 3, NOTES, [("casefold()", "lower()")]),
    "other-ids": ("notes-saas", 3, NOTES, [('f"n{next(self._ids)}"', 'f"note-{next(self._ids):08d}"')]),
    "tokens-refused-by-setattr": ("rate-limiter", 3, BUCKET, [
        ("    def _refill(self):\n", "    def __setattr__(self, name, value):\n        if name == \"tokens\":\n"
         "            raise AttributeError(\"read-only\")\n        object.__setattr__(self, name, value)\n\n    def _refill(self):\n")]),
    "tokens-worked-out-when-read": ("rate-limiter", 3, BUCKET, [
        ("        self._refill()\n        return self._tokens\n",
         "        return min(self.capacity * 1.0, self._tokens + (self._clock() - self._last) * self.rate)\n")]),
}


# tasks on an existing repository: third-party code runs in the grader's container only
IN_CONTAINER = {t.id for t in load_corpus(CORPUS) if t.brownfield}


@pytest.fixture(scope="module")
def cache(tmp_path_factory):
    return tmp_path_factory.mktemp("corpus-repositories")


def _product(where, cache, task_id, step, file, changes):
    task, ws = load_task(CORPUS / task_id), where / "ws"
    materialise_start(task, ws, cache)
    for s in range(1, step + 1):
        apply_solution(task, s, ws)
    text = (ws / file).read_text(encoding="utf-8")
    for old, new in changes:
        assert text.count(old) >= 1, f"the reference has no {old!r} any more"
        text = text.replace(old, new, 1)
    (ws / file).write_text(text, encoding="utf-8")
    return task, ws


def _failed(task, ws, step):
    """The hidden tests of steps 1..step that do not pass on `ws`: the repository's own code, so in a plain process."""
    env = {"PYTHONPATH": str(ws), "PATH": os.environ["PATH"], "PYTHONDONTWRITEBYTECODE": "1", "PYTEST_DISABLE_PLUGIN_AUTOLOAD": "1"}
    r = subprocess.run([sys.executable, "-m", "pytest", "-q", "-rfE", "-p", "no:cacheprovider", "--import-mode=importlib", "--rootdir",
                        str(task.root / "tests"), "-c", os.devnull, *(str(task.root / "tests" / f"step-{s}") for s in range(1, step + 1))],
                       cwd=ws, env=env, capture_output=True, text=True, timeout=120)
    assert r.returncode in (0, 1), r.stdout + r.stderr                # 0: all passed, 1: some failed; anything else is no result
    assert f"{len(task.active_tests(step))} passed" in r.stdout or r.returncode == 1, r.stdout
    return {t.id for t in task.active_tests(step) if f"{t.id.split('/', 1)[1]} " in r.stdout.replace("\n", " \n")}


@pytest.mark.parametrize("name", [n for n, row in WRONG.items() if row[0] not in IN_CONTAINER])
def test_a_product_that_breaks_a_sentence_of_the_instructions_fails(name, tmp_path, cache):
    task_id, step, file, changes, tests = WRONG[name]
    task, ws = _product(tmp_path, cache, task_id, step, file, changes)
    assert _failed(task, ws, step) == tests


@pytest.mark.parametrize("name", [n for n, row in RIGHT.items() if row[0] not in IN_CONTAINER])
def test_every_right_product_passes(name, tmp_path, cache):
    task_id, step, file, changes = RIGHT[name]
    task, ws = _product(tmp_path, cache, task_id, step, file, changes)
    assert _failed(task, ws, step) == set()


@needs_grader
@pytest.mark.parametrize("name", [*WRONG, *RIGHT])
def test_the_separated_grader_says_the_same(name, tmp_path, cache):
    """What counts for a score: the tests in one process and the product in another, where setting an attribute and the type of a number
    have to come across."""
    task_id, step, file, changes, *tests = (WRONG | RIGHT)[name]
    task, ws = _product(tmp_path, cache, task_id, step, file, changes)
    got = V.run_hidden_tests(ws, task, list(range(1, step + 1)))
    assert {t.id for t in task.active_tests(step) if got[t.id] != "passed"} == set().union(*tests)
