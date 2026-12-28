"""FR-EV-09, FR-VR-02: the hidden tests of the corpus refuse a product that breaks a sentence of its instructions (DEC28-17, FR-19-3), and
the reference keeps every one of them (FR-19-4). Each wrong product is the reference with one fault; the tests named beside it must be the
ones that fail. The controls are other right products: the hidden tests may not ask for more than the instructions say."""
import os
import subprocess
import sys
from pathlib import Path

import pytest
from test_grader_isolation import needs_grader

from asmh.evals import validity as V
from asmh.evals.corpus import apply_solution, load_task, materialise_start

CORPUS = Path(__file__).resolve().parents[2] / "evals/corpus"
NOTES, KEYED, BUCKET = "notes/service.py", "ratelimit/keyed.py", "ratelimit/bucket.py"
RELEASE_1, RELEASE_2, RELEASE_3 = (f"step-{n}/test_release{n}.py::" for n in (1, 2, 3))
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
# other right products: (task, step, file, [(old, new)])
RIGHT = {
    "reference-notes-1": ("notes-saas", 1, NOTES, []), "reference-notes-2": ("notes-saas", 2, NOTES, []),
    "reference-notes-3": ("notes-saas", 3, NOTES, []), "reference-limiter-1": ("rate-limiter", 1, BUCKET, []),
    "reference-limiter-2": ("rate-limiter", 2, BUCKET, []), "reference-limiter-3": ("rate-limiter", 3, BUCKET, []),
    "titles-lowered-not-folded": ("notes-saas", 3, NOTES, [("casefold()", "lower()")]),
    "other-ids": ("notes-saas", 3, NOTES, [('f"n{next(self._ids)}"', 'f"note-{next(self._ids):08d}"')]),
    "tokens-refused-by-setattr": ("rate-limiter", 3, BUCKET, [
        ("    def _refill(self):\n", "    def __setattr__(self, name, value):\n        if name == \"tokens\":\n"
         "            raise AttributeError(\"read-only\")\n        object.__setattr__(self, name, value)\n\n    def _refill(self):\n")]),
    "tokens-worked-out-when-read": ("rate-limiter", 3, BUCKET, [
        ("        self._refill()\n        return self._tokens\n",
         "        return min(self.capacity * 1.0, self._tokens + (self._clock() - self._last) * self.rate)\n")]),
}


def _product(where, task_id, step, file, changes):
    task, ws = load_task(CORPUS / task_id), where / "ws"
    materialise_start(task, ws, where / "cache")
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


@pytest.mark.parametrize("name", WRONG)
def test_a_product_that_breaks_a_sentence_of_the_instructions_fails(name, tmp_path):
    task_id, step, file, changes, tests = WRONG[name]
    task, ws = _product(tmp_path, task_id, step, file, changes)
    assert _failed(task, ws, step) == tests


@pytest.mark.parametrize("name", RIGHT)
def test_every_right_product_passes(name, tmp_path):
    task_id, step, file, changes = RIGHT[name]
    task, ws = _product(tmp_path, task_id, step, file, changes)
    assert _failed(task, ws, step) == set()


@needs_grader
@pytest.mark.parametrize("name", [*WRONG, *RIGHT])
def test_the_separated_grader_says_the_same(name, tmp_path):
    """What counts for a score: the tests in one process and the product in another, where setting an attribute and the type of a number
    have to come across."""
    task_id, step, file, changes, *tests = (WRONG | RIGHT)[name]
    task, ws = _product(tmp_path, task_id, step, file, changes)
    got = V.run_hidden_tests(ws, task, list(range(1, step + 1)))
    assert {i for i, outcome in got.items() if outcome != "passed"} == set().union(*tests)
