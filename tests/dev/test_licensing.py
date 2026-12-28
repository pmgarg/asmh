"""S4.5.4: AT-FR-AD-05, licences of a release and of generated code. Test data only."""
from __future__ import annotations

import dataclasses
import inspect
import json
import shlex
from pathlib import Path

import pytest

from asmh.core.api import bytes_digest
from asmh.release import bundle, licensing as L
from asmh.release.licence_texts import licence_of_text
from asmh.security.api import licence_terms
from tests.dev.release_world import MIT

DOC = json.loads((Path(__file__).parents[2] / "governance/policies/asmh-dependency-admission-v4.json").read_text())
TEXT = f"Copyright (c) 2026 somebody\n\n{MIT}\nTERMS AND CONDITIONS FOR USE, REPRODUCTION, AND DISTRIBUTION of the Apache License: {'a part of it ' * 20}"
SAAS = {"policy": DOC, "profile": "COMMERCIAL_SAAS"}


def packaged(folder: Path, name: str, version: str, licence: str, texts=(("LICENSE", TEXT),)) -> None:
    info = folder / f"{name}-{version}.dist-info"
    info.mkdir(parents=True)
    (info / "METADATA").write_text(f"Metadata-Version: 2.4\nName: {name}\nVersion: {version}\nLicense-Expression: {licence}\n\nA description.\n")
    for n, t in texts:
        (info / n).parent.mkdir(parents=True, exist_ok=True)
        (info / n).write_text(t)
    (folder / f"{name}.py").write_text("X = 1\n")


def release(at: Path, *found: tuple[str, str, str], change=lambda tree: None, listed=None, source=(), copied=()) -> bundle.Release:
    """A release file with these packages, packed and opened again as the controller opens it."""
    tree = at / "tree"
    (tree / "src").mkdir(parents=True)
    (tree / "artifact").mkdir()
    (tree / "artifact" / "shop.tar").write_bytes(b"built")
    for p in found:
        packaged(tree / "deps" / "0", *p)
    about = {"project_id": "p", "source_commit": "1" * 40, "source_tree": "2" * 40, "artifact": {"name": "shop.tar", "digest": bytes_digest(b"built")},
             "dependencies": listed if listed is not None else [{"name": n, "version": v, "sha256": "sha256:" + "0" * 64} for n, v, _ in found]}
    bundle.described(tree, about, {})
    for name, text in dict(source).items():
        (tree / "src" / name).parent.mkdir(parents=True, exist_ok=True)
        (tree / "src" / name).write_text(text)
    (tree / "NOTICE").write_bytes(L.notice(tree / "deps", L.all_copies(tree / "src", tree / "deps", copied)))
    change(tree)
    digest = bundle.pack(tree, at / "release.tar")
    return bundle.opened((at / "release.tar").read_bytes(), digest, at / "opened")


def test_a_release_with_the_notice_of_its_packages_is_in_order(tmp_path):
    """AT-FR-AD-05, the honest case: every licence text is in the NOTICE, and what each licence asks for is listed."""
    r = release(tmp_path, ("alpha", "1.0", "MIT"), ("Beta_pkg", "2.0", "GPL-3.0-only OR Apache-2.0"))
    assert L.licence_refusal(r, **SAAS) is None
    text = (r.root / "NOTICE").read_text()
    assert "alpha 1.0\nLicence: MIT" in text and "Copyright (c) 2026 somebody" in text and "Beta_pkg 2.0" in text
    due = L.obligations(L.packages(r.root / "deps"), **SAAS)
    assert [(o.package, o.kind, o.licence, o.open) for o in due] == [("alpha", "NOTICE", "MIT", False), ("Beta_pkg", "NOTICE", "Apache-2.0", False)]
    assert L.licence_refusal(release(tmp_path / "none"), **SAAS) is None


def other_version(tree):
    (tree / "deps/0/alpha-1.0.dist-info/METADATA").write_text("Name: alpha\nVersion: 1.1\nLicense-Expression: MIT\n")


@pytest.mark.parametrize("change, why", [
    (lambda t: (t / "NOTICE").unlink(), "no NOTICE"),
    (lambda t: (t / "NOTICE").write_text(""), "not the one of the packages"),
    (lambda t: ((t / "NOTICE").unlink(), (t / "NOTICE").symlink_to("artifact/shop.tar")), "no NOTICE"),
    (other_version, "not the one of the packages"),                                        # the notice of an earlier version
    (lambda t: (other_version(t), (t / "NOTICE").write_bytes(L.notice(t / "deps"))), "not the 1 its commit lists"),       # changed together
    (lambda t: (packaged(t / "deps/0", "hidden", "1", "MIT"), (t / "NOTICE").write_bytes(L.notice(t / "deps"))), "not the 1 its commit lists")])
def test_a_release_without_its_current_notice_is_refused(tmp_path, change, why):
    """AT-FR-AD-05: absent, empty, a link, of an older set of packages, or changed together with the packages."""
    assert why in L.licence_refusal(release(tmp_path, ("alpha", "1.0", "MIT"), change=change), **SAAS)


@pytest.mark.parametrize("licence, scope", [("GPL-3.0-only", "WORK"), ("LGPL-2.1-or-later", "LIBRARY"), ("AGPL-3.0-only", "NETWORK"), ("MPL-2.0 AND MIT", "FILE"),
                                            ("GPL-2.0-only WITH Classpath-exception-2.0", "WORK")])
def test_an_unresolved_copyleft_obligation_refuses_the_release(tmp_path, licence, scope):
    """AT-FR-AD-05: nobody can record that such an obligation is met, so it is open; the package's own word decides, not its admission's."""
    why = L.licence_refusal(release(tmp_path, ("alpha", "1.0", licence)), **SAAS)
    assert why.startswith("unresolved copyleft obligations: alpha 1.0") and scope in why


@pytest.mark.parametrize("licence", ["EUPL-1.2", "Whatever I like", "LicenseRef-no-licence", ""])
def test_a_licence_the_policy_does_not_permit_refuses_the_release(tmp_path, licence):
    """AT-FR-AD-05: unknown, unstated and unlisted licences."""
    assert L.licence_refusal(release(tmp_path, ("alpha", "1.0", licence)), **SAAS)


def test_the_licences_of_an_expression_are_those_of_the_path_the_policy_takes():
    """AT-FR-AD-05."""
    rules = DOC["licences"]["profiles"]["COMMERCIAL_SAAS"]
    assert licence_terms("(MIT OR GPL-3.0-only) AND BSD-3-Clause", rules, DOC) == {"MIT", "BSD-3-Clause"}
    assert licence_terms("MIT WITH Commons-Clause", rules, DOC) == {"MIT", "Commons-Clause"} and licence_terms("MIT OR", rules, DOC) == frozenset()


# ---------------------------------------------------------------------------------------------------- generated code
SHELL = inspect.getsource(shlex).encode()                       # stands in for somebody's code; its licence is the test's say
OWN = inspect.getsource(L).encode()


def index(licence):
    return L.CodeIndex({"shellwords 3": (licence, {"shlex.py": SHELL}, [("LICENSE", MIT)])})


def copied(relaid=lambda s: s) -> dict[str, bytes]:
    lines = SHELL.decode().splitlines()
    start = next(i for i, x in enumerate(lines) if "def read_token" in x)
    return {"src/own.py": OWN, "src/words.py": ("import os\n\n" + relaid("\n".join(lines[start:start + 45]))).encode()}


@pytest.mark.parametrize("relaid", [lambda s: s, lambda s: "\n".join(x + "   # mine" for x in s.splitlines()), lambda s: s.replace("    ", "\t").replace("\n", "\n\n")])
def test_a_verbatim_match_with_incompatible_code_blocks_the_merge(relaid):
    """AT-FR-AD-05: also with other comments and another layout; the file and the line are named."""
    why = L.verbatim_refusal(copied(relaid), index("GPL-3.0-only"), **SAAS)
    assert "src/words.py:" in why and "shellwords 3: shlex.py (GPL-3.0-only: ASSESSMENT_REQUIRED)" in why and "own.py" not in why


def test_own_code_and_permitted_code_may_be_merged():
    """AT-FR-AD-05, the honest cases; a permitted copy is still found, for its notice."""
    assert L.verbatim_refusal({"src/own.py": OWN}, index("GPL-3.0-only"), **SAAS) is None
    assert L.verbatim_refusal(copied(), index("MIT"), **SAAS) is None
    assert [(m.path, m.licence, m.outcome) for m in L.verbatim_matches(copied(), index("MIT"), **SAAS)] == [("src/words.py", "MIT", "PERMITTED")]
    table = b"X = [" + b"0, " * 500 + b"]\n"
    assert L.verbatim_refusal({"t.py": table}, L.CodeIndex({"zeros": ("GPL-3.0-only", {"z.py": table})}), **SAAS) is None


def test_code_that_a_permitted_package_also_holds_counts_for_both():
    """AT-FR-AD-05, NEGATIVE: nobody can say which of the two was copied; the permitted one hides the other in neither order, nor in one index."""
    mit, gpl = L.CodeIndex({"a 1": ("MIT", {"a.py": SHELL})}), L.CodeIndex({"b 1": ("GPL-3.0-only", {"b.py": SHELL})})
    both = L.CodeIndex({"a 1": ("MIT", {"a.py": SHELL}), "b 1": ("GPL-3.0-only", {"b.py": SHELL})})
    for index_ in (L.CodeIndex.joined([mit, gpl]), L.CodeIndex.joined([gpl, mit]), both):
        assert "b 1: b.py (GPL-3.0-only" in L.verbatim_refusal(copied(), index_, **SAAS)
    assert [m.outcome for m in L.verbatim_matches(copied(), L.CodeIndex.joined([mit, mit]), **SAAS)] == ["PERMITTED"]


def test_one_more_copy_in_a_file_that_holds_one_already_is_found():
    """AT-FR-AD-05, NEGATIVE: of the same file of the same work, and one more licence header; what was there blocks nobody, also laid out anew."""
    lines = SHELL.decode().splitlines()
    start = next(i for i, x in enumerate(lines) if "def read_token" in x)
    part = lambda n, to: "\n".join(lines[start + n:start + to]) + "\n"  # noqa: E731
    was = {"w.py": part(0, 45).encode()}
    say = lambda text: L.verbatim_refusal({"w.py": text.encode()}, index("GPL-3.0-only"), before=was, **SAAS)  # noqa: E731
    assert say(part(0, 45) + "more = 1\n") is None and say("x = 1\n" + part(0, 45).replace("    ", "\t")) is None
    assert "w.py:" in say(part(0, 45) + "more = 1\n" + part(60, 110)) and "w.py:" in say(part(0, 110))
    assert "licence header" in say("# SPDX-License-Identifier: GPL-2.0-only\n" + part(0, 45))


def test_nobody_can_say_without_an_index():
    """AT-FR-AD-05: fail closed."""
    assert "no index" in L.verbatim_refusal({"a.py": b"x = 1\n"}, None, **SAAS)


@pytest.mark.parametrize("header, refused", [
    ("# SPDX-License-Identifier: GPL-2.0-or-later\n", True), ("/* SPDX-License-Identifier: AGPL-3.0-only */\n", True), ("# SPDX-License-Identifier: MIT\n", False),
    ("# it under the terms of the GNU General\n# Public License as published by\n", True), ("# This tool also reads the GNU General Public License.\n", False),
    ('x = "SPDX-License-Identifier: GPL-2.0-only"\n', False)])
def test_a_file_that_carries_an_incompatible_licence_header_is_a_copy(header, refused):
    """AT-FR-AD-05: a header counts, a mention does not."""
    assert bool(L.verbatim_refusal({"a.py": header.encode() + b"x = 1\n"}, L.CodeIndex({}), source={"LICENSE": MIT}, **SAAS)) is refused


# ---------------------------------------------------------------------------------------------------- the reviewer's sentences (CR-0136)
@pytest.mark.parametrize("texts", [(), (("LICENSE", ""),), (("LICENSE", "MIT, see https://example.org/licence"),), (("AUTHORS", MIT),),
                                   (("LICENSE", "The Example licence. " + "You may read this work and nothing else. " * 20),)],
                         ids=["none", "empty", "a pointer", "only authors", "the text of another licence"])
def test_a_package_without_its_licence_text_is_not_released(tmp_path, texts):
    """AT-FR-AD-05, NEGATIVE: "A package without its licence text may be released only where independently established applicable licence obligations are
    fully satisfied." The approved policy permits MIT; its one condition is that the text goes with it."""
    def without(tree):
        packaged(tree / "deps/0", "alpha", "1.0", "MIT", texts)
        (tree / "NOTICE").write_bytes(L.notice(tree / "deps"))
    why = L.licence_refusal(release(tmp_path, change=without, listed=[{"name": "alpha", "version": "1.0", "sha256": "sha256:" + "0" * 64}]), **SAAS)
    assert why == "unresolved notice obligations: alpha 1.0 (MIT: its licence text is not there)"


def test_a_package_whose_licence_asks_for_nothing_needs_no_text(tmp_path):
    """AT-FR-AD-05, the honest case of the same sentence: the licence itself has no condition that could be open."""
    def without(tree):
        packaged(tree / "deps/0", "alpha", "1.0", "0BSD", ())
        (tree / "NOTICE").write_bytes(L.notice(tree / "deps"))
    assert L.licence_refusal(release(tmp_path, change=without, listed=[{"name": "alpha", "version": "1.0", "sha256": "sha256:" + "0" * 64}]), **SAAS) is None


def test_a_missing_source_offer_blocks(tmp_path):
    """AT-FR-AD-05, NEGATIVE: "Missing required notices, licence texts, source offers or unresolved obligations shall block SUP-2"; the text of the licence alone is no offer."""
    r = release(tmp_path, ("alpha", "1.0", "MPL-2.0"))
    assert "SOURCE_OFFER" in {o.kind for o in L.obligations(L.packages(r.root / "deps"), **SAAS) if o.open}
    assert "no source offer" in L.licence_refusal(r, **SAAS)


def holding(at, licence="MIT", text=MIT, source=None, **how):
    """A release with a package `words`, whose code is in the product's own source as well."""
    def with_words(tree):
        packaged(tree / "deps/0", "words", "3.0", licence, (("LICENSE", text),) if text else ())
        (tree / "deps/0/words.py").write_bytes(SHELL)
        (tree / "deps/0/words-3.0.dist-info/RECORD").write_text("words.py,,\nwords-3.0.dist-info/METADATA,,\n")
        (tree / "NOTICE").write_bytes(how.get("notice", lambda t: L.notice(t / "deps", L.all_copies(t / "src", t / "deps")))(tree))
    files = {n: b.decode() for n, b in copied().items()} if source is None else source
    return release(at, change=with_words, source=files, listed=[{"name": "words", "version": "3.0", "sha256": "sha256:" + "0" * 64}])


def test_the_notice_holds_licensed_code_in_the_products_own_source(tmp_path):
    """AT-FR-AD-05: "NOTICE generation shall include applicable obligations from both dependencies and licensed code incorporated into the product's own source":
    the work, its licence, its text and the files. Own code alone is named nowhere."""
    r = holding(tmp_path)
    assert L.licence_refusal(r, **SAAS) is None
    before, own = (r.root / "NOTICE").read_text().split("This product's own source contains the following licensed code.")
    assert "words 3.0\nLicence: MIT\nIn: src/words.py\n" in own and own.count("Permission is hereby granted") == 1 and "own.py" not in own and "words 3.0" in before
    assert "own source" not in (holding(tmp_path / "own", source={"own.py": OWN.decode()}).root / "NOTICE").read_text()


def test_a_notice_without_the_licensed_code_in_the_source_is_refused(tmp_path):
    """AT-FR-AD-05, NEGATIVE: the packages are all named, the copy is not."""
    why = L.licence_refusal(holding(tmp_path, notice=lambda t: L.notice(t / "deps")), **SAAS)
    assert why == "the NOTICE file does not name licensed code in the product's own source: words 3.0"


ELSEWHERE = L.Copy("https://code.example/a/b/raw/v1/x.py", "MIT", (("LICENSE", MIT),), ("src/words.py",))


@pytest.mark.parametrize("known, why", [
    (ELSEWHERE, None), (dataclasses.replace(ELSEWHERE, licence="GPL-3.0-only"), "unresolved copyleft obligations: https://code.example/a/b/raw/v1/x.py (in the product's own source)"),
    (dataclasses.replace(ELSEWHERE, licence="not stated"), "'not stated' is UNKNOWN"), (dataclasses.replace(ELSEWHERE, texts=()), "unresolved notice obligations: https://code.example")])
def test_a_copy_of_what_only_the_control_plane_knows(tmp_path, known, why):
    """AT-FR-AD-05: a copy of a file that research read is held to the same: in the NOTICE, permitted, with its text; also when it became known after the build."""
    said = L.licence_refusal(release(tmp_path / "a", copied=[known]), copied=[known], **SAAS)
    assert said is None if why is None else why in said
    assert "does not name licensed code" in L.licence_refusal(release(tmp_path / "b"), copied=[known], **SAAS)


GRANT = "# Copyright (c) 2020 Ada Writer\n" + "".join(f"# {x}\n" for x in MIT.splitlines()[4:])


@pytest.mark.parametrize("files, why", [
    ({"a.py": GRANT + "x = 1\n"}, None), ({"a.py": "# SPDX-License-Identifier: MIT\nx = 1\n", "LICENSE": MIT}, None),
    ({"a.py": "# Copyright 2020 Ada Writer\n# SPDX-License-Identifier: MIT\nx = 1\n"}, "unresolved notice obligations"),
    ({"a.py": "# SPDX-License-Identifier: MIT\nx = 1\n", "LICENSE": "Everything is reserved. " * 40}, "unresolved notice obligations"),
    ({"a.c": "/* SPDX-License-Identifier: GPL-2.0-only */\nint x;\n"}, "unresolved copyleft obligations"),
    ({"a.py": "# Licensed under the Apache License, Version 2.0 (the \"License\");\nx = 1\n"}, "unresolved notice obligations")])
def test_a_file_that_states_its_licence_itself_is_in_the_notice(tmp_path, files, why):
    """AT-FR-AD-05: licensed code that came with its own header; who wrote it and the text are in the NOTICE, or the release waits for them."""
    r = release(tmp_path, source=files)
    said, text = L.licence_refusal(r, **SAAS), (r.root / "NOTICE").read_text()
    assert "themselves\nLicence: " in text
    if why is None:
        assert said is None and "Permission is hereby granted" in text and ("Ada Writer" in text) is ("Ada" in files["a.py"])
    else:
        assert why in said


SHORT = b"""def clamp(value, low, high):
    if low > high:
        raise ValueError("empty range")
    return max(low, min(value, high))
"""


def test_the_threshold_hides_no_whole_file(tmp_path):
    """AT-FR-AD-05, NEGATIVE: "The matching threshold shall not override an independently established incompatible verbatim match": a licensed file that is taken over
    from its first word to its last is far below the threshold, and refused; a line that anybody writes is no work, and own code of that size passes."""
    assert not list(L._windows(SHORT.decode()))
    gpl = L.CodeIndex({"small 1": ("GPL-3.0-only", {"clamp.py": SHORT, "main.py": b"import sys\nsys.exit(0)\n"})})
    assert "a.py:1 is small 1: clamp.py (GPL-3.0-only" in L.verbatim_refusal({"a.py": b"# mine\n" + SHORT.replace(b"    ", b"\t")}, gpl, **SAAS)
    assert L.verbatim_refusal({"a.py": SHORT.replace(b"empty range", b"no range"), "b.py": b"import sys\nsys.exit(0)\n"}, gpl, **SAAS) is None


def test_a_permitted_copy_without_its_text_is_not_merged():
    """AT-FR-AD-05, NEGATIVE: no NOTICE could hold it, so it is said at the merge already; the licence texts themselves are nobody's code."""
    assert "asks for its text in the NOTICE" in L.verbatim_refusal(copied(), L.CodeIndex({"w 1": ("MIT", {"w.py": SHELL})}), **SAAS)
    assert L.verbatim_refusal({"LICENSE": MIT.encode()}, L.CodeIndex({"page": ("not stated", {"page": MIT.encode()})}), **SAAS) is None


def test_a_licence_is_known_by_its_whole_text_only():
    """AT-FR-AD-05: the standard texts of packages that are installed here; one more condition makes it another licence."""
    known = {licence_of_text(t) for p in L.packages(Path(pytest.__file__).parents[2]) for _n, t in p.texts}
    assert {"MIT", "BSD-3-Clause", "BSD-2-Clause", "Apache-2.0"} <= known
    assert licence_of_text(MIT) == "MIT" and licence_of_text(MIT + "\nNot for commercial use.\n") is None
