"""S4.5.4: AT-FR-AD-05, licences of a release and of generated code. Test data only."""
from __future__ import annotations

import inspect
import json
import shlex
from pathlib import Path

import pytest

from asmh.core.api import bytes_digest
from asmh.release import bundle, licensing as L
from asmh.security.api import licence_terms

DOC = json.loads((Path(__file__).parents[2] / "governance/policies/asmh-dependency-admission-v4.json").read_text())
SAAS = {"policy": DOC, "profile": "COMMERCIAL_SAAS"}


def packaged(folder: Path, name: str, version: str, licence: str, texts=(("LICENSE", "Copyright (c) 2026 somebody\nPermission is hereby granted"),)) -> None:
    info = folder / f"{name}-{version}.dist-info"
    info.mkdir(parents=True)
    (info / "METADATA").write_text(f"Metadata-Version: 2.4\nName: {name}\nVersion: {version}\nLicense-Expression: {licence}\n\nA description.\n")
    for n, t in texts:
        (info / n).parent.mkdir(parents=True, exist_ok=True)
        (info / n).write_text(t)
    (folder / f"{name}.py").write_text("X = 1\n")


def release(at: Path, *found: tuple[str, str, str], change=lambda tree: None, listed=None) -> bundle.Release:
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
    (tree / "NOTICE").write_bytes(L.notice(tree / "deps"))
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
    return L.CodeIndex({"shellwords 3": (licence, {"shlex.py": SHELL})})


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
    assert L.verbatim_refusal(copied(), L.CodeIndex.joined([mit, mit]), **SAAS) is None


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
    assert bool(L.verbatim_refusal({"a.py": header.encode() + b"x = 1\n"}, L.CodeIndex({}), **SAAS)) is refused
