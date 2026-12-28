"""V-WDD-03 (owner's answer E): a licence the policy prohibits stays refused in every spelling registries use for it. Letter for letter, only the
policy's own identifier was; ``AGPL-3.0`` became a question that a person could answer with yes."""
from __future__ import annotations

import pytest

from asmh.security.admission import licence_outcome
from asmh.security.dep_controller import _stated_licence
from tests.dev import test_dep_controller as TDC
from tests.dev.test_dependency_admission import DOC

env = TDC.env
PROFILES = DOC["licences"]["profiles"]
AGPL = "License :: OSI Approved :: GNU Affero General Public License v3"
AGPL_TEXT = "                    GNU AFFERO GENERAL PUBLIC LICENSE\n                       Version 3, 19 November 2007\n\n" + "words of the licence\n" * 400
GPL_TEXT = "GNU GENERAL PUBLIC LICENSE\n Version 3, 29 June 2007\n" + "words of the licence\n" * 40 + "13. Use with the GNU Affero General Public License.\n"

WRONG = ["AGPL-3.0-only", "agpl-3.0-only", "AGPL-3.0", "AGPL-3.0+", "AGPLv3", "AGPLv3+", "GNU AGPLv3", "GNU AGPL v3 or later", "Affero GPL", "GNU_AGPL_3",
         "GNU Affero General Public License v3.0 or any later version", "GNU Affero General Public License v3 or later (AGPLv3+)", AGPL, AGPL + " or later (AGPLv3+)",
         "MIT and AGPL-3.0", "MIT AND AGPL-3.0", "AGPL-3.0-only WITH Some-Own-exception", "AGPL-3.0 OR SSPL-1.0", "AGPLv3 or SSPL", "AGPL-1.0-only", "LicenseRef-AGPL-ours",
         "https://www.gnu.org/licenses/agpl-3.0.html", "SSPL", "sspl-1.0", "Server Side Public License v1", "BUSL-1.1", "busl-1.1", "BSL 1.1",
         "Business Source License 1.1", "Commons Clause", "Apache-2.0 with Commons Clause", "commons-clause",
         # CR-0079 clause 4 (DEC28): another word beside it is no permitted alternative, so nobody can approve it
         "AGPLv3 / commercial", "AGPL-3.0 or a commercial licence", "AGPLv3 or see LICENSE", "AGPL-3.0 or LicenseRef-ours", "LicenseRef-ours OR AGPL-3.0-only", "GPLv3 or AGPLv3",
         "AGPLv3 or something like MIT", "MIT, AGPLv3", "MIT; AGPLv3", "MIT (AGPLv3)", "AGPLv3 and also (MIT or Apache-2.0)", "AGPLv3 for servers, MIT or Apache-2.0 for clients",
         "portions under AGPLv3; MIT / Apache-2.0", "not MIT or AGPLv3", "MIT for examples or AGPLv3", "AGPLv3 plus MIT / Apache-2.0", "AGPLv3 parts / MIT", "MIT/AGPLv3 (both apply)",
         "MIT or AGPLv3, both apply", "MITX or AGPLv3", "BSD or AGPLv3", "https://example.org/mit/agpl"]
QUESTION = ["", "UNKNOWN LICENCE", "see LICENSE", "MIT or AGPL-3.0", "MIT or AGPLv3", "AGPLv3 / MIT", "MIT License or GNU AGPLv3 or later", "Apache-2.0 | SSPL", "GNU Affero General Public License v3 or MIT License",
            "AGPLv3 or MIT or commercial", "GPL-3.0", "GPLv3", "GNU GPL v3 or later", "LGPL-3.0+",
            "BSL-1.0", "Boost Software License 1.0", "MIT License", "mit", "License :: OSI Approved :: MIT License", "LicenseRef-ours", "GPL-3.0-only", "Business licence"]
PERMITTED = ["MIT", "Apache-2.0", "BSD-3-Clause", "MIT OR AGPL-3.0", "AGPL-3.0-only OR MIT", "(MIT AND BSD-3-Clause) OR SSPL"]


@pytest.mark.parametrize("texts, outcomes", [(WRONG, {"PROHIBITED"}), (QUESTION, {"UNKNOWN", "ASSESSMENT_REQUIRED"}), (PERMITTED, {"PERMITTED"})])
def test_a_prohibited_licence_is_known_in_its_usual_spellings_and_no_other_is_taken_for_it(texts, outcomes):
    got = {t: licence_outcome(t, PROFILES["COMMERCIAL_SAAS"], DOC) for t in texts}
    assert {t: o for t, o in got.items() if o not in outcomes} == {}


def test_only_the_profile_decides_what_is_prohibited():
    assert licence_outcome("AGPL-3.0", PROFILES["ENTERPRISE_ON_PREMISE"], DOC) == "ASSESSMENT_REQUIRED"
    assert licence_outcome("GNU AGPLv3", PROFILES["OPEN_SOURCE"], DOC) == "UNKNOWN" and licence_outcome("SSPL", PROFILES["ENTERPRISE_ON_PREMISE"], DOC) == "PROHIBITED"
    own = {"prohibited": ["GPL-3.0-only"], "assessment_required": ["GPL-3.0-or-later"]}                    # a licence no list of names is kept for
    assert [licence_outcome(t, own, DOC) for t in ("gpl 3.0", "GPL-3.0-or-later", "LGPL-3.0", "GPL-3.01")] == [
        "PROHIBITED", "ASSESSMENT_REQUIRED", "ASSESSMENT_REQUIRED", "ASSESSMENT_REQUIRED"]


@pytest.mark.parametrize("info, outcome", [
    ({"license": AGPL_TEXT}, "PROHIBITED"), ({"license": GPL_TEXT}, "UNKNOWN"), ({"license": "MIT\n\nPermission is hereby granted"}, "UNKNOWN"),
    ({"classifiers": ["Programming Language :: Python", "License :: OSI Approved", AGPL]}, "PROHIBITED"), ({"classifiers": [AGPL, "License :: OSI Approved :: MIT License"]}, "PROHIBITED"), ({"license": "MIT or AGPLv3", "classifiers": [AGPL]}, "UNKNOWN"),
    ({"license": "see LICENSE", "classifiers": [AGPL]}, "PROHIBITED"), ({"license": "MIT", "classifiers": [AGPL]}, "PROHIBITED"),
    ({"license": "MIT", "classifiers": ["License :: OSI Approved :: MIT License"]}, "PERMITTED"), ({"license": "MIT", "classifiers": None}, "PERMITTED"),
    ({"license_expression": "MIT", "license": AGPL_TEXT, "classifiers": [AGPL]}, "PERMITTED"), ({"license_expression": "AGPL-3.0 " * 40}, "PROHIBITED"),
    ({}, "UNKNOWN"), ({"license": "  ", "classifiers": ["Topic :: Affero"]}, "UNKNOWN"), ({"license": 3}, "UNKNOWN")])
def test_what_the_registry_says_beside_the_expression_is_read_too(info, outcome):
    assert licence_outcome(_stated_licence(info), PROFILES["COMMERCIAL_SAAS"], DOC) == outcome


@pytest.mark.parametrize("info", [{"license_expression": "AGPL-3.0"}, {"license_expression": None, "license": "GNU AGPLv3"},
                                  {"license_expression": None, "classifiers": [AGPL]}, {"license_expression": None, "license": AGPL_TEXT}])
def test_the_controller_refuses_it_and_asks_nobody(env, info):  # noqa: F811
    ctl, reg, w, _ = env
    reg.add("asmhlic", "1.0.0", "X = 1\n")
    reg.projects["asmhlic"]["1.0.0"]["info"] = info
    with pytest.raises(TDC.InstallRefused, match="LICENCE_NOT_PERMITTED"):
        ctl.request([{"name": "asmhlic", "version": "1.0.0"}], root="asmhlic", subject=TDC.AGENT)
    with w.engine.store.read() as u:
        assert u.projections.list("approval") == []
