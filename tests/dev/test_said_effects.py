"""V-P1B-03 (CR-0022, FR-VR-29, E2E-05): words alone never put a design's side effects or events to the owner. "none" is none; an entry whose
words leave it open goes back to the design's author, who can say it for certain; what is said for certain and no route sees asks the owner."""
import pytest

from asmh.verify import capabilities as CAP
from asmh.core.api import NONE_WORDS
from asmh.verify.disk import OTHER_EFFECTS, side_effects
from tests.dev.cp23_neutral_texts import NEUTRAL_TEXTS
from tests.dev.test_cp20_capability_routes_complete import cli
from tests.dev.test_cr0022_disk_view import comp, ob


def _route(o, c=None):
    return CAP.obligation_route(o, c or comp(), criteria_texts=NEUTRAL_TEXTS)


def _kind(o, c=None):
    route, why = _route(o, c)
    return route or CAP.route_reason_kind(why)


def _expect(**expected):
    o = ob(side=())
    return {**o, "contract": {**o["contract"], "expected": {**(o["contract"].get("expected") or {}), **expected}}}


@pytest.mark.parametrize("word", [*sorted(NONE_WORDS), "None.", " NONE ", "No side effects."])
def test_a_word_for_nothing_is_nothing_in_every_field(word):
    for field in ("side_effects", "events_emitted", "state_changes", "errors"):
        assert _route(_expect(**{field: [word]})) == _route(_expect(**{field: []})) == ("BLACK_BOX_TEST", None), field
    o = _expect(side_effects=[word])
    assert side_effects(o) == [] and CAP.route_problem_for_test({"mode": "BLACK_BOX"}, o, comp(), criteria_texts=NEUTRAL_TEXTS) is None
    assert _kind({**o, "tier": 1}) == "IN_PROCESS_TEST"                      # and it does not choose the route
    journey = cli(expected={"errors": [word], "side_effects": [word]})
    assert CAP._coverage("PRODUCT_JOURNEY", journey, comp(), NEUTRAL_TEXTS) == \
        CAP._coverage("PRODUCT_JOURNEY", cli(expected={"errors": [], "side_effects": []}), comp(), NEUTRAL_TEXTS)


def test_the_end_of_the_task_asks_no_disk_observation_for_a_word():
    """The obligation set and B's T12 guard read the same declaration: a "none" that passed the design must not refuse the finished work."""
    from asmh.thread.evidence import side_effect_obligation
    from asmh.verify.obligations import expected_obligations
    crit = _expect()["criteria"]
    for effects, asked in ((["none"], False), ([], False), (["none", "creates x.log in the working directory"], True)):
        o = _expect(side_effects=effects)
        (e,) = expected_obligations({"test_obligations": [o]}, crit)
        assert side_effect_obligation(o) is side_effect_obligation(e) is asked and e.get("side_effects", []) == [x for x in effects if x != "none"]
    assert side_effect_obligation({"side_effects": "none"})                    # no list: the stricter rule, as before


OPEN = ["no files are created", "logs each request to requests.log in the working directory", "one log line is appended to access.log",
        "the uploaded file is kept in uploads/<name>", "notes.json gains one row", "HTTP server started on port 8080", "none of the files change",
        "stores the expense in the SQLite database", "nothing is persisted anywhere", "the counter goes up", "writes a line to stdout"]


@pytest.mark.parametrize("text", OPEN)
def test_an_entry_that_leaves_it_open_goes_back_to_the_author_and_never_passes(text):
    route, why = _route(_expect(side_effects=[text]))
    assert route is None and CAP.route_reason_kind(why) == "CONTRACT_SLIP"
    assert "in the working directory`" in why and all(c in why for c in OTHER_EFFECTS) and text[:80] in why
    assert "no verification route" in CAP.route_problem_for_test({"mode": "BLACK_BOX", "disk": {}}, _expect(side_effects=[text]), comp(),
                                                                 criteria_texts=NEUTRAL_TEXTS)


@pytest.mark.parametrize("path", ["access.log", "uploads/<name>", "notes.json", "network.docx", "logs/email-<date>.txt", "sqlite-notes.txt", "cache/x.json", "store"])
def test_the_certain_form_of_a_file_effect_is_seen_whatever_the_file_is_called(path):
    for verb in ("creates", "changes", "removes"):
        assert _route(_expect(side_effects=[f"{verb} {path} in the working directory"])) == ("BLACK_BOX_TEST", None)


@pytest.mark.parametrize("path", ["../x.log", "/var/log/x.log", "~/x.log", "data.db", "notes.sqlite3", "x.tmp", "a/../../b", "s3://bucket/x", "app.lock"])
def test_the_form_does_not_make_a_file_effect_of_what_the_view_does_not_show(path):
    from asmh.verify.disk import file_effect
    assert not file_effect(f"creates {path} in the working directory")


@pytest.mark.parametrize("cls", OTHER_EFFECTS)
def test_an_effect_the_author_names_by_its_class_asks_the_owner(cls):
    o = _expect(side_effects=[f"{cls}: creates notes.json in the working directory"])
    assert _route(o)[1].code == "NEED_SIDE_EFFECT" and _kind(o) == "CAPABILITY_GAP"
    both = _expect(side_effects=[f"{cls}: one is added", "the counter goes up"])
    assert _kind(both) == "CONTRACT_SLIP"                                        # first the open one, then the owner


def test_an_event_asks_the_owner_only_when_the_design_has_an_interface_that_carries_events():
    o = _expect(events_emitted=["request logged"])
    route, why = _route(o)
    assert route is None and why.code == "NEED_EVENT_SAID" and _kind(o) == "CONTRACT_SLIP" and "write []" in why
    c = comp()
    c = {**c, "interfaces": [*c["interfaces"], {"id": "if-bus", "kind": "EVENT_MESSAGE", "name": "note.created"}]}
    assert _route(o, c)[1].code == "NEED_EVENTS" and _kind(o, c) == "CAPABILITY_GAP"


@pytest.mark.parametrize("text, code", [("nothing else is changed", "NEED_EFFECT_SAID"), ("dist/ is emptied first; old files are removed", "NEED_EFFECT_SAID"),
                                        ("removes old.json in the working directory", "NEED_DISK_VIEW"),
                                        ("no other file is written to the working directory", "NEED_DISK_VIEW")])
def test_a_journey_asks_the_owner_only_for_a_removal_or_absence_that_is_said_for_certain(text, code):
    found = [w.code for _, w in CAP._coverage("PRODUCT_JOURNEY", cli(expected={"side_effects": [text]}), comp(), NEUTRAL_TEXTS) if w]
    assert code in found and {"NEED_EFFECT_SAID", "NEED_DISK_VIEW"} - {code} not in found and not {"NEED_EFFECT_SAID", "NEED_DISK_VIEW"} <= set(found)


def test_the_design_submit_refuses_the_slip_and_the_brief_says_the_words():
    from asmh.context.task_context import DELIVERABLES
    from asmh.sched.design_stage import capability_gaps, contract_slips
    c = {**comp(), "test_obligations": [_expect(side_effects=["the counter goes up"])]}
    assert len(contract_slips(c, criteria_texts=NEUTRAL_TEXTS)) == 1 == len(capability_gaps(c, criteria_texts=NEUTRAL_TEXTS))    # recorded all the same: asked
    c["test_obligations"] = [_expect(side_effects=["DATABASE: one row is added"])]
    assert contract_slips(c, criteria_texts=NEUTRAL_TEXTS) == [] and capability_gaps(c, criteria_texts=NEUTRAL_TEXTS)
    assert "creates PATH in the working directory" in DELIVERABLES["DESIGN"] and "no file is written to the working directory" in DELIVERABLES["DESIGN"]
