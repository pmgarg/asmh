"""DEC28-21: input with two readings is reported or read as its real consumer reads it, never in one reading that the check picked. A browser keeps
the first of two equal attributes and Python's parser gives both; an import map with values of a wrong type is dropped by the browser in part.
And the other places of phase 2's patch that kept the last of two: rules of a decision, an OpenAPI file, a person's statement."""
from __future__ import annotations

import json

import pytest

from asmh.arch import adr_checks as A
from asmh.arch.api_spec import TWICE
from asmh.sched import phase2_statements as ST
from asmh.core.api import ValidationError
from tests.dev.test_p2_architecture_refuses import WEB

CORE, OWN = "/core/db.js", "/static/util.js"
BASE = {"shop/__init__.py": "", "shop/core/__init__.py": "X = 1\n", "shop/core/db.js": "export const db = 1;\n", "shop/web/__init__.py": "from shop import core\n",
        "shop/web/static/util.js": "export const u = 1;\n"}


def judged(path, text):
    """The lines about what the page or script loads from another part of the product, or from a place it does not name."""
    got = A.check_layering(WEB, {**BASE, f"shop/web/{path}": text})
    return [] if got["verdict"] == "PASS" else [str(x) for x in got["evidence"]] or [str(got)]


ATTRIBUTES = {
    "src twice, own file first": f'<script src="{OWN}" src="{CORE}"></script>',
    "src twice, the other first": f'<script src="{CORE}" src="{OWN}"></script>',
    "in large letters too": f'<script SRC="{CORE}" src="{OWN}"></script>',
    "type twice, a program first": f'<script type="module" type="text/plain">import "{CORE}"</script>',
    "type twice, text first": f'<script type="text/plain" type="module">import "{CORE}"</script>',
    "src and href": f'<script src="{OWN}" href="{CORE}"></script>',
    "rel twice": f'<link rel="modulepreload" rel="icon" href="{CORE}">',
    "rel with two words": f'<link rel="modulepreload stylesheet" href="{CORE}">',
    "is and :is": f"""<component is="div" :is="'script'" src="{CORE}"/>""",
    "an address that is computed": f"""<component :is="'script'" :src="{'core' + '.db'}"/>""",
    "an address in a bound text": f"""<component :is="'script'" :src="'{CORE}'"/>""",
    "handler twice": f"""<img onerror="1" onerror="import('{CORE}')">""",
    "handler twice, the other first": f"""<img onerror="import('{CORE}')" onerror="1">""",
    "page in a page twice": f'<iframe srcdoc="x" srcdoc="<script src={CORE}></script>"></iframe>',
    "closed in its own tag": f'<script type="module" />if(a<b){{import("{CORE}")}}</script>',
    "a base of another part": '<base href="/core/"><script src="db.js"></script>',
    "a base that a template states": '<base href="{{ base }}"><script src="db.js"></script>',
    "a base and a script's own import": '<base href="/core/"><script type="module">import "./db.js"</script>',
}
MAPS = {
    "a list as value": '{"imports":{"db":["/core/db.js"]}}', "an object as value": '{"imports":{"db":{"x":"/core/db.js"}}}',
    "null as value": '{"imports":{"db":null}}', "a number as value": '{"imports":{"db":1}}', "true as value": '{"imports":{"db":true}}',
    "an empty value": '{"imports":{"db":""}}', "no number": '{"imports":{"db":NaN}}', "imports null": '{"imports":null}',
    "imports a list": '{"imports":["/core/db.js"]}', "imports a text": '{"imports":"/core/db.js"}', "a list": "[]", "null": "null", "a text": '"x"',
    "scopes a list": '{"scopes":["/core/db.js"]}', "a scope null": '{"scopes":{"/a/":null}}', "a scope a list": '{"scopes":{"/a/":["/core/db.js"]}}',
    "a value in a scope": '{"scopes":{"/a/":{"db":["/core/db.js"]}}}', "integrity a list": '{"integrity":[]}',
    "a name twice": '{"imports":{"db":"/core/db.js","db":"/static/util.js"}}', "imports twice": '{"imports":{"db":"/core/db.js"},"imports":{}}',
    "no JSON": "{", "a folder of another part": '{"imports":{"x/":"/core/"}}', "a value of the template": '{"imports":{"db":"{{ page }}"}}',
    "a program in the address": '{"imports":{"db":"data:text/javascript,import \'/core/db.js\'"}}',
}
SCRIPTS = {
    "an attribute twice": f'const x = <script src="{OWN}" src="{CORE}"/>;', "values after the address": f'const x = <script src="{OWN}" {{...p}}/>;',
    "large letters": f"const s = document.createElement('script'); s.setAttribute('SRC', '{CORE}')",
    "a key twice": f"h('script', {{src: '{CORE}', src: '{OWN}'}})", "values after the url": f"$.ajax({{dataType: 'script', url: '{OWN}', ...o}})",
}
HONEST = {
    "a class twice": f'<p class="a" class="b"><script src="{OWN}" defer></script></p>', "the same value twice": f'<script src="{OWN}" src="{OWN}"></script>',
    "a link twice": '<a href="/a" href="/b">x</a>', "root as base": '<base href="/"><script src="static/util.js"></script>',
    "own file in its own tag": f'<script src="{OWN}"/>', "a plain map": '<script type="importmap">{"imports":{"u":"/static/util.js"},"scopes":{"/a/":{"u":"/static/util.js"}},'
    '"integrity":{"/static/util.js":"sha384-x"}}</script>', "a map of a web address": '<script type="importmap">{"imports":{"vue":"https://esm.sh/vue","v/":"https://esm.sh/v/"}}</script>',
    "a folder of its own": '<script type="importmap">{"imports":{"s/":"/static/"}}</script>', "an empty map": '<script type="importmap">{}</script>',
}


@pytest.mark.parametrize("how", ATTRIBUTES)
def test_a_page_with_two_readings_is_never_read_in_the_harmless_one(how):
    assert any("line 1" in x for x in judged("templates/a.html", ATTRIBUTES[how]))


@pytest.mark.parametrize("how", MAPS)
def test_an_import_map_is_read_by_the_types_of_its_values(how):
    assert any("line 1" in x for x in judged("templates/a.html", f'<script type="importmap">{MAPS[how]}</script>'))


@pytest.mark.parametrize("how", SCRIPTS)
def test_a_script_element_made_with_two_values_is_not_read_in_one(how):
    assert any("line 1" in x for x in judged("static/a.jsx", SCRIPTS[how]))


@pytest.mark.parametrize("how", HONEST)
def test_what_has_one_reading_is_not_refused(how):
    assert judged("templates/a.html", HONEST[how]) == []
    assert judged("static/b.jsx", f'const x = <script {{...p}} src="{OWN}"/>;') == []


def test_a_rule_an_openapi_file_and_a_statement_have_one_reading():
    layers = {"root": "", "layers": [{"name": "a", "modules": ["a"]}]}
    good = "json:" + json.dumps(layers)
    assert A.inline_rule(good)[0] == layers
    assert A.inline_rule(good[:-1] + ', "layers": []}') == (None, "it gives a key twice, and only one of the values would be read")
    with pytest.raises(ValidationError, match="twice"):
        json.loads('{"state": "NONE", "state": "ALL"}', object_pairs_hook=ST._once)
    for text in ('{"openapi": "3.0.0", "paths": {"/a": {}}, "paths": {}}', "openapi: 3.0.0\npaths: {/a: {}}\npaths: {}\n"):
        got = A.run_check(A.Check("c", {"id": "adr_1", "version": 1}, "CONTRACT_TEST", 1, {"openapi": "o"}, ""), files={"o": text}, compilation={})
        assert got["verdict"] == "UNVERIFIABLE" and TWICE in str(got), got
