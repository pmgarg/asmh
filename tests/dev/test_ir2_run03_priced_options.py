"""Internal review finding RUN-03: an option of a model request could change its price (`speed: "fast"` costs twice, a region
1.1 times) after the gateway had reserved and booked the standard one. A request may hold only options this gateway knows, and
the three that set a price only at the value that is priced here."""
import json

import pytest

from asmh.core.interfaces import PolicyDenied
from asmh.security.gateway import REQUEST_FIELDS, STANDARD_PRICE, GatewayConfig, Price, check_request

CFG = GatewayConfig("models.scripted.invalid", {"m": Price(4.0, 20.0)}, 1.0, lambda: "not-a-key")
BASE = {"model": "m", "max_tokens": 10, "messages": [{"role": "user", "content": "hi"}]}


def check(**extra):
    return check_request(CFG, "/v1/messages", json.dumps({**BASE, **extra}).encode())


@pytest.mark.parametrize("extra", [{"speed": "fast"}, {"speed": True}, {"speed": ["standard"]}, {"inference_geo": "us"},
                                   {"service_tier": "auto"}, {"service_tier": "priority"}, {"container": "c"},
                                   {"mcp_servers": []}, {"fallbacks": "default"}, {"an_option_of_next_year": 1}])
def test_an_option_that_can_change_the_price_never_leaves(extra):
    with pytest.raises(PolicyDenied):
        check(**extra)


def test_the_standard_values_and_the_known_options_pass():
    assert check() == ("m", 10)
    for k, values in STANDARD_PRICE.items():
        for v in (*values, None):
            assert check(**{k: v}) == ("m", 10)
    assert check(system="s", stream=True, thinking={"type": "adaptive", "display": "summarized"},
                 output_config={"effort": "medium"}, metadata={"user_id": "u"}) == ("m", 10)
    assert not {"speed", "inference_geo", "service_tier"} & REQUEST_FIELDS
