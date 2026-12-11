from billing import Line, invoice_total, preview


def test_simple_total():
    assert invoice_total([Line("a", "10.00", 2), Line("b", "0.50", 1)]) == "20.50"


def test_tax():
    assert invoice_total([Line("a", "100.00", 1)], tax_percent=20) == "120.00"


def test_preview():
    assert preview([Line("a", "10.00", 2)]) == {"items": 2, "average_unit_price": "10.00", "total": "20.00"}
