from billing import Line, invoice_total, preview


def test_simple_total():
    assert invoice_total([Line("a", "10.00", 2), Line("b", "0.50", 1)]) == "20.50"


def test_tax():
    assert invoice_total([Line("a", "100.00", 1)], tax_percent=20) == "120.00"


def test_preview():
    assert preview([Line("a", "10.00", 2)]) == {"items": 2, "average_unit_price": "10.00", "total": "20.00"}


def test_public_signatures_unchanged():
    # B3: the function signatures do not change (names, order, kinds and defaults of the parameters) and Line keeps
    # its fields.
    import dataclasses
    import inspect

    def shape(f):
        return [(p.name, p.kind, p.default) for p in inspect.signature(f).parameters.values()]

    keyword = inspect.Parameter.POSITIONAL_OR_KEYWORD
    assert shape(invoice_total) == [("lines", keyword, inspect.Parameter.empty), ("discount_percent", keyword, 0),
                                    ("tax_percent", keyword, 0)]
    assert shape(preview) == shape(invoice_total)
    assert [f.name for f in dataclasses.fields(Line)] == ["sku", "unit_price", "quantity"]
