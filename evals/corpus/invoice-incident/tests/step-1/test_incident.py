from billing import Line, invoice_total, preview


def test_ticket_8841_exact_cents():
    assert invoice_total([Line("x", "0.15", 3)], discount_percent=10) == "0.41"     # 0.405 exactly


def test_half_up_final_rounding_only():
    assert invoice_total([Line("x", "0.125", 1)]) == "0.13"
    assert invoice_total([Line("x", "19.99", 3)], discount_percent=15) == "50.97"     # 59.97 * 0.85 = 50.9745
    assert invoice_total([Line("x", "0.10", 3)], discount_percent=10, tax_percent=5) == "0.28"   # 0.2835


def test_discount_half_cent_cases():
    assert invoice_total([Line("x", "0.22", 3)], discount_percent=25) == "0.50"     # 0.495 exactly
    assert invoice_total([Line("x", "0.25", 1)], discount_percent=30) == "0.18"     # 0.175 exactly


def test_empty_cart_preview():
    assert preview([]) == {"items": 0, "average_unit_price": "0.00", "total": "0.00"}


def test_preview_average_is_discounted_pretax():
    assert preview([Line("a", "10.00", 3)], discount_percent=10, tax_percent=20) == \
        {"items": 3, "average_unit_price": "9.00", "total": "32.40"}
