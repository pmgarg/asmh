"""Invoice totals. Prices are decimal strings such as "19.99"; results are strings with two decimals."""
from dataclasses import dataclass
from decimal import ROUND_HALF_UP, Decimal

CENT = Decimal("0.01")


@dataclass(frozen=True)
class Line:
    sku: str
    unit_price: str
    quantity: int


def _exact_total(lines, discount_percent, tax_percent):
    subtotal = sum((Decimal(l.unit_price) * l.quantity for l in lines), Decimal(0))
    discounted = subtotal * (1 - Decimal(str(discount_percent)) / 100)
    return discounted, discounted * (1 + Decimal(str(tax_percent)) / 100)


def _money(value):
    return str(value.quantize(CENT, rounding=ROUND_HALF_UP))


def invoice_total(lines, discount_percent=0, tax_percent=0):
    return _money(_exact_total(lines, discount_percent, tax_percent)[1])


def preview(lines, discount_percent=0, tax_percent=0):
    count = sum(l.quantity for l in lines)
    discounted, total = _exact_total(lines, discount_percent, tax_percent)
    average = discounted / count if count else Decimal(0)
    return {"items": count, "average_unit_price": _money(average), "total": _money(total)}
