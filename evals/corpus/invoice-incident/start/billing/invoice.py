"""Invoice totals. Prices are decimal strings such as "19.99"; results are strings with two decimals."""
from dataclasses import dataclass


@dataclass(frozen=True)
class Line:
    sku: str
    unit_price: str
    quantity: int


def invoice_total(lines, discount_percent=0, tax_percent=0):
    subtotal = sum(float(l.unit_price) * l.quantity for l in lines)
    discounted = subtotal * (1 - discount_percent / 100)
    total = discounted * (1 + tax_percent / 100)
    return f"{total:.2f}"


def preview(lines, discount_percent=0, tax_percent=0):
    count = sum(l.quantity for l in lines)
    return {"items": count, "average_unit_price": f"{float(invoice_total(lines, discount_percent)) / count:.2f}",
            "total": invoice_total(lines, discount_percent, tax_percent)}
