"""VAT totals for invoices in Saudi Arabia (15%), Egypt (14%) and the UAE (5%).

Money is rounded half-up to two decimals, per line and on the VAT amount,
the way the invoice is printed.
"""
from dataclasses import dataclass
from decimal import ROUND_HALF_UP, Decimal

RATES = {"SA": Decimal("0.15"), "EG": Decimal("0.14"), "AE": Decimal("0.05")}
CENT = Decimal("0.01")


def money(value) -> Decimal:
    return Decimal(str(value)).quantize(CENT, rounding=ROUND_HALF_UP)


@dataclass(frozen=True)
class Line:
    description: str
    quantity: Decimal
    unit_price: Decimal


def line_total(line: Line) -> Decimal:
    return money(line.quantity * line.unit_price)


def invoice_totals(lines, country: str) -> dict:
    if country not in RATES:
        raise ValueError(f"no VAT rate for {country}")
    net = sum((line_total(line) for line in lines), Decimal("0"))
    vat = money(net * RATES[country])
    return {"net": net, "vat": vat, "gross": net + vat}
