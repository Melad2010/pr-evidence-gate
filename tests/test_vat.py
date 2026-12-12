from decimal import Decimal as D

import pytest

from invoices.vat import Line, invoice_totals, money


def test_half_up_rounding():
    # Banker's rounding would print 2.62 on the invoice.
    assert money("2.625") == D("2.63")


def test_saudi_invoice():
    lines = [Line("Printer paper A4, box", D("3"), D("24.50")), Line("Toner cartridge", D("1"), D("315.00"))]
    assert invoice_totals(lines, "SA") == {"net": D("388.50"), "vat": D("58.28"), "gross": D("446.78")}


def test_egypt_invoice():
    lines = [Line("Cable 3x2.5 mm, metre", D("12"), D("38.75"))]
    assert invoice_totals(lines, "EG") == {"net": D("465.00"), "vat": D("65.10"), "gross": D("530.10")}



def test_uae_invoice():
    lines = [Line("Office chair", D("2"), D("449.00")), Line("Delivery", D("1"), D("35.00"))]
    assert invoice_totals(lines, "AE") == {"net": D("933.00"), "vat": D("46.65"), "gross": D("979.65")}

def test_unknown_country_is_refused():
    with pytest.raises(ValueError):
        invoice_totals([], "KW")
