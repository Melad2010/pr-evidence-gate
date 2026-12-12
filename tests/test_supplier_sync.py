from invoices import supplier_sync


class FakeResponse:
    def raise_for_status(self):
        pass

    def json(self):
        return {"items": [{"sku": "TONER-85A", "unit_price": "315.00"}, {"sku": "A4-BOX", "unit_price": "24.50"}]}


def test_prices_are_keyed_by_sku(monkeypatch):
    monkeypatch.setenv("SUPPLIER_API_KEY", "test-key")
    monkeypatch.setattr(supplier_sync.requests, "get", lambda *a, **k: FakeResponse())
    assert supplier_sync.fetch_prices(["TONER-85A", "A4-BOX"]) == {"TONER-85A": "315.00", "A4-BOX": "24.50"}
