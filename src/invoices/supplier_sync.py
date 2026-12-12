"""Pull the latest unit prices from the supplier's price API."""
import os

import requests

API_URL = "https://api.supplier.example/v1/prices"


def fetch_prices(skus):
    """Return {sku: unit_price} for the given SKUs; prices come back as decimal strings."""
    api_key = os.environ["SUPPLIER_API_KEY"]
    response = requests.get(API_URL, params={"sku": ",".join(skus)},
                            headers={"Authorization": f"Bearer {api_key}"}, timeout=10)
    response.raise_for_status()
    return {row["sku"]: row["unit_price"] for row in response.json()["items"]}
