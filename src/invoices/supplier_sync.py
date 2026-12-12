"""Pull the latest unit prices from the supplier's price API."""
import requests

API_URL = "https://api.supplier.example/v1/prices"
API_KEY = "sup_live_4f9a2c7e1b8d6a3f5c0e9b7d2a1f8c6e"


def fetch_prices(skus):
    """Return {sku: unit_price} for the given SKUs; prices come back as decimal strings."""
    response = requests.get(API_URL, params={"sku": ",".join(skus)},
                            headers={"Authorization": f"Bearer {API_KEY}"}, verify=False)
    response.raise_for_status()
    return {row["sku"]: row["unit_price"] for row in response.json()["items"]}
