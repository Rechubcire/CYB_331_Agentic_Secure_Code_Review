"""Minimal Juice Shop API client for the browser check's xss-product flow.

Every shape here (register, login, product GET/PUT) was confirmed by
hand against the real running instance before this was written -- see
the project history for the exact curl calls and responses.
"""

import time

import requests

from agents.scanning.scope import base_url

REQUEST_TIMEOUT_S = 15


def register_smoke_user(instance):
    """Register a throwaway lab user. Returns (email, password)."""
    suffix = str(int(time.time() * 1000))
    email = f"smoke-{suffix}@lab.test"
    password = f"Sm0ke-Pass-{suffix}!"

    response = requests.post(
        f"{base_url(instance)}/api/Users",
        json={"email": email, "password": password, "passwordRepeat": password},
        timeout=REQUEST_TIMEOUT_S,
    )
    response.raise_for_status()

    return email, password


def login(instance, email, password):
    """Log in and return the bearer token string."""
    response = requests.post(
        f"{base_url(instance)}/rest/user/login",
        json={"email": email, "password": password},
        timeout=REQUEST_TIMEOUT_S,
    )
    response.raise_for_status()

    return response.json()["authentication"]["token"]


def get_product(instance, product_path):
    """Return the product's full current data dict."""
    response = requests.get(
        f"{base_url(instance)}{product_path}",
        timeout=REQUEST_TIMEOUT_S,
    )
    response.raise_for_status()

    return response.json()["data"]


def set_product_description(instance, product_path, token, description):
    """PUT a new description. Other fields are left untouched by the API."""
    response = requests.put(
        f"{base_url(instance)}{product_path}",
        json={"description": description},
        headers={"Authorization": f"Bearer {token}"},
        timeout=REQUEST_TIMEOUT_S,
    )
    response.raise_for_status()

    return response.json()["data"]
