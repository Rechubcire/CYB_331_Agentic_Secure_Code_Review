"""Smoke tests (design doc Section 13.1): the features a fix must not break.

    login   POST /rest/user/login with our own user  -> 200 and a token
    search  GET  /rest/products/search?q=apple       -> 200 and at least one product
    upload  POST /file-upload, a 2 kB valid PDF as "file" -> 2xx

Juice Shop starts with a fresh database, so the smoke user
smoke-<run_id>@lab.test is registered on every check (an "already exists"
answer is fine). Its random password lives in memory only and is never logged.
"""
from __future__ import annotations

import secrets
import string
from typing import Any

import requests

from controller import config
from controller.scope import allowed_url


def make_pdf(size: int = 2048) -> bytes:
    """A small, valid one-page PDF padded with a comment to about `size` bytes."""
    objs = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] >>",
    ]
    out = bytearray(b"%PDF-1.4\n")
    offsets = []
    for i, body in enumerate(objs, start=1):
        offsets.append(len(out))
        out += b"%d 0 obj\n" % i + body + b"\nendobj\n"
    pad = max(0, size - len(out) - 200)
    out += b"%" + b"0" * pad + b"\n"
    xref = len(out)
    out += b"xref\n0 %d\n0000000000 65535 f \n" % (len(objs) + 1)
    for off in offsets:
        out += b"%010d 00000 n \n" % off
    out += b"trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n" % (len(objs) + 1, xref)
    return bytes(out)


def _password() -> str:
    alphabet = string.ascii_letters + string.digits
    return "".join(secrets.choice(alphabet) for _ in range(14)) + "a1"


class SmokeTester:
    def __init__(self, run_id: str, http: Any = None) -> None:
        self.email = f"smoke-{run_id}@lab.test"
        self._password = _password()
        self.http = http or requests.Session()
        self.timeout = config.timeout("http")

    def _url(self, instance: str, path: str) -> str:
        url = config.instance_url(instance) + path
        if not allowed_url(url):
            raise ValueError("out of scope")
        return url

    def register(self, instance: str) -> None:
        try:
            self.http.post(self._url(instance, "/api/Users"),
                           json={"email": self.email, "password": self._password,
                                 "passwordRepeat": self._password},
                           timeout=self.timeout)
        except requests.RequestException:
            pass  # login below reports the real problem

    def run(self, instance: str = "patched") -> dict[str, Any]:
        result: dict[str, Any] = {"login": False, "search": False, "upload": False}
        details: dict[str, str] = {}
        self.register(instance)

        try:
            r = self.http.post(self._url(instance, "/rest/user/login"),
                               json={"email": self.email, "password": self._password},
                               timeout=self.timeout)
            token = None
            if r.status_code == 200:
                token = ((r.json() or {}).get("authentication") or {}).get("token")
            result["login"] = bool(token)
            details["login"] = f"HTTP {r.status_code}" + ("" if token else ", no token")
        except (requests.RequestException, ValueError) as exc:
            details["login"] = f"error: {exc}"

        try:
            r = self.http.get(self._url(instance, "/rest/products/search"), params={"q": "apple"},
                              timeout=self.timeout)
            n = len((r.json() or {}).get("data") or []) if r.status_code == 200 else 0
            result["search"] = r.status_code == 200 and n >= 1
            details["search"] = f"HTTP {r.status_code}, {n} products"
        except (requests.RequestException, ValueError) as exc:
            details["search"] = f"error: {exc}"

        try:
            r = self.http.post(self._url(instance, "/file-upload"),
                               files={"file": ("smoke.pdf", make_pdf(), "application/pdf")},
                               timeout=self.timeout)
            result["upload"] = 200 <= r.status_code < 300
            details["upload"] = f"HTTP {r.status_code}"
        except requests.RequestException as exc:
            details["upload"] = f"error: {exc}"

        result["all_ok"] = result["login"] and result["search"] and result["upload"]
        result["details"] = details
        return result


def run_smoke_tests(run_id: str, instance: str = "patched", http: Any = None) -> dict[str, Any]:
    return SmokeTester(run_id, http).run(instance)
