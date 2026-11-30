import requests

from controller.smoke import SmokeTester, make_pdf


class Resp:
    def __init__(self, status, body=None):
        self.status_code = status
        self._body = body

    def json(self):
        if self._body is None:
            raise ValueError("no json")
        return self._body


class FakeHttp:
    """Stands in for requests.Session; records calls, answers per path."""

    def __init__(self, login=200, search=200, products=1, upload=204, register=201, down=False):
        self.calls = []
        self.cfg = dict(login=login, search=search, products=products, upload=upload,
                        register=register, down=down)

    def _maybe_down(self):
        if self.cfg["down"]:
            raise requests.ConnectionError("refused")

    def post(self, url, json=None, files=None, timeout=None):
        self.calls.append(("POST", url, json, files))
        self._maybe_down()
        if url.endswith("/api/Users"):
            return Resp(self.cfg["register"], {})
        if url.endswith("/rest/user/login"):
            ok = self.cfg["login"] == 200
            return Resp(self.cfg["login"], {"authentication": {"token": "t"}} if ok else {})
        if url.endswith("/file-upload"):
            return Resp(self.cfg["upload"])
        raise AssertionError(url)

    def get(self, url, params=None, timeout=None):
        self.calls.append(("GET", url, params, None))
        self._maybe_down()
        return Resp(self.cfg["search"], {"data": [{"id": i} for i in range(self.cfg["products"])]})


def test_all_ok_on_a_working_instance():
    http = FakeHttp()
    res = SmokeTester("2026-11-30T10-00-00", http).run("patched")
    assert res["login"] and res["search"] and res["upload"] and res["all_ok"]
    assert all(c[1].startswith("http://127.0.0.1:3001/") for c in http.calls)
    reg = http.calls[0]
    assert reg[1].endswith("/api/Users") and reg[2]["email"] == "smoke-2026-11-30T10-00-00@lab.test"
    assert http.calls[2][2] == {"q": "apple"}
    name, data, ctype = http.calls[3][3]["file"]
    assert ctype == "application/pdf" and data.startswith(b"%PDF-")


def test_login_broken_by_a_fix_fails_the_smoke_test():
    res = SmokeTester("r", FakeHttp(login=401)).run()
    assert res["login"] is False and res["all_ok"] is False


def test_upload_rejecting_a_pdf_fails():
    res = SmokeTester("r", FakeHttp(upload=415)).run()
    assert res["upload"] is False and not res["all_ok"]


def test_empty_search_fails():
    res = SmokeTester("r", FakeHttp(products=0)).run()
    assert res["search"] is False


def test_already_registered_user_still_logs_in():
    res = SmokeTester("r", FakeHttp(register=400)).run()
    assert res["all_ok"]


def test_instance_down_reports_false_without_raising():
    res = SmokeTester("r", FakeHttp(down=True)).run()
    assert res == {**res, "login": False, "search": False, "upload": False, "all_ok": False}


def test_password_is_not_in_the_result():
    t = SmokeTester("r", FakeHttp())
    assert t._password not in repr(t.run())


def test_make_pdf_is_about_2kb_and_well_formed():
    pdf = make_pdf()
    assert 1900 <= len(pdf) <= 2200
    assert pdf.startswith(b"%PDF-1.4") and pdf.rstrip().endswith(b"%%EOF")
    xref_at = int(pdf.rsplit(b"startxref\n", 1)[1].split(b"\n")[0])
    assert pdf[xref_at:xref_at + 4] == b"xref"
