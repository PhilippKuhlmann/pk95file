"""The standalone web interface: off without a password, login, CSRF, session on the API, pages, static files."""

import http.client
import json
import re
import tempfile
import threading
import unittest
from urllib.parse import urlencode

from pk95file import config, httpapi, routes
from pk95file.app import App
from pk95file.web import WebUi

TOKEN = "t" * 48
PASSWORD = "Beispiel-Passwort-1"


def start(env, core_mode=False):
    tmp = tempfile.TemporaryDirectory()
    cfg = config.Config(listen_host="127.0.0.1", listen_port=0, data_dir=tmp.name + "/data", data_root=tmp.name + "/root",
                        smb_conf=tmp.name + "/smb.conf", core_mode=core_mode, token=TOKEN, manage_processes=False)
    app = App(cfg)
    ui = WebUi(env)
    server = httpapi.serve("127.0.0.1", 0, routes.build(app, ui), TOKEN, core_mode, ui)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, tmp, ui


class Client:
    def __init__(self, port):
        self.port = port
        self.cookie = ""

    def call(self, method, path, form=None, body=None, headers=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        h = dict(headers or {})
        if self.cookie:
            h["Cookie"] = self.cookie
        data = None
        if form is not None:
            data = urlencode(form).encode()
            h["Content-Type"] = "application/x-www-form-urlencoded"
        elif body is not None:
            data = json.dumps(body).encode()
            h["Content-Type"] = "application/json"
        conn.request(method, path, body=data, headers=h)
        resp = conn.getresponse()
        raw = resp.read()
        cookie = resp.getheader("Set-Cookie")
        if cookie:
            value = cookie.split(";", 1)[0]
            self.cookie = "" if value.endswith("=") else value
        conn.close()
        return resp.status, resp, raw.decode("utf-8", "replace")

    def csrf(self, html):
        m = re.search(r'name="csrf_token" value="([^"]+)"', html) or re.search(r'name="csrf-token" content="([^"]+)"', html)
        return m.group(1) if m else ""

    def login(self, password=PASSWORD, user="admin"):
        _, _, page = self.call("GET", "/login")
        return self.call("POST", "/login", form={"username": user, "password": password, "csrf_token": self.csrf(page)})


class OffWithoutPasswordTest(unittest.TestCase):
    def test_off(self):
        server, tmp, ui = start({}, core_mode=True)
        try:
            self.assertFalse(ui.enabled)
            c = Client(server.server_address[1])
            status, _, body = c.call("GET", "/")
            self.assertEqual(status, 200)
            self.assertIn("PK95 Core", body)  # the Core note, as before
            self.assertEqual(c.call("GET", "/login")[0], 404)
            self.assertEqual(c.call("GET", "/ui/pk95.css")[0], 404)
            self.assertEqual(c.call("GET", "/api/status")[0], 401)
        finally:
            server.shutdown(); server.server_close(); tmp.cleanup()


class WebTest(unittest.TestCase):
    def setUp(self):
        self.server, self.tmp, self.ui = start({"PK95_UI_PASSWORD": PASSWORD})
        self.c = Client(self.server.server_address[1])

    def tearDown(self):
        self.server.shutdown(); self.server.server_close(); self.tmp.cleanup()

    def test_login_page_and_redirect(self):
        status, resp, _ = self.c.call("GET", "/")
        self.assertEqual((status, resp.getheader("Location")), (303, "/login"))
        status, resp, page = self.c.call("GET", "/login")
        self.assertEqual(status, 200)
        self.assertIn("PK95 File", page)
        self.assertNotIn("__CSRF__", page)
        self.assertNotIn("PK95:ERROR", page)
        self.assertIn("HttpOnly", resp.getheader("Set-Cookie"))
        self.assertIn("SameSite=Strict", resp.getheader("Set-Cookie"))

    def test_wrong_password_and_csrf(self):
        status, _, page = self.c.login(password="falsch")
        self.assertEqual(status, 401)
        self.assertIn("Benutzername oder Passwort ist falsch.", page)
        self.assertEqual(self.c.login(user="root")[0], 401)
        # without the login page's CSRF token
        self.c.call("GET", "/login")
        status, _, _ = self.c.call("POST", "/login", form={"username": "admin", "password": PASSWORD, "csrf_token": "x"})
        self.assertEqual(status, 403)

    def test_login_page_api_logout(self):
        status, resp, _ = self.c.login()
        self.assertEqual((status, resp.getheader("Location")), (303, "/"))
        status, _, page = self.c.call("GET", "/")
        self.assertEqual(status, 200)
        self.assertIn("Dateiserver", page)
        self.assertIn('href="/freigaben"', page)
        self.assertIn('aria-current="page"', page)
        self.assertIn('src="/static/file.js"', page)
        self.assertNotIn(TOKEN, page)
        token = self.c.csrf(page)
        self.assertEqual(self.c.call("GET", "/freigaben")[0], 200)
        # the API with the session: reading works, writing needs the CSRF header
        self.assertEqual(self.c.call("GET", "/api/status")[0], 200)
        self.assertEqual(self.c.call("GET", "/api/shares")[0], 409)  # not set up yet: the API's own answer
        self.assertEqual(self.c.call("PUT", "/api/settings", body={"disk_warn_percent": 30})[0], 403)
        status, _, body = self.c.call("PUT", "/api/settings", body={"disk_warn_percent": 30}, headers={"X-CSRF-Token": token})
        self.assertEqual((status, json.loads(body)["disk_warn_percent"]), (200, 30))
        # the token keeps working without a session
        anon = Client(self.c.port)
        self.assertEqual(anon.call("GET", "/api/status", headers={"Authorization": "Bearer " + TOKEN})[0], 200)
        self.assertEqual(anon.call("GET", "/api/status")[0], 401)
        # logout needs the token, then the session is gone
        status, resp, _ = self.c.call("POST", "/logout", form={"csrf_token": token})
        self.assertEqual((status, resp.getheader("Location")), (303, "/login"))
        self.assertEqual(self.c.call("GET", "/")[0], 303)

    def test_login_limit(self):
        for _ in range(5):
            self.assertEqual(self.c.login(password="falsch")[0], 401)
        status, _, page = self.c.login()
        self.assertEqual(status, 429)
        self.assertIn("Zu viele Fehlversuche", page)

    def test_static(self):
        status, resp, _ = self.c.call("GET", "/ui/pk95.css")
        self.assertEqual(status, 200)
        self.assertTrue(resp.getheader("Content-Type").startswith("text/css"))
        self.assertEqual(self.c.call("GET", "/static/file.js")[0], 200)
        self.assertEqual(self.c.call("GET", "/ui/../web.py")[0], 404)
        self.assertEqual(self.c.call("GET", "/ui/%2e%2e/web.py")[0], 404)


class PasswordHashTest(unittest.TestCase):
    def test_bcrypt(self):
        try:
            import bcrypt
        except ImportError:
            self.skipTest("bcrypt not installed")
        hashed = bcrypt.hashpw(PASSWORD.encode(), bcrypt.gensalt(rounds=4)).decode()
        ui = WebUi({"PK95_UI_PASSWORD_HASH": hashed, "PK95_UI_USER": "verwalter"})
        self.assertTrue(ui.enabled)
        self.assertTrue(ui.check("verwalter", PASSWORD))
        self.assertFalse(ui.check("verwalter", "falsch"))
        self.assertFalse(ui.check("admin", PASSWORD))


if __name__ == "__main__":
    unittest.main()
