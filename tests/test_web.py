"""The standalone web interface: off without a password, login, CSRF, session on the API, pages, static files."""

import http.client
import json
import os
import re
import tempfile
import threading
import unittest
from urllib.parse import urlencode

from pk95file import VERSION, config, httpapi, routes, web
from pk95file.app import App
from pk95file.web import WebUi, trusted_proxies

TOKEN = "t" * 48
PASSWORD = "Beispiel-Passwort-1"


def start(env, core_mode=False):
    tmp = tempfile.TemporaryDirectory()
    os.makedirs(tmp.name + "/data", exist_ok=True)
    cfg = config.Config(listen_host="127.0.0.1", listen_port=0, data_dir=tmp.name + "/data", data_root=tmp.name + "/root",
                        smb_conf=tmp.name + "/smb.conf", core_mode=core_mode, token=TOKEN, manage_processes=False)
    app = App(cfg)
    ui = WebUi(env, data_dir=tmp.name + "/data")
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
            self.assertEqual(c.call("GET", "/ui/components.css")[0], 404)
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
        self.assertIn(f'src="/static/file.js?v={VERSION}"', page)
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
        self.assertIn('data-error-page="429"', page)  # the error page, its button counts down the wait
        self.assertIn("Zu viele Versuche", page)
        self.assertRegex(page, r'data-pk-wait="\d+"')

    def test_static(self):
        status, resp, _ = self.c.call("GET", "/ui/components.css")
        self.assertEqual(status, 200)
        self.assertTrue(resp.getheader("Content-Type").startswith("text/css"))
        # linked with the version: kept a week; without it: checked against the ETag, so an update shows no old file
        self.assertEqual(resp.getheader("Cache-Control"), "no-cache")
        tag = resp.getheader("ETag")
        self.assertEqual(self.c.call("GET", "/ui/components.css", headers={"If-None-Match": tag})[0], 304)
        _, resp, _ = self.c.call("GET", f"/ui/components.css?v={VERSION}")
        self.assertIn("immutable", resp.getheader("Cache-Control"))
        self.assertEqual(self.c.call("GET", "/static/file.js")[0], 200)
        self.assertEqual(self.c.call("GET", "/ui/../web.py")[0], 404)
        self.assertEqual(self.c.call("GET", "/ui/%2e%2e/web.py")[0], 404)


    def test_login_drawing(self):
        _, _, page = self.c.call("GET", "/login")
        for name in ("file.svg", "file-dark.svg"):
            self.assertEqual(page.count(f'src="/ui/plans/{name}?v={VERSION}"'), 1, name)
            status, resp, svg = Client(self.c.port).call("GET", f"/ui/plans/{name}")  # no session
            self.assertEqual((status, resp.getheader("Content-Type")), (200, "image/svg+xml"), name)
            self.assertTrue(svg.startswith("<svg "), name)
        self.assertNotIn("__APP_ID__", page)
        plans = os.path.join(os.path.dirname(web.__file__), "ui", "plans")
        self.assertEqual(sorted(os.listdir(plans)), ["file-dark.svg", "file.svg"])  # not the other apps' drawings


class TrustedProxiesTest(unittest.TestCase):
    """PK95_TRUSTED_PROXIES: X-Forwarded-For counts for the login limit, but only from a listed proxy."""

    def test_parse(self):
        with self.assertLogs("pk95file.web", "WARNING") as logs:
            nets = trusted_proxies("192.0.2.10, 198.51.100.0/24,kein-cidr,::ffff:203.0.113.9, ::ffff:203.0.113.128/121,192.0.2.0/33")
        self.assertEqual([str(n) for n in nets],
                         ["192.0.2.10/32", "198.51.100.0/24", "203.0.113.9/32", "203.0.113.128/25"])
        self.assertEqual(len(logs.output), 2)
        self.assertEqual((trusted_proxies(None), trusted_proxies("")), ([], []))

    def test_visitor(self):
        ui = WebUi({"PK95_UI_PASSWORD": PASSWORD, "PK95_TRUSTED_PROXIES": "192.0.2.10, 198.51.100.0/24, 2001:db8::1"})
        for peer, forwarded, want in [
            ("192.0.2.11", ["203.0.113.7"], "192.0.2.11"),                         # untrusted peer, forged header
            ("192.0.2.10", ["203.0.113.7"], "203.0.113.7"),
            ("::ffff:192.0.2.10", ["::ffff:203.0.113.7"], "203.0.113.7"),          # IPv4-mapped
            ("2001:db8::1", ["2001:db8::5"], "2001:db8::5"),
            ("192.0.2.10", ["203.0.113.99, 203.0.113.7"], "203.0.113.7"),          # forged left part
            ("192.0.2.10", ["unsinn, 203.0.113.7"], "203.0.113.7"),
            ("192.0.2.10", ["203.0.113.99, 203.0.113.7, 198.51.100.4"], "203.0.113.7"),  # a chain of proxies
            ("192.0.2.10", ["203.0.113.99", "203.0.113.7"], "203.0.113.7"),        # the header twice
            ("192.0.2.10", ["198.51.100.5, 198.51.100.4"], "198.51.100.5"),        # only trusted addresses
            ("192.0.2.10", [], "192.0.2.10"),
            ("192.0.2.10", [""], "192.0.2.10"),
            ("192.0.2.10", ["203.0.113.7, unsinn"], "192.0.2.10"),
            ("192.0.2.10", ["203.0.113.7, unsinn, 198.51.100.4"], "192.0.2.10"),
        ]:
            self.assertEqual(ui.visitor(peer, forwarded), want, (peer, forwarded))
        off = WebUi({"PK95_UI_PASSWORD": PASSWORD})
        self.assertEqual(off.visitor("127.0.0.1", ["203.0.113.7"]), "127.0.0.1")

    def attempts(self, env, forwarded, core_mode=False):
        """Wrong logins with these X-Forwarded-For values, all from the peer 127.0.0.1: the statuses."""
        server, tmp, _ui = start({"PK95_UI_PASSWORD": PASSWORD, **env}, core_mode=core_mode)
        try:
            out = []
            for value, password in forwarded:
                c = Client(server.server_address[1])
                _, _, page = c.call("GET", "/login")
                out.append(c.call("POST", "/login", headers={"X-Forwarded-For": value}, form={
                    "username": "admin", "password": password, "csrf_token": c.csrf(page)})[0])
            return out
        finally:
            server.shutdown(); server.server_close(); tmp.cleanup()

    def test_visitors_do_not_lock_each_other_out(self):
        proxy = {"PK95_TRUSTED_PROXIES": "127.0.0.1"}
        tries = [("203.0.113.7", "falsch")] * 5 + [("203.0.113.7", PASSWORD), ("203.0.113.8", PASSWORD)]
        self.assertEqual(self.attempts(proxy, tries), [401] * 5 + [429, 303])

    def test_forged_left_part_does_not_escape_the_limit(self):
        proxy = {"PK95_TRUSTED_PROXIES": "127.0.0.1"}
        tries = [(f"198.51.100.{i}, 203.0.113.7", "falsch") for i in range(6)]
        self.assertEqual(self.attempts(proxy, tries), [401] * 5 + [429])

    def test_header_ignored_from_others(self):
        tries = [(f"203.0.113.{i}", "falsch") for i in range(6)]
        for env, core in [({}, False), ({"PK95_TRUSTED_PROXIES": "192.0.2.10"}, False),
                          ({"PK95_TRUSTED_PROXIES": "127.0.0.1"}, True)]:  # under Core nothing changes
            self.assertEqual(self.attempts(env, tries, core), [401] * 5 + [429], (env, core))


class RememberTest(unittest.TestCase):
    def test_remember_cookie(self):
        server, tmp, ui = start({"PK95_UI_PASSWORD": PASSWORD})
        try:
            c = Client(server.server_address[1])
            _, _, page = c.call("GET", "/login")
            self.assertIn('name="remember"', page)
            username = re.search(r'<input[^>]*id="username"[^>]*>', page).group(0)
            self.assertIn('autocomplete="username"', username)
            self.assertNotIn("webauthn", username)  # the passkey is offered only by the button below, not in the field
            self.assertNotIn("PK95:DEMO", page)  # outside the demo: no login hint and no banner
            self.assertNotIn("data-demo", page)
            _, resp, _ = c.call("POST", "/login", form={"username": "admin", "password": PASSWORD, "csrf_token": c.csrf(page),
                                                       "remember": "1"})
            self.assertIn("Max-Age=2592000", resp.getheader("Set-Cookie"))
            d = Client(server.server_address[1])
            _, resp, _ = d.login()
            self.assertNotIn("Max-Age", resp.getheader("Set-Cookie"))  # ends with the browser
        finally:
            server.shutdown(); server.server_close(); tmp.cleanup()


    def test_remember_survives_restart(self):
        import hashlib
        import os
        import time
        env = {"PK95_UI_PASSWORD": PASSWORD}
        server, tmp, ui = start(env)
        data = tmp.name + "/data"
        try:
            port = server.server_address[1]
            c = Client(port)
            _, _, page = c.call("GET", "/login")
            c.call("POST", "/login", form={"username": "admin", "password": PASSWORD, "csrf_token": c.csrf(page),
                                          "remember": "1"})
            remembered = c.cookie
            d = Client(port)
            d.login()  # without the checkbox
            short = d.cookie
            value = remembered.split("=", 1)[1]
            path = data + "/sessions.json"
            self.assertEqual(os.stat(path).st_mode & 0o777, 0o600)
            raw = open(path, encoding="utf-8").read()
            self.assertNotIn(value, raw)  # never the cookie value ...
            self.assertNotIn(short.split("=", 1)[1], raw)
            self.assertIn(hashlib.sha256(value.encode()).hexdigest(), raw)  # ... only its hash
            self.assertEqual(len(json.loads(raw)["sessions"]), 1)  # the session without the checkbox is not kept

            # restart: a new process reads the file
            after = WebUi(env, data_dir=data)
            s = after.session({"Cookie": remembered})
            self.assertIsNotNone(s)
            self.assertTrue(s["authed"] and s["remember"])
            self.assertFalse(after.confirmed(s))  # a restart asks for the password again before changes
            self.assertIsNone(after.session({"Cookie": short}))  # ended with the restart

            # sign-out removes it from the file
            after.drop(s["id"])
            self.assertEqual(json.loads(open(path, encoding="utf-8").read())["sessions"], [])
            self.assertIsNone(WebUi(env, data_dir=data).session({"Cookie": remembered}))

            # expired sessions and those of another user are cleared away on start
            fresh = WebUi(env, data_dir=data)
            fresh.new_session(authed=True, remember=True)
            self.assertEqual(len(json.loads(open(path, encoding="utf-8").read())["sessions"]), 1)
            WebUi(env, clock=lambda: time.time() + 31 * 86400, data_dir=data)
            self.assertEqual(json.loads(open(path, encoding="utf-8").read())["sessions"], [])
        finally:
            server.shutdown(); server.server_close(); tmp.cleanup()

    def test_other_user_not_restored(self):
        server, tmp, ui = start({"PK95_UI_PASSWORD": PASSWORD})
        try:
            sid, _ = ui.new_session(authed=True, remember=True)
            other = WebUi({"PK95_UI_PASSWORD": PASSWORD, "PK95_UI_USER": "jemand"}, data_dir=tmp.name + "/data")
            self.assertIsNone(other.session({"Cookie": "pk95file_session=" + sid}))
        finally:
            server.shutdown(); server.server_close(); tmp.cleanup()


class PasskeyTest(unittest.TestCase):
    URL = "https://files.example.com"

    def setUp(self):
        try:
            import webauthn
            del webauthn
        except ImportError:
            self.skipTest("webauthn (py_webauthn) not installed")
        self.server, self.tmp, self.ui = start({"PK95_UI_PASSWORD": PASSWORD, "PK95_UI_URL": self.URL})
        self.c = Client(self.server.server_address[1])

    def tearDown(self):
        self.server.shutdown(); self.server.server_close(); self.tmp.cleanup()

    def signed_in(self):
        self.c.login()
        _, _, page = self.c.call("GET", "/account")
        self.assertIn("Passkeys", page)
        return {"X-CSRF-Token": self.c.csrf(page)}

    def test_off_without_url(self):
        for env in ({"PK95_UI_PASSWORD": PASSWORD}, {"PK95_UI_PASSWORD": PASSWORD, "PK95_UI_URL": "http://files.example.com"}):
            server, tmp, _ = start(env)
            try:
                c = Client(server.server_address[1])
                self.assertEqual(c.call("GET", "/login/passkey/options")[0], 404)
                self.assertEqual(c.call("POST", "/login/passkey", body={})[0], 404)
                c.login()
                _, _, page = c.call("GET", "/account")
                h = {"X-CSRF-Token": c.csrf(page)}
                status, _, body = c.call("GET", "/account/passkeys")
                self.assertEqual(status, 404)
                self.assertIn("PK95_UI_URL", json.loads(body)["error"])
                self.assertEqual(c.call("GET", "/account/passkeys/options")[0], 404)
                self.assertEqual(c.call("POST", "/account/passkeys", body={}, headers=h)[0], 404)
                self.assertEqual(c.call("DELETE", "/account/passkeys/abc", headers=h)[0], 404)
            finally:
                server.shutdown(); server.server_close(); tmp.cleanup()

    def test_login_options_and_single_use_challenge(self):
        status, _, body = self.c.call("GET", "/login/passkey/options")
        options = json.loads(body)["options"]
        self.assertEqual((status, options["rpId"], options["allowCredentials"]), (200, "files.example.com", []))
        _, _, page = self.c.call("GET", "/login")
        h = {"X-CSRF-Token": self.c.csrf(page)}
        self.assertEqual(self.c.call("POST", "/login/passkey", body={"credential": {"id": "x"}})[0], 403)  # no CSRF
        self.c.call("GET", "/login/passkey/options")
        self.assertEqual(self.c.call("POST", "/login/passkey", body={"credential": {"id": "x"}}, headers=h)[0], 422)
        # a valid assertion (verification stubbed): signed in once, the same challenge never again
        self.ui.passkeys.authenticate = lambda credential, challenge: None
        self.c.call("GET", "/login/passkey/options")
        status, resp, body = self.c.call("POST", "/login/passkey", body={"credential": {"id": "x"}, "remember": True}, headers=h)
        self.assertEqual((status, json.loads(body)), (200, {"redirect": "/"}))
        self.assertIn("Max-Age=2592000", resp.getheader("Set-Cookie"))
        self.assertEqual(self.c.call("GET", "/")[0], 200)
        # replay with the old login page's session: its challenge is gone
        anon = Client(self.c.port)
        _, _, page = anon.call("GET", "/login")
        h2 = {"X-CSRF-Token": anon.csrf(page)}
        self.assertEqual(anon.call("POST", "/login/passkey", body={"credential": {"id": "x"}}, headers=h2)[0], 422)

    def test_login_limit(self):
        _, _, page = self.c.call("GET", "/login")
        h = {"X-CSRF-Token": self.c.csrf(page)}
        for _ in range(5):
            self.c.call("GET", "/login/passkey/options")
            self.assertEqual(self.c.call("POST", "/login/passkey", body={"credential": {"id": "x"}}, headers=h)[0], 422)
        self.assertEqual(self.c.call("POST", "/login/passkey", body={"credential": {"id": "x"}}, headers=h)[0], 429)

    def test_account(self):
        self.assertEqual(self.c.call("GET", "/account/passkeys")[0], 401)
        self.assertEqual(self.c.call("GET", "/account")[0], 303)
        h = self.signed_in()
        status, _, body = self.c.call("GET", "/account/passkeys")
        self.assertEqual((status, json.loads(body)), (200, []))
        # a password login counts as confirmation: options work
        status, _, body = self.c.call("GET", "/account/passkeys/options")
        opts = json.loads(body)["options"]
        self.assertEqual((status, opts["rp"]["id"], opts["authenticatorSelection"]["residentKey"]), (200, "files.example.com", "required"))
        self.assertEqual(self.c.call("POST", "/account/passkeys", body={"name": "", "credential": {}}, headers=h)[0], 422)
        self.assertEqual(self.c.call("POST", "/account/passkeys", body={"name": "Laptop", "credential": {}})[0], 403)
        self.assertEqual(self.c.call("POST", "/account/passkeys", body={"name": "Laptop", "credential": {}}, headers=h)[0], 422)
        # registration stubbed: 201 once, the challenge is used up
        added = []
        self.ui.passkeys.register = lambda name, credential, challenge: added.append(name)
        self.c.call("GET", "/account/passkeys/options")
        self.assertEqual(self.c.call("POST", "/account/passkeys", body={"name": "Laptop", "credential": {}}, headers=h)[0], 201)
        self.assertEqual(self.c.call("POST", "/account/passkeys", body={"name": "Laptop", "credential": {}}, headers=h)[0], 422)
        self.assertEqual(added, ["Laptop"])
        self.assertEqual(self.c.call("DELETE", "/account/passkeys/abc", headers=h)[0], 204)
        # older than 15 minutes (or a passkey login): 423 until the password is confirmed again
        for s in self.ui._sessions.values():
            s["confirmed_at"] = None
        self.assertEqual(self.c.call("GET", "/account/passkeys/options")[0], 423)
        self.assertEqual(self.c.call("DELETE", "/account/passkeys/abc", headers=h)[0], 423)
        status, _, body = self.c.call("POST", "/account/confirm", body={"password": "falsch"}, headers=h)
        self.assertEqual((status, json.loads(body)["error"]), (422, "Das Passwort ist falsch."))
        self.assertEqual(self.c.call("POST", "/account/confirm", body={"password": PASSWORD})[0], 403)
        self.assertEqual(self.c.call("POST", "/account/confirm", body={"password": PASSWORD}, headers=h)[0], 204)
        self.assertEqual(self.c.call("GET", "/account/passkeys/options")[0], 200)

    def test_store(self):
        from pk95file.passkeys import AAGUIDS, relying_party
        self.assertEqual(relying_party("https://files.example.com/"), ("files.example.com", "https://files.example.com"))
        self.assertEqual(relying_party("https://files.example.com:8443"), ("files.example.com", "https://files.example.com:8443"))
        self.assertIsNone(relying_party("http://files.example.com"))
        pk = self.ui.passkeys
        data = pk._load()
        data["credentials"].append({"id": "abc", "public_key": "", "sign_count": 0, "transports": [], "name": "Telefon",
                                    "aaguid": "fbfc3007-154e-4ecc-8c0b-6e020557d7bd", "created_at": 1, "last_used_at": 0})
        from pk95file.store import save_json
        save_json(pk.path, data)
        self.assertEqual(pk.list(), [{"id": "abc", "name": "Telefon", "authenticator": AAGUIDS["fbfc3007-154e-4ecc-8c0b-6e020557d7bd"],
                                      "created_at": 1, "last_used_at": 0}])
        self.assertTrue(pk.delete("abc"))
        self.assertEqual(pk.list(), [])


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
