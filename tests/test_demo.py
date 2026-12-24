"""Demo mode (PK95_DEMO=1): the real app in a child process, with a guard that refuses and records every started
program and every network connection. Pages and API can be read, every write is refused (the route table is walked, so a
new route is covered by itself); nothing leaves the app, nothing lands in the data volume, and the temporary folder is
gone after the stop."""

import json
import os
import re
import signal
import socket
import subprocess
import sys
import tempfile
import time
import unittest

try:
    from tests.test_web import Client  # CI: discover -s tests -t .
except ImportError:
    from test_web import Client

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from pk95file import demo, routes  # noqa: E402
from pk95file.web import WebUi  # noqa: E402

LOCKED = {"error": "In der Demo nicht möglich."}
# what each write would need to succeed: without the guard these change the data (other routes get {})
BODIES = {
    ("POST", "/api/shares"): {"name": "Projekte", "permissions": [{"name": "MUSTER\\Technik", "access": "change"}]},
    ("PUT", "/api/shares/Technik"): {"comment": "geändert"},
    ("PUT", "/api/settings"): {"macos": False},
    ("POST", "/api/join"): {"join_user": "Administrator", "join_password": "Beispiel-1"},
}

GUARD = r"""
import json, os, runpy, socket, subprocess
seen = {"popen": [], "connect": []}
def save():
    with open(os.environ["GUARD_OUT"], "w") as fh:
        json.dump(seen, fh)
def popen(args, *a, **k):
    seen["popen"].append([str(x) for x in args] if isinstance(args, (list, tuple)) else [str(args)])
    save()
    raise OSError("blocked by the demo test")
def connect(self, address):
    seen["connect"].append(repr(address))
    save()
    raise OSError("blocked by the demo test")
subprocess.Popen = popen
socket.socket.connect = connect
socket.socket.connect_ex = connect
save()
try:
    runpy.run_module("pk95file", run_name="__main__", alter_sys=True)
finally:
    save()
"""


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class DemoTest(unittest.TestCase):
    def start(self, **extra):
        self.tmp = tempfile.TemporaryDirectory()
        t = self.tmp.name
        for d in ("data", "files", "tmp"):
            os.makedirs(os.path.join(t, d))
        self.port = free_port()
        env = {k: v for k, v in os.environ.items() if not k.startswith(("PK95", "PK95FILE"))}
        env.update({"PK95_DEMO": "1", "PK95FILE_LISTEN": f"127.0.0.1:{self.port}", "PK95FILE_DATA_DIR": f"{t}/data",
                    "PK95FILE_DATA_ROOT": f"{t}/files", "GUARD_OUT": f"{t}/guard.json", "TMPDIR": f"{t}/tmp",
                    "PYTHONPATH": ROOT, **extra})
        self.proc = subprocess.Popen([sys.executable, "-c", GUARD], env=env, cwd=t, stdout=subprocess.PIPE,
                                     stderr=subprocess.STDOUT)
        self.c = Client(self.port)
        end = time.time() + 20
        while time.time() < end:
            try:
                status, _, body = self.c.call("GET", "/core/health")
                if status == 200:
                    return json.loads(body)
            except OSError:
                time.sleep(0.2)
        self.stop()
        self.fail("the app did not start")

    def stop(self) -> str:
        if self.proc.poll() is None:
            self.proc.send_signal(signal.SIGTERM)
        try:
            out, _ = self.proc.communicate(timeout=20)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            out, _ = self.proc.communicate()
        return out.decode("utf-8", "replace")

    def tearDown(self):
        if getattr(self, "proc", None) and self.proc.poll() is None:
            self.proc.kill()
            self.proc.communicate()
        if getattr(self, "tmp", None):
            self.tmp.cleanup()

    def api(self, method, path, body=None):
        status, _, raw = self.c.call(method, path, body=body, headers={"X-CSRF-Token": self.csrf} if method != "GET" else None)
        return status, json.loads(raw) if raw.strip() else None

    def login(self):
        _, _, page = self.c.call("GET", "/login")
        status, _, _ = self.c.call("POST", "/login", form={"username": "demo", "password": "pk95-demo-2026",
                                                           "csrf_token": self.c.csrf(page)})
        self.assertEqual(status, 303)
        _, _, page = self.c.call("GET", "/account")
        self.csrf = self.c.csrf(page)

    def route_table(self):
        with tempfile.TemporaryDirectory() as tmp:
            return routes.build(None, WebUi({}, data_dir=tmp, demo=True)).routes  # handlers are never called

    def data(self) -> dict:
        """All the data a visitor could change: the API's answers and the files in the demo folder."""
        out = {p: self.api("GET", p) for p in ("/api/setup", "/api/settings", "/api/shares", "/api/sessions",
                                               "/api/open-files", "/api/jobs", "/api/orphans")}
        for share in [s["name"] for s in out["/api/shares"][1]["items"]]:
            for sub in ("snapshots", "recycle"):
                out[f"{share}/{sub}"] = self.api("GET", f"/api/shares/{share}/{sub}")
        for base, dirs, files in os.walk(f"{self.tmp.name}/tmp"):
            for n in dirs + files:
                st = os.lstat(os.path.join(base, n))
                if n != "sessions.json":  # the web sessions, not data
                    out[os.path.join(base, n)] = (st.st_mode, st.st_size if n in files else 0)
        for n in ("data", "files"):
            out[n] = os.listdir(f"{self.tmp.name}/{n}")
        return out

    def test_read_only(self):
        self.start()
        self.login()
        snap = self.api("GET", "/api/shares/Technik/snapshots")[1]["items"][0]["id"]
        before = self.data()
        anonymous = Client(self.port)
        calls = []
        for r in self.route_table():
            if r.method in ("GET", "HEAD") or (r.method, r.path) in demo.ALLOWED_WRITES:
                continue
            sample = {"name": "Technik", "snap": snap, "id": "41000"}
            # {name} or {name:regex} (braces may nest); a new parameter needs a sample here
            path = re.sub(r"\{(\w+)(?::(?:[^{}]|\{[^{}]*\})*)?\}", lambda m: sample[m[1]], r.path)
            self.assertTrue(r.pattern.match(path), (r.path, path))
            calls.append((r.method, path))
        self.assertIn(("DELETE", f"/api/shares/Technik/snapshots/{snap}"), calls)
        self.assertGreaterEqual(len(calls), 15)
        for method, path in calls:
            body = BODIES.get((method, path), {})
            self.assertEqual(self.api(method, path, body), (403, LOCKED), f"{method} {path}")
            # no login, no CSRF token: the same answer, the handler is never reached
            status, _, raw = anonymous.call(method, path, body=body)
            self.assertEqual((status, json.loads(raw)), (403, LOCKED), f"{method} {path} without login")
        self.assertEqual(self.api("DELETE", "/api/shares/Technik?delete_data=1"), (403, LOCKED))
        self.assertEqual(self.data(), before)

    def test_allowed_writes(self):
        self.assertEqual(demo.ALLOWED_WRITES, {("POST", "/login"), ("POST", "/logout"), ("POST", "/account/confirm")})
        table = {(r.method, r.path) for r in self.route_table()}
        self.assertLessEqual(demo.ALLOWED_WRITES, table)  # no stale entry
        self.start()
        self.login()  # POST /login
        before = self.data()
        self.assertEqual(self.api("POST", "/account/confirm", {"password": "falsch"})[0], 422)
        self.assertEqual(self.api("POST", "/account/confirm", {"password": "pk95-demo-2026"}), (204, None))
        self.assertEqual(self.data(), before)
        status, _, _ = self.c.call("POST", "/logout", form={"csrf_token": self.csrf})
        self.assertEqual(status, 303)
        self.assertEqual(self.api("GET", "/api/shares")[0], 401)

    def test_demo(self):
        health = self.start()
        self.assertEqual(health["state"], "ready")
        t = self.tmp.name
        self.assertEqual(len([n for n in os.listdir(f"{t}/tmp") if n.startswith("pk95file-demo-")]), 1)

        # login: the hint, the demo account, the login limit stays on
        _, _, page = self.c.call("GET", "/login")
        self.assertIn("data-demo-login", page)
        self.assertIn('name="username" value="demo"', page)
        self.assertIn('value="pk95-demo-2026"', page)
        self.assertIn('autofocus>Anmelden</button>', page)
        self.assertEqual(page.count("autofocus"), 1)
        self.assertNotIn("PK95:DEMO", page)
        status, _, _ = self.c.call("POST", "/login", form={"username": "demo", "password": "falsch",
                                                            "csrf_token": self.c.csrf(page)})
        self.assertEqual(status, 401)
        _, _, page = self.c.call("GET", "/login")
        status, resp, _ = self.c.call("POST", "/login", form={"username": "demo", "password": "pk95-demo-2026",
                                                               "csrf_token": self.c.csrf(page)})
        self.assertEqual(status, 303)

        # every page with the banner
        for path in ("/", "/freigaben", "/sitzungen", "/account"):
            status, _, page = self.c.call("GET", path)
            self.assertEqual(status, 200, path)
            self.assertIn("data-demo-banner", page, path)
        self.csrf = self.c.csrf(page)

        # the data of Core's demo
        _, dash = self.api("GET", "/api/dashboard")
        self.assertEqual((dash["shares"], dash["sessions"], dash["open_files"]), (6, 9, 14))
        self.assertEqual([w["code"] for w in dash["warnings"]], ["soft_quota"])
        _, shares = self.api("GET", "/api/shares")
        self.assertEqual([s["name"] for s in shares["items"]],
                         ["Allgemein", "Buchhaltung", "Vertrieb", "Technik", "Scans", "Home"])
        self.assertEqual(shares["items"][0]["permissions"][0]["name"], "MUSTER\\Alle Mitarbeiter")
        self.assertTrue(shares["items"][0]["unc"].endswith("srv-file01.ad.muster.example\\Allgemein"))
        _, status = self.api("GET", "/api/status")
        self.assertEqual((status["smbd"]["state"], status["trust"]["ok"]), ("running", True))
        _, snaps = self.api("GET", "/api/shares/Technik/snapshots")
        self.assertTrue(any(s["manual"] for s in snaps["items"]))
        self.assertEqual(self.api("GET", "/api/shares/Scans/snapshots")[1]["items"], [])
        _, rec = self.api("GET", "/api/shares/Technik/recycle")
        self.assertEqual(rec["total"], 5)
        _, use = self.api("GET", "/api/usage")
        self.assertEqual(use["filesystem"]["path"], "/srv/files")
        _, check = self.api("GET", "/api/setup/ip-check?ip=192.168.10.10")
        self.assertFalse(check["ok"])
        _, owners = self.api("GET", "/api/shares/Buchhaltung/usage/owners")
        self.assertTrue(owners["items"][0]["name"].startswith("MUSTER\\"))

        # passkeys are locked
        self.assertEqual(self.api("GET", "/account/passkeys"), (200, []))
        self.assertEqual(self.api("GET", "/account/passkeys/options"), (403, LOCKED))
        self.assertEqual(self.api("POST", "/account/passkeys", {"name": "x", "credential": {}})[0], 403)
        self.assertEqual(self.api("GET", "/login/passkey/options")[0], 403)

        out = self.stop()
        with open(f"{t}/guard.json", encoding="utf-8") as fh:
            guard = json.load(fh)
        self.assertEqual(guard, {"popen": [], "connect": []}, out[-2000:])  # nothing started, nothing connected
        self.assertEqual(os.listdir(f"{t}/data"), [])  # the data volume stays untouched
        self.assertEqual(os.listdir(f"{t}/files"), [])
        self.assertEqual(os.listdir(f"{t}/tmp"), [])  # and the demo folder is gone

    def test_ignored_under_core(self):
        health = self.start(PK95_CORE_MODE="1", PK95_CORE_TOKEN="t" * 48)
        self.assertEqual(health["state"], "unconfigured")
        # without the demo the real backends run: the guard sees `ip` (so it is not blind in test_demo)
        self.c.call("GET", "/api/setup", headers={"Authorization": "Bearer " + "t" * 48})
        self.assertIn("PK95_DEMO is ignored under PK95 Core", self.stop())
        with open(f"{self.tmp.name}/guard.json", encoding="utf-8") as fh:
            self.assertIn("ip", [argv[0] for argv in json.load(fh)["popen"]])


if __name__ == "__main__":
    unittest.main()
