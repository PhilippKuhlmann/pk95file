"""Demo mode (PK95_DEMO=1): the real app in a child process, with a guard that refuses and records every started
program and every network connection. Pages, API and writes work; nothing leaves the app, nothing lands in the data
volume, and the temporary folder is gone after the stop."""

import json
import os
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

    def wait_job(self, job_id):
        for _ in range(50):
            _, job = self.api("GET", f"/api/jobs/{job_id}")
            if job["state"] in ("done", "failed"):
                return job
            time.sleep(0.2)
        self.fail("job did not finish")

    def test_demo(self):
        health = self.start()
        self.assertEqual(health["state"], "ready")
        t = self.tmp.name
        self.assertEqual(len([n for n in os.listdir(f"{t}/tmp") if n.startswith("pk95file-demo-")]), 1)

        # login: the hint, the demo account, the login limit stays on
        _, _, page = self.c.call("GET", "/login")
        self.assertIn("data-demo-login", page)
        self.assertIn("pk95-demo-2026", page)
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

        # changes work against the fakes
        status, body = self.api("PUT", "/api/settings", {"macos": False})
        self.assertEqual((status, body["macos"]), (200, False))
        status, body = self.api("POST", "/api/shares", {"name": "Projekte", "permissions": [
            {"name": "MUSTER\\Technik", "access": "change"}]})
        self.assertEqual(status, 201, body)
        self.assertEqual(body["permissions"][0]["sid"], "S-1-5-21-2847163950-1093826457-3920571846-1106")
        status, body = self.api("POST", "/api/shares/Technik/snapshots")
        self.assertEqual(status, 202)
        self.assertEqual(self.wait_job(body["job"]["id"])["state"], "done")
        status, body = self.api("POST", "/api/shares/Buchhaltung/recycle/empty", {})
        self.assertEqual(status, 202, body)
        self.wait_job(body["job"]["id"])
        self.assertEqual(self.api("GET", "/api/shares/Buchhaltung/recycle")[1]["total"], 0)
        status, _ = self.api("DELETE", "/api/sessions/41000")
        self.assertEqual(status, 204)
        self.assertEqual(self.api("GET", "/api/sessions")[1]["total"], 8)
        self.assertEqual(self.api("POST", "/api/setup", {})[0], 409)
        status, body = self.api("POST", "/api/join", {"join_user": "Administrator", "join_password": "Beispiel-1"})
        self.assertEqual(status, 202, body)
        for _ in range(50):
            if self.api("GET", "/api/setup")[1]["state"] == "ready":
                break
            time.sleep(0.2)
        self.assertEqual(self.api("GET", "/api/setup")[1]["state"], "ready")

        # passkeys are locked
        self.assertEqual(self.api("GET", "/account/passkeys"), (200, []))
        self.assertEqual(self.api("GET", "/account/passkeys/options"), (403, {"error": "In der Demo nicht möglich."}))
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
