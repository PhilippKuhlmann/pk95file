"""Code review 2026-12-22, findings 4-8 of pk95file, the connection time limit and the pinned packages. Without
Samba: the system boundary is faked; every test fails on 1.7.1."""

import json
import os
import re
import socket
import tempfile
import threading
import time
import unittest
from unittest import mock

from pk95file import httpapi, samba, smbconf
from pk95file.errors import ApiError
from pk95file.httpapi import Router
from pk95file.web import WebUi

try:
    from tests.test_review import ready_app, write  # CI: discover -s tests -t .
except ImportError:
    from test_review import ready_app, write

GIB = 1024 ** 3
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class UnreadableShareListTest(unittest.TestCase):
    """4: an unreadable shares.json is not "no shares": nothing is removed from smb.conf or disk, and it shows."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        t = self.tmp.name
        write(t + "/data/shares.json", '[{"name": "Projekte", "descr')  # cut off, e.g. by a full disk
        write(t + "/smb.conf", "[global]\n\n[Projekte]\n    path = /srv/files/shares/Projekte\n")
        write(t + "/root/shares/Projekte/wichtig.txt", "x")
        write(t + "/data/permissions_pending.json", json.dumps({"Projekte": {"since": 1, "error": ""}}))
        self.app = ready_app(t)
        self.app.cfg.krb5_conf, self.app.cfg.hosts_file = t + "/krb5.conf", t + "/hosts"
        self.app.write_config = type(self.app).write_config.__get__(self.app)  # the real one

    def tearDown(self):
        self.tmp.cleanup()

    def test_nothing_is_removed(self):
        t = self.tmp.name
        self.app.write_config()
        with open(t + "/smb.conf") as fh:
            self.assertIn("[Projekte]", fh.read())  # smb.conf keeps the shares
        with self.assertRaises(ApiError):
            self.app.shares.orphans()  # the folder of a share is no orphan to delete
        with self.assertRaises(ApiError):
            self.app.shares.delete_orphan("Projekte")
        with self.assertRaises(ApiError):
            self.app.shares.create({"name": "Neu"})  # would write the list anew
        with open(t + "/data/shares.json") as fh:
            self.assertEqual(fh.read(), '[{"name": "Projekte", "descr')
        self.assertTrue(os.path.exists(t + "/root/shares/Projekte/wichtig.txt"))
        self.app.shares.resume()
        with open(t + "/data/permissions_pending.json") as fh:
            self.assertIn("Projekte", json.load(fh))  # not dropped as "unknown share"

    def test_it_shows(self):
        warn = [w for w in self.app.dashboard()["warnings"] if w["code"] == "shares_unreadable"]
        self.assertEqual([w["level"] for w in warn], ["critical"])
        self.assertIn("shares.json", warn[0]["message"])
        with self.assertRaises(ApiError) as cm:
            self.app.shares.list()
        self.assertEqual(cm.exception.status, 500)


class RejoinFailureTest(unittest.TestCase):
    """5: a failed rejoin brings the previous connection back instead of leaving every share offline."""

    def test_previous_connection_restored(self):
        with tempfile.TemporaryDirectory() as t:
            app = ready_app(t)
            app.cfg.samba_dir = t + "/samba"
            write(t + "/samba/private/secrets.tdb", "alt")
            write(t + "/samba/share_info.tdb", "freigaben")
            app.settings.update({"joined_at": 1})
            calls = []
            app.stop_samba = lambda state="stopped": calls.append("stop")
            app.start_process = lambda name: calls.append(name)
            app.events.send = lambda *a, **k: None

            def requestodj(blob):
                write(t + "/samba/private/secrets.tdb", "halb")
                raise RuntimeError("Der Domänencontroller ist nicht erreichbar.")
            with mock.patch.object(samba, "requestodj", requestodj):
                app.setup._run({"odj": "eA=="}, True)
            self.assertEqual(app.setup.state, "ready")
            self.assertIn("nicht erreichbar", app.setup.error)
            with open(t + "/samba/private/secrets.tdb") as fh:
                self.assertEqual(fh.read(), "alt")
            self.assertEqual(calls[-2:], ["winbindd", "smbd"])
            warn = [w for w in app.dashboard()["warnings"] if w["code"] == "rejoin"]
            self.assertEqual(len(warn), 1)
            self.assertIn("nicht erreichbar", warn[0]["message"])
            self.assertEqual([n for n in os.listdir(t + "/samba") if n.startswith(".rejoin-")], [])

    def test_interrupted_rejoin(self):
        with tempfile.TemporaryDirectory() as t:
            write(t + "/samba/private/secrets.tdb", "halb")
            write(t + "/samba/.rejoin-x1/private/secrets.tdb", "alt")
            write(t + "/data/setup.json", json.dumps({"state": "joining"}))
            from pk95file import config
            from pk95file.app import App
            app = App(config.Config(data_dir=t + "/data", data_root=t + "/root", smb_conf=t + "/smb.conf",
                                    samba_dir=t + "/samba", manage_processes=False))
            self.assertEqual(app.setup.state, "ready")
            self.assertIn("wiederhergestellt", app.setup.error)
            with open(t + "/samba/private/secrets.tdb") as fh:
                self.assertEqual(fh.read(), "alt")
            self.assertFalse(os.path.exists(t + "/samba/.rejoin-x1"))


class CommentTest(unittest.TestCase):
    """6: a description ending in a backslash must not continue onto the next line of smb.conf."""

    def test_trailing_backslash(self):
        share = {"name": "Projekte", "description": "Ablage C:\\Daten\\", "locked": True}
        lines = smbconf.share_section(share, "/srv/files/shares")
        self.assertEqual([line for line in lines if line.rstrip().endswith("\\")], [])
        self.assertIn("    read only = yes", lines)


class QuotaLockTest(unittest.TestCase):
    """7: a larger soft quota lifts the lock at once, not at the next scan."""

    def test_unlock_on_change(self):
        with tempfile.TemporaryDirectory() as t:
            app = ready_app(t)
            with mock.patch.object(samba, "set_share_acl", lambda *a: None):
                app.shares.create({"name": "Projekte", "soft_quota": {"size_bytes": 2 * GIB, "lock_when_exceeded": True}})
            write(app.cfg.meta_root + "/usage.json",
                  json.dumps({"scanned_at": 1, "shares": {"Projekte": {"bytes": 3 * GIB}}}))
            app.events.send = lambda *a, **k: None
            app.usage._quotas(app.usage.data())
            self.assertTrue(app.shares.raw()[0]["locked"])
            app.shares.update("Projekte", {"soft_quota": {"size_bytes": 4 * GIB}})
            self.assertFalse(app.shares.raw()[0]["locked"])


class RememberedSessionTest(unittest.TestCase):
    """8: "Angemeldet bleiben" ends when the password changes."""

    def test_password_change(self):
        with tempfile.TemporaryDirectory() as t:
            ui = WebUi({"PK95_UI_PASSWORD": "Beispiel-Passwort-1"}, data_dir=t)
            ui.new_session(authed=True, remember=True)
            with open(t + "/sessions.json") as fh:
                self.assertNotIn("Beispiel-Passwort-1", fh.read())
            self.assertEqual(len(WebUi({"PK95_UI_PASSWORD": "Beispiel-Passwort-1"}, data_dir=t)._sessions), 1)
            self.assertEqual(len(WebUi({"PK95_UI_PASSWORD": "Beispiel-Passwort-2"}, data_dir=t)._sessions), 0)
            self.assertEqual(len(WebUi({"PK95_UI_PASSWORD": "Beispiel-Passwort-1"}, data_dir=t)._sessions), 0)


class ConnectionTimeoutTest(unittest.TestCase):
    """Open connections end after a time without data; a slow answer is not cut off."""

    def test_idle_connection_closed_slow_answer_kept(self):
        r = Router()
        r.add("GET", "/langsam", lambda req: (time.sleep(2), {"ok": True})[1], auth=False)
        with mock.patch.object(httpapi, "CONN_TIMEOUT", 1):
            server = httpapi.serve("127.0.0.1", 0, r, "t" * 48, False)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            port = server.server_address[1]
            with socket.create_connection(("127.0.0.1", port)) as s:
                s.sendall(b"GET /langsam HTTP/1.1\r\nHost: x\r\n")  # never finishes the headers
                s.settimeout(5)
                start = time.time()
                self.assertEqual(s.recv(1024), b"")  # closed by the server
                self.assertLess(time.time() - start, 4)
            with socket.create_connection(("127.0.0.1", port)) as s:
                s.sendall(b"GET /langsam HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
                s.settimeout(10)
                data = b""
                while chunk := s.recv(4096):
                    data += chunk
                self.assertTrue(data.startswith(b"HTTP/1.1 200"), data[:80])
        finally:
            server.shutdown()
            server.server_close()


class PinnedPackagesTest(unittest.TestCase):
    def test_every_package_is_pinned_with_hashes(self):
        with open(os.path.join(ROOT, "requirements.txt")) as fh:
            text = fh.read()
        blocks = re.findall(r"^([A-Za-z0-9_.-]+)==([0-9.]+) \\\n((?:    --hash=sha256:[0-9a-f]{64}(?: \\\n|\n))+)", text, re.M)
        self.assertIn(("webauthn", "3.0.1"), [(n, v) for n, v, _ in blocks])
        reqs = [line for line in text.splitlines() if line and line[0] not in "# "]
        self.assertEqual(len(reqs), len(blocks))  # every requirement line is a pinned block with hashes
        with open(os.path.join(ROOT, "Dockerfile")) as fh:
            self.assertIn("--require-hashes -r /opt/pk95file/requirements.txt", fh.read())


if __name__ == "__main__":
    unittest.main()
