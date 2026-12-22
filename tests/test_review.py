"""Code review 2026-12-22, findings 1-3: deleting a share's data, applying permissions to all files, snapshot
retention with little free space. Without Samba: the ACL helper is a fake script or has fake ACL calls."""

import os
import shutil
import stat
import tempfile
import threading
import time
import unittest
from datetime import datetime, timedelta, timezone
from unittest import mock

from pk95file import acl, acl_helper, config, samba, snapshots, storage

try:
    from tests.test_units import DSID, SETTINGS, FakeResolver  # CI: discover -s tests -t .
except ImportError:
    from test_units import DSID, SETTINGS, FakeResolver


class FakeAcls:
    def set(self, *a):
        pass

    def get(self, *a):
        return {"aces": []}

    def propagate(self, root, dsid, service, skip, progress=None):
        return {"done": 0, "changed": 0, "errors": [], "error_count": 0}


def ready_app(tmp):
    from pk95file.app import App
    cfg = config.Config(data_dir=tmp + "/data", data_root=tmp + "/root", smb_conf=tmp + "/smb.conf",
                        manage_processes=False)
    app = App(cfg, resolver=FakeResolver())
    app.settings.update(SETTINGS)
    app.setup.state = "ready"
    app.write_config = lambda reload=False: None
    app.acls = FakeAcls()
    os.makedirs(cfg.shares_root, exist_ok=True)
    return app


def wait(job, timeout=10):
    end = time.time() + timeout
    while job.state in ("queued", "running") and time.time() < end:
        time.sleep(0.02)
    return job.state


def write(path, text=""):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as fh:
        fh.write(text)


class DeleteShareTest(unittest.TestCase):
    """Finding 1: a queued "delete with data" must never remove what a new share put at the same place."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.app = ready_app(self.tmp.name)
        patcher = mock.patch.object(samba, "set_share_acl", lambda *a: None)
        patcher.start()
        self.addCleanup(patcher.stop)

    def tearDown(self):
        self.tmp.cleanup()

    def hold(self, share):
        """Occupy the share's job slot, as a running snapshot does: the next job for it waits in the queue."""
        lock = self.app.jobs._share_locks.setdefault(share.lower(), threading.Lock())
        lock.acquire()
        return lock

    def test_queued_delete_spares_a_new_share_with_the_same_name(self):
        shares = self.app.shares
        shares.create({"name": "Projekte"})
        write(os.path.join(shares.path("Projekte"), "alt.txt"), "alt")
        snaps = os.path.join(self.app.cfg.meta_root, "snapshots", "Projekte", "@GMT-2026.01.01-00.00.00")
        write(os.path.join(snaps, "alt.txt"), "alt")
        slot = self.hold("Projekte")
        job = shares.delete("Projekte", delete_data=True)
        self.assertEqual(job.state, "queued")
        # meanwhile a new share of the same name, with new data (adopting what is at the place)
        shares.create({"name": "Projekte", "adopt": True})
        write(os.path.join(shares.path("Projekte"), "neu.txt"), "neu")
        slot.release()
        self.assertEqual(wait(job), "done", job.error)
        self.assertEqual(sorted(os.listdir(shares.path("Projekte"))), [".recycle", "neu.txt"])  # old data gone, new kept
        self.assertFalse(os.path.exists(os.path.dirname(snaps)))
        self.assertEqual(os.listdir(os.path.join(self.app.cfg.meta_root, "trash")), [])

    def test_queued_orphan_delete_spares_an_adopted_folder(self):
        shares = self.app.shares
        write(os.path.join(shares.path("Archiv"), "alt.txt"), "alt")
        slot = self.hold("Archiv")
        job = shares.delete_orphan("Archiv")
        shares.create({"name": "Archiv", "adopt": True})
        write(os.path.join(shares.path("Archiv"), "neu.txt"), "neu")
        slot.release()
        self.assertEqual(wait(job), "done", job.error)
        self.assertEqual(sorted(os.listdir(shares.path("Archiv"))), [".recycle", "neu.txt"])

    def test_interrupted_delete_is_finished_at_start(self):
        trash = os.path.join(self.app.cfg.meta_root, "trash", "a1b2c3d4e5f6")
        write(os.path.join(trash, "share", "datei.txt"), "x")
        jobs = self.app.shares.resume()
        self.assertEqual([wait(j) for j in jobs], ["done"])
        self.assertEqual(os.listdir(os.path.join(self.app.cfg.meta_root, "trash")), [])
        self.assertEqual(self.app.shares.orphans()["items"], [])


FAKE_HELPER = """#!/bin/sh
# stands in for "python3 -m pk95file.acl_helper <conf> propagate ...": a long walk that reports progress
for n in 1 2 3; do echo '{"progress": '$n'}'; sleep %s; done
echo '{"done": 3, "changed": 2, "errors": [], "error_count": 0, "passes": 2}'
"""


class PropagateTest(unittest.TestCase):
    """Finding 2: applying permissions to all files must run to the end, show progress and report failures."""

    def helper(self, body):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        path = os.path.join(d, "python")
        with open(path, "w") as fh:
            fh.write(body)
        os.chmod(path, os.stat(path).st_mode | stat.S_IXUSR)
        return acl.Acls("/dev/null", python=path)

    def test_runs_past_the_old_time_limit_and_reports_progress(self):
        seen = []
        with mock.patch.object(acl, "HELPER_TIMEOUT", 1):
            res = self.helper(FAKE_HELPER % "0.6").propagate("/srv/x", DSID, "X", [".recycle"], progress=seen.append)
        self.assertEqual((res["done"], res["changed"]), (3, 2))
        self.assertEqual(seen, [1, 2, 3])

    def test_a_silent_helper_is_stopped_with_a_clear_error(self):
        with mock.patch.object(acl, "STALL_TIMEOUT", 1):
            with self.assertRaises(acl.AclError) as cm:
                self.helper("#!/bin/sh\nexec sleep 60\n").propagate("/srv/x", DSID, "X", [])
        self.assertIn("keine Rückmeldung", cm.exception.message)

    def test_job_reports_errors_and_is_resumed_after_a_restart(self):
        with tempfile.TemporaryDirectory() as tmp:
            app = ready_app(tmp)
            with mock.patch.object(samba, "set_share_acl", lambda *a: None):
                app.shares.create({"name": "Projekte"})

                seen = []

                def failing(root, dsid, service, skip, progress=None):
                    progress(7)
                    seen.append(app.jobs.list("permissions")[0]["progress"]["done"])
                    return {"done": 9, "changed": 7, "errors": ["Ordner/a.txt: Permission denied"], "error_count": 2}
                app.acls.propagate = failing
                _, job = app.shares.set_permissions("Projekte", {"permissions": [], "propagate": True})
                self.assertEqual(wait(job), "failed")
                self.assertEqual((seen, job.done), ([7], 9))  # progress on the way, then the final count
                self.assertIn("2 Dateien oder Ordnern", job.error)
                self.assertIn("Ordner/a.txt", job.error)
                warn = [w for w in app.dashboard()["warnings"] if w["code"] == "permissions_incomplete"]
                self.assertEqual(len(warn), 1, app.dashboard()["warnings"])
                # a restart: the share is applied again, and the warning goes once that ran through
                app2 = ready_app(tmp)
                app2.acls.propagate = lambda root, dsid, service, skip, progress=None: {
                    "done": 9, "changed": 0, "errors": [], "error_count": 0}
                jobs = app2.shares.resume()
                self.assertEqual([(j.kind, j.share, wait(j)) for j in jobs], [("permissions", "Projekte", "done")])
                self.assertEqual([w for w in app2.dashboard()["warnings"] if w["code"] == "permissions_incomplete"], [])
                self.assertEqual(app2.shares.resume(), [])


class FakeSd:
    def __init__(self, label):
        self.label = label


class WalkTest(unittest.TestCase):
    """The helper's walk: a file that arrives with the old permissions while it runs is caught by a second pass."""

    def test_second_pass_catches_new_files(self):
        with tempfile.TemporaryDirectory() as root:
            for rel in ("a/1.txt", "a/2.txt", "b/3.txt", "c/d/4.txt"):
                write(os.path.join(root, rel))
            acls = {root: "NEU"}
            late = os.path.join(root, "c", "spaet.txt")

            def get(lp, path, service):
                return FakeSd(acls.get(path, "ALT"))

            def put(lp, path, sddl, dsid, service):
                acls[path] = sddl
                os.chmod(path, os.stat(path).st_mode)  # a written ACL changes the ctime, as the xattr does
                if path.endswith("1.txt") and not os.path.exists(late):
                    write(late)  # c is walked before a: a new file there keeps the ACL it was created with ("ALT")

            progress = []
            with mock.patch.multiple(acl_helper, _get=get, _set=put, _sddl=lambda sd, dsid: sd.label,
                                     rebuild=lambda sd, parent, is_dir, dsid: FakeSd(parent.label)):
                res = acl_helper.propagate(None, root, DSID, "X", ["b"], report=progress.append)
            self.assertEqual(acls[late], "NEU")
            self.assertNotIn(os.path.join(root, "b", "3.txt"), acls)  # skipped
            self.assertEqual({p: v for p, v in acls.items() if v != "NEU"}, {})
            self.assertEqual((res["errors"], res["error_count"]), ([], 0))
            self.assertGreaterEqual(res["passes"], 2)
            self.assertTrue(progress)


class SnapshotRetentionTest(unittest.TestCase):
    """Finding 3: expired snapshots go even when there is too little space for a new one."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.app = ready_app(self.tmp.name)
        self.app.shares._items = [{"name": "Projekte", "snapshots": {"keep": {"recent": 2, "daily": 0, "weekly": 0}}}]
        self.base = self.app.snapshots.snap_dir("Projekte")
        now = datetime.now(timezone.utc)
        self.ids = [snapshots.snap_id(now - timedelta(hours=h)) for h in (1, 2, 3, 4)]
        for i in self.ids:
            os.makedirs(os.path.join(self.base, i))
        os.makedirs(os.path.join(self.base, snapshots.snap_id(now - timedelta(minutes=5)) + ".tmp", "Ordner"))
        self.app.events.send = lambda *a, **k: None

    def tearDown(self):
        self.tmp.cleanup()

    def left(self):
        return sorted(n for n in os.listdir(self.base) if n != "index.json")

    def low_space(self):
        return mock.patch.object(storage, "usage", lambda path: {"total_bytes": 100, "free_percent": 1})

    def test_expired_go_and_leftovers_too_even_without_space(self):
        with self.low_space(), self.assertRaises(RuntimeError) as cm:
            self.app.snapshots._create("Projekte", manual=False)
        self.assertIn("übersprungen", str(cm.exception))
        self.assertEqual(self.left(), sorted(self.ids[:2]))  # the 2 newest; no .tmp left

    def test_nothing_unexpired_is_deleted(self):
        self.app.shares._items[0]["snapshots"]["keep"]["recent"] = 10
        with self.low_space(), self.assertRaises(RuntimeError):
            self.app.snapshots._create("Projekte", manual=False)
        self.assertEqual(self.left(), sorted(self.ids))


if __name__ == "__main__":
    unittest.main()
