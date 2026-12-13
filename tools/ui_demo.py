"""Demo of the web interface with example data – no Samba, no domain. For development and the README screenshots.

    python3 tools/ui_demo.py [port]        →  http://127.0.0.1:8446/   (no login: a fixed demo session)

?theme=dark or ?theme=light forces the appearance (for screenshots). Example values only.
"""

from __future__ import annotations

import os
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from pk95file import httpapi, web  # noqa: E402
from pk95file.httpapi import Response, Router  # noqa: E402

NOW = int(time.time() * 1000)
MIN, HOUR, DAY = 60_000, 3_600_000, 86_400_000
GB, TB = 1024 ** 3, 1024 ** 4
DSID = "S-1-5-21-1111111111-2222222222-3333333333"
FQDN = "files.ad.example.com"


def group(rid, name, access):
    return {"sid": f"{DSID}-{rid}", "name": f"EXAMPLE\\{name}", "type": "group", "access": access}


def share(name, desc, perms, used, quota=0, status="ok", hidden=False):
    return {"name": name, "description": desc, "enabled": True, "hidden": hidden, "path": f"shares/{name}",
            "unc": f"\\\\{FQDN}\\{name}", "unc_short": f"\\\\FILES\\{name}", "permissions": perms,
            "fixed_permissions": [{"sid": f"{DSID}-512", "name": "EXAMPLE\\Domain Admins", "type": "group", "access": "full"},
                                  {"sid": "S-1-5-18", "name": "NT AUTHORITY\\SYSTEM", "type": "well_known", "access": "full"}],
            "abe": True, "recycle": {"enabled": True, "keep_days": 30, "max_file_mb": 0, "exclude": ["*.tmp", "~$*"]},
            "snapshots": {"enabled": True, "schedule": {"times": ["07:00", "12:00", "17:00"], "weekdays": [1, 2, 3, 4, 5]},
                          "keep": {"recent": 12, "daily": 14, "weekly": 8}, "estimate_bytes": used},
            "soft_quota": {"size_bytes": quota, "warn_percent": 90, "lock_when_exceeded": False},
            "usage": {"bytes": used, "files": int(used / 400_000), "recycle_bytes": used // 40, "snapshot_bytes": used // 12,
                      "scanned_at": NOW - 20 * MIN},
            "status": status, "created_at": NOW - 90 * DAY}


SHARES = [
    share("Allgemein", "Vorlagen, Formulare und Telefonliste für alle", [group(1101, "Mitarbeiter", "change"), group(1102, "IT", "full")], int(38.4 * GB), 100 * GB),
    share("Buchhaltung", "Rechnungen, Belege und Jahresabschlüsse", [group(1103, "Buchhaltung", "change"), group(1104, "Geschaeftsfuehrung", "read")], int(93.1 * GB), 100 * GB, "soft_quota_warning"),
    share("Vertrieb", "Angebote, Kundenprojekte und Präsentationen", [group(1105, "Vertrieb", "change"), group(1104, "Geschaeftsfuehrung", "read")], int(126.7 * GB), 250 * GB),
    share("Technik", "Zeichnungen, Projektordner und Prüfprotokolle", [group(1106, "Technik", "change"), group(1102, "IT", "full")], int(312.5 * GB), 500 * GB),
    share("Scans", "Eingang der Netzwerkscanner", [group(1101, "Mitarbeiter", "change")], int(14.2 * GB)),
    share("Archiv$", "Abgeschlossene Jahre, nur lesen", [group(1104, "Geschaeftsfuehrung", "read"), group(1102, "IT", "full")], int(187.3 * GB), hidden=True),
]
SESSIONS = [
    {"id": "4101", "pid": 4101, "user": "EXAMPLE\\a.becker", "machine": "192.0.2.131", "hostname": "PC-BUCHHALTUNG1", "protocol": "SMB3_11", "encrypted": True, "signed": True, "connected_at": NOW - 3 * HOUR, "shares": ["Buchhaltung", "Allgemein"], "open_files": 2},
    {"id": "4102", "pid": 4102, "user": "EXAMPLE\\m.schulz", "machine": "192.0.2.121", "hostname": "NB-SCHULZ", "protocol": "SMB3_11", "encrypted": True, "signed": True, "connected_at": NOW - 2 * HOUR, "shares": ["Vertrieb", "Allgemein"], "open_files": 1},
    {"id": "4103", "pid": 4103, "user": "EXAMPLE\\k.wolf", "machine": "192.0.2.125", "hostname": "NB-WOLF", "protocol": "SMB3_11", "encrypted": True, "signed": True, "connected_at": NOW - 95 * MIN, "shares": ["Technik"], "open_files": 1},
    {"id": "4104", "pid": 4104, "user": "EXAMPLE\\j.klein", "machine": "192.0.2.135", "hostname": "PC-TECHNIK1", "protocol": "SMB3_02", "encrypted": False, "signed": True, "connected_at": NOW - 70 * MIN, "shares": ["Technik", "Allgemein"], "open_files": 0},
    {"id": "4105", "pid": 4105, "user": "EXAMPLE\\s.braun", "machine": "192.0.2.140", "hostname": "MAC-BRAUN", "protocol": "SMB3_11", "encrypted": True, "signed": True, "connected_at": NOW - 25 * MIN, "shares": ["Vertrieb"], "open_files": 1},
]
FILES = [
    {"share": "Buchhaltung", "path": "2026/Rechnungen Dezember.xlsx", "user": "EXAMPLE\\a.becker", "session_id": "4101", "mode": "write", "oplock": "batch", "opened_at": NOW - 40 * MIN},
    {"share": "Allgemein", "path": "Telefonliste.docx", "user": "EXAMPLE\\a.becker", "session_id": "4101", "mode": "read", "oplock": "", "opened_at": NOW - 35 * MIN},
    {"share": "Vertrieb", "path": "Kunden/Angebot 2026-118.docx", "user": "EXAMPLE\\m.schulz", "session_id": "4102", "mode": "write", "oplock": "batch", "opened_at": NOW - 18 * MIN},
    {"share": "Technik", "path": "Projekte/P-2041/Prüfprotokoll.pdf", "user": "EXAMPLE\\k.wolf", "session_id": "4103", "mode": "read", "oplock": "", "opened_at": NOW - 9 * MIN},
    {"share": "Vertrieb", "path": "Präsentationen/Messe 2027.pptx", "user": "EXAMPLE\\s.braun", "session_id": "4105", "mode": "write", "oplock": "lease", "opened_at": NOW - 4 * MIN},
]
SERVER = {"hostname": "files", "fqdn": FQDN, "netbios_name": "FILES", "ip": "192.0.2.20", "realm": "ad.example.com",
          "workgroup": "EXAMPLE", "dc": {"hostname": "dc1", "ip": "192.0.2.10"}}
SETUP = {"state": "ready", "error": "", "started_at": NOW - 90 * DAY, "finished_at": NOW - 90 * DAY, "log": [],
         "defaults": {"hostname": "files", "ip": "", "ip_source": "", "interface": "eth0", "subnet": "192.0.2.0/24",
                      "host_ips": ["192.0.2.5", "192.0.2.20"]},
         "storage": {"path": "/srv/files", "fs_type": "zfs", "total_bytes": 2 * TB, "free_bytes": int(1.2 * TB),
                     "on_system_disk": False, "xattr": True, "hardlinks": True, "reflink": False, "problems": [], "warnings": []},
         "server": SERVER}
PROC = {"state": "running", "pid": 52, "since": NOW - 5 * DAY, "restarts": 0, "last_exit": ""}
STATUS = {"version": "demo", "core_mode": False, "state": "ready", "started_at": NOW - 5 * DAY, "smbd": PROC, "winbindd": dict(PROC, pid=48),
          "trust": {"ok": True, "checked_at": NOW - 3 * MIN, "message": ""},
          "ip": {"address": "192.0.2.20", "mode": "managed", "interface": "eth0", "present": True, "conflict": False},
          "idmap": {"backend": "rid", "range": [10000, 64999], "max_rid": 54999, "next_rid": 1240, "percent": 2, "checked_at": NOW - HOUR, "warning": ""},
          "server": {**SERVER, "dc": "dc1.ad.example.com"}}
DASHBOARD = {"shares": len(SHARES), "storage": {"total_bytes": 2 * TB, "used_bytes": int(0.8 * TB), "free_bytes": int(1.2 * TB), "free_percent": 58,
             "share_bytes": int(772.2 * GB), "snapshot_bytes": int(59.7 * GB), "recycle_bytes": int(21.3 * GB), "scanned_at": NOW - 20 * MIN},
             "sessions": len(SESSIONS), "open_files": len(FILES),
             "snapshots": {"last_run_at": NOW - 2 * HOUR, "last_ok": True, "next_run_at": NOW + 3 * HOUR, "failed_shares": [], "count": 127},
             "warnings": [{"level": "warning", "code": "soft_quota", "message": "Freigabe „Buchhaltung“: 93 % des Kontingents belegt."}]}
SETTINGS = {"scan_interval_minutes": 60, "disk_warn_percent": 20, "disk_critical_percent": 10, "snapshot_min_free_percent": 15,
            "smb_encryption": "desired", "min_protocol": "SMB3_00", "macos": True}
SNAPSHOTS = {"backend": "rsync", "items": [
    {"id": "@GMT-a", "created_at": NOW - (2 + 5 * i) * HOUR, "manual": i == 1, "files": 81234 - i * 40, "unique_bytes": int((0.4 + i * 0.3) * GB),
     "duration_ms": 48211, "kept_by": ["recent", "daily"] if i < 3 else ["weekly"]} for i in range(5)]}

API = {"/api/setup": SETUP, "/api/status": STATUS, "/api/dashboard": DASHBOARD, "/api/settings": SETTINGS,
       "/api/shares": {"items": SHARES, "total": len(SHARES)}, "/api/sessions": {"items": SESSIONS, "total": len(SESSIONS)},
       "/api/open-files": {"items": FILES, "total": len(FILES)}}


def main() -> int:
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8446
    import tempfile
    ui = web.WebUi({"PK95_UI_PASSWORD": "demo", "PK95_UI_USER": "admin", "PK95_UI_URL": "https://files.example.com"},
                   data_dir=tempfile.mkdtemp(prefix="pk95file-demo-"))
    ui.passkeys.list = lambda: [
        {"id": "a1", "name": "MacBook", "authenticator": "iCloud-Schlüsselbund", "created_at": NOW // 1000 - 40 * 86400,
         "last_used_at": NOW // 1000 - 3600},
        {"id": "b2", "name": "Telefon", "authenticator": "Google Passwortmanager", "created_at": NOW // 1000 - 12 * 86400,
         "last_used_at": 0}]
    _, demo = ui.new_session(authed=True)
    ui.session = lambda headers: demo  # demo: always signed in
    router = Router()
    _, anon = ui.new_session(authed=False)
    router.add("GET", "/demo-login", lambda req: Response(200, web.render_login(anon), "text/html; charset=utf-8"),
               auth="web")
    web.register(router, ui)
    for route in router.routes:  # ?theme=dark|light sets Core's theme key before theme.js reads it
        if route.method == "GET" and route.auth == "web":
            route.handler = theme(route.handler)
    for path, data in API.items():
        router.add("GET", path, (lambda d: lambda req: d)(data), auth=False)
    router.add("GET", "/api/shares/{name}/snapshots", lambda req: SNAPSHOTS, auth=False)
    for method in ("POST", "PUT", "DELETE"):
        router.add(method, "/api/{rest:.+}", lambda req: Response(422, {"error": "Demo: keine Änderungen."}), auth=False)
    server = httpapi.serve("127.0.0.1", port, router, "", False, ui)
    print(f"PK95 File UI demo on http://127.0.0.1:{port}/")
    server.serve_forever()
    return 0


def theme(handler):
    def wrapped(req):
        resp = handler(req)
        mode = req.q("theme")
        if mode in ("dark", "light") and isinstance(resp.body, str):
            resp.body = resp.body.replace('<script src="/ui/theme.js"></script>',
                                          f'<script>localStorage.setItem("color-theme", "{mode}")</script>'
                                          '<script src="/ui/theme.js"></script>', 1)
        return resp
    return wrapped


if __name__ == "__main__":
    sys.exit(main())
