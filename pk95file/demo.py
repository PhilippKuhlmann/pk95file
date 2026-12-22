"""Demo mode (PK95_DEMO=1; ui-kit/README → "Demo mode"): the app touches nothing outside itself.

Every backend at the system boundary is a fake: Samba (join, trust, SID lookups, smbstatus, share ACLs), smbd and
winbindd, ip/arping, the ACL helper, rsync, disk space and the usage walk. The real App, API, scheduler and jobs run
against them, on data created anew at every start in a temporary directory, never in the data volume: Muster GmbH as
in Core's demo (app/Demo/Apps/FileDemo.php), with the same names, numbers and states. Example values only; times are
relative to the start. Under Core (PK95_CORE_MODE) the flag is ignored.

The demo is read-only for visitors: httpapi refuses every request that is not GET/HEAD with 403 LOCKED, before login
and handler, unless ALLOWED_WRITES lists it. A new route is locked without doing anything.
"""

from __future__ import annotations

import logging
import os
import random
import shutil
import subprocess
import tempfile
import time
from datetime import datetime, timedelta

from .store import now_ms, save_json, write_text

log = logging.getLogger("pk95file.demo")

USER = "demo"
PASSWORD = "pk95-demo-2026"
LOCKED = "In der Demo nicht möglich."

# The only requests besides GET/HEAD that the demo answers. Exact method and path; everything else is locked.
ALLOWED_WRITES = frozenset({
    ("POST", "/login"),            # opens the visitor's own session, in the temporary folder; the login limit applies
    ("POST", "/logout"),           # ends only the visitor's own session
    ("POST", "/account/confirm"),  # checks the demo password and notes the time in the visitor's own session
})


def write_locked(method: str, path: str) -> bool:
    return method not in ("GET", "HEAD") and (method, path) not in ALLOWED_WRITES

GIB = 1024 ** 3
TOTAL_BYTES = 2 * 1024 ** 4          # 2 TiB mount point
SYSTEM_BYTES = int(6.8 * GIB)        # what else lies on it

# -- the network and the domain (example values) ----------------------------------------------------------------------
NET = "192.168.10"                   # the Muster GmbH LAN, as in Core's FileDemo.php
DOMAIN_SID = "S-1-5-21-2847163950-1093826457-3920571846"
REALM = "ad.muster.example"
WORKGROUP = "MUSTER"
HOST_IP = f"{NET}.5"                 # the LXC's own address
SERVER = {"hostname": "srv-file01", "ip": f"{NET}.12", "prefix": 24, "iface": "eth0", "ip_mode": "managed",
          "realm": REALM, "workgroup": WORKGROUP, "dc": {"hostname": "srv-dc01", "ip": f"{NET}.10"}}
TAKEN = {f"{NET}.1": "b0:f2:08:4c:1a:01", HOST_IP: "bc:24:11:4a:1c:05", f"{NET}.10": "bc:24:11:7e:20:0a",
         f"{NET}.12": "bc:24:11:5d:93:0c", f"{NET}.20": "00:11:32:7b:4c:20", f"{NET}.40": "00:80:77:3e:91:40"}
SETTINGS = {"scan_interval_minutes": 60, "disk_warn_percent": 20, "disk_critical_percent": 10,
            "snapshot_min_free_percent": 15, "smb_encryption": "desired", "min_protocol": "SMB3_00", "macos": True}
SETUP_LOG = ["Datenordner geprüft (zfs, 2 TB)", f"Adresse {SERVER['ip']} auf eth0 eingerichtet",
             f"Offline-Beitritt zu {REALM}", "winbind verbunden", "Fertig"]
HIGHEST_RID = 1186

# AD groups (RID) and people as in Core's AD demo: users have RID 1110 + their position
GROUPS = {"Geschäftsführung": 1103, "Vertrieb": 1104, "Buchhaltung": 1105, "Technik": 1106, "IT-Admins": 1107,
          "Alle Mitarbeiter": 1108}
BUILTIN_GROUPS = {"Domain Admins": 512, "Domain Users": 513, "Domain Guests": 514, "Domain Computers": 515,
                  "Domain Controllers": 516, "Group Policy Creator Owners": 520}
PEOPLE = [
    ("a.schmidt", ["Geschäftsführung"]), ("b.koenig", ["Geschäftsführung"]), ("m.huber", ["Geschäftsführung"]),
    ("s.wagner", ["Vertrieb"]), ("j.weber", ["Vertrieb"]), ("k.schulz", ["Vertrieb"]), ("m.meyer", ["Vertrieb"]),
    ("n.wolf", ["Vertrieb"]), ("s.krueger", ["Vertrieb"]), ("t.lange", ["Vertrieb"]), ("r.bauer", []),
    ("l.fischer", ["Buchhaltung"]), ("j.schaefer", ["Buchhaltung"]), ("c.braun", ["Buchhaltung"]),
    ("s.walter", ["Buchhaltung"]), ("m.hoffmann", ["Technik"]), ("d.koch", ["Technik"]), ("a.hartmann", ["Technik"]),
    ("j.schmitt", ["Technik"]), ("s.werner", ["Technik"]), ("m.klein", ["Technik"]), ("k.zimmermann", ["Technik"]),
    ("f.schwarz", ["Technik"]), ("l.krause", ["Technik"]), ("p.lehmann", ["Technik"]), ("t.becker", ["IT-Admins"]),
    ("l.richter", []), ("f.neumann", []), ("e.vogel", []),
]
NOT_ALL = {"r.bauer"}  # left the company: in no group, not in "Alle Mitarbeiter"

# name → description, permissions [group, access], soft quota GiB (0 = none), used GiB, files, recycle bin GiB,
# snapshot times (empty = off), keep [recent, daily, weekly], recycle days
SHARES = {
    "Allgemein": ("Vorlagen, Formulare und Telefonliste für alle", [("Alle Mitarbeiter", "change"), ("IT-Admins", "full")],
                  100, 38.4, 21480, 1.2, ["07:00", "12:00", "17:00"], (12, 14, 8), 30),
    "Buchhaltung": ("Rechnungen, Belege und Jahresabschlüsse", [("Buchhaltung", "change"), ("Geschäftsführung", "read")],
                    100, 93.1, 81234, 2.6, ["07:00", "12:00", "17:00"], (12, 14, 8), 60),
    "Vertrieb": ("Angebote, Kundenprojekte und Präsentationen", [("Vertrieb", "change"), ("Geschäftsführung", "read")],
                 250, 126.7, 44312, 3.4, ["07:00", "12:00", "17:00"], (12, 14, 8), 30),
    "Technik": ("CAD-Zeichnungen, Projektordner und Prüfprotokolle",
                [("Technik", "change"), ("Geschäftsführung", "read"), ("IT-Admins", "full")],
                500, 312.5, 158902, 9.8, ["07:00", "12:00", "17:00"], (12, 14, 8), 30),
    "Scans": ("Eingang der Scanner drucker-eg und drucker-og", [("Alle Mitarbeiter", "change")],
              0, 14.2, 6120, 0.4, [], (12, 14, 8), 14),
    "Home": ("Persönliche Ablage, verbunden als \\\\srv-file01\\home\\%USERNAME%", [("Alle Mitarbeiter", "change")],
             0, 187.3, 96410, 3.9, ["12:30"], (5, 14, 8), 30),
}
WEEKDAYS = [1, 2, 3, 4, 5]

# user → computer, address, shares, connected minutes ago, protocol, encrypted
SESSIONS = {
    "l.fischer": ("PC-BUCHHALTUNG1", f"{NET}.131", ["Buchhaltung", "Allgemein", "Home"], 212, "SMB3_11", True),
    "j.schaefer": ("PC-BUCHHALTUNG2", f"{NET}.132", ["Buchhaltung", "Home"], 198, "SMB3_11", True),
    "a.schmidt": ("NB-SCHMIDT", f"{NET}.121", ["Vertrieb", "Allgemein", "Home"], 143, "SMB3_11", True),
    "s.wagner": ("NB-WAGNER", f"{NET}.124", ["Vertrieb", "Allgemein", "Home"], 187, "SMB3_11", True),
    "m.hoffmann": ("NB-HOFFMANN", f"{NET}.125", ["Technik", "Home"], 229, "SMB3_11", True),
    "d.koch": ("NB-KOCH", f"{NET}.126", ["Technik", "Allgemein", "Home"], 176, "SMB3_11", True),
    "f.neumann": ("PC-TECHNIK1", f"{NET}.135", ["Technik", "Allgemein"], 164, "SMB3_02", False),
    "t.becker": ("MAC-BECKER", f"{NET}.140", ["Technik", "Allgemein", "Home"], 96, "SMB3_11", True),
    "l.richter": ("PC-EMPFANG", f"{NET}.110", ["Allgemein", "Scans"], 241, "SMB3_11", True),
}
# share, path, user, mode, oplock, minutes ago
OPEN_FILES = [
    ("Buchhaltung", "2026/Rechnungseingang/Dezember/RE-2026-1187.pdf", "l.fischer", "read", "none", 4),
    ("Buchhaltung", "Lohn/2026/Lohnjournal_11-2026.xlsx", "l.fischer", "write", "batch", 37),
    ("Buchhaltung", "Jahresabschluss/2025/Bilanz_2025_Entwurf.xlsx", "j.schaefer", "write", "batch", 58),
    ("Vertrieb", "Präsentationen/Produktvorstellung_2027.pptx", "a.schmidt", "read", "level2", 21),
    ("Vertrieb", "Angebote/2026/ANG-2026-0412_Stadtwerke_Musterstadt.docx", "s.wagner", "write", "batch", 12),
    ("Vertrieb", "Kunden/Musterbau AG/Rahmenvertrag_2027.pdf", "s.wagner", "read", "none", 46),
    ("Technik", "Projekte/P-2611_Hallenneubau/Zeichnungen/Grundriss_EG_rev3.dwg", "m.hoffmann", "write", "exclusive", 74),
    ("Technik", "Prüfprotokolle/2026/PP-2026-118.pdf", "d.koch", "read", "none", 9),
    ("Technik", "Projekte/P-2604_Lüftung/Stückliste.xlsx", "f.neumann", "write", "batch", 31),
    ("Allgemein", "IT/Anleitungen/VPN_einrichten.pdf", "t.becker", "read", "none", 15),
    ("Allgemein", "Telefonliste.xlsx", "l.richter", "read", "level2", 63),
    ("Allgemein", "Urlaubsplanung_2027.xlsx", "d.koch", "write", "batch", 18),
    ("Scans", "2026-12/Scan_Posteingang_0834.pdf", "l.richter", "read", "none", 6),
    ("Home", "a.schmidt/Notizen/Strategie_2027.docx", "a.schmidt", "write", "batch", 27),
]
# what lies in the recycle bins: share → [(user, path, weight, days ago)]; sizes add up to the share's recycle GiB
RECYCLE = {
    "Allgemein": [("l.richter", "Telefonliste_alt.xlsx", 1, 2), ("d.koch", "Urlaubsplanung_2026.xlsx", 2, 9),
                  ("t.becker", "IT/Anleitungen/Drucker_einrichten_v1.pdf", 3, 17), ("a.schmidt", "Vorlagen/Briefbogen_2025.dotx", 6, 24)],
    "Buchhaltung": [("l.fischer", "2026/Rechnungseingang/November/RE-2026-1102_doppelt.pdf", 1, 3),
                    ("j.schaefer", "Lohn/2026/Lohnjournal_10-2026_Entwurf.xlsx", 2, 11),
                    ("c.braun", "Kreditoren/Mahnungen_Q3.zip", 9, 33), ("l.fischer", "Belege/Scans_Oktober.zip", 14, 48)],
    "Vertrieb": [("s.wagner", "Angebote/2026/ANG-2026-0398_alt.docx", 1, 1), ("a.schmidt", "Präsentationen/Messe_2026.pptx", 8, 6),
                 ("k.schulz", "Kunden/Musterbau AG/Fotos_Baustelle.zip", 12, 19), ("t.lange", "Angebote/Kalkulation_Entwurf.xlsx", 1, 27)],
    "Technik": [("m.hoffmann", "Projekte/P-2611_Hallenneubau/Zeichnungen/Grundriss_EG_rev2.dwg", 3, 2),
                ("d.koch", "Prüfprotokolle/2026/PP-2026-101_Entwurf.pdf", 1, 8),
                ("a.hartmann", "Projekte/P-2590_Umbau/Renderings.zip", 18, 15),
                ("f.neumann", "Projekte/P-2604_Lüftung/Stückliste_alt.xlsx", 1, 22), ("j.schmitt", "CAD/Bibliothek_alt.zip", 22, 29)],
    "Scans": [("l.richter", "2026-11/Scan_Posteingang_1512.pdf", 1, 4), ("l.richter", "2026-11/Scan_Posteingang_1047.pdf", 1, 12)],
    "Home": [("a.schmidt", "a.schmidt/Notizen/Strategie_2027_v1.docx", 1, 5), ("s.wagner", "s.wagner/Downloads/Katalog_2026.pdf", 4, 13),
             ("m.hoffmann", "m.hoffmann/Fotos/Baustelle_P-2611.zip", 14, 21)],
}
MANUAL_SNAPSHOT = ("Technik", 2, (15, 42, 7))  # "Jetzt sichern" before a big drawing revision two days ago


def enabled(env=None) -> bool:
    env = os.environ if env is None else env
    return (env.get("PK95_DEMO") or "").strip().lower() in ("1", "true", "yes", "on")


def _rng(key: str) -> random.Random:
    return random.Random(f"file.{key}")


def _user_rid(name: str) -> int:
    return 1110 + [p[0] for p in PEOPLE].index(name)


def _members(group: str) -> list[str]:
    if group == "Alle Mitarbeiter":
        return [p[0] for p in PEOPLE if p[0] not in NOT_ALL]
    return [p[0] for p in PEOPLE if group in p[1]]


# -- directory: SID ↔ name ---------------------------------------------------------------------------------------------
def directory() -> dict[str, tuple[str, int]]:
    from .samba import SID_DOM_GROUP, SID_USER, SID_WKN_GROUP
    out = {"S-1-5-18": ("NT AUTHORITY\\SYSTEM", SID_WKN_GROUP), "S-1-1-0": ("\\Everyone", SID_WKN_GROUP),
           "S-1-3-0": ("\\CREATOR OWNER", SID_WKN_GROUP), f"{DOMAIN_SID}-500": (f"{WORKGROUP}\\Administrator", SID_USER)}
    for name, rid in {**BUILTIN_GROUPS, **GROUPS}.items():
        out[f"{DOMAIN_SID}-{rid}"] = (f"{WORKGROUP}\\{name}", SID_DOM_GROUP)
    for name, _groups in PEOPLE:
        out[f"{DOMAIN_SID}-{_user_rid(name)}"] = (f"{WORKGROUP}\\{name}", SID_USER)
    return out


# -- start ---------------------------------------------------------------------------------------------------------------
def start(cfg) -> str:
    """Point cfg into a fresh temporary directory, fill it with the demo data and put the fakes in place."""
    root = tempfile.mkdtemp(prefix="pk95file-demo-")
    cfg.data_dir = os.path.join(root, "data")
    cfg.data_root = os.path.join(root, "files")
    cfg.samba_dir = os.path.join(root, "samba")
    cfg.smb_conf = os.path.join(root, "etc", "smb.conf")
    cfg.krb5_conf = os.path.join(root, "etc", "krb5.conf")
    cfg.hosts_file = os.path.join(root, "etc", "hosts")
    cfg.core_url = ""
    cfg.default_ip = ""
    cfg.manage_processes = True  # the processes are fakes; monitor and scheduler run as usual
    for d in (cfg.data_dir, cfg.samba_dir, os.path.dirname(cfg.smb_conf)):
        os.makedirs(d, exist_ok=True)
    write_text(cfg.hosts_file, "127.0.0.1\tlocalhost\n")
    started = time.time()
    seed(cfg, started)
    install(cfg, started)
    return root


def stop(root: str) -> None:
    shutil.rmtree(root, ignore_errors=True)


# -- the data --------------------------------------------------------------------------------------------------------------
def _ms(at: float) -> int:
    return int(at * 1000)


def _slots(times: list[str], days: int, now: datetime) -> list[datetime]:
    """Scheduled snapshot times (local, Mon–Fri) before now, newest first."""
    out = []
    for d in range(days + 1):
        day = (now - timedelta(days=d)).replace(hour=0, minute=0, second=0, microsecond=0)
        if day.isoweekday() not in WEEKDAYS:
            continue
        for t in reversed(times):
            h, m = map(int, t.split(":"))
            at = day.replace(hour=h, minute=m)
            if at < now:
                out.append(at)
    return out


def share_usage(name: str) -> tuple[int, int, dict[int, list[int]]]:
    """(bytes, files, {uid: [bytes, files]}) of a demo share: the owners are the people with access."""
    desc, perms, _q, used_gib, files, *_rest = SHARES[name]
    used = int(round(used_gib * GIB))
    people = []
    for group, _access in perms:
        for p in _members(group):
            if p not in people:
                people.append(p)
    rng = _rng("owners." + name)
    people = people[:12]
    weights = [rng.randint(5, 60) for _ in people]
    total = sum(weights) or 1
    owners = {10000 + _user_rid(p): [used * w // total, files * w // total] for p, w in zip(people, weights)}
    return used, files, owners


def seed(cfg, started: float) -> None:
    from . import snapshots
    from .usage import quota_level

    now = datetime.fromtimestamp(started).astimezone()
    joined = started - (47 * 86400 + 3 * 3600)
    save_json(cfg.path("settings.json"), {**SERVER, "domain_sid": DOMAIN_SID, "joined_at": _ms(joined), **SETTINGS})
    save_json(cfg.path("setup.json"), {"state": "ready", "error": "", "started_at": _ms(joined) - 34000,
                                       "finished_at": _ms(joined), "log": SETUP_LOG})
    shares_root = os.path.join(cfg.data_root, "shares")
    meta = os.path.join(cfg.data_root, ".pk95")
    items, per_share, last_run = [], {}, 0
    for i, (name, (desc, perms, quota_gib, used_gib, files, recycle_gib, times, keep, recycle_days)) \
            in enumerate(SHARES.items()):
        items.append({
            "name": name, "description": desc, "enabled": True, "abe": True,
            "permissions": [{"sid": f"{DOMAIN_SID}-{GROUPS[g]}", "access": a} for g, a in perms],
            "recycle": {"enabled": True, "keep_days": recycle_days, "max_file_mb": 2048 if name == "Technik" else 0,
                        "exclude": ["*.tmp", "~$*", "*.~*"]},
            "snapshots": {"enabled": bool(times), "schedule": {"times": times or ["07:00", "12:00", "17:00"],
                                                               "weekdays": list(WEEKDAYS)},
                          "keep": {"recent": keep[0], "daily": keep[1], "weekly": keep[2]}},
            "soft_quota": {"size_bytes": quota_gib * GIB, "warn_percent": 90, "lock_when_exceeded": False},
            "locked": False, "created_at": _ms(started - 47 * 86400 + i * 1800)})
        share_dir = os.path.join(shares_root, name)
        os.makedirs(share_dir, exist_ok=True)

        # recycle bin: sparse files (their size costs no disk)
        recycle_bytes = 0
        entries = RECYCLE.get(name, [])
        weight = sum(e[2] for e in entries) or 1
        for user, rel, w, days in entries:
            path = os.path.join(share_dir, ".recycle", user, rel)
            os.makedirs(os.path.dirname(path), exist_ok=True)
            size = int(recycle_gib * GIB * w / weight)
            with open(path, "wb") as fh:
                fh.truncate(size)
            at = started - days * 86400 - _rng("recycle." + rel).randint(600, 30000)
            os.utime(path, (at, at))
            recycle_bytes += size

        # snapshots the retention keeps, as empty images with their index
        snap_bytes = 0
        if times:
            slots = _slots(times, 70, now)
            if name == MANUAL_SNAPSHOT[0]:
                h, m, s = MANUAL_SNAPSHOT[2]
                slots.append((now - timedelta(days=MANUAL_SNAPSHOT[1])).replace(hour=h, minute=m, second=s,
                                                                                  microsecond=0))
                slots.sort(reverse=True)
            ids = [snapshots.snap_id(at) for at in slots]
            doomed = set(snapshots.to_delete(ids, {"recent": keep[0], "daily": keep[1], "weekly": keep[2]}, now))
            base = os.path.join(meta, "snapshots", name)
            idx = {}
            for n, (at, sid) in enumerate((a, s) for a, s in zip(slots, ids) if s not in doomed):
                os.makedirs(os.path.join(base, sid), exist_ok=True)
                rng = _rng(f"snapshot.{name}{sid}")
                unique = int(used_gib * GIB * rng.randint(8, 55) / 10000)
                idx[sid] = {"manual": at.second == 7, "files": max(0, files - n * rng.randint(4, 38)),
                            "unique_bytes": unique, "duration_ms": rng.randint(9000, 95000)}
                snap_bytes += unique
            save_json(os.path.join(base, "index.json"), idx)
            last_run = max(last_run, max((_ms(a.timestamp()) for a in slots if a.second != 7), default=0))

        used, nfiles, owners = share_usage(name)
        per_share[name] = {"bytes": used, "files": nfiles, "recycle_bytes": recycle_bytes, "snapshot_bytes": snap_bytes,
                           "scanned_at": 0, "owners": {str(uid): {"bytes": v[0], "files": v[1]}
                                                       for uid, v in owners.items()}}
    save_json(cfg.path("shares.json"), items)
    scanned = _ms(started) - _ms(started) % 3_600_000  # the hourly scan: at the last full hour
    for v in per_share.values():
        v["scanned_at"] = scanned
    quota = {s["name"]: quota_level(per_share[s["name"]]["bytes"], s["soft_quota"]) for s in items}
    save_json(os.path.join(meta, "usage.json"), {"scanned_at": scanned, "shares": per_share, "quota_state": quota})
    save_json(cfg.path("snapshots.json"), {"last_run_at": last_run, "last_ok": True, "failed_shares": []})


# -- the fakes -----------------------------------------------------------------------------------------------------------
class Process:
    """smbd or winbindd without a process."""

    def __init__(self, name: str, pid: int):
        self.name, self._pid = name, pid
        self.state, self.pid, self.since, self.restarts, self.last_exit = "stopped", 0, now_ms(), 0, ""

    def running(self) -> bool:
        return self.state in ("starting", "running", "restarting")

    def start(self) -> None:
        self.state, self.pid, self.since = "running", self._pid, now_ms()

    def stop(self, timeout: float = 30.0, state: str = "stopped") -> None:
        self.state, self.pid, self.since = state, 0, now_ms()

    def mark_running(self) -> None:
        pass

    def info(self) -> dict:
        return {"state": self.state, "pid": self.pid, "since": self.since, "restarts": self.restarts,
                "last_exit": self.last_exit}


class Smb:
    """smbstatus --json of the office; ending a session removes it with its open files."""

    def __init__(self, cfg, started: float):
        self.cfg = cfg
        self.started = started
        self.gone: set[int] = set()

    @staticmethod
    def session_id(user: str) -> str:
        return str(41000 + list(SESSIONS).index(user) * 113)

    @staticmethod
    def pid(user: str) -> int:
        return 3100 + 47 * list(SESSIONS).index(user)

    def _iso(self, seconds_ago: int) -> str:
        return datetime.fromtimestamp(self.started - seconds_ago).astimezone().isoformat()

    def status(self) -> dict:
        sessions, tcons, files = {}, {}, {}
        for user, (host, ip, shares, minutes, proto, encrypted) in SESSIONS.items():
            pid = self.pid(user)
            if pid in self.gone:
                continue
            sid = self.session_id(user)
            sessions[sid] = {"session_id": sid, "server_id": {"pid": str(pid)}, "username": f"{WORKGROUP}\\{user}",
                             "remote_machine": ip, "hostname": host, "session_dialect": proto,
                             "encryption": {"cipher": "AES-128-GCM" if encrypted else "-"},
                             "signing": {"cipher": "AES-128-GMAC"}, "creation_time": self._iso(minutes * 60 + 17)}
            opened = {f[0] for f in OPEN_FILES if f[2] == user}
            for share in dict.fromkeys([*shares, *opened]):
                tcons[f"{sid}-{share}"] = {"session_id": sid, "service": share}
        for n, (share, path, user, mode, oplock, minutes) in enumerate(OPEN_FILES):
            pid = self.pid(user)
            if pid in self.gone:
                continue
            files[str(n)] = {"service_path": os.path.join(self.cfg.shares_root, share), "filename": path,
                             "opens": {"0": {"server_id": {"pid": str(pid)}, "access_mask": {"WRITE_DATA": mode == "write"},
                                             "oplock": {"text": oplock}, "opened_at": self._iso(minutes * 60 + 31)}}}
        return {"sessions": sessions, "tcons": tcons, "open_files": files}

    def end(self, pid: int) -> None:
        self.gone.add(pid)


def _refused(argv, *args, **kwargs) -> subprocess.CompletedProcess:
    log.warning("demo: %s not run", argv[0] if argv else "?")
    return subprocess.CompletedProcess(argv, 127, "", LOCKED)


def install(cfg, started: float) -> None:
    """Replace every function that reaches outside the app."""
    from . import acl, app, events, monitor, netinfo, samba, sessions, setup, snapshots, storage, supervisor, usage

    names = directory()
    by_name = {n.split("\\", 1)[1].lower(): (sid, typ) for sid, (n, typ) in names.items()}

    def name_to_sid(name: str):
        key = name.replace("/", "\\").split("\\")[-1].split("@")[0].strip().lower()
        return by_name.get(key)

    def to_id(sid: str):
        if sid.startswith(DOMAIN_SID + "-") and sid in names:
            return 10000 + int(sid.rsplit("-", 1)[1])
        return None

    def pause(*_args):
        time.sleep(1)

    smb = Smb(cfg, started)
    samba.run = _refused  # safety net: nothing below may reach a real Samba tool
    samba.processes = lambda on_crash: {"winbindd": Process("winbindd", 198), "smbd": Process("smbd", 214)}
    samba.requestodj = pause
    samba.join_with_password = pause
    samba.trust_ok = lambda: (True, "")
    samba.netlogon_ok = lambda: (True, "")
    samba.domain_sid = lambda workgroup: DOMAIN_SID
    samba.name_to_sid = name_to_sid
    samba.sid_to_name = names.get
    samba.sid_to_uid = to_id
    samba.sid_to_gid = to_id
    samba.grant = lambda privilege, principal: None
    samba.set_share_acl = lambda share, domain_sid, sids: None
    samba.reload_config = lambda: None
    samba.testparm = lambda conf: None
    samba.smbstatus = smb.status
    samba.highest_rid = lambda: HIGHEST_RID
    sessions.end_process = smb.end

    netinfo._ip_json = lambda *args: []
    netinfo.default_interface = lambda: "eth0"
    netinfo.addresses = lambda: [{"iface": "eth0", "ip": HOST_IP, "prefix": 24},
                                 {"iface": "eth0", "ip": SERVER["ip"], "prefix": 24}]
    netinfo.dad = lambda ip, iface: (ip not in TAKEN or ip == SERVER["ip"], TAKEN.get(ip, ""))
    netinfo.add = lambda ip, prefix, iface: None
    netinfo.remove = lambda ip, prefix, iface: None
    netinfo.present = lambda ip, addrs=None: ip in (HOST_IP, SERVER["ip"])
    supervisor.tcp_open = lambda host, port, timeout=2.0: True
    monitor.tcp_open = supervisor.tcp_open
    app.tcp_open_ip = lambda ip: True

    class Acls(acl.Acls):
        def _run(self, *args: str) -> dict:
            return {"aces": []} if args[0] == "get" else {}

        def propagate(self, root, domain_sid, service, skip, progress=None) -> dict:
            return {"done": 0, "changed": 0, "errors": [], "error_count": 0}

    app.Acls = Acls
    setup.Setup._clear_secrets = lambda self: None

    def disk(_path: str) -> dict:
        from .store import load_json
        data = load_json(os.path.join(cfg.meta_root, "usage.json"), {}).get("shares", {})
        used = SYSTEM_BYTES + sum(v.get("bytes", 0) + v.get("snapshot_bytes", 0) + v.get("recycle_bytes", 0)
                                  for v in data.values())
        free = TOTAL_BYTES - used
        return {"total_bytes": TOTAL_BYTES, "free_bytes": free, "used_bytes": used,
                "free_percent": free * 100 // TOTAL_BYTES}

    def preflight(data_root: str, data_dir: str) -> dict:
        u = disk(data_root)
        return {"path": "/srv/files", "fs_type": "zfs", "total_bytes": TOTAL_BYTES, "free_bytes": u["free_bytes"],
                "on_system_disk": False, "xattr": True, "hardlinks": True, "reflink": False, "problems": [],
                "warnings": []}

    storage.usage = disk
    storage.preflight = preflight
    storage.same_device = lambda a, b: False
    storage.fs_type = lambda path, mountinfo="": "zfs"

    real_scan = usage.scan_tree

    def scan_tree(root: str, skip=(".recycle",)):
        root = root.rstrip("/")
        if os.path.dirname(root) == cfg.shares_root and os.path.basename(root) in SHARES:
            return share_usage(os.path.basename(root))
        return real_scan(root, skip)  # the temporary folders: recycle bins, new shares

    usage.scan_tree = scan_tree
    real_info = usage.Usage.info

    def usage_info(self) -> dict:
        out = real_info(self)
        out["filesystem"]["path"] = "/srv/files"  # not the temporary folder
        return out

    usage.Usage.info = usage_info

    def rsync(argv: list[str]) -> subprocess.CompletedProcess:
        time.sleep(2)
        os.makedirs(argv[-1].rstrip("/"), exist_ok=True)
        return subprocess.CompletedProcess(argv, 0, "", "")

    real_measure = snapshots.measure

    def measure(path: str) -> tuple[int, int]:
        share = os.path.basename(os.path.dirname(path.rstrip("/")))
        if share not in SHARES:
            return real_measure(path)
        files, used_gib = SHARES[share][4], SHARES[share][3]
        rng = _rng("snapshot." + share + os.path.basename(path))
        return files, int(used_gib * GIB * rng.randint(8, 55) / 10000)

    snapshots.rsync = rsync
    snapshots.measure = measure
    events.Sender._post = lambda self, body, timeout: True  # standalone there is no Core; never send anything
