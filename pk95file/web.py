"""The standalone web interface in Core's design (Core's UI kit, ui-kit/README.md of PK95 Core).

Off unless configured: it runs only when PK95_UI_PASSWORD or PK95_UI_PASSWORD_HASH (bcrypt) is set, with
PK95_UI_USER (default "admin"). Without them "/" stays what it was and nothing here is registered – under Core nobody
sets them. The pages call the app's own API (/api/*) with the session cookie; the API token never reaches the
browser, and every state-changing request carries the session's CSRF token.
"""

from __future__ import annotations

import hashlib
import hmac
import html
import ipaddress
import logging
import os
import re
import secrets
import threading
import time
from http.cookies import SimpleCookie

from . import VERSION, demo as demo_mode
from .httpapi import Response
from .passkeys import Passkeys
from .store import load_json, save_json

log = logging.getLogger("pk95file.web")

HERE = os.path.dirname(__file__)
UI_DIR = os.path.join(HERE, "ui")              # copy of pk95design/ui (only File's logo and plan), served under /ui/
WEB_DIR = os.path.join(HERE, "web")            # layout.html, login.html, error.html, pages/, static/
COOKIE = "pk95file_session"
SESSION_TTL = 12 * 3600       # idle limit of a normal session (the cookie itself ends with the browser)
REMEMBER_TTL = 30 * 86400     # "Angemeldet bleiben"
CONFIRM_FOR = 15 * 60         # adding/removing passkeys needs the password confirmed this recently
CHALLENGE_TTL = 5 * 60
NO_PASSKEYS = "Passkeys sind hier nicht eingerichtet: Die App braucht dafür ihre Adresse mit HTTPS (PK95_UI_URL)."
LOGIN_WINDOW = 600          # failed logins counted over 10 minutes …
LOGIN_MAX_FAILS = 5         # … more than this blocks the address until the window has passed
TAGLINE = "Dateiserver in der Domäne von PK95 AD: Freigaben, Rechte, Papierkorb und Vorgängerversionen."
TYPES = {".css": "text/css; charset=utf-8", ".js": "text/javascript; charset=utf-8", ".svg": "image/svg+xml",
         ".json": "application/json", ".woff2": "font/woff2", ".html": "text/html; charset=utf-8"}

# The error pages of the web interface (PK95 Design, site/seiten/fehler*.html): what happened, one way on.
ERRORS = {
    403: ("Kein Zugriff", "Diese Seite ist für dein Konto gesperrt.", "/", "Zum Dateiserver"),
    404: ("Diese Seite gibt es nicht", "Vielleicht ist die Adresse falsch geschrieben. Alle Seiten von PK95 File "
                                       "erreichst du über den Dateiserver.", "/", "Zum Dateiserver"),
    419: ("Formular abgelaufen", "Das Formular war zu lange offen oder du bist inzwischen abgemeldet. Lade die Seite "
                                 "neu und versuche es noch einmal.", "/", "Neu laden"),
    429: ("Zu viele Versuche", "Zum Schutz vor fremden Zugriffen ist die Anmeldung kurz gesperrt.", "/login",
          "Zur Anmeldung"),
    500: ("Da ist etwas schiefgelaufen", "Der Fehler liegt an PK95 File, nicht an dir. Kommt er wieder, steht der "
                                         "Grund im Protokoll.", "", "Neu laden"),
}

PAGES = [  # (key, path, label, icon): the File pages of Core, in Core's order
    ("server", "/", "Dateiserver", "server"),
    ("shares", "/freigaben", "Freigaben", "box"),
    ("sessions", "/sitzungen", "Sitzungen", "user"),
]
def _digest(value: str) -> bytes:
    return hashlib.sha256(value.encode("utf-8")).digest()


def _key(sid: str) -> str:
    """Sessions are kept under the SHA-256 of the cookie value; the value itself is never stored."""
    return hashlib.sha256(sid.encode("utf-8")).hexdigest()


def _address(text: str):
    """An IP address, IPv4-mapped IPv6 as IPv4; ValueError if it is none."""
    addr = ipaddress.ip_address(text.strip())
    return getattr(addr, "ipv4_mapped", None) or addr


def trusted_proxies(raw: str | None) -> list:
    """PK95_TRUSTED_PROXIES: IPs or CIDRs, separated by commas. Invalid entries are logged and ignored."""
    nets = []
    for item in (raw or "").replace(",", " ").split():
        try:
            if "/" not in item:
                nets.append(ipaddress.ip_network(_address(item)))
                continue
            net = ipaddress.ip_network(item, strict=False)
            mapped = getattr(net.network_address, "ipv4_mapped", None)
            if mapped and net.prefixlen >= 96:
                net = ipaddress.ip_network(f"{mapped}/{net.prefixlen - 96}")
            nets.append(net)
        except ValueError:
            log.warning("PK95_TRUSTED_PROXIES: %r is neither an IP address nor a CIDR, ignored", item)
    return nets


CHECK_ROUNDS = 100_000  # PBKDF2 for the password check in sessions.json (salted, slow: not a usable password hash)


SAVE_SLACK = 3600  # a remembered session's sliding expiry is written again once it moved by this much


class WebUi:
    def __init__(self, env=None, clock=time.time, data_dir: str = "", demo: bool = False):
        env = os.environ if env is None else env
        self.demo = demo
        self.user = (env.get("PK95_UI_USER") or "").strip() or "admin"
        self.password = env.get("PK95_UI_PASSWORD") or ""
        self.password_hash = (env.get("PK95_UI_PASSWORD_HASH") or "").strip()
        self.url = (env.get("PK95_UI_URL") or "").strip()
        if demo:  # the demo has its own login and no passkeys (ui-kit/README → Demo mode)
            self.user, self.password, self.password_hash, self.url = demo_mode.USER, demo_mode.PASSWORD, "", ""
        self.enabled = bool(self.password or self.password_hash)
        self.trusted = trusted_proxies(env.get("PK95_TRUSTED_PROXIES"))
        self.passkeys = Passkeys(data_dir or ".", self.url, user=self.user)
        self.clock = clock
        # "Angemeldet bleiben" survives a restart (nightly updates): sessions.json in the data volume, 0600, with the
        # hash of the cookie, the user and the expiry only. Sessions without it end with the process.
        self.sessions_path = os.path.join(data_dir, "sessions.json") if data_dir else ""
        self._sessions: dict[str, dict] = {}
        self._cred_cache: tuple[str, str] | None = None  # (salt, check) of the current password, computed when needed
        self._fails: dict[str, list[float]] = {}
        self._lock = threading.Lock()
        self._load_sessions()

    # -- remembered sessions on disk -------------------------------------------------------------------------------
    def _load_sessions(self) -> None:
        if not self.sessions_path:
            return
        data = load_json(self.sessions_path, {})
        now, dropped = self.clock(), False
        items = data.get("sessions", []) if isinstance(data, dict) else []
        cred = data.get("credential") if isinstance(data, dict) else None
        if items and not (isinstance(cred, dict) and self._credential_ok(cred)):
            items, dropped = [], True  # the password changed (or a file from before 1.7.2): sign in again
        for item in items:
            try:
                key, user, expires = str(item["key"]), str(item["user"]), float(item["expires"])
            except (KeyError, TypeError, ValueError):
                dropped = True
                continue
            if len(key) != 64 or expires < now or user != self.user:
                dropped = True  # expired, or written for another PK95_UI_USER
                continue
            self._sessions[key] = {"id": key, "user": user, "authed": True, "csrf": secrets.token_urlsafe(32),
                                   "remember": True, "confirmed_at": None, "challenge": None,
                                   "expires": expires, "saved_expires": expires}
        if dropped:
            self._save_sessions()

    def _save_sessions(self) -> None:
        """Called with the lock held (or before the server runs)."""
        if not self.sessions_path:
            return
        items = []
        for key, s in self._sessions.items():
            if s.get("remember") and s.get("authed"):
                items.append({"key": key, "user": s["user"], "expires": int(s["expires"])})
                s["saved_expires"] = s["expires"]
        salt, check = self._credential()
        try:
            save_json(self.sessions_path, {"credential": {"salt": salt, "check": check}, "sessions": items})
        except OSError as exc:
            log.error("web: cannot save the remembered sessions: %s", exc)

    def _credential_check(self, salt: str) -> str:
        secret = self.password_hash or self.password
        return hashlib.pbkdf2_hmac("sha256", secret.encode("utf-8"), bytes.fromhex(salt), CHECK_ROUNDS).hex()

    def _credential(self) -> tuple[str, str]:
        """Stored with the remembered sessions: they end when PK95_UI_PASSWORD(_HASH) changes."""
        if self._cred_cache is None:
            salt = secrets.token_hex(16)
            self._cred_cache = (salt, self._credential_check(salt))
        return self._cred_cache

    def _credential_ok(self, cred: dict) -> bool:
        try:
            salt, check = str(cred["salt"]), str(cred["check"])
            ok = hmac.compare_digest(self._credential_check(salt), check)
        except (KeyError, ValueError):
            return False
        if ok:
            self._cred_cache = (salt, check)
        return ok

    def _purge(self, now: float) -> bool:
        """Drop expired sessions; True if a remembered one went (the file needs writing)."""
        gone = [k for k, v in self._sessions.items() if v["expires"] < now]
        remembered = any(self._sessions[k].get("remember") for k in gone)
        for k in gone:
            del self._sessions[k]
        return remembered

    @staticmethod
    def error_page(code: int, text: str = "", wait: int = 0) -> Response:
        """For httpapi: an error page of the web interface (404 of an unknown page, 500)."""
        return error_page(code, text, wait)

    # -- credentials and login limit -----------------------------------------------------------------------------
    def check(self, user: str, password: str) -> bool:
        """Constant-time for the name and the plain password; bcrypt for PK95_UI_PASSWORD_HASH."""
        name_ok = hmac.compare_digest(_digest(user or ""), _digest(self.user))
        if self.password_hash:
            try:
                import bcrypt
                pw_ok = bcrypt.checkpw((password or "").encode("utf-8"), self.password_hash.encode("utf-8"))
            except (ImportError, ValueError) as exc:
                log.error("PK95_UI_PASSWORD_HASH cannot be checked: %s", exc)
                pw_ok = False
        else:
            pw_ok = hmac.compare_digest(_digest(password or ""), _digest(self.password))
        return name_ok and pw_ok

    def _is_trusted(self, addr) -> bool:
        return any(addr in net for net in self.trusted)

    def visitor(self, peer: str, forwarded: list[str]) -> str:
        """The visitor's address for the login limit. X-Forwarded-For counts only from a proxy in PK95_TRUSTED_PROXIES:
        from the right, the first address that is not a trusted proxy (everything left of it may be forged). Missing
        or invalid: the peer. Only trusted addresses: the leftmost."""
        try:
            if not self._is_trusted(_address(peer)):
                return peer
            client = None
            for hop in reversed(",".join(forwarded).split(",")):
                client = _address(hop)
                if not self._is_trusted(client):
                    break
            return str(client)
        except ValueError:
            return peer

    def blocked(self, remote: str) -> int:
        """Seconds until the address may try again (0 = not blocked)."""
        now = self.clock()
        with self._lock:
            fails = [t for t in self._fails.get(remote, []) if now - t < LOGIN_WINDOW]
            if fails:
                self._fails[remote] = fails
            else:
                self._fails.pop(remote, None)
            if len(fails) >= LOGIN_MAX_FAILS:
                return int(LOGIN_WINDOW - (now - fails[0])) + 1
        return 0

    def failed(self, remote: str) -> None:
        with self._lock:
            self._fails.setdefault(remote, []).append(self.clock())

    # -- sessions ---------------------------------------------------------------------------------------------------
    def session(self, headers) -> dict | None:
        raw = headers.get("Cookie") if headers is not None else None
        if not raw:
            return None
        try:
            morsel = SimpleCookie(raw).get(COOKIE)
        except Exception:  # noqa: BLE001 - a broken cookie header is no session
            return None
        if morsel is None:
            return None
        now = self.clock()
        key = _key(morsel.value)
        with self._lock:
            s = self._sessions.get(key)
            if s is None or s["expires"] < now:
                if self._sessions.pop(key, None) is not None and s.get("remember"):
                    self._save_sessions()
                return None
            s["expires"] = now + (REMEMBER_TTL if s.get("remember") else SESSION_TTL)
            if s.get("remember") and s["expires"] - s.get("saved_expires", 0) > SAVE_SLACK:
                self._save_sessions()
            return s

    def new_session(self, authed: bool, remember: bool = False) -> tuple[str, dict]:
        """(cookie value, session); the session's "id" is the hash the server keeps, not the cookie value."""
        sid = secrets.token_urlsafe(32)
        remember = bool(remember and authed)
        key = _key(sid)
        s = {"id": key, "user": self.user if authed else "", "authed": authed, "csrf": secrets.token_urlsafe(32),
             "remember": remember, "confirmed_at": None, "challenge": None,
             "expires": self.clock() + (REMEMBER_TTL if remember else SESSION_TTL)}
        with self._lock:
            changed = self._purge(self.clock())
            self._sessions[key] = s
            if remember or changed:
                self._save_sessions()
        return sid, s

    def drop(self, key: str) -> None:
        """End a session by its id (the hash, as in session["id"])."""
        with self._lock:
            s = self._sessions.pop(key, None)
            if s is not None and s.get("remember"):
                self._save_sessions()

    @staticmethod
    def csrf_ok(session: dict | None, given: str | None) -> bool:
        return bool(session and given) and hmac.compare_digest(str(given).encode(), session["csrf"].encode())

    def confirmed(self, s: dict) -> bool:
        return s.get("confirmed_at") is not None and self.clock() - s["confirmed_at"] < CONFIRM_FOR

    def set_challenge(self, s: dict, kind: str, value: bytes) -> None:
        s["challenge"] = {"kind": kind, "value": value, "expires": self.clock() + CHALLENGE_TTL}

    def take_challenge(self, s: dict, kind: str) -> bytes | None:
        """The session's challenge for this ceremony, once (taken out whether it fits or not)."""
        c, s["challenge"] = s.get("challenge"), None
        if not c or c["kind"] != kind or c["expires"] < self.clock():
            return None
        return c["value"]

    @staticmethod
    def cookie(sid: str, headers, clear: bool = False, remember: bool = False) -> tuple[str, str]:
        parts = [f"{COOKIE}={'' if clear else sid}", "Path=/", "HttpOnly", "SameSite=Strict"]
        if clear or remember:  # without Max-Age the cookie ends with the browser
            parts.append(f"Max-Age={0 if clear else REMEMBER_TTL}")
        if (headers.get("X-Forwarded-Proto") or "").lower() == "https":
            parts.append("Secure")
        return "Set-Cookie", "; ".join(parts)


# -- templates ---------------------------------------------------------------------------------------------------------
def _read(*parts: str) -> str:
    with open(os.path.join(WEB_DIR, *parts), encoding="utf-8") as fh:
        return fh.read()


def _fill(text: str, values: dict) -> str:
    for key, value in values.items():
        text = text.replace(f"__{key}__", html.escape(str(value), quote=True))
    return text


def _between(text: str, start: str, end: str, inner: str) -> str:
    """Replace everything from the line with <!-- start … --> to <!-- /end --> (markers dropped)."""
    pat = re.compile(r"[ \t]*<!-- " + re.escape(start) + r".*?<!-- /" + re.escape(end) + r" -->", re.S)
    return pat.sub(lambda m: inner, text, count=1)


def _demo_blocks(text: str, demo: bool) -> str:
    """The PK95:DEMO blocks (login hint, banner): shown in demo mode, left out otherwise."""
    if demo:
        return re.sub(r"[ \t]*<!-- /?PK95:DEMO[^>]*-->\n?", "", text)
    return re.sub(r"[ \t]*<!-- PK95:DEMO.*?<!-- /PK95:DEMO -->\n?", "", text, flags=re.S)


def _symbols() -> set[str]:
    with open(os.path.join(UI_DIR, "icons.svg"), encoding="utf-8") as fh:
        return set(re.findall(r'<symbol[^>]* id="([a-z0-9-]+)"', fh.read()))


ICONS = _symbols()


def icon(name: str) -> str:
    """A symbol of ui/icons.svg; an unknown name raises, so a typo fails the page tests."""
    if name not in ICONS:
        raise KeyError(f"no icon {name!r} in ui/icons.svg")
    return f'<svg class="pk-icon" aria-hidden="true"><use href="/ui/icons.svg?v={VERSION}#{name}"/></svg>'


def _template(*parts: str) -> str:
    """A template with {{icon:name}} and __V__ (the version for the asset links) filled in."""
    text = re.sub(r"\{\{icon:([a-z0-9-]+)\}\}", lambda m: icon(m[1]), _read(*parts))
    return text.replace("__V__", html.escape(VERSION, quote=True))


def nav(current: str) -> str:
    items = []
    for key, path, label, name in PAGES:
        current_attr = ' aria-current="page"' if key == current else ""
        items.append(f'<li><a href="{path}"{current_attr}>{icon(name)}<span>{label}</span></a></li>')
    return "\n".join(items)


def render_page(key: str, session: dict, demo: bool = False) -> str:
    """A page in the frame (top bar, sidebar); "account" is the passkeys page from the user menu."""
    title = "Passkeys" if key == "account" else next(p[2] for p in PAGES if p[0] == key)
    user = session["user"]
    page = _fill(_template("layout.html"), {"VERSION": VERSION, "TITLE": title, "USER": user,
                                             "USER_INITIALS": user[:2].upper(), "CSRF": session["csrf"]})
    page = _between(page, "PK95:NAV", "PK95:NAV", nav(key))
    return _demo_blocks(_between(page, "PK95:CONTENT", "PK95:CONTENT", _template("pages", f"{key}.html")), demo)


def render_account(session: dict, demo: bool = False) -> str:
    return render_page("account", session, demo)


def render_login(session: dict, username: str = "", error: str = "", demo: bool = False) -> str:
    user, password = (demo_mode.USER, demo_mode.PASSWORD) if demo else ("", "")
    # in the demo the fields are filled in: the focus is on the button, so a phone does not open its keyboard
    name_focus, button_focus = ("", " autofocus") if demo else (" autofocus", "")
    page = _fill(_template("login.html"), {"VERSION": VERSION, "CSRF": session["csrf"], "USERNAME": username or user,
                                            "PASSWORD": password, "NAME_FOCUS": name_focus, "BUTTON_FOCUS": button_focus,
                                            "ERROR": error, "APP_TAGLINE": TAGLINE})
    if not error:
        page = _between(page, "PK95:ERROR", "PK95:ERROR", "")
    page = re.sub(r"[ \t]*<!-- /?PK95:ERROR[^>]*-->\n?", "", page)
    return _demo_blocks(page, demo)


def render_error(code: int, text: str = "", wait: int = 0) -> str:
    title, standard, href, button = ERRORS.get(code, ERRORS[500])
    page = _fill(_template("error.html"), {"VERSION": VERSION, "CODE": code, "TITLE": title, "TEXT": text or standard,
                                            "HREF": href, "BUTTON": button})
    return page.replace(' data-pk-wait="__WAIT__"', f' data-pk-wait="{int(wait)}"' if wait > 0 else "")


def error_page(code: int, text: str = "", wait: int = 0) -> Response:
    return _html(render_error(code, text, wait), code)


def _html(body: str, status: int = 200, headers: list | None = None) -> Response:
    return Response(status, body, "text/html; charset=utf-8", headers or [])


def _redirect(location: str, headers: list | None = None) -> Response:
    return Response(303, None, headers=[("Location", location)] + (headers or []))


def _static(base: str, req) -> Response:
    """ui/ and static/. Linked with ?v=<version>: kept a week. Without it (the fonts of fonts.css, an old tab): checked
    against its ETag, so an update never shows an old file."""
    path = os.path.realpath(os.path.join(base, req.params["rel"]))
    if not path.startswith(os.path.realpath(base) + os.sep) or not os.path.isfile(path):
        return Response(404, {"error": "Nicht gefunden."})
    with open(path, "rb") as fh:
        data = fh.read()
    tag = '"' + hashlib.sha256(data).hexdigest()[:16] + '"'
    cache = "public, max-age=604800, immutable" if req.q("v") == VERSION else "no-cache"
    headers = [("Cache-Control", cache), ("ETag", tag)]
    if (req.headers.get("If-None-Match") or "") == tag:
        return Response(304, None, headers=headers)
    return Response(200, data, TYPES.get(os.path.splitext(path)[1], "application/octet-stream"), headers)


# -- routes ------------------------------------------------------------------------------------------------------------
def register(router, ui: WebUi) -> None:
    if not ui.enabled:
        return

    def page(key):
        def handler(req):
            s = req.session
            if not (s and s.get("authed")):
                return _redirect("/login")
            return _html(render_page(key, s, ui.demo))
        return handler

    for key, path, _label, _icon in PAGES:
        router.add("GET", path, page(key), auth="web")

    def login_form(req):
        s = req.session
        if s and s.get("authed"):
            return _redirect("/")
        headers = []
        if s is None:
            sid, s = ui.new_session(authed=False)
            headers.append(ui.cookie(sid, req.headers))
        return _html(render_login(s, demo=ui.demo), headers=headers)

    def login(req):
        s = req.session
        form = req.body if isinstance(req.body, dict) else {}
        username = str(form.get("username", ""))[:200]
        if s is None or not ui.csrf_ok(s, form.get("csrf_token")):
            sid, s = ui.new_session(authed=False)
            return _html(render_login(s, username, "Die Anmeldeseite war abgelaufen. Bitte erneut anmelden.", ui.demo), 403,
                         [ui.cookie(sid, req.headers)])
        wait = ui.blocked(req.remote)
        if wait:  # the 429 page, its button counts down the wait
            minutes = max(1, (wait + 59) // 60)
            return error_page(429, f"{ERRORS[429][1]} Bitte in {minutes} Minuten erneut versuchen.", wait)
        if not ui.check(username, str(form.get("password", ""))):
            ui.failed(req.remote)
            log.warning("web: failed login for %r from %s", username, req.remote)
            return _html(render_login(s, username, "Benutzername oder Passwort ist falsch.", ui.demo), 401)
        remember = str(form.get("remember", "")) == "1"
        ui.drop(s["id"])  # a new session id after the login (no fixation)
        sid, new = ui.new_session(authed=True, remember=remember)
        new["confirmed_at"] = ui.clock()  # a password login counts as confirmation for 15 minutes
        log.info("web: %s signed in from %s", ui.user, req.remote)
        return _redirect("/", [ui.cookie(sid, req.headers, remember=remember)])

    def logout(req):
        s = req.session
        form = req.body if isinstance(req.body, dict) else {}
        if s is not None and s.get("authed"):
            if not ui.csrf_ok(s, form.get("csrf_token")):
                return error_page(419)
            ui.drop(s["id"])
        return _redirect("/login", [ui.cookie("", req.headers, clear=True)])

    register_passkeys(router, ui)
    router.add("GET", "/login", login_form, auth="web")
    router.add("POST", "/login", login, auth="web", form=True)
    router.add("POST", "/logout", logout, auth="web", form=True)
    router.add("GET", "/ui/{rel:.+}", lambda req: _static(UI_DIR, req), auth=False)
    router.add("GET", "/static/{rel:.+}", lambda req: _static(os.path.join(WEB_DIR, "static"), req), auth=False)


# -- passkeys and /account (Core's UI kit README → "Passkeys") -----------------------------------------------------
def _json(status: int, body=None, headers: list | None = None) -> Response:
    return Response(status, body, headers=headers or [])


def register_passkeys(router, ui: WebUi) -> None:
    pk = ui.passkeys

    def off():
        return _json(404, {"error": NO_PASSKEYS})

    def account_session(req, write: bool):
        """(session, error response): /account/* needs the signed-in session and, for changes, the CSRF token."""
        s = req.session
        if not (s and s.get("authed")):
            return None, _json(401, {"error": "Nicht angemeldet."})
        if write and not ui.csrf_ok(s, req.headers.get("X-CSRF-Token")):
            return None, _json(403, {"error": "Die Sitzung ist abgelaufen. Bitte die Seite neu laden."})
        return s, None

    def account_page(req):
        s = req.session
        if not (s and s.get("authed")):
            return _redirect("/login")
        return _html(render_account(s, ui.demo))

    def login_options(req):
        if not pk.enabled:
            return off()
        s, headers = req.session, []
        if s is None:
            sid, s = ui.new_session(authed=False)
            headers.append(ui.cookie(sid, req.headers))
        options, challenge = pk.authentication_options()
        ui.set_challenge(s, "login", challenge)
        return _json(200, {"options": options}, headers)

    def login_passkey(req):
        if not pk.enabled:
            return off()
        s = req.session
        if s is None or not ui.csrf_ok(s, req.headers.get("X-CSRF-Token")):
            return _json(403, {"error": "Die Anmeldeseite war abgelaufen. Bitte die Seite neu laden."})
        if ui.blocked(req.remote):
            return _json(429, {"error": "Zu viele Fehlversuche. Bitte warte einen Moment."})
        body = req.json()
        challenge = ui.take_challenge(s, "login")
        try:
            if challenge is None:
                raise ValueError("expired")
            pk.authenticate(body.get("credential"), challenge)
        except Exception:  # noqa: BLE001 - unknown, invalid or replayed: one answer, nothing logged about the key
            ui.failed(req.remote)
            log.warning("web: passkey login refused from %s", req.remote)
            return _json(422, {"error": "Der Passkey wurde nicht erkannt."})
        remember = body.get("remember") is True
        ui.drop(s["id"])
        sid, _ = ui.new_session(authed=True, remember=remember)  # a passkey login is no password confirmation
        log.info("web: %s signed in with a passkey from %s", ui.user, req.remote)
        return _json(200, {"redirect": "/"}, [ui.cookie(sid, req.headers, remember=remember)])

    def list_passkeys(req):
        if not pk.enabled:
            return off()
        _s, err = account_session(req, write=False)
        return err or pk.list()

    def register_options(req):
        if not pk.enabled:
            return off()
        s, err = account_session(req, write=False)
        if err:
            return err
        if not ui.confirmed(s):
            return _json(423, {"error": "Bitte zuerst das Passwort bestätigen."})
        options, challenge = pk.registration_options()
        ui.set_challenge(s, "register", challenge)
        return {"options": options}

    def add_passkey(req):
        if not pk.enabled:
            return off()
        s, err = account_session(req, write=True)
        if err:
            return err
        if not ui.confirmed(s):
            return _json(423, {"error": "Bitte zuerst das Passwort bestätigen."})
        body = req.json()
        name = str(body.get("name") or "").strip()
        if not 1 <= len(name) <= 60:
            return _json(422, {"error": "Bitte einen Namen mit 1 bis 60 Zeichen angeben."})
        challenge = ui.take_challenge(s, "register")
        try:
            if challenge is None:
                raise ValueError("expired")
            pk.register(name, body.get("credential"), challenge)
        except Exception:  # noqa: BLE001 - invalid, expired or replayed registration
            return _json(422, {"error": "Der Passkey ließ sich nicht anlegen. Bitte versuche es noch einmal."})
        return _json(201)

    def delete_passkey(req):
        if not pk.enabled:
            return off()
        s, err = account_session(req, write=True)
        if err:
            return err
        if not ui.confirmed(s):
            return _json(423, {"error": "Bitte zuerst das Passwort bestätigen."})
        pk.delete(req.params["id"])
        return _json(204)

    def confirm(req):
        s, err = account_session(req, write=True)
        if err:
            return err
        if ui.blocked(req.remote):
            return _json(429, {"error": "Zu viele Fehlversuche. Bitte warte einen Moment."})
        if not ui.check(ui.user, str(req.json().get("password") or "")):
            ui.failed(req.remote)
            return _json(422, {"error": "Das Passwort ist falsch."})
        s["confirmed_at"] = ui.clock()
        return _json(204)

    def locked(req):  # demo: the list shows no passkeys, the options (GET) are refused; httpapi locks every write
        return _json(403, {"error": demo_mode.LOCKED})

    def demo_list(req):
        _s, err = account_session(req, write=False)
        return err or []

    def lock(handler):
        return locked if ui.demo else handler

    router.add("GET", "/account", account_page, auth="web")
    router.add("GET", "/login/passkey/options", lock(login_options), auth="web")
    router.add("POST", "/login/passkey", login_passkey, auth="web")
    router.add("GET", "/account/passkeys", demo_list if ui.demo else list_passkeys, auth="web")
    router.add("GET", "/account/passkeys/options", lock(register_options), auth="web")
    router.add("POST", "/account/passkeys", add_passkey, auth="web")
    router.add("DELETE", "/account/passkeys/{id:[A-Za-z0-9_-]+}", delete_passkey, auth="web")
    router.add("POST", "/account/confirm", confirm, auth="web")
