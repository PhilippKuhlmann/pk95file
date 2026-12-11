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
import logging
import os
import re
import secrets
import threading
import time
from http.cookies import SimpleCookie

from . import VERSION
from .httpapi import Response

log = logging.getLogger("pk95file.web")

HERE = os.path.dirname(__file__)
UI_DIR = os.path.join(HERE, "ui")              # copy of ui-kit/dist (Core v1.35.0), served under /ui/
WEB_DIR = os.path.join(HERE, "web")            # layout.html, login.html (from the kit), pages/, static/
COOKIE = "pk95file_session"
SESSION_TTL = 12 * 3600
LOGIN_WINDOW = 600          # failed logins counted over 10 minutes …
LOGIN_MAX_FAILS = 5         # … more than this blocks the address until the window has passed
TAGLINE = "Dateiserver in der Domäne von PK95 AD: Freigaben, Rechte, Papierkorb und Vorgängerversionen."
TYPES = {".css": "text/css; charset=utf-8", ".js": "text/javascript; charset=utf-8", ".svg": "image/svg+xml",
         ".json": "application/json", ".woff2": "font/woff2", ".html": "text/html; charset=utf-8"}

PAGES = [  # (key, path, label, icon): the File pages of Core, in Core's order
    ("server", "/", "Dateiserver", "server"),
    ("shares", "/freigaben", "Freigaben", "box"),
    ("sessions", "/sitzungen", "Sitzungen", "user"),
]
NAV_ON = ("group flex items-center w-full rounded-lg font-medium transition-colors p-2 text-sm/normal bg-cerulean-50 "
          "text-cerulean-700 dark:bg-gray-700 dark:text-cerulean-400")
NAV_OFF = ("group flex items-center w-full rounded-lg font-medium transition-colors p-2 text-sm/normal text-gray-700 "
           "hover:bg-gray-100 hover:text-cerulean-700 dark:text-gray-200 dark:hover:bg-gray-700/50 "
           "dark:hover:text-cerulean-400")
ICON_ON = "w-5 h-5 shrink-0 transition-colors text-cerulean-600 dark:text-cerulean-500"
ICON_OFF = ("w-5 h-5 shrink-0 transition-colors text-gray-400 group-hover:text-cerulean-600 dark:text-gray-500 "
            "dark:group-hover:text-cerulean-500")


def _digest(value: str) -> bytes:
    return hashlib.sha256(value.encode("utf-8")).digest()


class WebUi:
    def __init__(self, env=None, clock=time.monotonic):
        env = os.environ if env is None else env
        self.user = (env.get("PK95_UI_USER") or "").strip() or "admin"
        self.password = env.get("PK95_UI_PASSWORD") or ""
        self.password_hash = (env.get("PK95_UI_PASSWORD_HASH") or "").strip()
        self.enabled = bool(self.password or self.password_hash)
        self.clock = clock
        self._sessions: dict[str, dict] = {}
        self._fails: dict[str, list[float]] = {}
        self._lock = threading.Lock()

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

    def blocked(self, remote: str) -> int:
        """Seconds until the address may try again (0 = not blocked)."""
        now = self.clock()
        with self._lock:
            fails = [t for t in self._fails.get(remote, []) if now - t < LOGIN_WINDOW]
            self._fails[remote] = fails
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
        with self._lock:
            s = self._sessions.get(morsel.value)
            if s is None or s["expires"] < now:
                self._sessions.pop(morsel.value, None)
                return None
            s["expires"] = now + SESSION_TTL
            return s

    def new_session(self, authed: bool) -> tuple[str, dict]:
        sid = secrets.token_urlsafe(32)
        s = {"id": sid, "user": self.user if authed else "", "authed": authed, "csrf": secrets.token_urlsafe(32),
             "expires": self.clock() + SESSION_TTL}
        with self._lock:
            now = self.clock()
            for k in [k for k, v in self._sessions.items() if v["expires"] < now]:
                del self._sessions[k]
            self._sessions[sid] = s
        return sid, s

    def drop(self, sid: str) -> None:
        with self._lock:
            self._sessions.pop(sid, None)

    @staticmethod
    def csrf_ok(session: dict | None, given: str | None) -> bool:
        return bool(session and given) and hmac.compare_digest(str(given).encode(), session["csrf"].encode())

    @staticmethod
    def cookie(sid: str, headers, clear: bool = False) -> tuple[str, str]:
        parts = [f"{COOKIE}={'' if clear else sid}", "Path=/", "HttpOnly", "SameSite=Strict",
                 f"Max-Age={0 if clear else SESSION_TTL}"]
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


def nav(current: str) -> str:
    items = []
    for key, path, label, icon in PAGES:
        on = key == current
        current_attr = ' aria-current="page"' if on else ""
        items.append(
            f'<li><a href="{path}"{current_attr} class="{NAV_ON if on else NAV_OFF}">'
            f'<svg class="{ICON_ON if on else ICON_OFF}" fill="none" stroke="currentColor" stroke-width="1.5" '
            f'aria-hidden="true"><use href="/ui/icons.svg#{icon}"/></svg>'
            f'<span class="flex-1 text-left truncate ml-3">{label}</span></a></li>')
    return "\n".join(items)


def render_page(key: str, session: dict) -> str:
    title = next(p[2] for p in PAGES if p[0] == key)
    user = session["user"]
    page = _fill(_read("layout.html"), {"APP_ID": "file", "APP_NAME": "File", "VERSION": VERSION, "TITLE": title,
                                         "USER": user, "USER_INITIALS": user[:2].upper(), "CSRF": session["csrf"]})
    page = re.sub(r"[ \t]*<!-- PK95:HEAD[^>]*-->", '    <script src="/static/file.js" defer></script>', page, count=1)
    page = _between(page, "PK95:NAV", "PK95:NAV", nav(key))
    return _between(page, "PK95:CONTENT", "PK95:CONTENT", _read("pages", f"{key}.html"))


def render_login(session: dict, username: str = "", error: str = "") -> str:
    page = _fill(_read("login.html"), {"APP_ID": "file", "APP_NAME": "File", "VERSION": VERSION,
                                        "CSRF": session["csrf"], "USERNAME": username, "ERROR": error,
                                        "APP_TAGLINE": TAGLINE, "TITLE": "Anmeldung"})
    if not error:
        page = _between(page, "PK95:ERROR", "PK95:ERROR", "")
    return page.replace("<!-- PK95:ERROR (only after a failed login) -->", "").replace("<!-- /PK95:ERROR -->", "")


def _html(body: str, status: int = 200, headers: list | None = None) -> Response:
    return Response(status, body, "text/html; charset=utf-8", headers or [])


def _redirect(location: str, headers: list | None = None) -> Response:
    return Response(303, None, headers=[("Location", location)] + (headers or []))


def _static(base: str, rel: str) -> Response:
    path = os.path.realpath(os.path.join(base, rel))
    if not path.startswith(os.path.realpath(base) + os.sep) or not os.path.isfile(path):
        return Response(404, {"error": "Nicht gefunden."})
    with open(path, "rb") as fh:
        data = fh.read()
    ctype = TYPES.get(os.path.splitext(path)[1], "application/octet-stream")
    return Response(200, data, ctype, [("Cache-Control", "public, max-age=3600")])


# -- routes ------------------------------------------------------------------------------------------------------------
def register(router, ui: WebUi) -> None:
    if not ui.enabled:
        return

    def page(key):
        def handler(req):
            s = req.session
            if not (s and s.get("authed")):
                return _redirect("/login")
            return _html(render_page(key, s))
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
        return _html(render_login(s), headers=headers)

    def login(req):
        s = req.session
        form = req.body if isinstance(req.body, dict) else {}
        username = str(form.get("username", ""))[:200]
        if s is None or not ui.csrf_ok(s, form.get("csrf_token")):
            sid, s = ui.new_session(authed=False)
            return _html(render_login(s, username, "Die Anmeldeseite war abgelaufen. Bitte erneut anmelden."), 403,
                         [ui.cookie(sid, req.headers)])
        wait = ui.blocked(req.remote)
        if wait:
            minutes = max(1, (wait + 59) // 60)
            return _html(render_login(s, username, f"Zu viele Fehlversuche. Bitte in {minutes} Minuten erneut "
                                                   "versuchen."), 429)
        if not ui.check(username, str(form.get("password", ""))):
            ui.failed(req.remote)
            log.warning("web: failed login for %r from %s", username, req.remote)
            return _html(render_login(s, username, "Benutzername oder Passwort ist falsch."), 401)
        ui.drop(s["id"])  # a new session id after the login (no fixation)
        sid, _ = ui.new_session(authed=True)
        log.info("web: %s signed in from %s", ui.user, req.remote)
        return _redirect("/", [ui.cookie(sid, req.headers)])

    def logout(req):
        s = req.session
        form = req.body if isinstance(req.body, dict) else {}
        if s is not None and ui.csrf_ok(s, form.get("csrf_token")):
            ui.drop(s["id"])
        return _redirect("/login", [ui.cookie("", req.headers, clear=True)])

    router.add("GET", "/login", login_form, auth="web")
    router.add("POST", "/login", login, auth="web", form=True)
    router.add("POST", "/logout", logout, auth="web", form=True)
    router.add("GET", "/ui/{rel:.+}", lambda req: _static(UI_DIR, req.params["rel"]), auth=False)
    router.add("GET", "/static/{rel:.+}", lambda req: _static(os.path.join(WEB_DIR, "static"), req.params["rel"]),
               auth=False)
