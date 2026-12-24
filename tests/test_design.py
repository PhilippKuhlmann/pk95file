"""The web interface in PK95 Design: nothing of the old kit comes back, every page renders, and the error pages of the
web interface answer in German while /api keeps JSON."""

import json
import os
import re
import unittest
from unittest import mock

from pk95file import VERSION, web

try:
    from tests.test_web import PASSWORD, Client, start  # CI: discover -s tests -t .
except ImportError:
    from test_web import PASSWORD, Client, start

HERE = os.path.dirname(web.__file__)
WEB = os.path.join(HERE, "web")
UI = os.path.join(HERE, "ui")


def files(base, *exts):
    for root, _dirs, names in os.walk(base):
        for n in names:
            if n.endswith(exts):
                yield os.path.join(root, n)


def read(path):
    with open(path, encoding="utf-8") as fh:
        return fh.read()


# classes of the old kit (Tailwind utilities) and of Alpine; the design's classes all start with pk-
OLD_CLASSES = re.compile(r'class="[^"]*\b(?:flex|grid-cols-\d|text-(?:gray|sm|xs|lg)|bg-[a-z]+-\d|dark:|px-\d|py-\d|rounded-|'
                         r'border-gray|font-(?:CoconPro|DINPro)|cerulean|chathams)', re.I)
ALPINE = re.compile(r'\sx-(?:data|model|show|if|for|text|on|bind|init|ref)\b|\s[:@][a-z]+=|Alpine\.')


class OldKitTest(unittest.TestCase):
    def test_no_old_kit_and_no_hex_colours(self):
        self.assertFalse(os.path.exists(os.path.join(UI, "pk95.css")))
        self.assertFalse(os.path.exists(os.path.join(UI, "pk95.js")))
        self.assertFalse(os.path.exists(os.path.join(UI, "icons.json")))
        for need in ("pk95-ui.css", "pk95-ui.js", "components.css", "tokens.css", "theme.js", "icons.svg"):
            self.assertTrue(os.path.isfile(os.path.join(UI, need)), need)
        self.assertEqual(sorted(os.listdir(os.path.join(UI, "logos"))), ["file.svg"])  # only this app's logo and plan
        self.assertEqual(sorted(os.listdir(os.path.join(UI, "plans"))), ["file-dark.svg", "file.svg"])
        for path in files(WEB, ".html", ".js", ".css"):
            text = read(path)
            rel = os.path.relpath(path, HERE)
            self.assertIsNone(OLD_CLASSES.search(text), rel)
            self.assertIsNone(ALPINE.search(text), rel)
            for old in ("pk95.css", "pk95.js", "icons.json", "pk95.api", "pk95.notice", "/ui/passkeys"):
                self.assertNotIn(old, text, rel)
            if path.endswith(".html"):
                self.assertNotIn(" style=", text, rel)  # the classes, never style attributes
            if path.endswith(".css"):
                self.assertIsNone(re.search(r"#[0-9a-fA-F]{3,8}\b|rgba?\(|hsla?\(", text), rel)  # colours only var(--pk-…)


class PagesTest(unittest.TestCase):
    def test_every_page_renders(self):
        s = {"user": "admin", "csrf": "t" * 20}
        pages = {key: web.render_page(key, s) for key, *_ in web.PAGES}
        pages["account"] = web.render_account(s)
        pages["login"] = web.render_login(s)
        pages.update({str(code): web.render_error(code) for code in web.ERRORS})
        for name, page in pages.items():
            self.assertNotIn("{{icon:", page, name)  # every icon exists in ui/icons.svg (else render raises)
            self.assertIsNone(re.search(r"__[A-Z_]+__", page), name)  # every placeholder filled
            self.assertNotIn("PK95:", page, name)  # every block marker gone
            for link in re.findall(r'(?:href|src)="(/(?:ui|static)/[^"]+)"', page):
                self.assertIn(f"?v={VERSION}", link, name)  # an update never shows an old file
                self.assertTrue(os.path.isfile(os.path.join(HERE, "web" if link.startswith("/static/") else "",
                                                            link.split("?")[0].lstrip("/"))), link)
        for key in ("server", "shares", "sessions", "account"):
            self.assertIn(f'data-page="{key}"', pages[key])
        with self.assertRaises(KeyError):
            web.icon("gibt-es-nicht")


class ErrorPagesTest(unittest.TestCase):
    def setUp(self):
        self.server, self.tmp, self.ui = start({"PK95_UI_PASSWORD": PASSWORD})
        self.c = Client(self.server.server_address[1])

    def tearDown(self):
        self.server.shutdown(); self.server.server_close(); self.tmp.cleanup()

    HTML = {"Accept": "text/html,application/xhtml+xml"}

    def assertErrorPage(self, status, page, code, title):
        self.assertEqual(status, code)
        self.assertIn(f'data-error-page="{code}"', page)
        self.assertIn(title, page)
        self.assertIn('<html lang="de">', page)

    def test_403(self):
        page = web.render_error(403)
        self.assertIn('data-error-page="403"', page)
        self.assertIn("Kein Zugriff", page)
        self.assertNotIn("data-pk-wait", page)

    def test_404(self):
        status, _, page = self.c.call("GET", "/gibt-es-nicht", headers=self.HTML)
        self.assertErrorPage(status, page, 404, "Diese Seite gibt es nicht")
        status, _, body = self.c.call("GET", "/api/gibt-es-nicht", headers=self.HTML)
        self.assertEqual((status, json.loads(body)), (404, {"error": "Nicht gefunden."}))  # /api keeps JSON
        status, _, body = self.c.call("GET", "/gibt-es-nicht")
        self.assertEqual(status, 404)
        self.assertEqual(json.loads(body)["error"], "Nicht gefunden.")  # a client without text/html gets JSON

    def test_419(self):
        self.c.login()
        status, _, page = self.c.call("POST", "/logout", form={"csrf_token": "falsch"}, headers=self.HTML)
        self.assertErrorPage(status, page, 419, "Formular abgelaufen")
        self.assertEqual(self.c.call("GET", "/")[0], 200)  # still signed in

    def test_429(self):
        for _ in range(5):
            self.c.login(password="falsch")
        status, _, page = self.c.login()
        self.assertErrorPage(status, page, 429, "Zu viele Versuche")
        self.assertRegex(page, r'data-pk-wait="[1-9]\d*"')

    def test_500(self):
        self.c.login()
        with mock.patch.object(web, "render_page", side_effect=RuntimeError("kaputt")):
            with self.assertLogs("pk95file.http", "ERROR"):
                status, _, page = self.c.call("GET", "/", headers=self.HTML)
        self.assertErrorPage(status, page, 500, "Da ist etwas schiefgelaufen")
        self.assertNotIn("kaputt", page)  # the reason is in the log, not on the page


if __name__ == "__main__":
    unittest.main()
