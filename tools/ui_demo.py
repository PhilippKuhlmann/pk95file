"""The web interface in demo mode for the README screenshots: the real app with Muster GmbH's example data
(PK95_DEMO, pk95file/demo.py), already signed in as demo so headless Chrome needs no login.

    python3 tools/ui_demo.py [port]        →  http://127.0.0.1:8446/   (/demo-login shows the login page)

?theme=dark or ?theme=light forces the appearance, ?click=<CSS selector> clicks that element once the page has loaded
(to show a dialog in a screenshot), ?click2=<selector> then clicks a second one (a button inside it).
"""

from __future__ import annotations

import json
import os
import re
import signal
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from pk95file import config, demo, httpapi, routes, web  # noqa: E402
from pk95file.app import App  # noqa: E402
from pk95file.httpapi import Response  # noqa: E402


def main() -> int:
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8446
    cfg = config.load({"PK95FILE_LISTEN": f"127.0.0.1:{port}"})
    root = demo.start(cfg)
    app = App(cfg)
    app.boot()
    ui = web.WebUi({}, data_dir=cfg.data_dir, demo=True)
    _, signed_in = ui.new_session(authed=True)
    ui.session = lambda headers: signed_in  # always signed in
    _, anon = ui.new_session(authed=False)
    router = routes.build(app, ui)
    router.add("GET", "/demo-login", lambda req: Response(200, web.render_login(anon, demo=True),
                                                          "text/html; charset=utf-8"), auth="web")
    for route in router.routes:  # ?theme=dark|light sets Core's theme key before theme.js reads it
        if route.method == "GET" and route.auth == "web":
            route.handler = theme(route.handler)
    server = httpapi.serve(cfg.listen_host, port, router, "", False, ui)
    print(f"PK95 File demo on http://127.0.0.1:{port}/")
    signal.signal(signal.SIGTERM, lambda *_: (_ for _ in ()).throw(KeyboardInterrupt()))  # kill → clean up too
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        app.shutdown()
        demo.stop(root)
    return 0


def theme(handler):
    def wrapped(req):
        resp = handler(req)
        mode = req.q("theme")
        if mode in ("dark", "light") and isinstance(getattr(resp, "body", None), str):
            resp.body = re.sub(r'<script src="/ui/theme\.js[^"]*"></script>',
                               lambda m: f'<script>localStorage.setItem("color-theme", "{mode}")</script>' + m[0], resp.body, count=1)
        clicks = [c for c in (req.q("click"), req.q("click2")) if c]
        if clicks and isinstance(getattr(resp, "body", None), str):
            script = ("<script>addEventListener('load', () => { const steps = %s; let i = 0; const next = () => { const el = "
                      "document.querySelector(steps[i]); if (el) el.click(); if (++i < steps.length) setTimeout(next, 700); }; "
                      "setTimeout(next, 1200); });</script>" % json.dumps(clicks).replace("<", "\\u003c"))
            resp.body = resp.body.replace("</body>", script + "</body>", 1)
        return resp
    return wrapped


if __name__ == "__main__":
    sys.exit(main())
