"""Entry point: python3 -m pk95file"""

from __future__ import annotations

import logging
import signal
import sys
import threading

from . import VERSION, config, demo, httpapi, routes
from .app import App
from .web import WebUi

log = logging.getLogger("pk95file")


def main() -> int:
    logging.basicConfig(level=logging.INFO, stream=sys.stdout,
                        format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    cfg = config.load()
    demo_root = ""
    if demo.enabled():
        if cfg.core_mode:
            log.warning("PK95_DEMO is ignored under PK95 Core")
        else:
            demo_root = demo.start(cfg)
            log.warning("DEMO MODE: example data in a temporary folder, nothing leaves the app (login %s)", demo.USER)
    if cfg.core_mode and len(cfg.token) < httpapi.MIN_TOKEN:
        log.warning("PK95_CORE_TOKEN is missing or shorter than %d characters: every API call will get 401",
                    httpapi.MIN_TOKEN)
    app = App(cfg)
    app.boot()
    ui = WebUi(data_dir=cfg.data_dir, demo=bool(demo_root))
    if ui.enabled:
        log.info("web interface on (user %s)", ui.user)
    server = httpapi.serve(cfg.listen_host, cfg.listen_port, routes.build(app, ui), cfg.token, cfg.core_mode, ui)

    def stop(signum, _frame):
        log.info("signal %s, shutting down", signum)
        threading.Thread(target=server.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    log.info("PK95 File %s listening on %s:%d (core mode: %s, state: %s)", VERSION, cfg.listen_host,
             cfg.listen_port, cfg.core_mode, app.state())
    try:
        server.serve_forever()
    finally:
        app.shutdown()
        server.server_close()
        if demo_root:
            demo.stop(demo_root)
    return 0


if __name__ == "__main__":
    sys.exit(main())
