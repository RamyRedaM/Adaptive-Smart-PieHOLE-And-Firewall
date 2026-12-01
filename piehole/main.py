# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Ramy Reda
"""Entry point: python -m piehole.main -c /etc/smart-piehole/piehole.toml"""
import argparse
import datetime as dt
import logging
import signal
import threading
import time

from . import __version__, config
from .db import Database
from .dns_server import DNSFrontEnd
from .engine import Engine
from .hardware import Hardware
from .netinfo import NetworkTracker
from .firewall import Firewall
from . import settings
from . import web

log = logging.getLogger("piehole")


def scheduler(cfg, engine, db, stop):
    """Daily list refresh + model retrain + log pruning; first-boot bootstrap."""
    def full_update():
        try:
            engine.update_gravity()
            engine.retrain()
            db.prune(cfg.storage.log_retention_days)
            engine.emit("list")
        except Exception:
            log.exception("scheduled update failed")

    last = int(db.get_meta("gravity_updated", 0) or 0)
    if not engine.gravity_size or time.time() - last > 86400:
        full_update()
    elif not engine.classifier.trained:
        engine.retrain()

    ran_on = None
    while not stop.wait(30):
        now = dt.datetime.now()
        if now.strftime("%H:%M") == cfg.gravity.update_time and ran_on != now.date():
            ran_on = now.date()
            full_update()


def main():
    ap = argparse.ArgumentParser(description="Smart PieHOLE")
    ap.add_argument("-c", "--config", default="/etc/smart-piehole/piehole.toml")
    ap.add_argument("-v", "--verbose", action="store_true")
    args = ap.parse_args()
    logging.basicConfig(level=logging.DEBUG if args.verbose else logging.INFO,
                        format="%(asctime)s %(levelname)-7s %(name)s: %(message)s")

    cfg = config.load(args.config)
    log.info("Smart PieHOLE %s starting", __version__)
    db = Database(cfg.storage.data_dir)
    engine = Engine(cfg, db)
    settings.load_saved(cfg, engine, db)
    engine.load()

    dns = DNSFrontEnd(cfg, engine, db)
    dns.start()
    fw = Firewall(cfg, engine, db, dns.resolver)
    websrv = web.run(cfg, engine, db, dns, fw)
    hw = Hardware(cfg, engine)
    hw.start()

    stop = threading.Event()
    threading.Thread(target=scheduler, args=(cfg, engine, db, stop), name="scheduler", daemon=True).start()
    threading.Thread(target=NetworkTracker(engine, db).run, args=(stop,), name="network", daemon=True).start()
    threading.Thread(target=fw.run, args=(stop,), name="firewall", daemon=True).start()

    def shutdown(*_):
        stop.set()
    signal.signal(signal.SIGTERM, shutdown)
    signal.signal(signal.SIGINT, shutdown)
    stop.wait()

    log.info("stopping")
    hw.stop()
    dns.stop()
    websrv.shutdown()
    db.close()


if __name__ == "__main__":
    main()
