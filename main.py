"""
DarkMirror — Entry point.
Wires all components together and runs the asyncio event loop.
"""
import asyncio
import logging
import logging.handlers
import signal
import sys
from pathlib import Path

import yaml
from aiohttp import web

from server.database import Database
from server.payload_handler import PayloadHandler
from server.telnet_server import TelnetServer
from server.ssh_server import SSHServer
from web.app import create_app


def load_config(path: str = "config.yaml") -> dict:
    with open(path, "r") as f:
        return yaml.safe_load(f)


def setup_logging(cfg: dict):
    log_cfg = cfg.get("logging", {})
    level = getattr(logging, log_cfg.get("level", "INFO").upper(), logging.INFO)
    log_file = log_cfg.get("file", "darkmirror.log")

    formatter = logging.Formatter(
        fmt="%(asctime)s  %(levelname)-8s  %(name)-28s  %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )

    root = logging.getLogger()
    root.setLevel(level)

    # Console handler
    ch = logging.StreamHandler(sys.stdout)
    ch.setFormatter(formatter)
    root.addHandler(ch)

    # Rotating file handler
    fh = logging.handlers.RotatingFileHandler(
        log_file,
        maxBytes=log_cfg.get("max_bytes", 10_485_760),
        backupCount=log_cfg.get("backup_count", 5),
        encoding="utf-8",
    )
    fh.setFormatter(formatter)
    root.addHandler(fh)


logger = logging.getLogger("darkmirror")


async def main():
    # ── Load config ──────────────────────────────────────────────────── #
    try:
        config = load_config()
    except FileNotFoundError:
        print("ERROR: config.yaml not found. Copy and edit the default config.")
        sys.exit(1)

    setup_logging(config)
    logger.info("=" * 60)
    logger.info("  DarkMirror Honeypot  —  starting up")
    logger.info("=" * 60)

    # ── Initialise database ───────────────────────────────────────────── #
    db = Database(config["database"]["path"])
    await db.initialize()

    # ── Payload handler ───────────────────────────────────────────────── #
    ph = PayloadHandler(config["quarantine"]["path"])

    # ── Honeypot servers ──────────────────────────────────────────────── #
    telnet = TelnetServer(db, ph, config)
    ssh    = SSHServer(db, ph, config)

    telnet_ok = await telnet.start()
    ssh_ok    = await ssh.start()

    if not telnet_ok and not ssh_ok:
        logger.error("Neither Telnet nor SSH could bind — check port permissions and config.")
        await db.close()
        sys.exit(1)

    # ── Web dashboard ─────────────────────────────────────────────────── #
    app = create_app(db, config, telnet, ssh)
    runner = web.AppRunner(app, access_log=None)
    await runner.setup()
    web_host = config["server"]["host"]
    web_port = config["server"]["web_port"]
    site = web.TCPSite(runner, web_host, web_port)
    await site.start()
    logger.info(f"Dashboard: http://localhost:{web_port}/")

    # ── Graceful shutdown ─────────────────────────────────────────────── #
    shutdown_event = asyncio.Event()

    def _signal_handler():
        logger.info("Shutdown signal received — stopping…")
        shutdown_event.set()

    loop = asyncio.get_running_loop()
    for sig in (signal.SIGTERM, signal.SIGINT):
        try:
            loop.add_signal_handler(sig, _signal_handler)
        except NotImplementedError:
            # Windows — fall back to KeyboardInterrupt
            pass

    logger.info("DarkMirror is live. Press Ctrl+C to stop.")

    try:
        await shutdown_event.wait()
    except KeyboardInterrupt:
        pass

    # ── Teardown ──────────────────────────────────────────────────────── #
    logger.info("Shutting down…")
    await telnet.stop()
    await ssh.stop()
    await runner.cleanup()
    await db.close()
    logger.info("DarkMirror stopped. Goodbye.")


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        pass
