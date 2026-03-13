"""
DarkMirror — aiohttp web application.
Serves the dashboard SPA and exposes a REST + WebSocket API for live data.
"""
import json
import logging
from pathlib import Path
from typing import Dict, Any

from aiohttp import web, WSMsgType

from server.database import Database
from server.ws_manager import ws_manager

logger = logging.getLogger(__name__)

STATIC_DIR = Path(__file__).parent / "static"


def create_app(
    db: Database,
    config: Dict[str, Any],
    telnet_server,
    ssh_server,
) -> web.Application:
    app = web.Application()
    app["db"] = db
    app["config"] = config
    app["telnet_server"] = telnet_server
    app["ssh_server"] = ssh_server

    # ── Routes ──────────────────────────────────────────────────────────── #
    app.router.add_get("/ws", _ws_handler)

    # Dashboard & stats
    app.router.add_get("/api/stats",         _api_stats)
    app.router.add_get("/api/activity",      _api_activity)
    app.router.add_get("/api/events",        _api_events)
    app.router.add_get("/api/top-ips",       _api_top_ips)

    # Sessions explorer
    app.router.add_get("/api/sessions",          _api_sessions)
    app.router.add_get("/api/sessions/{id}",     _api_session_detail)

    # Payloads gallery
    app.router.add_get("/api/payloads",      _api_payloads)

    # Configuration & control
    app.router.add_get("/api/config",        _api_config_get)
    app.router.add_post("/api/config",       _api_config_update)
    app.router.add_post("/api/db/reset",     _api_db_reset)
    app.router.add_post("/api/servers/toggle", _api_toggle_server)

    # Static files — SPA fallback to index.html
    app.router.add_static("/static", STATIC_DIR)
    app.router.add_get("/{tail:.*}", _spa_handler)

    return app


# ────────────────────────────────────────────────────────────────────────── #
# WebSocket endpoint
# ────────────────────────────────────────────────────────────────────────── #

async def _ws_handler(request: web.Request) -> web.WebSocketResponse:
    ws = web.WebSocketResponse(heartbeat=30)
    await ws.prepare(request)
    await ws_manager.connect(ws)

    try:
        async for msg in ws:
            if msg.type in (WSMsgType.ERROR, WSMsgType.CLOSE):
                break
    finally:
        await ws_manager.disconnect(ws)

    return ws


# ────────────────────────────────────────────────────────────────────────── #
# API handlers
# ────────────────────────────────────────────────────────────────────────── #

async def _api_stats(request: web.Request) -> web.Response:
    db: Database = request.app["db"]
    stats = await db.get_stats()
    return _json(stats)


async def _api_activity(request: web.Request) -> web.Response:
    db: Database = request.app["db"]
    minutes = int(request.rel_url.query.get("minutes", 60))
    data = await db.get_activity_data(minutes)
    return _json(data)


async def _api_events(request: web.Request) -> web.Response:
    db: Database = request.app["db"]
    limit = int(request.rel_url.query.get("limit", 20))
    events = await db.get_recent_events(limit)
    return _json(events)


async def _api_top_ips(request: web.Request) -> web.Response:
    db: Database = request.app["db"]
    limit = int(request.rel_url.query.get("limit", 10))
    data = await db.get_top_ips(limit)
    return _json(data)


async def _api_sessions(request: web.Request) -> web.Response:
    db: Database = request.app["db"]
    q = request.rel_url.query

    auth_param = q.get("authenticated")
    auth_filter = None
    if auth_param == "true":
        auth_filter = True
    elif auth_param == "false":
        auth_filter = False

    result = await db.get_sessions(
        ip_filter=q.get("ip") or None,
        protocol_filter=q.get("protocol") or None,
        authenticated=auth_filter,
        date_from=q.get("date_from") or None,
        date_to=q.get("date_to") or None,
        limit=int(q.get("limit", 100)),
        offset=int(q.get("offset", 0)),
    )
    return _json(result)


async def _api_session_detail(request: web.Request) -> web.Response:
    db: Database = request.app["db"]
    try:
        session_id = int(request.match_info["id"])
    except ValueError:
        return web.Response(status=400, text="Invalid session ID")
    detail = await db.get_session_details(session_id)
    if not detail["session"]:
        return web.Response(status=404, text="Session not found")
    return _json(detail)


async def _api_payloads(request: web.Request) -> web.Response:
    db: Database = request.app["db"]
    q = request.rel_url.query
    result = await db.get_payloads(
        limit=int(q.get("limit", 100)),
        offset=int(q.get("offset", 0)),
    )
    return _json(result)


# ────────────────────────────────────────────────────────────────────────── #
# Config & control
# ────────────────────────────────────────────────────────────────────────── #

async def _api_config_get(request: web.Request) -> web.Response:
    cfg = dict(request.app["config"])
    # Strip sensitive internals before returning
    safe = {
        "credentials": cfg.get("credentials", []),
        "honeypot": cfg.get("honeypot", {}),
        "server": {
            k: v for k, v in cfg.get("server", {}).items()
            if k in ("telnet_port", "ssh_port", "web_port")
        },
    }
    return _json(safe)


async def _api_config_update(request: web.Request) -> web.Response:
    try:
        body = await request.json()
    except Exception:
        return web.Response(status=400, text="Invalid JSON")

    cfg = request.app["config"]

    if "credentials" in body and isinstance(body["credentials"], list):
        cfg["credentials"] = body["credentials"]

    if "honeypot" in body and isinstance(body["honeypot"], dict):
        for key in ("banner_telnet", "banner_ssh", "hostname", "prompt"):
            if key in body["honeypot"]:
                cfg["honeypot"][key] = body["honeypot"][key]

    return _json({"ok": True})


async def _api_db_reset(request: web.Request) -> web.Response:
    db: Database = request.app["db"]
    await db.reset()
    await ws_manager.broadcast("db_reset", {})
    return _json({"ok": True})


async def _api_toggle_server(request: web.Request) -> web.Response:
    try:
        body = await request.json()
    except Exception:
        return web.Response(status=400, text="Invalid JSON")

    protocol = body.get("protocol")  # "telnet" | "ssh"
    enabled = bool(body.get("enabled", True))

    if protocol == "telnet":
        request.app["telnet_server"].set_enabled(enabled)
        return _json({"ok": True, "protocol": "telnet", "enabled": enabled})
    elif protocol == "ssh":
        request.app["ssh_server"].set_enabled(enabled)
        return _json({"ok": True, "protocol": "ssh", "enabled": enabled})
    else:
        return web.Response(status=400, text="Unknown protocol")


# ────────────────────────────────────────────────────────────────────────── #
# SPA fallback
# ────────────────────────────────────────────────────────────────────────── #

async def _spa_handler(request: web.Request) -> web.Response:
    """Serve index.html for every unmatched route so the SPA handles routing."""
    index = STATIC_DIR / "index.html"
    if not index.exists():
        return web.Response(status=404, text="Not found")
    return web.FileResponse(index)


# ────────────────────────────────────────────────────────────────────────── #
# Helpers
# ────────────────────────────────────────────────────────────────────────── #

def _json(data) -> web.Response:
    return web.Response(
        content_type="application/json",
        text=json.dumps(data, default=str),
    )
