"""
DarkMirror — WebSocket broadcast manager.
Keeps a registry of live browser connections and pushes events to all of them.
"""
import asyncio
import json
import logging
from typing import Set, Any, Dict
from aiohttp.web import WebSocketResponse

logger = logging.getLogger(__name__)


class WsManager:
    def __init__(self):
        self._clients: Set[WebSocketResponse] = set()
        self._lock = asyncio.Lock()

    async def connect(self, ws: WebSocketResponse):
        async with self._lock:
            self._clients.add(ws)
        logger.debug(f"WS client connected. Total: {len(self._clients)}")

    async def disconnect(self, ws: WebSocketResponse):
        async with self._lock:
            self._clients.discard(ws)
        logger.debug(f"WS client disconnected. Total: {len(self._clients)}")

    async def broadcast(self, event_type: str, data: Dict[str, Any]):
        """Push a JSON event to every connected browser."""
        message = json.dumps({"type": event_type, "data": data, "ts": _now()})
        dead: Set[WebSocketResponse] = set()

        async with self._lock:
            clients = set(self._clients)

        for ws in clients:
            try:
                if not ws.closed:
                    await ws.send_str(message)
            except Exception:
                dead.add(ws)

        if dead:
            async with self._lock:
                self._clients -= dead

    @property
    def client_count(self) -> int:
        return len(self._clients)


def _now() -> str:
    from datetime import datetime, timezone
    return datetime.now(timezone.utc).isoformat()


# Singleton used across the whole application
ws_manager = WsManager()
