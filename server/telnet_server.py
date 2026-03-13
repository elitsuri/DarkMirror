"""
DarkMirror — Async Telnet honeypot server.
Implements enough of RFC 854 to fool real clients and automated bots.
All sessions are fully logged; payload commands trigger the capture pipeline.
"""
import asyncio
import logging
from datetime import datetime, timezone
from typing import Dict, Any

from server.database import Database
from server.shell_emulator import ShellEmulator, DOWNLOAD_INTENT, EXIT_INTENT
from server.payload_handler import PayloadHandler
from server.ws_manager import ws_manager

logger = logging.getLogger(__name__)

# ── Telnet protocol constants ─────────────────────────────────────────────── #
IAC  = 0xFF
DONT = 0xFE
DO   = 0xFD
WONT = 0xFC
WILL = 0xFB
SB   = 0xFA
SE   = 0xF0
NOP  = 0xF1
GA   = 0xF9
IP   = 0xF4

ECHO              = 0x01
SUPPRESS_GO_AHEAD = 0x03
TERMINAL_TYPE     = 0x18
NAWS              = 0x1F
LINEMODE          = 0x22


class TelnetSession:
    """Handles one inbound Telnet connection end-to-end."""

    def __init__(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        db: Database,
        payload_handler: PayloadHandler,
        config: Dict[str, Any],
    ):
        self._reader = reader
        self._writer = writer
        self._db = db
        self._ph = payload_handler
        self._cfg = config

        peer = writer.get_extra_info("peername") or ("unknown", 0)
        self._ip: str = peer[0]
        self._port: int = config["server"]["telnet_port"]
        self._session_id: int = -1
        self._shell = ShellEmulator(
            hostname=config["honeypot"]["hostname"],
            prompt_template=config["honeypot"]["prompt"],
        )
        self._credentials = {
            (c["username"], c["password"]) for c in config["credentials"]
        }
        self._max_auth = config["honeypot"].get("max_auth_attempts", 5)

    # ------------------------------------------------------------------ #
    # Entry point
    # ------------------------------------------------------------------ #

    async def run(self):
        self._session_id = await self._db.create_session(self._ip, self._port, "telnet")
        logger.info(f"[Telnet] New connection from {self._ip}  session={self._session_id}")

        await ws_manager.broadcast("new_connection", {
            "session_id": self._session_id,
            "ip": self._ip,
            "protocol": "telnet",
            "port": self._port,
        })

        try:
            await asyncio.wait_for(self._handle(), timeout=300)
        except asyncio.TimeoutError:
            logger.debug(f"[Telnet] Session {self._session_id} timed out")
        except Exception as exc:
            logger.debug(f"[Telnet] Session {self._session_id} error: {exc}")
        finally:
            await self._db.close_session(self._session_id)
            await ws_manager.broadcast("session_closed", {"session_id": self._session_id})
            try:
                self._writer.close()
                await self._writer.wait_closed()
            except Exception:
                pass

    # ------------------------------------------------------------------ #
    # Protocol negotiation
    # ------------------------------------------------------------------ #

    async def _handle(self):
        # Negotiate: will echo, will suppress-go-ahead, don't send linemode
        await self._send_raw(bytes([
            IAC, WILL, ECHO,
            IAC, WILL, SUPPRESS_GO_AHEAD,
            IAC, DO,   SUPPRESS_GO_AHEAD,
            IAC, DONT, LINEMODE,
            IAC, DONT, NAWS,
            IAC, DONT, TERMINAL_TYPE,
        ]))

        login_delay = self._cfg["honeypot"].get("login_delay", 0.5)
        await asyncio.sleep(login_delay)

        # Send banner
        banner = self._cfg["honeypot"]["banner_telnet"].rstrip("\n") + "\n\n"
        await self._send(banner)

        # Authentication loop
        authenticated = False
        for attempt in range(self._max_auth):
            username = await self._read_line(prompt="login: ", echo=True)
            if username is None:
                return
            password = await self._read_line(prompt="Password: ", echo=False)
            if password is None:
                return

            success = (username, password) in self._credentials
            await self._db.log_auth(self._session_id, username, password, success)

            await ws_manager.broadcast("auth_attempt", {
                "session_id": self._session_id,
                "ip": self._ip,
                "username": username,
                "success": success,
                "protocol": "telnet",
            })

            if success:
                authenticated = True
                await self._send("\r\n")
                break
            else:
                await self._send("\r\nLogin incorrect\r\n\r\n")
                await asyncio.sleep(0.5)

        if not authenticated:
            await self._send("Login incorrect\r\n")
            return

        # Shell loop
        await self._run_shell()

    async def _run_shell(self):
        while True:
            prompt = self._shell.prompt.rstrip() + " "
            raw = await self._read_line(prompt=prompt, echo=True)
            if raw is None:
                break

            cmd_line = raw.strip()
            if not cmd_line:
                continue

            await self._db.log_command(self._session_id, cmd_line)
            await ws_manager.broadcast("command_executed", {
                "session_id": self._session_id,
                "ip": self._ip,
                "command": cmd_line,
                "protocol": "telnet",
            })

            output, intent = self._shell.process_command(cmd_line)

            if intent == EXIT_INTENT:
                if output:
                    await self._send(output + "\r\n")
                break

            if intent == DOWNLOAD_INTENT:
                url = self._extract_url(cmd_line)
                if url:
                    asyncio.create_task(self._capture_payload(url, output))
                else:
                    pass  # unknown URL form — still show fake output

            if output:
                await self._send(output + "\r\n")

    # ------------------------------------------------------------------ #
    # Payload capture (non-blocking)
    # ------------------------------------------------------------------ #

    async def _capture_payload(self, url: str, fake_output: str):
        fname, sha256, size = await self._ph.capture(url)
        if fname:
            await self._db.log_payload(self._session_id, url, fname, sha256, size)
            await ws_manager.broadcast("payload_captured", {
                "session_id": self._session_id,
                "ip": self._ip,
                "url": url,
                "filename": fname,
                "sha256": sha256,
                "size": size,
            })

    def _extract_url(self, cmd: str) -> str:
        return self._ph.extract_url(cmd) or ""

    # ------------------------------------------------------------------ #
    # I/O helpers
    # ------------------------------------------------------------------ #

    async def _read_line(self, prompt: str = "", echo: bool = True) -> "str | None":
        """Read one line from the client, stripping IAC negotiation bytes."""
        if prompt:
            await self._send(prompt)

        buf = bytearray()
        iac_state = 0  # 0=normal, 1=seen IAC, 2=seen IAC+cmd

        while True:
            try:
                byte_data = await asyncio.wait_for(self._reader.read(1), timeout=120)
            except (asyncio.TimeoutError, ConnectionError):
                return None

            if not byte_data:
                return None

            b = byte_data[0]

            # IAC state machine
            if iac_state == 1:
                if b in (DO, DONT, WILL, WONT):
                    iac_state = 2
                elif b == SB:
                    iac_state = 3  # subnegotiation
                else:
                    iac_state = 0
                continue

            if iac_state == 2:
                # Option byte — respond appropriately
                if b == ECHO:
                    await self._send_raw(bytes([IAC, WONT, ECHO]))
                iac_state = 0
                continue

            if iac_state == 3:
                if b == IAC:
                    iac_state = 4
                continue

            if iac_state == 4:
                if b == SE:
                    iac_state = 0
                else:
                    iac_state = 3
                continue

            if b == IAC:
                iac_state = 1
                continue

            # Normal character
            if b in (0x0D, 0x0A):  # CR or LF
                if echo:
                    await self._send("\r\n")
                return buf.decode("utf-8", errors="replace")

            if b == 0x7F or b == 0x08:  # DEL / backspace
                if buf:
                    buf.pop()
                    if echo:
                        await self._send_raw(b"\x08 \x08")
                continue

            if b == 0x03:  # Ctrl-C
                await self._send("^C\r\n")
                return ""

            if 0x20 <= b <= 0x7E:  # Printable ASCII
                buf.append(b)
                if echo:
                    await self._send_raw(bytes([b]))

    async def _send(self, text: str):
        data = text.replace("\n", "\r\n").encode("utf-8", errors="replace")
        await self._send_raw(data)

    async def _send_raw(self, data: bytes):
        try:
            self._writer.write(data)
            await self._writer.drain()
        except Exception:
            pass


# ────────────────────────────────────────────────────────────────────────── #
# Server factory
# ────────────────────────────────────────────────────────────────────────── #

class TelnetServer:
    def __init__(self, db: Database, payload_handler: PayloadHandler, config: Dict[str, Any]):
        self._db = db
        self._ph = payload_handler
        self._cfg = config
        self._server = None
        self._enabled = True

    async def start(self) -> bool:
        host = self._cfg["server"]["host"]
        port = self._cfg["server"]["telnet_port"]
        try:
            self._server = await asyncio.start_server(
                self._handle_client, host, port,
                limit=65536,
            )
            logger.info(f"Telnet honeypot listening on {host}:{port}")
            return True
        except PermissionError:
            logger.error(f"Cannot bind Telnet port {port} — try running as root or use port > 1024")
            return False
        except OSError as exc:
            logger.error(f"Telnet server failed to start: {exc}")
            return False

    async def _handle_client(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
        if not self._enabled:
            writer.close()
            return
        session = TelnetSession(reader, writer, self._db, self._ph, self._cfg)
        await session.run()

    async def stop(self):
        if self._server:
            self._server.close()
            await self._server.wait_closed()

    def set_enabled(self, enabled: bool):
        self._enabled = enabled
