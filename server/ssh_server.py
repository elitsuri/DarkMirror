"""
DarkMirror — Async SSH honeypot server (via asyncssh).
Presents a convincing OpenSSH façade, logs every auth attempt,
accepts configured credentials, and runs the same fake shell.
"""
import asyncio
import logging
from pathlib import Path
from typing import Dict, Any, Optional

try:
    import asyncssh
    HAS_ASYNCSSH = True
except ImportError:
    HAS_ASYNCSSH = False
    logging.getLogger(__name__).warning("asyncssh not installed — SSH honeypot disabled")

from server.database import Database
from server.shell_emulator import ShellEmulator, DOWNLOAD_INTENT, EXIT_INTENT
from server.payload_handler import PayloadHandler
from server.ws_manager import ws_manager

logger = logging.getLogger(__name__)


if HAS_ASYNCSSH:
    class _HoneypotSSHServer(asyncssh.SSHServer):
        """One instance per incoming SSH connection."""

        # Dependencies injected via class-level attributes by the factory
        _db: Database = None
        _ph: PayloadHandler = None
        _cfg: Dict[str, Any] = None

        def __init__(self):
            self._conn: Optional[asyncssh.SSHServerConnection] = None
            self._ip: str = "unknown"
            self._session_id: int = -1
            self._credentials = set()
            if self._cfg:
                self._credentials = {
                    (c["username"], c["password"])
                    for c in self._cfg.get("credentials", [])
                }

        def connection_made(self, conn: "asyncssh.SSHServerConnection"):
            self._conn = conn
            peer = conn.get_extra_info("peername")
            self._ip = peer[0] if peer else "unknown"

        def connection_lost(self, exc):
            if self._session_id > 0:
                asyncio.create_task(self._db.close_session(self._session_id))
                asyncio.create_task(
                    ws_manager.broadcast("session_closed", {"session_id": self._session_id})
                )

        def begin_auth(self, username: str) -> bool:
            # Create the DB session on first auth attempt
            port = self._cfg["server"]["ssh_port"]
            asyncio.create_task(self._init_session(port))
            return True  # require authentication

        async def _init_session(self, port: int):
            if self._session_id < 0:
                self._session_id = await self._db.create_session(self._ip, port, "ssh")
                logger.info(f"[SSH] New connection from {self._ip}  session={self._session_id}")
                await ws_manager.broadcast("new_connection", {
                    "session_id": self._session_id,
                    "ip": self._ip,
                    "protocol": "ssh",
                    "port": port,
                })

        def public_key_auth_supported(self) -> bool:
            return False

        def password_auth_supported(self) -> bool:
            return True

        async def validate_password(self, username: str, password: str) -> bool:
            # Ensure session exists
            if self._session_id < 0:
                await self._init_session(self._cfg["server"]["ssh_port"])

            success = (username, password) in self._credentials
            await self._db.log_auth(self._session_id, username, password, success)
            await ws_manager.broadcast("auth_attempt", {
                "session_id": self._session_id,
                "ip": self._ip,
                "username": username,
                "success": success,
                "protocol": "ssh",
            })
            logger.debug(f"[SSH] Auth {username}:{password} -> {'OK' if success else 'FAIL'}")
            return success

        def session_requested(self) -> "asyncssh.SSHServerSession":
            return _HoneypotShellSession(
                self._db, self._ph, self._cfg, self._session_id, self._ip
            )

    # ------------------------------------------------------------------ #

    class _HoneypotShellSession(asyncssh.SSHServerSession):
        def __init__(
            self,
            db: Database,
            ph: PayloadHandler,
            cfg: Dict[str, Any],
            session_id: int,
            ip: str,
        ):
            self._db = db
            self._ph = ph
            self._cfg = cfg
            self._session_id = session_id
            self._ip = ip
            self._chan: Optional[asyncssh.SSHServerChannel] = None
            self._shell = ShellEmulator(
                hostname=cfg["honeypot"]["hostname"],
                prompt_template=cfg["honeypot"]["prompt"],
            )
            self._buf = ""

        def connection_made(self, chan: "asyncssh.SSHServerChannel"):
            self._chan = chan

        def shell_requested(self) -> bool:
            return True

        def exec_requested(self, command: str) -> bool:
            # Handle non-interactive command execution
            asyncio.create_task(self._exec_command(command))
            return True

        async def _exec_command(self, command: str):
            await self._process_line(command)
            self._chan.exit(0)

        def session_started(self):
            self._chan.write(self._shell.prompt)

        def data_received(self, data: str, datatype):
            self._buf += data
            while "\n" in self._buf or "\r" in self._buf:
                for sep in ("\r\n", "\r", "\n"):
                    if sep in self._buf:
                        line, self._buf = self._buf.split(sep, 1)
                        asyncio.create_task(self._process_line(line))
                        break

        def eof_received(self):
            return False

        async def _process_line(self, raw: str):
            cmd_line = raw.strip()
            if not cmd_line:
                self._chan.write(self._shell.prompt)
                return

            await self._db.log_command(self._session_id, cmd_line)
            await ws_manager.broadcast("command_executed", {
                "session_id": self._session_id,
                "ip": self._ip,
                "command": cmd_line,
                "protocol": "ssh",
            })

            output, intent = self._shell.process_command(cmd_line)

            if intent == EXIT_INTENT:
                if output:
                    self._chan.write(output + "\r\n")
                self._chan.exit(0)
                return

            if intent == DOWNLOAD_INTENT:
                url = self._ph.extract_url(cmd_line)
                if url:
                    asyncio.create_task(self._capture_payload(url))

            if output:
                self._chan.write(output + "\r\n")

            self._chan.write(self._shell.prompt)

        async def _capture_payload(self, url: str):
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


# ────────────────────────────────────────────────────────────────────────── #
# Server class
# ────────────────────────────────────────────────────────────────────────── #

class SSHServer:
    def __init__(self, db: Database, payload_handler: PayloadHandler, config: Dict[str, Any]):
        self._db = db
        self._ph = payload_handler
        self._cfg = config
        self._server = None
        self._enabled = True

    async def start(self) -> bool:
        if not HAS_ASYNCSSH:
            logger.warning("asyncssh not available — SSH honeypot will not start")
            return False

        host = self._cfg["server"]["host"]
        port = self._cfg["server"]["ssh_port"]
        key_path = self._cfg.get("keys", {}).get("path", "keys/ssh_host_key")

        host_key = await self._ensure_host_key(key_path)
        if not host_key:
            return False

        # Build a server class with injected dependencies (class-level attrs)
        server_cls = type(
            "_InjectedSSHServer",
            (_HoneypotSSHServer,),
            {"_db": self._db, "_ph": self._ph, "_cfg": self._cfg},
        )

        try:
            self._server = await asyncssh.create_server(
                lambda: server_cls(),
                host,
                port,
                server_host_keys=[host_key],
                server_version=self._cfg["honeypot"]["banner_ssh"],
                login_timeout=60,
            )
            logger.info(f"SSH honeypot listening on {host}:{port}")
            return True
        except PermissionError:
            logger.error(f"Cannot bind SSH port {port} — try running as root or use port > 1024")
            return False
        except OSError as exc:
            logger.error(f"SSH server failed to start: {exc}")
            return False

    async def _ensure_host_key(self, key_path: str):
        path = Path(key_path)
        path.parent.mkdir(parents=True, exist_ok=True)

        if path.exists():
            try:
                key = asyncssh.read_private_key(str(path))
                logger.debug(f"Loaded SSH host key from {path}")
                return key
            except Exception as exc:
                logger.warning(f"Could not read host key {path}: {exc} — regenerating")

        try:
            key = asyncssh.generate_private_key("ssh-rsa", key_size=2048)
            key.write_private_key(str(path))
            path.chmod(0o600)
            logger.info(f"Generated new SSH host key at {path}")
            return key
        except Exception as exc:
            logger.error(f"Failed to generate SSH host key: {exc}")
            return None

    async def stop(self):
        if self._server:
            self._server.close()
            await self._server.wait_closed()

    def set_enabled(self, enabled: bool):
        self._enabled = enabled
