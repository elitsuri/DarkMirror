"""
DarkMirror — Async SQLite database layer.
All I/O is non-blocking via aiosqlite.
"""
import aiosqlite
import logging
from datetime import datetime
from typing import Optional, List, Dict, Any

logger = logging.getLogger(__name__)


class Database:
    def __init__(self, db_path: str):
        self.db_path = db_path
        self._db: Optional[aiosqlite.Connection] = None

    async def initialize(self):
        self._db = await aiosqlite.connect(self.db_path)
        self._db.row_factory = aiosqlite.Row
        await self._db.execute("PRAGMA journal_mode=WAL")
        await self._db.execute("PRAGMA foreign_keys=ON")
        await self._create_tables()
        logger.info(f"Database ready at {self.db_path}")

    async def _create_tables(self):
        await self._db.executescript("""
            CREATE TABLE IF NOT EXISTS sessions (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                ip_address  TEXT    NOT NULL,
                port        INTEGER NOT NULL,
                protocol    TEXT    NOT NULL,
                start_time  TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                end_time    TIMESTAMP,
                country     TEXT,
                city        TEXT
            );

            CREATE TABLE IF NOT EXISTS auth_logs (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                session_id  INTEGER NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
                username    TEXT    NOT NULL,
                password    TEXT    NOT NULL,
                success     INTEGER NOT NULL DEFAULT 0,
                timestamp   TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            );

            CREATE TABLE IF NOT EXISTS commands (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                session_id  INTEGER NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
                command     TEXT    NOT NULL,
                timestamp   TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            );

            CREATE TABLE IF NOT EXISTS payloads (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                session_id  INTEGER NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
                url         TEXT    NOT NULL,
                filename    TEXT    NOT NULL,
                sha256      TEXT    NOT NULL,
                file_size   INTEGER NOT NULL DEFAULT 0,
                timestamp   TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            );

            CREATE INDEX IF NOT EXISTS idx_sessions_ip   ON sessions(ip_address);
            CREATE INDEX IF NOT EXISTS idx_sessions_time ON sessions(start_time);
            CREATE INDEX IF NOT EXISTS idx_auth_session  ON auth_logs(session_id);
            CREATE INDEX IF NOT EXISTS idx_cmd_session   ON commands(session_id);
            CREATE INDEX IF NOT EXISTS idx_pay_session   ON payloads(session_id);
        """)
        await self._db.commit()

    # ------------------------------------------------------------------ #
    # Session management
    # ------------------------------------------------------------------ #

    async def create_session(self, ip: str, port: int, protocol: str) -> int:
        cursor = await self._db.execute(
            "INSERT INTO sessions (ip_address, port, protocol) VALUES (?, ?, ?)",
            (ip, port, protocol),
        )
        await self._db.commit()
        return cursor.lastrowid

    async def close_session(self, session_id: int):
        await self._db.execute(
            "UPDATE sessions SET end_time = CURRENT_TIMESTAMP WHERE id = ?",
            (session_id,),
        )
        await self._db.commit()

    # ------------------------------------------------------------------ #
    # Auth / command / payload logging
    # ------------------------------------------------------------------ #

    async def log_auth(self, session_id: int, username: str, password: str, success: bool):
        await self._db.execute(
            "INSERT INTO auth_logs (session_id, username, password, success) VALUES (?, ?, ?, ?)",
            (session_id, username, password, int(success)),
        )
        await self._db.commit()

    async def log_command(self, session_id: int, command: str):
        await self._db.execute(
            "INSERT INTO commands (session_id, command) VALUES (?, ?)",
            (session_id, command),
        )
        await self._db.commit()

    async def log_payload(
        self, session_id: int, url: str, filename: str, sha256: str, file_size: int
    ):
        await self._db.execute(
            "INSERT INTO payloads (session_id, url, filename, sha256, file_size) VALUES (?, ?, ?, ?, ?)",
            (session_id, url, filename, sha256, file_size),
        )
        await self._db.commit()

    # ------------------------------------------------------------------ #
    # Dashboard stats
    # ------------------------------------------------------------------ #

    async def get_stats(self) -> Dict[str, Any]:
        stats: Dict[str, Any] = {}
        queries = {
            "total_connections": "SELECT COUNT(*) FROM sessions",
            "unique_ips":        "SELECT COUNT(DISTINCT ip_address) FROM sessions",
            "total_payloads":    "SELECT COUNT(*) FROM payloads",
            "successful_auths":  "SELECT COUNT(*) FROM auth_logs WHERE success = 1",
            "total_commands":    "SELECT COUNT(*) FROM commands",
        }
        for key, sql in queries.items():
            async with self._db.execute(sql) as cur:
                row = await cur.fetchone()
                stats[key] = row[0] if row else 0

        # Active sessions (no end_time)
        async with self._db.execute(
            "SELECT COUNT(*) FROM sessions WHERE end_time IS NULL"
        ) as cur:
            row = await cur.fetchone()
            stats["active_sessions"] = row[0] if row else 0

        return stats

    async def get_activity_data(self, minutes: int = 60) -> List[Dict]:
        """Returns per-minute connection counts for the last `minutes` minutes."""
        sql = f"""
            SELECT
                strftime('%H:%M', start_time) AS time_bucket,
                COUNT(*)                      AS count
            FROM sessions
            WHERE start_time >= datetime('now', '-{minutes} minutes')
            GROUP BY strftime('%Y-%m-%d %H:%M', start_time)
            ORDER BY start_time ASC
        """
        async with self._db.execute(sql) as cur:
            rows = await cur.fetchall()
            return [dict(r) for r in rows]

    async def get_recent_events(self, limit: int = 20) -> List[Dict]:
        sql = """
            SELECT
                s.id,
                s.ip_address,
                s.protocol,
                s.start_time,
                s.end_time,
                (SELECT username FROM auth_logs WHERE session_id = s.id ORDER BY id LIMIT 1) AS username,
                (SELECT success  FROM auth_logs WHERE session_id = s.id ORDER BY success DESC LIMIT 1) AS authenticated,
                (SELECT COUNT(*) FROM commands WHERE session_id = s.id) AS cmd_count,
                (SELECT COUNT(*) FROM payloads WHERE session_id = s.id) AS payload_count
            FROM sessions s
            ORDER BY s.start_time DESC
            LIMIT ?
        """
        async with self._db.execute(sql, (limit,)) as cur:
            rows = await cur.fetchall()
            return [dict(r) for r in rows]

    # ------------------------------------------------------------------ #
    # Sessions explorer (with filters)
    # ------------------------------------------------------------------ #

    async def get_sessions(
        self,
        ip_filter: Optional[str] = None,
        protocol_filter: Optional[str] = None,
        authenticated: Optional[bool] = None,
        date_from: Optional[str] = None,
        date_to: Optional[str] = None,
        limit: int = 100,
        offset: int = 0,
    ) -> Dict[str, Any]:
        conditions: List[str] = []
        params: List[Any] = []

        if ip_filter:
            conditions.append("s.ip_address LIKE ?")
            params.append(f"%{ip_filter}%")
        if protocol_filter:
            conditions.append("s.protocol = ?")
            params.append(protocol_filter)
        if date_from:
            conditions.append("s.start_time >= ?")
            params.append(date_from)
        if date_to:
            conditions.append("s.start_time <= ?")
            params.append(date_to)

        where = ("WHERE " + " AND ".join(conditions)) if conditions else ""

        count_sql = f"SELECT COUNT(*) FROM sessions s {where}"
        async with self._db.execute(count_sql, params) as cur:
            total = (await cur.fetchone())[0]

        data_sql = f"""
            SELECT
                s.*,
                (SELECT COUNT(*) FROM auth_logs WHERE session_id = s.id)           AS auth_attempts,
                COALESCE((SELECT MAX(success) FROM auth_logs WHERE session_id = s.id), 0) AS authenticated,
                (SELECT COUNT(*) FROM commands WHERE session_id = s.id)             AS command_count,
                (SELECT COUNT(*) FROM payloads WHERE session_id = s.id)             AS payload_count
            FROM sessions s
            {where}
            ORDER BY s.start_time DESC
            LIMIT ? OFFSET ?
        """
        if authenticated is not None:
            # Post-filter in Python (sub-query approach would complicate the WHERE)
            pass

        data_params = params + [limit, offset]
        async with self._db.execute(data_sql, data_params) as cur:
            rows = await cur.fetchall()
            sessions = [dict(r) for r in rows]

        if authenticated is not None:
            sessions = [s for s in sessions if bool(s["authenticated"]) == authenticated]

        return {"total": total, "sessions": sessions}

    async def get_session_details(self, session_id: int) -> Dict[str, Any]:
        result: Dict[str, Any] = {
            "session": None,
            "auth_logs": [],
            "commands": [],
            "payloads": [],
        }

        async with self._db.execute("SELECT * FROM sessions WHERE id = ?", (session_id,)) as cur:
            row = await cur.fetchone()
            if row:
                result["session"] = dict(row)

        async with self._db.execute(
            "SELECT * FROM auth_logs WHERE session_id = ? ORDER BY timestamp", (session_id,)
        ) as cur:
            result["auth_logs"] = [dict(r) for r in await cur.fetchall()]

        async with self._db.execute(
            "SELECT * FROM commands WHERE session_id = ? ORDER BY timestamp", (session_id,)
        ) as cur:
            result["commands"] = [dict(r) for r in await cur.fetchall()]

        async with self._db.execute(
            "SELECT * FROM payloads WHERE session_id = ? ORDER BY timestamp", (session_id,)
        ) as cur:
            result["payloads"] = [dict(r) for r in await cur.fetchall()]

        return result

    # ------------------------------------------------------------------ #
    # Payloads gallery
    # ------------------------------------------------------------------ #

    async def get_payloads(self, limit: int = 100, offset: int = 0) -> Dict[str, Any]:
        async with self._db.execute("SELECT COUNT(*) FROM payloads") as cur:
            total = (await cur.fetchone())[0]

        sql = """
            SELECT p.*, s.ip_address, s.protocol
            FROM payloads p
            JOIN sessions s ON p.session_id = s.id
            ORDER BY p.timestamp DESC
            LIMIT ? OFFSET ?
        """
        async with self._db.execute(sql, (limit, offset)) as cur:
            rows = await cur.fetchall()
            return {"total": total, "payloads": [dict(r) for r in rows]}

    async def get_top_ips(self, limit: int = 10) -> List[Dict]:
        sql = """
            SELECT ip_address, COUNT(*) AS count
            FROM sessions
            GROUP BY ip_address
            ORDER BY count DESC
            LIMIT ?
        """
        async with self._db.execute(sql, (limit,)) as cur:
            rows = await cur.fetchall()
            return [dict(r) for r in rows]

    # ------------------------------------------------------------------ #
    # Admin
    # ------------------------------------------------------------------ #

    async def reset(self):
        await self._db.executescript("""
            DELETE FROM payloads;
            DELETE FROM commands;
            DELETE FROM auth_logs;
            DELETE FROM sessions;
        """)
        await self._db.commit()
        logger.warning("Database has been reset.")

    async def close(self):
        if self._db:
            await self._db.close()
