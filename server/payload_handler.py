"""
DarkMirror — Payload capture and analysis.
Downloads attacker-requested files into the quarantine directory,
computes their SHA-256, and strips execute permissions.
"""
import asyncio
import hashlib
import logging
import os
import re
import stat
from pathlib import Path
from typing import Optional, Tuple
from urllib.parse import urlparse

import aiohttp

logger = logging.getLogger(__name__)

# Regex patterns to extract URLs from common download commands
_WGET_RE = re.compile(
    r'wget\s+(?:.*?\s+)?(?:-O\s+\S+\s+)?'
    r'((?:https?|ftp|ftps)://\S+)',
    re.IGNORECASE,
)
_CURL_RE = re.compile(
    r'curl\s+(?:.*?\s+)?'
    r'((?:https?|ftp|ftps)://\S+)',
    re.IGNORECASE,
)
_TFTP_RE = re.compile(
    r'tftp\s+(?:-g\s+)?(?:-r\s+\S+\s+)?(\S+)\s+(\d+\.\d+\.\d+\.\d+)',
    re.IGNORECASE,
)


class PayloadHandler:
    def __init__(self, quarantine_dir: str):
        self.quarantine_dir = Path(quarantine_dir)
        self.quarantine_dir.mkdir(parents=True, exist_ok=True)

    def extract_url(self, command_line: str) -> Optional[str]:
        """Return the download URL from a wget/curl/tftp command, or None."""
        for pattern in (_WGET_RE, _CURL_RE):
            m = pattern.search(command_line)
            if m:
                return m.group(1).strip().rstrip(";")
        # tftp: reconstruct a pseudo-URL
        m = _TFTP_RE.search(command_line)
        if m:
            filename, host = m.group(1), m.group(2)
            return f"tftp://{host}/{filename}"
        return None

    async def capture(self, url: str) -> Tuple[str, str, int]:
        """
        Download `url` to quarantine and return (local_filename, sha256_hex, size_bytes).
        Never raises — on failure returns ('', '', 0).
        """
        try:
            parsed = urlparse(url)
            fname = Path(parsed.path).name or "payload"
            # Avoid path traversal / collisions
            safe_name = re.sub(r"[^\w.\-]", "_", fname)
            dest = self._unique_path(safe_name)

            if parsed.scheme.startswith("tftp"):
                logger.info(f"TFTP payload URL noted (cannot download): {url}")
                # Write a placeholder so we still record the attempt
                dest.write_bytes(b"")
                return (dest.name, _sha256_of(b""), 0)

            async with aiohttp.ClientSession(
                timeout=aiohttp.ClientTimeout(total=30)
            ) as session:
                async with session.get(url, allow_redirects=True) as resp:
                    if resp.status != 200:
                        logger.warning(f"Payload download HTTP {resp.status}: {url}")
                        return ("", "", 0)
                    data = await resp.read()

            # Write to quarantine — no execute permissions
            dest.write_bytes(data)
            _remove_execute_bits(dest)

            sha = _sha256_of(data)
            size = len(data)
            logger.info(
                f"Payload captured: {dest.name}  SHA256={sha[:16]}…  size={size}B  url={url}"
            )
            return (dest.name, sha, size)

        except Exception as exc:
            logger.error(f"Payload capture failed for {url}: {exc}")
            return ("", "", 0)

    def _unique_path(self, name: str) -> Path:
        candidate = self.quarantine_dir / name
        if not candidate.exists():
            return candidate
        base, suffix = (candidate.stem, candidate.suffix)
        for i in range(1, 10000):
            p = self.quarantine_dir / f"{base}_{i}{suffix}"
            if not p.exists():
                return p
        return self.quarantine_dir / (name + "_dup")


def _sha256_of(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _remove_execute_bits(path: Path):
    try:
        current = path.stat().st_mode
        # Remove all execute bits: S_IXUSR | S_IXGRP | S_IXOTH
        new_mode = current & ~(stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
        path.chmod(new_mode)
    except Exception as exc:
        logger.warning(f"Could not chmod {path}: {exc}")
