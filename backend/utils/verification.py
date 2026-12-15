"""Domain ownership verification for active scans.

Passive (quick) scans may target any public site. Standard and deep scans send
test payloads and probe ports/paths, so they require proof that the user
controls the site, using either:

* a file:  https://<host>/.well-known/parthai-verify.txt  containing the token
* a DNS TXT record on <host>:  parthai-verify=<token>

The token is an HMAC of the hostname, so it can be re-derived at any time
without storing it. A successful verification is remembered for 30 days.
"""

import hashlib
import hmac
import os
import secrets
import sqlite3
import threading
from datetime import datetime, timedelta, timezone

import dns.asyncresolver

from utils import history
from utils.safe_http import safe_session

VERIFY_REQUIRED = os.getenv("VERIFY_REQUIRED", "1") == "1"
VERIFY_FILE_PATH = "/.well-known/parthai-verify.txt"
DNS_PREFIX = "parthai-verify="
VALID_FOR = timedelta(days=30)

_lock = threading.Lock()


def _connect() -> sqlite3.Connection:
    history.DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(history.DB_PATH)
    conn.execute(
        """CREATE TABLE IF NOT EXISTS verified_hosts (
            hostname     TEXT PRIMARY KEY,
            method       TEXT NOT NULL,
            verified_at  TEXT NOT NULL
        )"""
    )
    conn.execute("CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL)")
    return conn


def _secret() -> bytes:
    env = os.getenv("VERIFY_SECRET", "").strip()
    if env:
        return env.encode()
    with _lock, _connect() as conn:
        row = conn.execute("SELECT value FROM settings WHERE key='verify_secret'").fetchone()
        if row:
            return row[0].encode()
        value = secrets.token_hex(32)
        conn.execute("INSERT INTO settings VALUES ('verify_secret', ?)", (value,))
        return value.encode()


def token_for(hostname: str) -> str:
    return hmac.new(_secret(), hostname.lower().encode(), hashlib.sha256).hexdigest()[:32]


def instructions(hostname: str) -> dict:
    token = token_for(hostname)
    return {
        "hostname": hostname,
        "token": token,
        "file_url": f"https://{hostname}{VERIFY_FILE_PATH}",
        "file_content": token,
        "dns_name": hostname,
        "dns_value": f"{DNS_PREFIX}{token}",
    }


def is_verified(hostname: str) -> bool:
    if not VERIFY_REQUIRED:
        return True
    with _lock, _connect() as conn:
        row = conn.execute(
            "SELECT verified_at FROM verified_hosts WHERE hostname=?", (hostname.lower(),)
        ).fetchone()
    if not row:
        return False
    return datetime.now(timezone.utc) - datetime.fromisoformat(row[0]) < VALID_FOR


def _mark_verified(hostname: str, method: str) -> None:
    with _lock, _connect() as conn:
        conn.execute(
            "INSERT OR REPLACE INTO verified_hosts VALUES (?,?,?)",
            (hostname.lower(), method, datetime.now(timezone.utc).isoformat()),
        )


async def _check_file(hostname: str, token: str) -> bool:
    async with safe_session() as session:
        for scheme in ("https", "http"):
            try:
                async with session.get(
                    f"{scheme}://{hostname}{VERIFY_FILE_PATH}",
                    allow_redirects=False,  # the file must be served by this exact host
                    timeout=8,
                ) as resp:
                    if resp.status == 200:
                        body = (await resp.content.read(1024)).decode(errors="ignore")
                        if token in body:
                            return True
            except Exception:
                continue
    return False


async def _check_dns(hostname: str, token: str) -> bool:
    try:
        answer = await dns.asyncresolver.resolve(hostname, "TXT", lifetime=8)
    except Exception:
        return False
    for record in answer:
        text = b"".join(record.strings).decode(errors="ignore").strip()
        if text == f"{DNS_PREFIX}{token}":
            return True
    return False


async def check(hostname: str) -> dict:
    """Try both methods; remember the host if either succeeds."""
    token = token_for(hostname)
    for method, checker in (("file", _check_file), ("dns", _check_dns)):
        if await checker(hostname, token):
            _mark_verified(hostname, method)
            return {"verified": True, "method": method}
    return {"verified": False, "method": None}
