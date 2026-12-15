"""Domain ownership verification for active scans.

Passive (quick) scans may target any public site. Standard and deep scans send
test payloads and probe ports/paths, so they require proof that the user
controls the site, using either:

* a file:  https://<host>/.well-known/parthai-verify.txt  containing the token
* a DNS TXT record on <host>:  parthai-verify=<token>

Each browser sends a random client id. The token is an HMAC of the hostname
and that id, so a verification only unlocks active scans for the person who
published the token, not for everyone. It is remembered for 30 days.
"""

import hashlib
import hmac
import os
import re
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
_CLIENT_ID = re.compile(r"^[A-Za-z0-9-]{16,64}$")

_lock = threading.Lock()


def _connect() -> sqlite3.Connection:
    history.DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(history.DB_PATH)
    conn.execute(
        """CREATE TABLE IF NOT EXISTS verified_clients (
            hostname     TEXT NOT NULL,
            client_id    TEXT NOT NULL,
            method       TEXT NOT NULL,
            verified_at  TEXT NOT NULL,
            PRIMARY KEY (hostname, client_id)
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


def valid_client_id(client_id: str | None) -> bool:
    return bool(client_id and _CLIENT_ID.match(client_id))


def token_for(hostname: str, client_id: str) -> str:
    message = f"{hostname.lower()}|{client_id}".encode()
    return hmac.new(_secret(), message, hashlib.sha256).hexdigest()[:32]


def instructions(hostname: str, client_id: str) -> dict:
    token = token_for(hostname, client_id)
    return {
        "hostname": hostname,
        "token": token,
        "file_url": f"https://{hostname}{VERIFY_FILE_PATH}",
        "file_content": token,
        "dns_name": hostname,
        "dns_value": f"{DNS_PREFIX}{token}",
    }


def is_verified(hostname: str, client_id: str | None) -> bool:
    if not VERIFY_REQUIRED:
        return True
    if not valid_client_id(client_id):
        return False
    with _lock, _connect() as conn:
        row = conn.execute(
            "SELECT verified_at FROM verified_clients WHERE hostname=? AND client_id=?",
            (hostname.lower(), client_id),
        ).fetchone()
    if not row:
        return False
    return datetime.now(timezone.utc) - datetime.fromisoformat(row[0]) < VALID_FOR


def _mark_verified(hostname: str, client_id: str, method: str) -> None:
    with _lock, _connect() as conn:
        conn.execute(
            "INSERT OR REPLACE INTO verified_clients VALUES (?,?,?,?)",
            (hostname.lower(), client_id, method, datetime.now(timezone.utc).isoformat()),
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


async def check(hostname: str, client_id: str) -> dict:
    """Try both methods; remember this client for the host if either succeeds."""
    token = token_for(hostname, client_id)
    for method, checker in (("file", _check_file), ("dns", _check_dns)):
        if await checker(hostname, token):
            _mark_verified(hostname, client_id, method)
            return {"verified": True, "method": method}
    return {"verified": False, "method": None}
