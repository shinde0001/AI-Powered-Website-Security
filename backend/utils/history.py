"""Scan history: stores website scan summaries in SQLite and diffs consecutive scans.

Only website scans are stored (never email/phone OSINT). Set HISTORY_ENABLED=0
to turn history off and run fully stateless again.
"""

import json
import os
import sqlite3
import threading
from datetime import datetime
from pathlib import Path

HISTORY_ENABLED = os.getenv("HISTORY_ENABLED", "1") == "1"
DB_PATH = Path(os.getenv("HISTORY_DB_PATH", Path(__file__).resolve().parent.parent / "data" / "history.db"))
MAX_SCANS_PER_TARGET = 50

_lock = threading.Lock()


def _connect() -> sqlite3.Connection:
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute(
        """CREATE TABLE IF NOT EXISTS scans (
            scan_id     TEXT PRIMARY KEY,
            hostname    TEXT NOT NULL,
            scope       TEXT NOT NULL,
            score       INTEGER NOT NULL,
            total       INTEGER NOT NULL,
            started_at  TEXT NOT NULL,
            findings    TEXT NOT NULL
        )"""
    )
    conn.execute("CREATE INDEX IF NOT EXISTS idx_host ON scans(hostname, scope, started_at)")
    return conn


def finding_key(f: dict) -> str:
    """Identity of a finding across scans."""
    return f"{f['scanner_name']}::{f['finding']}"


def _issue_summary(findings: list[dict]) -> dict[str, dict]:
    """Only real issues count for the diff (not passes or informational notes)."""
    out = {}
    for f in findings:
        if f.get("status") in ("Pass", "Informational") or f.get("severity") == "info":
            continue
        out[finding_key(f)] = {"finding": f["finding"], "severity": f["severity"], "scanner_name": f["scanner_name"]}
    return out


def save_and_compare(scan_id: str, hostname: str, scope: str, score: int,
                     started_at: datetime, findings: list[dict]) -> dict | None:
    """Store this scan and return a comparison with the previous scan of the same target and scope."""
    if not HISTORY_ENABLED:
        return None
    current = _issue_summary(findings)
    with _lock, _connect() as conn:
        prev = conn.execute(
            "SELECT * FROM scans WHERE hostname=? AND scope=? ORDER BY started_at DESC LIMIT 1",
            (hostname, scope),
        ).fetchone()
        conn.execute(
            "INSERT OR REPLACE INTO scans VALUES (?,?,?,?,?,?,?)",
            (scan_id, hostname, scope, score, len(current), started_at.isoformat(), json.dumps(current)),
        )
        conn.execute(
            """DELETE FROM scans WHERE hostname=? AND scope=? AND scan_id NOT IN (
                   SELECT scan_id FROM scans WHERE hostname=? AND scope=?
                   ORDER BY started_at DESC LIMIT ?)""",
            (hostname, scope, hostname, scope, MAX_SCANS_PER_TARGET),
        )
    if prev is None:
        return None
    return diff(json.loads(prev["findings"]), current, prev["score"], score, prev["started_at"])


def diff(previous: dict, current: dict, prev_score: int, score: int, prev_at: str) -> dict:
    new = [current[k] for k in current.keys() - previous.keys()]
    fixed = [previous[k] for k in previous.keys() - current.keys()]
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    new.sort(key=lambda f: order.get(f["severity"], 9))
    fixed.sort(key=lambda f: order.get(f["severity"], 9))
    return {
        "previous_scan_at": prev_at,
        "previous_score": prev_score,
        "score_change": score - prev_score,
        "new_issues": new,
        "fixed_issues": fixed,
        "unchanged_count": len(current.keys() & previous.keys()),
    }


def get_history(hostname: str, scope: str | None = None, limit: int = 30) -> list[dict]:
    if not HISTORY_ENABLED:
        return []
    sql = "SELECT scan_id, scope, score, total, started_at FROM scans WHERE hostname=?"
    args: list = [hostname]
    if scope:
        sql += " AND scope=?"
        args.append(scope)
    sql += " ORDER BY started_at DESC LIMIT ?"
    args.append(min(max(limit, 1), MAX_SCANS_PER_TARGET))
    with _lock, _connect() as conn:
        rows = conn.execute(sql, args).fetchall()
    return [dict(r) for r in reversed(rows)]
