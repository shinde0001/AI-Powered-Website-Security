"""Wayback Machine intelligence — check if profiles/pages have been archived."""

from dataclasses import dataclass, field
from scanner.osint.common import require_status
from utils.safe_http import safe_session

TIMEOUT = 12
UA = "ParthAI-SecurityDashboard/1.0"


@dataclass
class ArchiveHit:
    url: str
    timestamp: str = ""
    archive_url: str = ""


@dataclass
class ArchiveResult:
    hits: list[ArchiveHit] = field(default_factory=list)
    total_snapshots: int = 0


async def check_wayback(urls: list[str]) -> ArchiveResult:
    """Check the Wayback Machine for archived snapshots of given URLs."""
    result = ArchiveResult()
    async with safe_session() as session:
        for url in urls[:20]:
            async with session.get(
                "https://archive.org/wayback/available", params={"url": url},
                headers={"User-Agent": UA}, timeout=TIMEOUT,
            ) as r:
                require_status(r, 200)
                data = await r.json()
            snapshot = data.get("archived_snapshots", {}).get("closest", {})
            if snapshot.get("available"):
                result.hits.append(ArchiveHit(url, snapshot.get("timestamp", "")[:8], snapshot.get("url", "")))
    result.total_snapshots = len(result.hits)
    return result


async def check_wayback_domain(domain: str) -> ArchiveResult:
    """List up to 50 archived pages of a domain."""
    params = {"url": f"{domain}/*", "output": "json", "limit": "50", "fl": "original,timestamp,statuscode"}
    async with safe_session() as session:
        async with session.get(
            "https://web.archive.org/cdx/search/cdx", params=params,
            headers={"User-Agent": UA}, timeout=TIMEOUT,
        ) as r:
            require_status(r, 200)
            rows = await r.json()
    hits = [
        ArchiveHit(row[0], row[1][:8], f"https://web.archive.org/web/{row[1]}/{row[0]}")
        for row in rows[1:] if len(row) >= 2  # the first row is the header
    ]
    return ArchiveResult(hits=hits, total_snapshots=len(hits))
