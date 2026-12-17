"""Multi-source data-breach intelligence for an email address."""

import asyncio
import os
from dataclasses import dataclass, field
from utils.safe_http import safe_session

TIMEOUT = 10
UA = "ParthAI-SecurityDashboard/1.0"
HIBP_API_KEY = os.environ.get("HIBP_API_KEY", "")


@dataclass
class BreachRecord:
    name: str
    date: str = ""
    data_types: list[str] = field(default_factory=list)
    source: str = ""


@dataclass
class BreachReport:
    breaches: list[BreachRecord]
    paste_count: int = 0
    sources_checked: list[str] = field(default_factory=list)


async def check_breaches(email: str) -> BreachReport:
    """Query multiple breach databases and return an aggregate report."""
    tasks = [_xposed_or_not(email)]
    sources = ["XposedOrNot"]

    if HIBP_API_KEY:
        tasks.append(_haveibeenpwned(email))
        sources.append("HaveIBeenPwned")

    tasks.append(_breach_directory(email))
    sources.append("BreachDirectory")

    raw_results = await asyncio.gather(*tasks, return_exceptions=True)

    all_breaches: dict[str, BreachRecord] = {}
    paste_count = 0

    for result in raw_results:
        if isinstance(result, Exception) or result is None:
            continue
        if isinstance(result, tuple):
            breaches, pastes = result
            paste_count += pastes
        else:
            breaches = result
        for b in breaches:
            key = b.name.lower().strip()
            if key not in all_breaches:
                all_breaches[key] = b
            else:
                existing = all_breaches[key]
                if not existing.date and b.date:
                    existing.date = b.date
                if not existing.data_types and b.data_types:
                    existing.data_types = b.data_types

    return BreachReport(
        breaches=sorted(all_breaches.values(), key=lambda b: b.date or "9999", reverse=True),
        paste_count=paste_count,
        sources_checked=sources,
    )


async def _xposed_or_not(email: str) -> list[BreachRecord]:
    """XposedOrNot free API — no key required."""
    breaches = []
    try:
        async with safe_session() as session:
            url = f"https://api.xposedornot.com/v1/check-email/{email}"
            async with session.get(url, headers={"User-Agent": UA}, timeout=TIMEOUT) as r:
                if r.status == 200:
                    data = await r.json()
                    raw = data.get("breaches", [])
                    if isinstance(raw, list) and raw and isinstance(raw[0], list):
                        raw = raw[0]
                    for name in raw:
                        breaches.append(BreachRecord(name=str(name).strip(), source="XposedOrNot"))

            # Also check the analytics endpoint for richer data
            url2 = f"https://api.xposedornot.com/v1/breach-analytics?email={email}"
            async with session.get(url2, headers={"User-Agent": UA}, timeout=TIMEOUT) as r:
                if r.status == 200:
                    data = await r.json()
                    details = data.get("ExposedBreaches", {}).get("breaches_details", [])
                    for d in details:
                        name = d.get("breach", "").strip()
                        if not name:
                            continue
                        key = name.lower()
                        existing = {b.name.lower(): b for b in breaches}
                        if key in existing:
                            existing[key].date = d.get("xposed_date", "")
                            existing[key].data_types = [t.strip() for t in d.get("xposed_data", "").split(",") if t.strip()]
                        else:
                            breaches.append(BreachRecord(
                                name=name,
                                date=d.get("xposed_date", ""),
                                data_types=[t.strip() for t in d.get("xposed_data", "").split(",") if t.strip()],
                                source="XposedOrNot",
                            ))
    except Exception:
        pass
    return breaches


async def _haveibeenpwned(email: str) -> tuple[list[BreachRecord], int]:
    """HaveIBeenPwned v3 — requires API key ($3.50/month)."""
    breaches: list[BreachRecord] = []
    paste_count = 0
    if not HIBP_API_KEY:
        return breaches, 0
    try:
        headers = {"hibp-api-key": HIBP_API_KEY, "User-Agent": UA}
        async with safe_session() as session:
            async with session.get(
                f"https://haveibeenpwned.com/api/v3/breachedaccount/{email}?truncateResponse=false",
                headers=headers, timeout=TIMEOUT,
            ) as r:
                if r.status == 200:
                    data = await r.json()
                    for b in data:
                        breaches.append(BreachRecord(
                            name=b.get("Name", b.get("Title", "")),
                            date=b.get("BreachDate", ""),
                            data_types=b.get("DataClasses", []),
                            source="HaveIBeenPwned",
                        ))

            async with session.get(
                f"https://haveibeenpwned.com/api/v3/pasteaccount/{email}",
                headers=headers, timeout=TIMEOUT,
            ) as r:
                if r.status == 200:
                    data = await r.json()
                    paste_count = len(data) if isinstance(data, list) else 0
    except Exception:
        pass
    return breaches, paste_count


async def _breach_directory(email: str) -> list[BreachRecord]:
    """BreachDirectory public search — returns SHA-1 prefix hints."""
    breaches: list[BreachRecord] = []
    try:
        import hashlib
        sha1 = hashlib.sha1(email.lower().encode()).hexdigest()
        url = f"https://breachdirectory.org/api/entries?search={sha1[:10]}"
        async with safe_session() as session:
            async with session.get(url, headers={"User-Agent": UA}, timeout=TIMEOUT) as r:
                if r.status == 200:
                    data = await r.json()
                    if data.get("success") and data.get("result"):
                        for entry in data["result"][:20]:
                            sources = entry.get("sources", [])
                            for s in sources:
                                breaches.append(BreachRecord(
                                    name=s, source="BreachDirectory",
                                ))
    except Exception:
        pass
    return breaches
