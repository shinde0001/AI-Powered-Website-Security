"""Attack-surface discovery shared by the active scanners.

Crawls same-host pages and collects injection points: query parameters in links
and fields of GET forms. POST forms are deliberately NOT tested, because
submitting them can create real data (sign-ups, orders, messages).
The result is cached briefly so several scanners can share one crawl.
"""

import asyncio
import time
from dataclasses import dataclass, field
from urllib.parse import parse_qsl, urlencode, urljoin, urlparse, urlunparse

from bs4 import BeautifulSoup

from utils.safe_http import safe_session

UA = {"User-Agent": "ParthAI-Scanner/1.0"}
SKIP_EXT = (".pdf", ".jpg", ".jpeg", ".png", ".gif", ".svg", ".css", ".js", ".ico", ".woff", ".woff2", ".zip", ".mp4")
DEFAULT_PARAMS = ("id", "q", "search", "page")
CACHE_TTL = 300


@dataclass(frozen=True)
class InjectionPoint:
    url: str                    # endpoint without query string
    param: str                  # parameter to inject into
    params: tuple = ()          # all (name, value) pairs sent with the request
    source: str = "link"        # link | form | guess

    def build(self, value: str) -> str:
        """Full URL with `value` placed in this point's parameter."""
        pairs = [(k, value if k == self.param else v) for k, v in self.params]
        return f"{self.url}?{urlencode(pairs)}"

    def original_value(self) -> str:
        return dict(self.params).get(self.param, "1")


@dataclass
class Surface:
    pages: list = field(default_factory=list)
    points: list = field(default_factory=list)


_cache: dict[str, tuple[float, Surface]] = {}
_locks: dict[str, asyncio.Lock] = {}


def _strip(url: str) -> str:
    p = urlparse(url)
    return urlunparse((p.scheme, p.netloc, p.path or "/", "", "", ""))


def _prune() -> None:
    now = time.monotonic()
    for k in [k for k, (t, _) in _cache.items() if now - t >= CACHE_TTL]:
        _cache.pop(k, None)
        lock = _locks.get(k)
        if lock is not None and not lock.locked():
            _locks.pop(k, None)


async def discover(base_url: str, max_pages: int = 15, max_points: int = 12) -> Surface:
    _prune()
    key = f"{base_url}|{max_pages}|{max_points}"
    lock = _locks.setdefault(key, asyncio.Lock())
    async with lock:
        hit = _cache.get(key)
        if hit and time.monotonic() - hit[0] < CACHE_TTL:
            return hit[1]
        surface = await _crawl(base_url, max_pages, max_points)
        _cache[key] = (time.monotonic(), surface)
        return surface


async def _crawl(base_url: str, max_pages: int, max_points: int) -> Surface:
    host = urlparse(base_url).netloc
    surface = Surface()
    seen_points: set[tuple[str, str]] = set()
    queue, visited = [base_url], set()

    def add_point(url: str, pairs: list, source: str):
        endpoint = _strip(url)
        for name, _ in pairs:
            if len(surface.points) >= max_points:
                return
            if (endpoint, name) in seen_points or not name:
                continue
            seen_points.add((endpoint, name))
            surface.points.append(InjectionPoint(endpoint, name, tuple(pairs), source))

    async with safe_session(headers=UA) as session:
        while queue and len(visited) < max_pages:
            url = queue.pop(0)
            if url in visited:
                continue
            visited.add(url)
            try:
                async with session.get(url, timeout=8) as resp:
                    if resp.status != 200 or "text/html" not in resp.headers.get("Content-Type", ""):
                        continue
                    html = await resp.text(errors="ignore")
            except Exception:
                continue
            surface.pages.append(url)
            soup = BeautifulSoup(html, "lxml")

            for a in soup.find_all("a", href=True):
                full = urljoin(url, a["href"]).split("#", 1)[0]
                p = urlparse(full)
                if p.netloc != host or p.scheme not in ("http", "https") or p.path.lower().endswith(SKIP_EXT):
                    continue
                if p.query:
                    add_point(full, parse_qsl(p.query, keep_blank_values=True), "link")
                if full not in visited and full not in queue:
                    queue.append(full)

            for form in soup.find_all("form"):
                if (form.get("method") or "get").lower() != "get":
                    continue  # never submit state-changing forms
                action = urljoin(url, form.get("action") or url)
                if urlparse(action).netloc != host:
                    continue
                pairs = []
                for field_ in form.find_all(["input", "textarea", "select"]):
                    name = field_.get("name")
                    if not name or field_.get("type", "").lower() in ("submit", "button", "file", "image", "reset"):
                        continue
                    pairs.append((name, field_.get("value") or "test"))
                if pairs:
                    add_point(action, pairs, "form")

    if not surface.points:  # nothing discovered: fall back to common parameter names
        for name in DEFAULT_PARAMS:
            surface.points.append(InjectionPoint(_strip(base_url), name, ((name, "1"),), "guess"))
    return surface
