"""SSRF-safe HTTP client factory.

Every outbound request made by a scanner goes through ``safe_session()``.
The connector validates the IP address of *every* connection it opens, after
DNS resolution, so the protection also covers:

* redirects (each hop opens a new connection and is re-checked),
* DNS rebinding (the address actually connected to is the one checked),
* raw IP literals and IPv4-mapped IPv6 addresses.
"""

import os

import aiohttp

from utils.validators import SSRFError, is_blocked_ip

# Largest response body a scanner will hold in memory. Anything beyond is
# dropped, so a hostile target cannot exhaust RAM with a huge response.
MAX_BODY_BYTES = int(os.getenv("MAX_BODY_BYTES", str(2 * 1024 * 1024)))


class CappedResponse(aiohttp.ClientResponse):
    """Response whose read()/text()/json() never load more than MAX_BODY_BYTES."""

    async def read(self) -> bytes:
        if self._body is None:
            chunks, size = [], 0
            async for chunk in self.content.iter_chunked(64 * 1024):
                room = MAX_BODY_BYTES - size
                chunks.append(chunk[:room])
                size += min(len(chunk), room)
                if size >= MAX_BODY_BYTES:
                    self.truncated = True
                    break
            self._body = b"".join(chunks)
            self.release()
        return self._body


class SafeTCPConnector(aiohttp.TCPConnector):
    """TCP connector that refuses to connect to private/reserved addresses."""

    async def _resolve_host(self, host, port, traces=None):
        results = await super()._resolve_host(host, port, traces=traces)
        safe = [entry for entry in results if not is_blocked_ip(entry["host"])]
        if not safe:
            raise SSRFError(
                f"Blocked connection to {host}: resolves only to private or reserved addresses."
            )
        return safe


def safe_session(**kwargs) -> aiohttp.ClientSession:
    """Drop-in replacement for ``aiohttp.ClientSession()`` with SSRF protection."""
    kwargs.setdefault("connector", SafeTCPConnector())
    kwargs.setdefault("response_class", CappedResponse)
    return aiohttp.ClientSession(**kwargs)
