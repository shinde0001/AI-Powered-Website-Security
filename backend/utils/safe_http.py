"""SSRF-safe HTTP client factory.

Every outbound request made by a scanner goes through ``safe_session()``.
The connector validates the IP address of *every* connection it opens, after
DNS resolution, so the protection also covers:

* redirects (each hop opens a new connection and is re-checked),
* DNS rebinding (the address actually connected to is the one checked),
* raw IP literals and IPv4-mapped IPv6 addresses.
"""

import aiohttp

from utils.validators import SSRFError, is_blocked_ip


class SafeTCPConnector(aiohttp.TCPConnector):
    """TCP connector that refuses to connect to private/reserved addresses."""

    async def _resolve_host(self, host, port, traces=None):
        results = await super()._resolve_host(host, port, traces=traces)
        for entry in results:
            if is_blocked_ip(entry["host"]):
                raise SSRFError(
                    f"Blocked connection to {host}: resolves to a private or reserved address."
                )
        return results


def safe_session(**kwargs) -> aiohttp.ClientSession:
    """Drop-in replacement for ``aiohttp.ClientSession()`` with SSRF protection."""
    kwargs.setdefault("connector", SafeTCPConnector())
    return aiohttp.ClientSession(**kwargs)
