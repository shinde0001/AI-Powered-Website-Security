"""URL validation and SSRF protection utilities."""

import ipaddress
import re
import socket
from urllib.parse import urlparse

from config import (
    ALLOWED_SCHEMES,
    BLOCKED_HOSTS,
    BLOCKED_IP_PREFIXES,
    MAX_URL_LENGTH,
)


class ValidationError(Exception):
    """Raised when URL validation fails."""
    pass


class SSRFError(Exception):
    """Raised when SSRF attempt is detected."""
    pass


_URL_REGEX = re.compile(
    r"^https?://"
    r"(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+"
    r"[a-zA-Z]{2,}"
    r"(?::\d{1,5})?"
    r"(?:/[^\s]*)?$"
)

# Ranges not fully covered by the ipaddress module's built-in flags
_EXTRA_BLOCKED_NETWORKS = [
    ipaddress.ip_network("100.64.0.0/10"),  # carrier-grade NAT
    ipaddress.ip_network("192.0.0.0/24"),   # IETF protocol assignments
    ipaddress.ip_network("198.18.0.0/15"),  # benchmarking
]


def validate_url(url: str) -> str:
    """Validate and sanitize user-supplied URL. Returns cleaned URL."""
    if not url or not isinstance(url, str):
        raise ValidationError("URL is required.")

    url = url.strip()

    if len(url) > MAX_URL_LENGTH:
        raise ValidationError(f"URL exceeds maximum length of {MAX_URL_LENGTH} characters.")

    # Add scheme if missing
    if not url.startswith(("http://", "https://")):
        url = "https://" + url

    parsed = urlparse(url)

    # Scheme check
    if parsed.scheme not in ALLOWED_SCHEMES:
        raise ValidationError(f"Only HTTP and HTTPS URLs are allowed. Got: {parsed.scheme}")

    # Hostname check
    hostname = parsed.hostname
    if not hostname:
        raise ValidationError("Invalid URL: no hostname found.")

    if hostname.lower() in BLOCKED_HOSTS:
        raise SSRFError("Scanning localhost or internal hosts is not allowed.")

    # Check for IP-based URLs targeting private ranges
    try:
        ip = ipaddress.ip_address(hostname)
        if _is_private_ip(ip):
            raise SSRFError("Scanning private or reserved IP addresses is not allowed.")
    except ValueError:
        # Not an IP — it's a hostname, which is fine
        pass

    # Regex format check
    if not _URL_REGEX.match(url):
        raise ValidationError("Invalid URL format. Please enter a valid website URL.")

    return url


def resolve_and_validate_ip(hostname: str) -> str:
    """Resolve hostname to IP and validate it's not private. Returns pinned IP."""
    try:
        infos = socket.getaddrinfo(hostname, None)
    except socket.gaierror:
        raise ValidationError(f"Could not resolve hostname: {hostname}")

    addresses = {info[4][0] for info in infos}
    if not addresses or any(is_blocked_ip(a) for a in addresses):
        raise SSRFError(
            "The hostname resolves to a private IP address. "
            "This could be a DNS rebinding attack."
        )

    ipv4 = sorted(a for a in addresses if ":" not in a)
    return ipv4[0] if ipv4 else sorted(addresses)[0]


def is_blocked_ip(ip) -> bool:
    """True if the address is private, loopback, link-local, reserved or otherwise non-public.

    Accepts a string or ip_address object. IPv4-mapped IPv6 addresses
    (e.g. ::ffff:127.0.0.1) are unwrapped and checked as IPv4.
    """
    if isinstance(ip, str):
        try:
            ip = ipaddress.ip_address(ip.split("%", 1)[0])
        except ValueError:
            return True  # unparseable -> refuse
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    if (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
        or not ip.is_global
    ):
        return True
    return any(ip in net for net in _EXTRA_BLOCKED_NETWORKS)


_is_private_ip = is_blocked_ip


def extract_hostname(url: str) -> str:
    """Extract hostname from a validated URL."""
    return urlparse(url).hostname or ""
