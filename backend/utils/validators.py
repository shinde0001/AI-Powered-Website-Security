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

# Private IP networks to block
_PRIVATE_NETWORKS = [
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fd00::/8"),
    ipaddress.ip_network("fe80::/10"),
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
        ip_str = socket.gethostbyname(hostname)
    except socket.gaierror:
        raise ValidationError(f"Could not resolve hostname: {hostname}")

    ip = ipaddress.ip_address(ip_str)
    if _is_private_ip(ip):
        raise SSRFError(
            "The hostname resolves to a private IP address. "
            "This could be a DNS rebinding attack."
        )

    return ip_str


def _is_private_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """Check if an IP address falls within blocked private ranges."""
    for network in _PRIVATE_NETWORKS:
        if ip in network:
            return True
    return False


def extract_hostname(url: str) -> str:
    """Extract hostname from a validated URL."""
    return urlparse(url).hostname or ""
