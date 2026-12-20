"""Search public PGP/GPG keyservers for keys associated with an email."""

from dataclasses import dataclass
from scanner.osint.common import CheckUnavailable, require_status
from utils.safe_http import safe_session

TIMEOUT = 8
UA = "ParthAI-SecurityDashboard/1.0"


@dataclass
class PGPResult:
    found: bool = False
    key_id: str = ""
    server: str = ""


async def check_pgp(email: str) -> PGPResult:
    """Check keys.openpgp.org for a PGP key associated with this email."""
    failures = 0
    try:
        async with safe_session() as session:
            url = f"https://keys.openpgp.org/vks/v1/by-email/{email}"
            async with session.get(url, headers={"User-Agent": UA}, timeout=TIMEOUT) as r:
                require_status(r, 200, 404)
                if r.status == 200:
                    text = await r.text()
                    if text and len(text) > 50:
                        return PGPResult(found=True, server="keys.openpgp.org")
    except Exception:
        failures += 1

    # Fallback: Ubuntu keyserver
    try:
        async with safe_session() as session:
            url = f"https://keyserver.ubuntu.com/pks/lookup?search={email}&op=index&options=mr"
            async with session.get(url, headers={"User-Agent": UA}, timeout=TIMEOUT) as r:
                require_status(r, 200, 404)
                if r.status == 200:
                    text = await r.text()
                    if "pub:" in text:
                        for line in text.split("\n"):
                            if line.startswith("pub:"):
                                parts = line.split(":")
                                if len(parts) > 1:
                                    return PGPResult(
                                        found=True,
                                        key_id=parts[1] if len(parts) > 1 else "",
                                        server="keyserver.ubuntu.com",
                                    )
    except Exception:
        failures += 1

    if failures == 2:
        raise CheckUnavailable("no key server answered")
    return PGPResult(found=False)
