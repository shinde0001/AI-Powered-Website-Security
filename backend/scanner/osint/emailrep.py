"""EmailRep.io — free email reputation and profile intelligence."""

from dataclasses import dataclass, field
from scanner.osint.common import require_status
from utils.safe_http import safe_session

TIMEOUT = 10
UA = "ParthAI-SecurityDashboard/1.0"


@dataclass
class EmailRepResult:
    found: bool = False
    reputation: str = ""  # high, medium, low, none
    suspicious: bool = False
    malicious_activity: bool = False
    credentials_leaked: bool = False
    data_breach: bool = False
    profiles: list[str] = field(default_factory=list)
    details: dict = field(default_factory=dict)


async def check_emailrep(email: str) -> EmailRepResult:
    """Query EmailRep.io for email reputation, risk signals and linked profiles."""
    async with safe_session() as session:
        headers = {"User-Agent": UA, "Accept": "application/json"}
        async with session.get(f"https://emailrep.io/{email}", headers=headers, timeout=TIMEOUT) as r:
            require_status(r, 200)
            data = await r.json()  # raises if the site sends its web page instead

    det = data.get("details", {})
    keys = ("domain_exists", "deliverable", "free_provider", "disposable", "accept_all", "spam_trap",
            "spoofable", "days_since_domain_creation", "last_seen", "domain_reputation",
            "new_domain", "primary_mx")
    return EmailRepResult(
        found=True,
        reputation=data.get("reputation", "unknown"),
        suspicious=data.get("suspicious", False),
        malicious_activity=det.get("malicious_activity", False),
        credentials_leaked=det.get("credentials_leaked", False),
        data_breach=det.get("data_breach", False),
        profiles=det.get("profiles", []),
        details={k: det[k] for k in keys if det.get(k) is not None},
    )
