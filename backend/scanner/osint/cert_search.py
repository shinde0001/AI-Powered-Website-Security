"""Certificate Transparency search via crt.sh — find all SSL certs for a domain."""

from dataclasses import dataclass, field
from scanner.osint.common import require_status
from utils.safe_http import safe_session

TIMEOUT = 15
UA = "ParthAI-SecurityDashboard/1.0"


@dataclass
class CertRecord:
    common_name: str
    issuer: str = ""
    not_before: str = ""
    not_after: str = ""


@dataclass
class CertSearchResult:
    domain: str = ""
    total_certs: int = 0
    unique_subdomains: list[str] = field(default_factory=list)
    certs: list[CertRecord] = field(default_factory=list)
    wildcard_certs: int = 0


async def search_certs(domain: str) -> CertSearchResult:
    """Search crt.sh for all certificates issued for a domain and its subdomains."""
    result = CertSearchResult(domain=domain)
    async with safe_session() as session:
        url = f"https://crt.sh/?q=%.{domain}&output=json"
        async with session.get(url, headers={"User-Agent": UA}, timeout=TIMEOUT) as r:
            require_status(r, 200)
            data = await r.json()
            if not isinstance(data, list):
                return result

            seen_names = set()
            seen_ids = set()
            for entry in data[:500]:  # cap to prevent huge responses
                cert_id = entry.get("id")
                if cert_id in seen_ids:
                    continue
                seen_ids.add(cert_id)

                cn = entry.get("common_name", "")
                name_value = entry.get("name_value", "")
                issuer = entry.get("issuer_name", "")
                not_before = entry.get("not_before", "")
                not_after = entry.get("not_after", "")

                # Collect all SAN names
                san_names = [n.strip() for n in name_value.split("\n") if n.strip()]

                for name in san_names + [cn]:
                    name = name.strip().lower()
                    if name and name.endswith(domain.lower()):
                        seen_names.add(name)
                    if name.startswith("*."):
                        result.wildcard_certs += 1

                if len(result.certs) < 50:  # keep details for first 50
                    result.certs.append(CertRecord(
                        common_name=cn,
                        issuer=issuer.split("O=")[-1].split(",")[0] if "O=" in issuer else issuer[:60],
                        not_before=not_before[:10],
                        not_after=not_after[:10],
                    ))

            result.unique_subdomains = sorted(seen_names)
            result.total_certs = len(seen_ids)
    return result
