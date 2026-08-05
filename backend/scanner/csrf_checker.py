import aiohttp
from typing import List
from scanner.base import BaseScanner
from api.schemas import Finding

class CSRFCheckerScanner(BaseScanner):
    name = "Advanced CSRF & SameSite Scanner"
    description = "Analyzes cookies for SameSite attributes."

    async def scan(self, url: str, hostname: str, ip: str) -> List[Finding]:
        findings = []
        try:
            async with aiohttp.ClientSession() as session:
                async with session.get(url, headers={"User-Agent": "SecureScan/1.0"}, timeout=10) as response:
                    for name, morsel in response.cookies.items():
                        samesite = morsel.get("samesite", "").lower()
                        if not samesite or samesite == "none":
                            findings.append(self._make_finding(
                                severity="low",
                                category="A01:2021 - Broken Access Control",
                                finding="Missing SameSite Cookie Attribute",
                                affected_url=url,
                                description=f"The cookie '{name}' is missing a restrictive SameSite attribute (Lax or Strict).",
                                potential_impact="The cookie will be sent in cross-site requests, increasing the risk of Cross-Site Request Forgery (CSRF).",
                                recommended_fix="Set 'SameSite=Lax' or 'SameSite=Strict' for all session cookies.",
                                owasp_reference="A01:2021 - Broken Access Control",
                                cwe_id="CWE-1275",
                                raw_data={"cookie": name}
                            ))
                            break
        except Exception:
            pass
        return findings
