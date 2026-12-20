from utils.safe_http import safe_session
from typing import List
from scanner.base import BaseScanner
from api.schemas import Finding

class CSRFCheckerScanner(BaseScanner):
    name = "Advanced CSRF & SameSite Scanner"
    description = "Analyzes cookies for SameSite attributes."

    async def scan(self, url: str, hostname: str, ip: str) -> List[Finding]:
        findings = []
        try:
            async with safe_session() as session:
                async with session.get(url, headers={"User-Agent": "ParthAI-Scanner/1.0"}, timeout=10) as response:
                    for name, morsel in response.cookies.items():
                        samesite = morsel.get("samesite", "").lower()
                        if not samesite or samesite == "none":
                            findings.append(self._make_finding(
                                severity="info",
                                category="Cookie Security / CSRF Hardening",
                                finding="Missing SameSite Cookie Attribute",
                                affected_url=url,
                                description=f"The cookie '{name}' is missing a restrictive SameSite attribute (Lax or Strict).",
                                potential_impact="The cookie will be sent in cross-site requests, increasing the risk of Cross-Site Request Forgery (CSRF) if the cookie is used for session management.",
                                recommended_fix="Set 'SameSite=Lax' or 'SameSite=Strict' for all session cookies.",
                                owasp_reference="Cookie Security",
                                cwe_id="CWE-1275",
                                evidence=f"URL: {url}\nCookie: {name}\nResult: SameSite attribute is missing or set to None\nSet-Cookie: {response.headers.getall('Set-Cookie', [])}",
                                confidence="High",
                                status="Informational",
                                raw_data={"cookie": name}
                            ))
                            break
        except Exception as exc:
            self.mark_incomplete(exc)
        return findings
