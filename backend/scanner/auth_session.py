from utils.safe_http import safe_session
from typing import List
from scanner.base import BaseScanner
from api.schemas import Finding

class AuthSessionScanner(BaseScanner):
    name = "Authentication & Session Analyzer"
    description = "Analyzes HTTP Basic Auth and Session Token headers."

    async def scan(self, url: str, hostname: str, ip: str) -> List[Finding]:
        findings = []
        try:
            async with safe_session() as session:
                async with session.get(url, headers={"User-Agent": "ParthAI-Scanner/1.0"}, timeout=10) as response:
                    www_auth = response.headers.get("www-authenticate", "")
                    if "Basic" in www_auth:
                        if url.startswith("http://"):
                            findings.append(self._make_finding(
                                severity="critical",
                                category="A07:2021 - Identification and Authentication Failures",
                                finding="HTTP Basic Auth over Plaintext",
                                affected_url=url,
                                description="The server requests HTTP Basic Authentication over an unencrypted (HTTP) connection.",
                                potential_impact="Credentials will be transmitted in plaintext and can be easily intercepted by network sniffers.",
                                recommended_fix="Force HTTPS for all authenticated routes and use modern authentication (OAuth, JWT).",
                                owasp_reference="A07:2021 - Identification and Authentication Failures",
                                cwe_id="CWE-522"
                            ))
        except Exception as exc:
            self.mark_incomplete(exc)
        return findings
