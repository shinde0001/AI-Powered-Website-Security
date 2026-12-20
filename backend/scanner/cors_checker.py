from utils.safe_http import safe_session
from typing import List
from scanner.base import BaseScanner
from api.schemas import Finding

class CORSCheckerScanner(BaseScanner):
    name = "CORS Configuration Checker"
    description = "Checks for overly permissive Cross-Origin Resource Sharing (CORS) policies."

    async def scan(self, url: str, hostname: str, ip: str) -> List[Finding]:
        findings = []
        try:
            headers = {"Origin": "https://evil.com", "User-Agent": "ParthAI-Scanner/1.0"}
            async with safe_session() as session:
                async with session.get(url, headers=headers, allow_redirects=True, timeout=10) as response:
                    cors_origin = response.headers.get("Access-Control-Allow-Origin", "")
                    
                    if cors_origin == "*" or cors_origin == "https://evil.com":
                        findings.append(self._make_finding(
                            severity="high",
                            category="A01:2021 - Broken Access Control",
                            finding="Permissive CORS Policy",
                            affected_url=url,
                            description=f"The server allows Cross-Origin requests from arbitrary origins ({cors_origin}).",
                            potential_impact="Attackers can read sensitive data from authenticated users by tricking them into visiting a malicious site.",
                            recommended_fix="Restrict Access-Control-Allow-Origin to trusted domains only. Never use '*' for authenticated endpoints.",
                            owasp_reference="A01:2021 - Broken Access Control",
                            cwe_id="CWE-942",
                            raw_data={"access_control_allow_origin": cors_origin}
                        ))
        except Exception as exc:
            self.mark_incomplete(exc)
        return findings
