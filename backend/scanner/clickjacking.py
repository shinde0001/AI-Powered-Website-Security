from utils.safe_http import safe_session
from typing import List
from scanner.base import BaseScanner
from api.schemas import Finding

class ClickjackingScanner(BaseScanner):
    name = "Clickjacking Protection Scanner"
    description = "Checks for missing X-Frame-Options or CSP frame-ancestors."

    async def scan(self, url: str, hostname: str, ip: str) -> List[Finding]:
        findings = []
        try:
            async with safe_session() as session:
                async with session.get(url, headers={"User-Agent": "ParthAI-Scanner/1.0"}, allow_redirects=True, timeout=10) as response:
                    headers = {k.lower(): v for k, v in response.headers.items()}
                    
                    x_frame = headers.get("x-frame-options")
                    csp = headers.get("content-security-policy", "")
                    
                    has_xfo = x_frame and x_frame.lower() in ["deny", "sameorigin"]
                    has_frame_ancestors = "frame-ancestors" in csp.lower()
                    
                    if not has_xfo and not has_frame_ancestors:
                        findings.append(self._make_finding(
                            severity="medium",
                            category="A05:2021 - Security Misconfiguration",
                            finding="Missing Clickjacking Protection",
                            affected_url=url,
                            description="The application does not set the X-Frame-Options header or CSP frame-ancestors directive.",
                            potential_impact="Attackers can embed the site in an iframe and trick users into performing unintended actions.",
                            recommended_fix="Add the 'X-Frame-Options: DENY' or 'SAMEORIGIN' header, or use the CSP 'frame-ancestors' directive.",
                            owasp_reference="A05:2021 - Security Misconfiguration",
                            cwe_id="CWE-1021"
                        ))
        except Exception as exc:
            self.mark_incomplete(exc)
        return findings
