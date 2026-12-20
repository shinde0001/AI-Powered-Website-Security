from utils.safe_http import safe_session
from typing import List
from scanner.base import BaseScanner
from api.schemas import Finding

class OpenRedirectScanner(BaseScanner):
    name = "Open Redirect Detector"
    description = "Probes common parameters for Open Redirect vulnerabilities."

    async def scan(self, url: str, hostname: str, ip: str) -> List[Finding]:
        findings = []
        payload = "https://example.com/secure_scan_test"
        test_params = ["next", "redirect", "url", "returnTo"]
        
        try:
            async with safe_session() as session:
                for param in test_params:
                    test_url = f"{url.rstrip('/')}/?{param}={payload}"
                    async with session.get(test_url, headers={"User-Agent": "ParthAI-Scanner/1.0"}, allow_redirects=False, timeout=5) as response:
                        if response.status in [301, 302, 307, 308]:
                            location = response.headers.get("Location", "")
                            if location == payload:
                                findings.append(self._make_finding(
                                    severity="medium",
                                    category="A01:2021 - Broken Access Control",
                                    finding=f"Potential Open Redirect via '{param}' parameter",
                                    affected_url=test_url,
                                    description=f"The application redirects users to an arbitrary external URL passed in the '{param}' parameter.",
                                    potential_impact="Attackers can use this to craft convincing phishing links that bypass anti-phishing filters.",
                                    recommended_fix="Validate the redirect URL against a whitelist of trusted domains, or use relative paths.",
                                    owasp_reference="A01:2021 - Broken Access Control",
                                    cwe_id="CWE-601",
                                    raw_data={"parameter": param, "location": location}
                                ))
                                break # Stop after finding one
        except Exception as exc:
            self.mark_incomplete(exc)
        return findings
