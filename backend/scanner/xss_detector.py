import aiohttp
from utils.safe_http import safe_session
from typing import List
from scanner.base import BaseScanner
from api.schemas import Finding

class XSSDetectorScanner(BaseScanner):
    name = "Cross-Site Scripting (XSS) Detector"
    description = "Checks if URL parameters are reflected unencoded in the HTML."

    async def scan(self, url: str, hostname: str, ip: str) -> List[Finding]:
        findings = []
        probe = "securescan_xss_probe_12345"
        # Test query parameter
        test_url = f"{url.rstrip('/')}/?search={probe}&q={probe}&query={probe}"
        
        try:
            async with safe_session() as session:
                async with session.get(test_url, headers={"User-Agent": "ParthAI-Scanner/1.0"}, timeout=10) as response:
                    content_type = response.headers.get("Content-Type", "")
                    if "text/html" not in content_type:
                        return findings
                        
                    text = await response.text()
                    
                    if probe in text:
                        findings.append(self._make_finding(
                            severity="medium",
                            category="A03:2021 - Injection",
                            finding="Reflected Input (Potential XSS)",
                            affected_url=test_url,
                            description="User input from URL parameters is reflected directly in the HTML response without apparent encoding.",
                            potential_impact="Attackers can execute malicious JavaScript in the victim's browser if they click a crafted link.",
                            recommended_fix="Apply context-aware output encoding to all user-supplied data before rendering it in HTML.",
                            owasp_reference="A03:2021 - Injection",
                            cwe_id="CWE-79",
                            evidence=f"URL: {test_url}\nProbe: {probe}\nResult: Probe string reflected in HTTP response",
                            confidence="Medium",
                            status="Potential",
                            raw_data={"reflected_probe": probe}
                        ))
        except Exception:
            pass
        return findings
