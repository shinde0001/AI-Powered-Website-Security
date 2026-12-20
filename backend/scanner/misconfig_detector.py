from utils.safe_http import safe_session
import asyncio
from typing import List
from scanner.base import BaseScanner
from api.schemas import Finding

class MisconfigDetectorScanner(BaseScanner):
    name = "Server Misconfiguration Detector"
    description = "Searches for default server pages."

    async def scan(self, url: str, hostname: str, ip: str) -> List[Finding]:
        findings = []
        base_url = url.rstrip('/')
        default_pages = ["/docs/", "/examples/", "/xampp/", "/docs/api"]
        
        async def check_page(path: str):
            try:
                target_url = f"{base_url}{path}"
                async with safe_session() as session:
                    async with session.get(target_url, headers={"User-Agent": "ParthAI-Scanner/1.0"}, allow_redirects=False, timeout=5) as response:
                        if response.status == 200:
                            text = (await response.text()).lower()
                            if "tomcat" in text or "xampp" in text or "default page" in text or "it works!" in text:
                                findings.append(self._make_finding(
                                    severity="low",
                                    category="A05:2021 - Security Misconfiguration",
                                    finding="Default Server Page Exposed",
                                    affected_url=target_url,
                                    description=f"A default server installation page was found at '{path}'.",
                                    potential_impact="Indicates that the server is poorly configured, and may have default credentials or unused sample applications enabled.",
                                    recommended_fix="Remove default installation pages and sample applications.",
                                    owasp_reference="A05:2021 - Security Misconfiguration",
                                    cwe_id="CWE-1188",
                                    raw_data={"path": path}
                                ))
            except Exception as exc:
                self.mark_incomplete(exc)

        tasks = [check_page(p) for p in default_pages]
        await asyncio.gather(*tasks)
        return findings
