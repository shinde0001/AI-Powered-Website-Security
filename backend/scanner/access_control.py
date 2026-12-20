from utils.safe_http import safe_session
import asyncio
from typing import List
from scanner.base import BaseScanner
from api.schemas import Finding

class AccessControlScanner(BaseScanner):
    name = "Access Control & Admin Panel Detector"
    description = "Checks for exposed administrative interfaces."

    async def scan(self, url: str, hostname: str, ip: str) -> List[Finding]:
        findings = []
        base_url = url.rstrip('/')
        admin_paths = ["/admin", "/wp-admin", "/dashboard", "/manager", "/administrator"]
        
        async def check_admin(path: str):
            try:
                target_url = f"{base_url}{path}"
                async with safe_session() as session:
                    async with session.get(target_url, headers={"User-Agent": "ParthAI-Scanner/1.0"}, allow_redirects=True, timeout=5) as response:
                        if response.status == 200:
                            text = (await response.text()).lower()
                            if any(x in text for x in ["login", "username", "password", "sign in"]):
                                findings.append(self._make_finding(
                                    severity="info",
                                    category="A01:2021 - Broken Access Control",
                                    finding="Exposed Admin Panel",
                                    affected_url=target_url,
                                    description=f"An administrative login panel was found exposed at '{path}'.",
                                    potential_impact="Exposed admin panels are prime targets for brute-force attacks and credential stuffing.",
                                    recommended_fix="Restrict access to admin panels by IP address, require VPN access, or use strong MFA.",
                                    owasp_reference="A01:2021 - Broken Access Control",
                                    cwe_id="CWE-285",
                                    evidence=f"URL: {target_url}\nStatus: 200\nResult: Found login form indicating admin panel",
                                    confidence="High",
                                    status="Informational",
                                    raw_data={"path": path}
                                ))
            except Exception as exc:
                self.mark_incomplete(exc)

        tasks = [check_admin(path) for path in admin_paths]
        await asyncio.gather(*tasks)
        return findings
