from utils.safe_http import safe_session
import asyncio
from typing import List
from scanner.base import BaseScanner
from api.schemas import Finding

class APISecurityScanner(BaseScanner):
    name = "API Security Detector"
    description = "Checks for common unauthenticated API endpoints."

    async def scan(self, url: str, hostname: str, ip: str) -> List[Finding]:
        findings = []
        base_url = url.rstrip('/')
        api_paths = ["/api/v1/users", "/graphql", "/swagger.json", "/api-docs"]
        
        async def check_api(path: str):
            try:
                target_url = f"{base_url}{path}"
                async with safe_session() as session:
                    async with session.get(target_url, headers={"User-Agent": "ParthAI-Scanner/1.0"}, allow_redirects=False, timeout=5) as response:
                        if response.status == 200:
                            content_type = response.headers.get("Content-Type", "")
                            if "json" in content_type.lower():
                                findings.append(self._make_finding(
                                    severity="medium",
                                    category="A01:2021 - Broken Access Control",
                                    finding="Unauthenticated API Endpoint",
                                    affected_url=target_url,
                                    description=f"An API endpoint or documentation was found exposed at '{path}' without authentication.",
                                    potential_impact="Attackers can map the API structure and potentially exploit broken object level authorization (BOLA).",
                                    recommended_fix="Ensure all APIs require authentication and authorization.",
                                    owasp_reference="A01:2021 - Broken Access Control",
                                    cwe_id="CWE-285",
                                    raw_data={"path": path}
                                ))
            except Exception as exc:
                self.mark_incomplete(exc)

        tasks = [check_api(path) for path in api_paths]
        await asyncio.gather(*tasks)
        return findings
