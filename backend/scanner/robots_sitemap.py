from utils.safe_http import safe_session
from typing import List
from scanner.base import BaseScanner
from api.schemas import Finding

class RobotsSitemapScanner(BaseScanner):
    name = "Robots.txt Analyzer"
    description = "Analyzes robots.txt for sensitive endpoints."

    async def scan(self, url: str, hostname: str, ip: str) -> List[Finding]:
        findings = []
        base_url = url.rstrip('/')
        
        try:
            async with safe_session() as session:
                async with session.get(f"{base_url}/robots.txt", headers={"User-Agent": "ParthAI-Scanner/1.0"}, timeout=10) as response:
                    if response.status == 200:
                        text = await response.text()
                        lines = text.splitlines()
                        sensitive_disallows = []
                        for line in lines:
                            if line.lower().startswith("disallow:"):
                                path = line.split(":", 1)[1].strip()
                                if any(x in path.lower() for x in ["/admin", "/api", "/backup", "/config", "/db"]):
                                    sensitive_disallows.append(path)
                        
                        if sensitive_disallows:
                            findings.append(self._make_finding(
                                severity="info",
                                category="A05:2021 - Security Misconfiguration",
                                finding="Sensitive Paths in robots.txt",
                                affected_url=f"{base_url}/robots.txt",
                                description=f"The robots.txt file reveals potentially sensitive paths: {', '.join(sensitive_disallows[:5])}",
                                potential_impact="Attackers often read robots.txt to discover hidden administrative interfaces or unauthenticated APIs.",
                                recommended_fix="Do not rely on robots.txt to hide sensitive endpoints. Use strong authentication instead.",
                                owasp_reference="A05:2021 - Security Misconfiguration",
                                cwe_id="CWE-200",
                                evidence=f"URL: {base_url}/robots.txt\nStatus: 200\nResult: Found Sensitive Disallow Paths:\n{chr(10).join(sensitive_disallows[:5])}",
                                confidence="High",
                                status="Informational"
                            ))
        except Exception as exc:
            self.mark_incomplete(exc)
        return findings
