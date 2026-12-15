import aiohttp
from utils.safe_http import safe_session
from bs4 import BeautifulSoup
import re
from typing import List
from scanner.base import BaseScanner
from api.schemas import Finding

class DependencyVulnScanner(BaseScanner):
    name = "Vulnerable Dependency Analyzer"
    description = "Checks for outdated/vulnerable JavaScript libraries."

    async def scan(self, url: str, hostname: str, ip: str) -> List[Finding]:
        findings = []
        try:
            async with safe_session() as session:
                async with session.get(url, headers={"User-Agent": "ParthAI-Scanner/1.0"}, timeout=10) as response:
                    text = await response.text()
                    
                    match = re.search(r'jquery[/-]([12]\.\d+\.\d+)\.min\.js', text)
                    if match:
                        version = match.group(1)
                        findings.append(self._make_finding(
                            severity="medium",
                            category="A06:2021 - Vulnerable and Outdated Components",
                            finding="Outdated Frontend Library (jQuery)",
                            affected_url=url,
                            description=f"An outdated version of jQuery ({version}) is being loaded on the page.",
                            potential_impact="Old versions of jQuery are vulnerable to Cross-Site Scripting (XSS) via DOM manipulation.",
                            recommended_fix="Upgrade to the latest version of jQuery (3.x).",
                            owasp_reference="A06:2021 - Vulnerable and Outdated Components",
                            cwe_id="CWE-1104",
                            raw_data={"library": "jQuery", "version": version}
                        ))
        except Exception:
            pass
        return findings
