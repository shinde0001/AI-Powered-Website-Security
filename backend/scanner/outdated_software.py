from utils.safe_http import safe_session
from bs4 import BeautifulSoup
from typing import List
from scanner.base import BaseScanner
from api.schemas import Finding

class OutdatedSoftwareScanner(BaseScanner):
    name = "Outdated Software Detector"
    description = "Checks CMS meta generator tags for version disclosure."

    async def scan(self, url: str, hostname: str, ip: str) -> List[Finding]:
        findings = []
        try:
            async with safe_session() as session:
                async with session.get(url, headers={"User-Agent": "ParthAI-Scanner/1.0"}, timeout=10) as response:
                    text = await response.text()
                    soup = BeautifulSoup(text, 'lxml')
                    
                    generator = soup.find('meta', attrs={'name': 'generator'})
                    if generator and generator.get('content'):
                        content = generator.get('content')
                        if any(char.isdigit() for char in content):
                            findings.append(self._make_finding(
                                severity="low",
                                category="A05:2021 - Security Misconfiguration",
                                finding=f"CMS Version Disclosure: {content}",
                                affected_url=url,
                                description=f"The site exposes its CMS version via the meta generator tag: {content}",
                                potential_impact="Attackers can use this information to quickly identify publicly known exploits for this specific version.",
                                recommended_fix="Remove the meta generator tag from the HTML template.",
                                owasp_reference="A05:2021 - Security Misconfiguration",
                                cwe_id="CWE-200",
                                raw_data={"generator": content}
                            ))
        except Exception as exc:
            self.mark_incomplete(exc)
        return findings
