from utils.safe_http import safe_session
import asyncio
from bs4 import BeautifulSoup
from typing import List
from scanner.base import BaseScanner
from api.schemas import Finding

class BrokenLinksScanner(BaseScanner):
    name = "Broken Links Detector"
    description = "Scans homepage for 404 links (assets, scripts)."

    async def scan(self, url: str, hostname: str, ip: str) -> List[Finding]:
        findings = []
        try:
            async with safe_session() as session:
                async with session.get(url, headers={"User-Agent": "ParthAI-Scanner/1.0"}, timeout=10) as response:
                    text = await response.text()
                    soup = BeautifulSoup(text, 'lxml')
                    
                    scripts = [s.get('src') for s in soup.find_all('script') if s.get('src')]
                    links = [l.get('href') for l in soup.find_all('link') if l.get('href')]
                    targets = scripts + links
                    
                    async def check_link(target: str):
                        if not target.startswith('http'):
                            target = url.rstrip('/') + '/' + target.lstrip('/')
                        try:
                            async with session.get(target, timeout=3) as res:
                                if res.status == 404:
                                    findings.append(self._make_finding(
                                        severity="low",
                                        category="A04:2021 - Insecure Design",
                                        finding="Broken Resource Link (404)",
                                        affected_url=target,
                                        description="A resource link on the homepage returned a 404 Not Found error.",
                                        potential_impact="Broken links can lead to poor user experience or, if they point to external domains, subdomain takeover.",
                                        recommended_fix="Remove or fix the broken resource links.",
                                        owasp_reference="A04:2021 - Insecure Design",
                                        cwe_id="CWE-706",
                                        raw_data={"link": target}
                                    ))
                        except Exception:
                            pass
                            
                    tasks = [check_link(t) for t in targets[:5]]
                    await asyncio.gather(*tasks)
        except Exception as exc:
            self.mark_incomplete(exc)
        return findings
