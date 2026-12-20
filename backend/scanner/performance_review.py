from utils.safe_http import safe_session
import time
from typing import List
from scanner.base import BaseScanner
from api.schemas import Finding

class PerformanceReviewScanner(BaseScanner):
    name = "Security Performance Analyzer"
    description = "Analyzes TTFB and compression for basic DoS resilience."

    async def scan(self, url: str, hostname: str, ip: str) -> List[Finding]:
        findings = []
        try:
            start_time = time.time()
            async with safe_session() as session:
                async with session.get(url, headers={"User-Agent": "ParthAI-Scanner/1.0", "Accept-Encoding": "gzip, deflate, br"}, timeout=15) as response:
                    ttfb = time.time() - start_time
                    
                    if ttfb > 3.0:
                        findings.append(self._make_finding(
                            severity="info",
                            category="Performance",
                            finding="High Time-To-First-Byte (TTFB)",
                            affected_url=url,
                            description=f"The server took {ttfb:.2f} seconds to respond.",
                            potential_impact="Slow application responses make the application highly susceptible to Application-Layer DoS attacks.",
                            recommended_fix="Implement caching, optimize database queries, or use a CDN to absorb traffic spikes.",
                            owasp_reference="Performance",
                            cwe_id=None,
                            evidence=f"URL: {url}\nResult: TTFB was {ttfb:.2f} seconds (threshold is 3.0s)",
                            confidence="High",
                            status="Needs Verification",
                            raw_data={"ttfb_seconds": ttfb}
                        ))
                    
                    encoding = response.headers.get("Content-Encoding", "")
                    if not encoding:
                        findings.append(self._make_finding(
                            severity="info",
                            category="Performance",
                            finding="Missing HTTP Compression",
                            affected_url=url,
                            description="The server does not compress responses (e.g., gzip/brotli).",
                            potential_impact="Increases bandwidth usage and slows down the application under load.",
                            recommended_fix="Enable gzip or brotli compression on the web server.",
                            owasp_reference="Performance",
                            cwe_id=None,
                            evidence=f"URL: {url}\nResult: Missing Content-Encoding header",
                            confidence="High",
                            status="Informational"
                        ))
        except Exception as exc:
            self.mark_incomplete(exc)
        return findings
