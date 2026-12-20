from utils.safe_http import safe_session
import asyncio
from typing import List
from scanner.base import BaseScanner
from api.schemas import Finding

class RateLimitDetectorScanner(BaseScanner):
    name = "Rate Limiting & Abuse Detector"
    description = "Sends rapid requests to detect missing rate limits."

    async def scan(self, url: str, hostname: str, ip: str) -> List[Finding]:
        findings = []
        try:
            async with safe_session() as session:
                async def fetch():
                    try:
                        async with session.get(url, headers={"User-Agent": "ParthAI-Scanner/1.0"}, timeout=5) as response:
                            return response.status
                    except Exception:
                        return 0

                tasks = [fetch() for _ in range(15)]
                results = await asyncio.gather(*tasks)
                
                answered = [status for status in results if status != 0]
                if not answered:
                    self.mark_incomplete("no response")
                elif all(status in [200, 301, 302, 307, 308] for status in answered):
                    findings.append(self._make_finding(
                        severity="info",
                        category="A04:2021 - Insecure Design",
                        finding="Potential Missing Rate Limiting",
                        affected_url=url,
                        description="The server successfully processed 15 rapid concurrent requests without returning a 429 (Too Many Requests) status.",
                        potential_impact="Without rate limiting, the application is vulnerable to brute force attacks, credential stuffing, and DoS attacks.",
                        recommended_fix="Implement rate limiting (e.g., using a WAF, Nginx limit_req, or application-level throttling).",
                        owasp_reference="A04:2021 - Insecure Design",
                        cwe_id="CWE-799",
                        evidence=f"URL: {url}\nRequests Sent: 15\nStatus Codes: {results}\nResult: No 429 Too Many Requests observed",
                        confidence="Low",
                        raw_data={"requests_sent": 15, "responses": results}
                    ))
        except Exception as exc:
            self.mark_incomplete(exc)
        return findings
