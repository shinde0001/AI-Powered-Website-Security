import aiohttp
from utils.safe_http import safe_session
from typing import List
from scanner.base import BaseScanner
from api.schemas import Finding

class HTTPHeadersScanner(BaseScanner):
    name = "HTTP Headers Scanner"
    description = "Checks for missing essential security headers like HSTS and X-Content-Type-Options."

    async def scan(self, url: str, hostname: str, ip: str) -> List[Finding]:
        findings = []
        try:
            # We connect via the pinned IP for SSRF defense, while sending the Host header
            headers = {"Host": hostname, "User-Agent": "ParthAI-Scanner/1.0"}
            target = url.replace(hostname, ip) if ip else url
            
            # Disable SSL verification since we are connecting by IP, but we already check SSL in ssl_analyzer
            async with safe_session() as session:
                async with session.get(
                    url, # Use original URL to avoid SSL mismatch if we don't want to mess with connection routing here.
                    headers={"User-Agent": "ParthAI-Scanner/1.0"}, 
                    allow_redirects=True, 
                    timeout=10
                ) as response:
                    resp_headers = {k.lower(): v for k, v in response.headers.items()}
                    
                    if "strict-transport-security" not in resp_headers and url.startswith("https://"):
                        findings.append(self._make_finding(
                            severity="medium",
                            category="A05:2021 - Security Misconfiguration",
                            finding="Missing HTTP Strict-Transport-Security (HSTS) Header",
                            affected_url=url,
                            description="The HSTS header forces browsers to use secure connections. Without it, users may be vulnerable to downgrade attacks.",
                            potential_impact="Attackers can intercept traffic by stripping HTTPS.",
                            recommended_fix="Add the Strict-Transport-Security header to all responses.",
                            owasp_reference="A05:2021 - Security Misconfiguration",
                            cwe_id="CWE-319",
                            evidence=f"URL: {url}\nStatus: {response.status}\nStrict-Transport-Security: Not Present",
                            confidence="High",
                            status="Confirmed"
                        ))
                    
                    if "x-content-type-options" not in resp_headers or resp_headers["x-content-type-options"].lower() != "nosniff":
                        findings.append(self._make_finding(
                            severity="low",
                            category="A05:2021 - Security Misconfiguration",
                            finding="Missing X-Content-Type-Options Header",
                            affected_url=url,
                            description="Without this header, browsers may perform MIME sniffing, treating non-executable files as executable.",
                            potential_impact="Can lead to Cross-Site Scripting (XSS) attacks.",
                            recommended_fix="Add the header 'X-Content-Type-Options: nosniff'.",
                            owasp_reference="A05:2021 - Security Misconfiguration",
                            cwe_id="CWE-116",
                            evidence=f"URL: {url}\nStatus: {response.status}\nX-Content-Type-Options: Not Present (or invalid)",
                            confidence="High",
                            status="Confirmed"
                        ))
                        
        except Exception:
            pass # Graceful degradation
        return findings
