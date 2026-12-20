from utils.safe_http import safe_session
from typing import List
from scanner.base import BaseScanner
from api.schemas import Finding

class HTTPMethodsScanner(BaseScanner):
    name = "HTTP Methods Analyzer"
    description = "Checks for insecure or unnecessary HTTP methods (e.g., TRACE, PUT, DELETE)."

    async def scan(self, url: str, hostname: str, ip: str) -> List[Finding]:
        findings = []
        try:
            async with safe_session() as session:
                # 1. OPTIONS request
                async with session.options(url, headers={"User-Agent": "ParthAI-Scanner/1.0"}, timeout=10) as response:
                    allowed = response.headers.get("Allow", "").upper()
                    if "TRACE" in allowed or "TRACK" in allowed:
                        findings.append(self._make_finding(
                            severity="high",
                            category="A05:2021 - Security Misconfiguration",
                            finding="Insecure HTTP Method Enabled (TRACE/TRACK)",
                            affected_url=url,
                            description=f"The server allows the {('TRACE' if 'TRACE' in allowed else 'TRACK')} method, which can be used for Cross-Site Tracing (XST) attacks.",
                            potential_impact="Attackers can steal sensitive cookies, even if they have the HttpOnly flag, by echoing the request back.",
                            recommended_fix="Disable the TRACE and TRACK methods on the web server.",
                            owasp_reference="A05:2021 - Security Misconfiguration",
                            cwe_id="CWE-693"
                        ))
                        
                # 2. Try actual TRACE request if OPTIONS didn't explicitly say yes
                if not allowed or "TRACE" not in allowed:
                    async with session.request("TRACE", url, headers={"User-Agent": "ParthAI-Scanner/1.0"}, timeout=10) as response:
                        if response.status == 200:
                            body = await response.text()
                            if "ParthAI-Scanner/1.0" in body: # It echoed our headers
                                findings.append(self._make_finding(
                                    severity="high",
                                    category="A05:2021 - Security Misconfiguration",
                                    finding="Insecure HTTP Method Enabled (TRACE)",
                                    affected_url=url,
                                    description="The server successfully responded to a TRACE request, echoing back the HTTP headers.",
                                    potential_impact="Attackers can steal sensitive HttpOnly cookies.",
                                    recommended_fix="Disable the TRACE method.",
                                    owasp_reference="A05:2021 - Security Misconfiguration",
                                    cwe_id="CWE-693"
                                ))
        except Exception as exc:
            self.mark_incomplete(exc)
        return findings
