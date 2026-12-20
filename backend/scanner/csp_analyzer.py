from utils.safe_http import safe_session
from typing import List
from scanner.base import BaseScanner
from api.schemas import Finding

class CSPAnalyzerScanner(BaseScanner):
    name = "CSP Analyzer"
    description = "Checks for missing or weak Content Security Policy."

    async def scan(self, url: str, hostname: str, ip: str) -> List[Finding]:
        findings = []
        try:
            async with safe_session() as session:
                async with session.get(url, headers={"User-Agent": "ParthAI-Scanner/1.0"}, allow_redirects=True, timeout=10) as response:
                    csp = response.headers.get("Content-Security-Policy")
                    
                    if not csp:
                        findings.append(self._make_finding(
                            severity="low",
                            category="A05:2021 - Security Misconfiguration",
                            finding="Missing Content Security Policy (CSP)",
                            affected_url=url,
                            description="The Content-Security-Policy header is missing. CSP helps mitigate XSS attacks by restricting where resources can be loaded from.",
                            potential_impact="Increases the likelihood and impact of Cross-Site Scripting (XSS) attacks.",
                            recommended_fix="Implement a strict Content Security Policy.",
                            owasp_reference="A05:2021 - Security Misconfiguration",
                            cwe_id="CWE-116",
                            evidence=f"URL: {url}\nStatus: {response.status}\nContent-Security-Policy: Not Present",
                            confidence="High",
                            status="Confirmed"
                        ))
                    elif "unsafe-inline" in csp or "unsafe-eval" in csp:
                        findings.append(self._make_finding(
                            severity="low",
                            category="A05:2021 - Security Misconfiguration",
                            finding="Weak Content Security Policy (CSP)",
                            affected_url=url,
                            description="The CSP contains unsafe directives like 'unsafe-inline' or 'unsafe-eval'.",
                            potential_impact="Reduces the effectiveness of CSP against XSS attacks.",
                            recommended_fix="Remove 'unsafe-inline' and 'unsafe-eval' from the CSP if possible.",
                            owasp_reference="A05:2021 - Security Misconfiguration",
                            cwe_id="CWE-116",
                            evidence=f"URL: {url}\nStatus: {response.status}\nHeader checked: Content-Security-Policy\nResult: Found unsafe-inline or unsafe-eval\nPolicy: {csp}",
                            confidence="High",
                            status="Confirmed",
                            raw_data={"csp_header": csp}
                        ))
        except Exception as exc:
            self.mark_incomplete(exc)
        return findings
