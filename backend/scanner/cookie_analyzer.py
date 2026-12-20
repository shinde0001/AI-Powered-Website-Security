from utils.safe_http import safe_session
from typing import List
from scanner.base import BaseScanner
from api.schemas import Finding

class CookieAnalyzerScanner(BaseScanner):
    name = "Cookie Analyzer"
    description = "Checks if cookies are missing Secure or HttpOnly flags."

    async def scan(self, url: str, hostname: str, ip: str) -> List[Finding]:
        findings = []
        try:
            async with safe_session() as session:
                async with session.get(url, headers={"User-Agent": "ParthAI-Scanner/1.0"}, allow_redirects=True, timeout=10) as response:
                    for cookie_name, cookie in response.cookies.items():
                        issues = []
                        if not cookie.get('secure') and url.startswith("https://"):
                            issues.append("missing Secure flag")
                        if not cookie.get('httponly'):
                            issues.append("missing HttpOnly flag")
                        
                        if issues:
                            findings.append(self._make_finding(
                                severity="medium",
                                category="A05:2021 - Security Misconfiguration",
                                finding=f"Insecure Cookie: {cookie_name}",
                                affected_url=url,
                                description=f"The cookie '{cookie_name}' is {', '.join(issues)}.",
                                potential_impact="Cookies can be stolen via XSS (if missing HttpOnly) or transmitted in plaintext (if missing Secure).",
                                recommended_fix="Ensure all sensitive cookies are set with both 'Secure' and 'HttpOnly' attributes.",
                                owasp_reference="A05:2021 - Security Misconfiguration",
                                cwe_id="CWE-614",
                                evidence=f"Cookie: {cookie_name}\nSecure: {bool(cookie.get('secure'))}\nHttpOnly: {bool(cookie.get('httponly'))}\nSet-Cookie Header: {response.headers.getall('Set-Cookie', [])}",
                                confidence="Medium",
                                status="Potential",
                                raw_data={"cookie_name": cookie_name, "issues": issues}
                            ))
        except Exception as exc:
            self.mark_incomplete(exc)
        return findings
