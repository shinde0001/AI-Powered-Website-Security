from utils.safe_http import safe_session
from typing import List
from scanner.base import BaseScanner
from api.schemas import Finding

class ErrorExposureScanner(BaseScanner):
    name = "Error Exposure Detector"
    description = "Checks if the application leaks stack traces or sensitive data on errors."

    async def scan(self, url: str, hostname: str, ip: str) -> List[Finding]:
        findings = []
        try:
            # Trigger a 404 intentionally
            invalid_url = f"{url.rstrip('/')}/non_existent_page_for_security_scan_123"
            async with safe_session() as session:
                async with session.get(invalid_url, headers={"User-Agent": "ParthAI-Scanner/1.0"}, timeout=10) as response:
                    text = await response.text()
                    
                    sensitive_keywords = ["Stack trace", "Exception in", "SyntaxError:", "Traceback (most recent call last)", "PDOException"]
                    for keyword in sensitive_keywords:
                        if keyword.lower() in text.lower():
                            findings.append(self._make_finding(
                                severity="high",
                                category="A05:2021 - Security Misconfiguration",
                                finding="Sensitive Error Information Exposure",
                                affected_url=invalid_url,
                                description="The server leaks internal stack traces or exception details when an error occurs.",
                                potential_impact="Attackers can use internal path disclosures and framework versions to craft targeted exploits.",
                                recommended_fix="Configure the server to show generic error pages in production. Disable debug mode.",
                                owasp_reference="A05:2021 - Security Misconfiguration",
                                cwe_id="CWE-209",
                                raw_data={"trigger": "404 page", "keyword_found": keyword}
                            ))
                            break # One finding is enough for this
        except Exception as exc:
            self.mark_incomplete(exc)
        return findings
