from utils.safe_http import safe_session
from bs4 import BeautifulSoup
from typing import List
from scanner.base import BaseScanner
from api.schemas import Finding

class PasswordPolicyScanner(BaseScanner):
    name = "Password Policy Analyzer"
    description = "Analyzes password inputs for client-side restrictions."

    async def scan(self, url: str, hostname: str, ip: str) -> List[Finding]:
        findings = []
        try:
            async with safe_session() as session:
                async with session.get(url, headers={"User-Agent": "ParthAI-Scanner/1.0"}, timeout=10) as response:
                    text = await response.text()
                    soup = BeautifulSoup(text, 'lxml')
                    
                    password_inputs = soup.find_all('input', type='password')
                    for pwd in password_inputs:
                        if not pwd.get('minlength') and not pwd.get('pattern'):
                            findings.append(self._make_finding(
                                severity="low",
                                category="A07:2021 - Identification and Authentication Failures",
                                finding="Weak Client-Side Password Policy",
                                affected_url=url,
                                description="A password input field does not enforce minimum length or complexity patterns on the client side.",
                                potential_impact="While server-side validation is primary, missing client-side validation harms user experience and can lead to weak passwords.",
                                recommended_fix="Add 'minlength' and 'pattern' attributes to password input fields to enforce complexity.",
                                owasp_reference="A07:2021 - Identification and Authentication Failures",
                                cwe_id="CWE-521"
                            ))
                            break
        except Exception as exc:
            self.mark_incomplete(exc)
        return findings
