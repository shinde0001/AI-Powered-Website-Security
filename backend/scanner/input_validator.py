from utils.safe_http import safe_session
from bs4 import BeautifulSoup
from typing import List
from scanner.base import BaseScanner
from api.schemas import Finding
from utils.attack_surface import discover

class InputValidatorScanner(BaseScanner):
    name = "Input Validation & Form Analyzer"
    description = "Analyzes HTML forms for secure configurations across multiple pages."

    async def scan(self, url: str, hostname: str, ip: str) -> List[Finding]:
        findings = []
        
        # Crawl up to 5 internal pages to look for forms
        pages_to_scan = (await discover(url, max_pages=5)).pages
        
        try:
            async with safe_session() as session:
                if not pages_to_scan:
                    self.mark_incomplete("no page could be loaded")
                for page_url in pages_to_scan:
                    try:
                        async with session.get(page_url, headers={"User-Agent": "ParthAI-Scanner/1.0"}, timeout=10) as response:
                            if response.status != 200:
                                continue
                            
                            text = await response.text()
                            soup = BeautifulSoup(text, 'lxml')
                            
                            forms = soup.find_all('form')
                            for form in forms:
                                method = form.get('method', 'get').lower()
                                
                                # 1. Forms sending data over GET (if they have password fields)
                                passwords = form.find_all('input', type='password')
                                if passwords and method == 'get':
                                    findings.append(self._make_finding(
                                        severity="high",
                                        category="A03:2021 - Injection",
                                        finding="Password Field Submitted via GET",
                                        affected_url=page_url,
                                        description="A form contains a password field but uses the GET method. This means passwords will be visible in the URL and stored in browser history.",
                                        potential_impact="Credentials can be leaked via browser history, proxy logs, or shoulder surfing.",
                                        recommended_fix="Change the form method to POST.",
                                        owasp_reference="A03:2021",
                                        cwe_id="CWE-598",
                                        evidence=f"URL: {page_url}\nResult: Found <form> with method='get' containing <input type='password'>",
                                        confidence="High",
                                        status="Confirmed"
                                    ))
                                    
                                # 2. Missing maxlength attribute on text inputs
                                text_inputs = form.find_all('input', type=['text', 'email', 'search', 'password'])
                                for t_input in text_inputs:
                                    if not t_input.get('maxlength'):
                                        findings.append(self._make_finding(
                                            severity="info",
                                            category="Input Validation / Security Hardening",
                                            finding="Missing maxlength Attribute on Form Input",
                                            affected_url=page_url,
                                            description=f"Input field '{t_input.get('name', 'unknown')}' does not restrict maximum length.",
                                            potential_impact="May allow buffer overflow or denial of service via oversized payloads.",
                                            recommended_fix="Add appropriate maxlength constraints to all text input fields.",
                                            owasp_reference="A03:2021",
                                            cwe_id="CWE-119",
                                            evidence=f"URL: {page_url}\nInput Field: {t_input.get('name', 'unknown')}\nResult: No maxlength attribute found on text/email/search input",
                                            confidence="High",
                                            status="Informational"
                                        ))
                                        break # One finding per form is enough
                    except Exception as exc:
                        self.mark_incomplete(exc)
                        continue # Skip to next page on error
        except Exception as exc:
            self.mark_incomplete(exc)
            
        return findings
