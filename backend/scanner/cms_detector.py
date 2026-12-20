from utils.safe_http import safe_session
from bs4 import BeautifulSoup
from typing import List
from scanner.base import BaseScanner
from api.schemas import Finding

class CMSDetectorScanner(BaseScanner):
    name = "CMS & Tech Stack Fingerprinting"
    description = "Detects the underlying CMS, framework, and technologies powering the website."

    async def scan(self, url: str, hostname: str, ip: str) -> List[Finding]:
        findings = []
        try:
            async with safe_session() as session:
                async with session.get(url, headers={"User-Agent": "ParthAI-Scanner/1.0"}, timeout=10) as response:
                    headers = response.headers
                    text = await response.text()
                    soup = BeautifulSoup(text, 'lxml')
                    
                    tech_stack = []

                    # 1. Header Analysis
                    x_powered_by = headers.get('X-Powered-By')
                    if x_powered_by:
                        tech_stack.append(f"Backend/Framework: {x_powered_by}")
                        
                        # Extra finding: Exposing X-Powered-By is a security misconfiguration
                        findings.append(self._make_finding(
                            severity="low",
                            category="A05:2021 - Security Misconfiguration",
                            finding="X-Powered-By Header Exposed",
                            affected_url=url,
                            description=f"The server is leaking its exact framework/technology: '{x_powered_by}'.",
                            potential_impact="Attackers can use this information to search for known vulnerabilities in this specific technology version.",
                            recommended_fix="Disable the X-Powered-By header in your web server or application framework settings.",
                            owasp_reference="A05:2021",
                            cwe_id="CWE-200",
                            status="Informational"
                        ))

                    server_header = headers.get('Server')
                    if server_header:
                        tech_stack.append(f"Web Server: {server_header}")

                    # 2. Meta Tag Analysis
                    generator_meta = soup.find('meta', attrs={'name': 'generator'})
                    if generator_meta and generator_meta.get('content'):
                        tech_stack.append(f"CMS/Generator: {generator_meta.get('content')}")
                        
                    # 3. HTML Structure Analysis (React, Next.js, Nuxt)
                    if soup.find(id='__next'):
                        tech_stack.append("Frontend: Next.js (React)")
                    elif soup.find(id='__nuxt'):
                        tech_stack.append("Frontend: Nuxt.js (Vue)")
                    elif soup.find(id='root') or soup.find(id='app'):
                        tech_stack.append("Frontend: React/Vue SPA")

                    # 4. Specific Path Detection (WordPress)
                    if 'wp-content' in text or 'wp-includes' in text:
                        tech_stack.append("CMS: WordPress")
                        
                        # Extra finding: Verify if wp-json API is exposed (very common in WP)
                        async with session.get(f"{url.rstrip('/')}/wp-json/", timeout=5) as wp_resp:
                            if wp_resp.status == 200 and "application/json" in wp_resp.headers.get("Content-Type", ""):
                                findings.append(self._make_finding(
                                    severity="medium",
                                    category="A01:2021 - Broken Access Control",
                                    finding="WordPress REST API Exposed (/wp-json/)",
                                    affected_url=f"{url.rstrip('/')}/wp-json/",
                                    description="The WordPress REST API is publicly accessible. This can leak user lists, published/unpublished content, and plugin details.",
                                    potential_impact="Information disclosure and potential unauthenticated modifications depending on plugin configurations.",
                                    recommended_fix="Restrict access to /wp-json/ using authentication filters or security plugins if not needed for the frontend.",
                                    owasp_reference="A01:2021",
                                    cwe_id="CWE-284"
                                ))

                    # Add the general tech stack info finding if we found anything
                    if tech_stack:
                        findings.append(self._make_finding(
                            severity="info",
                            category="Information Gathering",
                            finding="Technology Stack Detected",
                            affected_url=url,
                            description=f"Identified the following technologies: {', '.join(tech_stack)}.",
                            potential_impact="Information disclosure. Attackers can map out the architecture to plan targeted attacks.",
                            recommended_fix="Mask or obfuscate server software versions where possible.",
                            owasp_reference="Information Gathering",
                            cwe_id=None,
                            status="Informational"
                        ))

        except Exception as exc:
            self.mark_incomplete(exc)
            
        return findings
