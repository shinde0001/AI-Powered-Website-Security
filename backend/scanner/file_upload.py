from utils.safe_http import safe_session
from bs4 import BeautifulSoup
from typing import List
from scanner.base import BaseScanner
from api.schemas import Finding

class FileUploadScanner(BaseScanner):
    name = "File Upload Security Scanner"
    description = "Checks for unrestricted file upload inputs."

    async def scan(self, url: str, hostname: str, ip: str) -> List[Finding]:
        findings = []
        try:
            async with safe_session() as session:
                async with session.get(url, headers={"User-Agent": "ParthAI-Scanner/1.0"}, timeout=10) as response:
                    text = await response.text()
                    soup = BeautifulSoup(text, 'lxml')
                    
                    upload_inputs = soup.find_all('input', type='file')
                    for u in upload_inputs:
                        if not u.get('accept'):
                            findings.append(self._make_finding(
                                severity="high",
                                category="A04:2021 - Insecure Design",
                                finding="Unrestricted File Upload Form",
                                affected_url=url,
                                description="A file upload input field lacks the 'accept' attribute to restrict file types.",
                                potential_impact="Attackers can upload malicious executables, reverse shells, or oversized files.",
                                recommended_fix="Add the 'accept' attribute to restrict allowed MIME types on the frontend, and rigorously validate file signatures on the backend.",
                                owasp_reference="A04:2021 - Insecure Design",
                                cwe_id="CWE-434"
                            ))
                            break
        except Exception as exc:
            self.mark_incomplete(exc)
        return findings
