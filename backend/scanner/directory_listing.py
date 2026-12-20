from utils.safe_http import safe_session
from typing import List
from scanner.base import BaseScanner
from api.schemas import Finding

class DirectoryListingScanner(BaseScanner):
    name = "Directory Listing Detector"
    description = "Checks if the server has directory indexing enabled."

    async def scan(self, url: str, hostname: str, ip: str) -> List[Finding]:
        findings = []
        base_url = url.rstrip('/')
        test_dirs = ["/images/", "/assets/", "/css/", "/js/"]
        
        try:
            async with safe_session() as session:
                for directory in test_dirs:
                    target_url = f"{base_url}{directory}"
                    async with session.get(target_url, headers={"User-Agent": "ParthAI-Scanner/1.0"}, allow_redirects=True, timeout=5) as response:
                        if response.status == 200:
                            text = await response.text()
                            if "<title>Index of" in text or "<h1>Index of" in text or "[To Parent Directory]" in text:
                                findings.append(self._make_finding(
                                    severity="medium",
                                    category="A05:2021 - Security Misconfiguration",
                                    finding="Directory Listing Enabled",
                                    affected_url=target_url,
                                    description=f"Directory indexing is enabled for '{directory}'.",
                                    potential_impact="Attackers can browse the directory structure, potentially discovering sensitive files, backups, or source code.",
                                    recommended_fix="Disable directory indexing (Options -Indexes in Apache, autoindex off in Nginx).",
                                    owasp_reference="A05:2021 - Security Misconfiguration",
                                    cwe_id="CWE-548",
                                    raw_data={"directory": directory}
                                ))
                                break 
        except Exception as exc:
            self.mark_incomplete(exc)
        return findings
