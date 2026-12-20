from utils.safe_http import safe_session
import asyncio
from typing import List
from scanner.base import BaseScanner
from api.schemas import Finding

class SensitiveExposureScanner(BaseScanner):
    name = "Sensitive Files Exposure Detector"
    description = "Checks for publicly accessible .env, .git, and backup files."

    async def scan(self, url: str, hostname: str, ip: str) -> List[Finding]:
        findings = []
        base_url = url.rstrip('/')
        
        sensitive_paths = {
            "/.env": "Environment variables",
            "/.git/config": "Git repository configuration",
            "/.DS_Store": "macOS directory attributes",
            "/docker-compose.yml": "Docker configuration",
            "/phpinfo.php": "PHP environment info",
            "/config.bak": "Configuration backup"
        }
        
        async def check_path(path: str, desc: str):
            try:
                target_url = f"{base_url}{path}"
                async with safe_session() as session:
                    async with session.get(target_url, headers={"User-Agent": "ParthAI-Scanner/1.0"}, allow_redirects=False, timeout=5) as response:
                        if response.status == 200:
                            content_type = response.headers.get("Content-Type", "")
                            if "text/html" not in content_type.lower():
                                findings.append(self._make_finding(
                                    severity="critical",
                                    category="A05:2021 - Security Misconfiguration",
                                    finding=f"Exposed Sensitive File ({desc})",
                                    affected_url=target_url,
                                    description=f"A sensitive file ({path}) was found publicly accessible on the server.",
                                    potential_impact="Attackers can extract API keys, database credentials, or source code.",
                                    recommended_fix="Configure the web server to block access to hidden files and backup extensions.",
                                    owasp_reference="A05:2021 - Security Misconfiguration",
                                    cwe_id="CWE-538",
                                    raw_data={"path": path}
                                ))
            except Exception as exc:
                self.mark_incomplete(exc)

        tasks = [check_path(path, desc) for path, desc in sensitive_paths.items()]
        await asyncio.gather(*tasks)
        
        return findings
