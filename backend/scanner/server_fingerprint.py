from utils.safe_http import safe_session
from typing import List
from scanner.base import BaseScanner
from api.schemas import Finding

class ServerFingerprintScanner(BaseScanner):
    name = "Server Fingerprint & Info Leak"
    description = "Detects overly verbose Server and X-Powered-By headers."

    async def scan(self, url: str, hostname: str, ip: str) -> List[Finding]:
        findings = []
        try:
            async with safe_session() as session:
                async with session.get(url, headers={"User-Agent": "ParthAI-Scanner/1.0"}, timeout=10) as response:
                    headers = {k.lower(): v for k, v in response.headers.items()}
                    
                    server = headers.get("server")
                    powered_by = headers.get("x-powered-by")
                    
                    if server and any(char.isdigit() for char in server):
                        # CVE OSINT Engine: Check against known critical versions
                        critical_cves = {
                            "apache/2.4.49": ("CVE-2021-41773", "Path Traversal & RCE"),
                            "apache/2.4.50": ("CVE-2021-42013", "Path Traversal & RCE"),
                            "nginx/1.14.0": ("CVE-2018-16843", "HTTP/2 DoS"),
                            "openssh/8.2p1": ("CVE-2020-15778", "SCP Command Injection")
                        }
                        
                        server_lower = server.lower()
                        cve_found = None
                        cve_name = None
                        for vuln_ver, (cve_id, cve_desc) in critical_cves.items():
                            if vuln_ver in server_lower:
                                cve_found = cve_id
                                cve_name = cve_desc
                                break
                                
                        if cve_found:
                            findings.append(self._make_finding(
                                severity="critical",
                                category="A06:2021 - Vulnerable and Outdated Components",
                                finding=f"CRITICAL: Known Vulnerable Server Version ({cve_found})",
                                affected_url=url,
                                description=f"The server advertises a version ({server}) known to be vulnerable to {cve_name} ({cve_found}).",
                                potential_impact="Immediate compromise of the server, Remote Code Execution (RCE), or Denial of Service.",
                                recommended_fix="Patch the web server to the latest secure version immediately.",
                                owasp_reference="A06:2021",
                                cwe_id="CWE-1104"
                            ))
                        else:
                            findings.append(self._make_finding(
                                severity="low",
                                category="A05:2021 - Security Misconfiguration",
                                finding=f"Verbose Server Header: {server}",
                                affected_url=url,
                                description=f"The server advertises its software version ({server}).",
                                potential_impact="Helps attackers easily identify vulnerable software versions.",
                                recommended_fix="Configure the web server to hide its version information (e.g., ServerTokens Prod in Apache).",
                                owasp_reference="A05:2021 - Security Misconfiguration",
                                cwe_id="CWE-200",
                                status="Informational"
                            ))
                    
                    if powered_by:
                        findings.append(self._make_finding(
                            severity="low",
                            category="A05:2021 - Security Misconfiguration",
                            finding=f"X-Powered-By Header Exposed: {powered_by}",
                            affected_url=url,
                            description=f"The application exposes its underlying framework via X-Powered-By: {powered_by}.",
                            potential_impact="Helps attackers tailor exploits to specific frameworks (e.g., PHP, Express, ASP.NET).",
                            recommended_fix="Remove the X-Powered-By header in the framework or reverse proxy configuration.",
                            owasp_reference="A05:2021 - Security Misconfiguration",
                            cwe_id="CWE-200",
                            status="Informational"
                        ))
        except Exception as exc:
            self.mark_incomplete(exc)
        return findings
