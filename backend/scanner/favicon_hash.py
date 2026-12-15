import aiohttp
from utils.safe_http import safe_session
import mmh3
import codecs
import base64
from typing import List
from scanner.base import BaseScanner
from api.schemas import Finding

class FaviconHashScanner(BaseScanner):
    name = "Favicon Fingerprinting (MurmurHash)"
    description = "Calculates the MurmurHash3 of the favicon to detect hidden backend frameworks."

    async def scan(self, url: str, hostname: str, ip: str) -> List[Finding]:
        findings = []
        
        # Dictionary of known favicon hashes (MurmurHash3)
        # Hackers use this to identify servers even if headers are hidden
        KNOWN_HASHES = {
            116323821: ("Spring Boot", "A popular Java framework."),
            81586312: ("Jenkins", "CI/CD server (High value target)."),
            -1811656598: ("Tomcat", "Apache Tomcat Server."),
            -1588080585: ("React", "React.js Frontend."),
            974360982: ("WordPress", "WordPress CMS."),
            -116248649: ("Django", "Python Web Framework."),
        }
        
        favicon_url = url.rstrip('/') + '/favicon.ico'
        
        try:
            async with safe_session() as session:
                async with session.get(favicon_url, timeout=5) as response:
                    if response.status == 200:
                        content = await response.read()
                        
                        # Calculate Shodan-style MurmurHash3
                        # Shodan converts the file to base64, splits by 76 chars, adds newlines, then hashes
                        b64 = base64.encodebytes(content)
                        favicon_hash = mmh3.hash(b64)
                        
                        # Check against known signatures
                        if favicon_hash in KNOWN_HASHES:
                            framework_name, framework_desc = KNOWN_HASHES[favicon_hash]
                            findings.append(self._make_finding(
                                severity="info",
                                category="Information Gathering",
                                finding=f"Hidden Framework Detected via Favicon: {framework_name}",
                                affected_url=favicon_url,
                                description=f"The favicon's MurmurHash ({favicon_hash}) matches {framework_name}. {framework_desc}",
                                potential_impact="Attackers use favicon hashes to fingerprint the technology stack, even if you hide your HTTP headers.",
                                recommended_fix="Consider replacing default framework favicons with a custom brand logo.",
                                owasp_reference="Information Gathering",
                                cwe_id="CWE-200"
                            ))
                            
        except Exception:
            pass
            
        return findings
