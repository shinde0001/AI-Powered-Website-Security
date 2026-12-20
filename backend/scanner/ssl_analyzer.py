import ssl
import socket
import asyncio
from typing import List
from scanner.base import BaseScanner
from api.schemas import Finding

class SSLAnalyzerScanner(BaseScanner):
    name = "SSL/TLS Analyzer"
    description = "Checks SSL certificate validity, TLS versions, and expiration dates."

    async def scan(self, url: str, hostname: str, ip: str) -> List[Finding]:
        findings = []
        if not url.startswith("https://"):
            return findings
            
        def _check_ssl():
            context = ssl.create_default_context()
            # Wrap the socket
            with socket.create_connection((ip, 443), timeout=10) as sock:
                with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                    version = ssock.version()
                    cert = ssock.getpeercert()
                    return version, cert
                    
        try:
            # Run blocking socket code in an executor to avoid blocking the asyncio event loop
            version, cert = await asyncio.to_thread(_check_ssl)
            
            # Check TLS Version
            if version in ["TLSv1", "TLSv1.1"]:
                findings.append(self._make_finding(
                    severity="high",
                    category="A02:2021 - Cryptographic Failures",
                    finding=f"Outdated TLS Version ({version})",
                    affected_url=url,
                    description=f"The server is using an outdated TLS protocol version: {version}.",
                    potential_impact="Traffic may be vulnerable to interception or decryption.",
                    recommended_fix="Disable TLS 1.0 and 1.1. Require TLS 1.2 or 1.3.",
                    owasp_reference="A02:2021 - Cryptographic Failures",
                    cwe_id="CWE-326"
                ))

            # Check Certificate Expiration
            if cert and "notAfter" in cert:
                import datetime
                expiry_str = cert["notAfter"]
                # Format: 'May  5 23:59:59 2024 GMT'
                try:
                    expiry_date = datetime.datetime.strptime(expiry_str, "%b %d %H:%M:%S %Y %Z")
                    days_remaining = (expiry_date - datetime.datetime.utcnow()).days
                    
                    if days_remaining < 0:
                        findings.append(self._make_finding(
                            severity="critical",
                            category="A02:2021 - Cryptographic Failures",
                            finding="SSL Certificate Expired",
                            affected_url=url,
                            description=f"The SSL certificate expired {abs(days_remaining)} days ago.",
                            potential_impact="Browsers will block users from visiting the site, causing complete loss of trust and traffic.",
                            recommended_fix="Renew and install a valid SSL certificate immediately.",
                            owasp_reference="A02:2021",
                            cwe_id="CWE-295"
                        ))
                    elif days_remaining < 30:
                        findings.append(self._make_finding(
                            severity="medium",
                            category="A02:2021 - Cryptographic Failures",
                            finding="SSL Certificate Expiring Soon",
                            affected_url=url,
                            description=f"The SSL certificate expires in {days_remaining} days.",
                            potential_impact="If the certificate is not renewed, the site will become inaccessible to users.",
                            recommended_fix="Configure automated SSL renewal (e.g., Certbot/Let's Encrypt) or manually renew the certificate.",
                            owasp_reference="A02:2021",
                            cwe_id="CWE-295"
                        ))
                except Exception:
                    pass
        except ssl.SSLError as e:
            findings.append(self._make_finding(
                severity="critical",
                category="A02:2021 - Cryptographic Failures",
                finding="SSL Certificate Error",
                affected_url=url,
                description=f"The server has an invalid SSL certificate. Error: {str(e)}",
                potential_impact="Users may face security warnings, and traffic can be intercepted.",
                recommended_fix="Renew or correctly configure the SSL/TLS certificate.",
                owasp_reference="A02:2021 - Cryptographic Failures",
                cwe_id="CWE-295"
            ))
        except Exception as exc:
            self.mark_incomplete(exc)
            
        return findings
