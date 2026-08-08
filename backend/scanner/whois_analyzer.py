import whois
import asyncio
from datetime import datetime, timezone
from typing import List
from scanner.base import BaseScanner
from api.schemas import Finding

class WHOISAnalyzerScanner(BaseScanner):
    name = "Domain WHOIS & Expiry Analyzer"
    description = "Checks domain registration details and expiration dates."

    async def scan(self, url: str, hostname: str, ip: str) -> List[Finding]:
        findings = []
        
        # Only run on root domains (e.g., example.com, not sub.example.com or IPs)
        parts = hostname.split('.')
        if len(parts) > 2 and parts[-1].isalpha():
            base_domain = '.'.join(parts[-2:])
        else:
            base_domain = hostname

        # Skip raw IP addresses
        if all(part.isdigit() for part in base_domain.split('.')):
            return findings

        def _get_whois():
            try:
                # python-whois library call
                return whois.whois(base_domain)
            except Exception:
                return None

        try:
            domain_info = await asyncio.to_thread(_get_whois)
            
            if domain_info and domain_info.expiration_date:
                # Sometimes expiration_date is a list if there are multiple records
                exp_date = domain_info.expiration_date
                if isinstance(exp_date, list):
                    exp_date = exp_date[0]
                    
                if isinstance(exp_date, datetime):
                    # Make offset-naive for comparison
                    exp_date = exp_date.replace(tzinfo=None)
                    now = datetime.now().replace(tzinfo=None)
                    
                    days_remaining = (exp_date - now).days
                    
                    if days_remaining < 0:
                        findings.append(self._make_finding(
                            severity="critical",
                            category="Information Gathering",
                            finding="Domain Name Expired",
                            affected_url=base_domain,
                            description=f"The domain name expired {abs(days_remaining)} days ago.",
                            potential_impact="Attackers can purchase the expired domain and take over the website, emails, and brand identity.",
                            recommended_fix="Renew the domain registration with your registrar immediately.",
                            owasp_reference="Information Gathering",
                            cwe_id=None
                        ))
                    elif days_remaining < 30:
                        findings.append(self._make_finding(
                            severity="high",
                            category="Information Gathering",
                            finding="Domain Expiring Soon",
                            affected_url=base_domain,
                            description=f"The domain name expires in {days_remaining} days (on {exp_date.strftime('%Y-%m-%d')}).",
                            potential_impact="If the domain expires, it can be purchased by a malicious actor leading to complete takeover.",
                            recommended_fix="Enable auto-renew with your domain registrar or manually renew the domain.",
                            owasp_reference="Information Gathering",
                            cwe_id=None
                        ))
                    else:
                        findings.append(self._make_finding(
                            severity="info",
                            category="Information Gathering",
                            finding="Domain Registration Secure",
                            affected_url=base_domain,
                            description=f"The domain name expires in {days_remaining} days.",
                            potential_impact="None. The domain is actively maintained.",
                            recommended_fix="Keep domain contact information private to prevent social engineering.",
                            owasp_reference="Information Gathering",
                            cwe_id=None,
                            status="Informational"
                        ))
                        
        except Exception:
            pass
            
        return findings
