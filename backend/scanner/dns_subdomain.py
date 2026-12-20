import dns.asyncresolver
import dns.zone
import dns.query
import asyncio
from typing import List
from scanner.base import BaseScanner
from api.schemas import Finding

from utils.validators import is_blocked_ip


class DNSSubdomainScanner(BaseScanner):
    name = "DNS Zone Transfer (AXFR) Detector"
    description = "Checks if DNS servers allow unauthorized zone transfers."

    async def scan(self, url: str, hostname: str, ip: str) -> List[Finding]:
        findings = []
        
        parts = hostname.split('.')
        if len(parts) > 2:
            base_domain = '.'.join(parts[-2:])
        else:
            base_domain = hostname
            
        try:
            # 1. Get NS records
            ns_answers = await dns.asyncresolver.resolve(base_domain, 'NS')
            nameservers = [str(rdata.target) for rdata in ns_answers]
            
            # 2. Attempt AXFR on first NS
            if nameservers:
                ns_target = nameservers[0]
                ns_ip = await dns.asyncresolver.resolve(ns_target, 'A')
                ns_address = str(ns_ip[0])
                if is_blocked_ip(ns_address):  # a site could point its NS record at an internal host
                    ns_address = None
                
                def try_axfr():
                    try:
                        z = dns.zone.from_xfr(dns.query.xfr(ns_address, base_domain, timeout=3))
                        return bool(z)
                    except Exception:
                        return False

                zone_transferred = bool(ns_address) and await asyncio.to_thread(try_axfr)
                
                if zone_transferred:
                    findings.append(self._make_finding(
                        severity="high",
                        category="A05:2021 - Security Misconfiguration",
                        finding="DNS Zone Transfer Allowed",
                        affected_url=base_domain,
                        description=f"The nameserver '{ns_target}' allows unauthorized AXFR zone transfers.",
                        potential_impact="Attackers can download the entire DNS zone file, revealing internal network topology and hidden subdomains.",
                        recommended_fix="Configure the DNS server to only allow zone transfers to trusted secondary nameservers.",
                        owasp_reference="A05:2021 - Security Misconfiguration",
                        cwe_id="CWE-16"
                    ))
                    
            # 3. Certificate Transparency OSINT (crt.sh)
            from utils.safe_http import safe_session
            async with safe_session() as session:
                crt_url = f"https://crt.sh/?q=%25.{base_domain}&output=json"
                async with session.get(crt_url, timeout=10) as resp:
                    if resp.status == 200:
                        data = await resp.json()
                        subdomains = set()
                        for entry in data:
                            name = entry.get("name_value", "").lower()
                            if not name.startswith("*"):
                                subdomains.add(name)
                        
                        if len(subdomains) > 0:
                            findings.append(self._make_finding(
                                severity="info",
                                category="Information Gathering",
                                finding="Subdomains Discovered via OSINT",
                                affected_url=base_domain,
                                description=f"Found {len(subdomains)} subdomains in public Certificate Transparency logs.",
                                potential_impact="Attackers can use these subdomains to find forgotten, vulnerable, or staging environments.",
                                recommended_fix="Ensure all subdomains are actively maintained, monitored, and behind security perimeters.",
                                owasp_reference="Information Gathering",
                                cwe_id=None
                            ))
                    else:
                        self.mark_incomplete(f"crt.sh returned {resp.status}")

        except Exception as exc:
            self.mark_incomplete(exc)
        return findings
