import dns.asyncresolver
from typing import List
from scanner.base import BaseScanner
from api.schemas import Finding

class SubdomainTakeoverScanner(BaseScanner):
    name = "Subdomain Takeover Detector"
    description = "Checks if domain aliases point to dead or unregistered services."

    async def scan(self, url: str, hostname: str, ip: str) -> List[Finding]:
        findings = []
        try:
            answers = await dns.asyncresolver.resolve(hostname, 'CNAME')
            for rdata in answers:
                target = str(rdata.target).rstrip('.')
                
                try:
                    await dns.asyncresolver.resolve(target, 'A')
                except dns.resolver.NXDOMAIN:
                    findings.append(self._make_finding(
                        severity="high",
                        category="A05:2021 - Security Misconfiguration",
                        finding="Potential Subdomain Takeover",
                        affected_url=hostname,
                        description=f"The domain has a CNAME pointing to '{target}', but '{target}' does not resolve (NXDOMAIN).",
                        potential_impact="If the target is a cloud service (AWS, GitHub Pages, etc.), an attacker might register it and take over the subdomain.",
                        recommended_fix="Remove the dangling CNAME record from DNS, or re-register the target service.",
                        owasp_reference="A05:2021 - Security Misconfiguration",
                        cwe_id="CWE-610",
                        raw_data={"cname": target}
                    ))
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
            pass  # no CNAME record, so nothing to take over
        except Exception as exc:
            self.mark_incomplete(exc)
        return findings
