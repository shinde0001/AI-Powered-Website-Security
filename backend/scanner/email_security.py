import dns.asyncresolver
from typing import List
from scanner.base import BaseScanner
from api.schemas import Finding

class EmailSecurityScanner(BaseScanner):
    name = "Email Security (SPF/DMARC) Scanner"
    description = "Checks domain for missing or misconfigured SPF and DMARC records."

    async def scan(self, url: str, hostname: str, ip: str) -> List[Finding]:
        findings = []
        
        # Determine base domain (naive split, could use tldextract for production)
        parts = hostname.split('.')
        if len(parts) > 2:
            base_domain = '.'.join(parts[-2:])
        else:
            base_domain = hostname
            
        # Check SPF
        has_spf = False
        spf_checked = True
        try:
            answers = await dns.asyncresolver.resolve(base_domain, 'TXT')
            for rdata in answers:
                txt = str(rdata).strip('"')
                if "v=spf1" in txt:
                    has_spf = True
                    if "~all" not in txt and "-all" not in txt:
                        findings.append(self._make_finding(
                            severity="medium",
                            category="A05:2021 - Security Misconfiguration",
                            finding="Weak SPF Record",
                            affected_url=base_domain,
                            description=f"The SPF record does not strictly reject unauthorized senders (missing -all or ~all): {txt}",
                            potential_impact="Attackers can spoof emails appearing to come from this domain.",
                            recommended_fix="Update SPF record to include '-all' (fail) or '~all' (softfail).",
                            owasp_reference="A05:2021 - Security Misconfiguration",
                            cwe_id="CWE-358",
                            evidence=f"Domain: {base_domain}\nRecord checked: TXT\nResult: Found weak SPF record: {txt}",
                            confidence="High"
                        ))
                    break
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
            pass  # the record really does not exist
        except Exception as exc:
            spf_checked = False
            self.mark_incomplete(exc)
            
        if spf_checked and not has_spf:
            findings.append(self._make_finding(
                severity="info",
                category="A05:2021 - Security Misconfiguration",
                finding="Missing SPF Record",
                affected_url=base_domain,
                description="No Sender Policy Framework (SPF) record found.",
                potential_impact="Attackers can easily spoof emails from this domain, damaging brand reputation and enabling phishing.",
                recommended_fix="Publish an SPF TXT record listing all authorized email servers.",
                owasp_reference="A05:2021 - Security Misconfiguration",
                cwe_id="CWE-358",
                evidence=f"Domain: {base_domain}\nRecord checked: TXT\nResult: No SPF record starting with v=spf1 found",
                confidence="High"
            ))

        # Check DMARC
        dmarc_domain = f"_dmarc.{base_domain}"
        has_dmarc = False
        dmarc_checked = True
        try:
            answers = await dns.asyncresolver.resolve(dmarc_domain, 'TXT')
            for rdata in answers:
                txt = str(rdata).strip('"')
                if "v=DMARC1" in txt:
                    has_dmarc = True
                    if "p=none" in txt:
                        findings.append(self._make_finding(
                            severity="low",
                            category="A05:2021 - Security Misconfiguration",
                            finding="DMARC Policy is 'none'",
                            affected_url=base_domain,
                            description=f"DMARC is configured but policy is set to 'none' (monitoring only): {txt}",
                            potential_impact="Spoofed emails will not be rejected or quarantined by receivers.",
                            recommended_fix="Gradually move DMARC policy from 'none' to 'quarantine' or 'reject'.",
                            owasp_reference="A05:2021 - Security Misconfiguration",
                            cwe_id="CWE-358",
                            evidence=f"Domain: {dmarc_domain}\nRecord checked: TXT\nResult: Found DMARC with p=none: {txt}",
                            confidence="High"
                        ))
                    break
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
            pass  # the record really does not exist
        except Exception as exc:
            dmarc_checked = False
            self.mark_incomplete(exc)
            
        if dmarc_checked and not has_dmarc:
            findings.append(self._make_finding(
                severity="info",
                category="A05:2021 - Security Misconfiguration",
                finding="Missing DMARC Record",
                affected_url=base_domain,
                description="No Domain-based Message Authentication, Reporting, and Conformance (DMARC) record found.",
                potential_impact="Without DMARC, it is harder to prevent email spoofing and phishing attacks.",
                recommended_fix="Publish a DMARC record to enforce SPF and DKIM policies.",
                owasp_reference="A05:2021 - Security Misconfiguration",
                cwe_id="CWE-358",
                evidence=f"Domain: {dmarc_domain}\nRecord checked: TXT\nResult: No DMARC record starting with v=DMARC1 found",
                confidence="High"
            ))

        return findings
