import aiohttp
from typing import List
from scanner.base import BaseScanner
from api.schemas import Finding

class WAFDetectorScanner(BaseScanner):
    name = "Web Application Firewall (WAF) Detector"
    description = "Detects the presence of WAFs or CDNs protecting the application."

    async def scan(self, url: str, hostname: str, ip: str) -> List[Finding]:
        findings = []
        try:
            async with aiohttp.ClientSession() as session:
                async with session.get(url, timeout=10) as response:
                    headers = {k.lower(): v.lower() for k, v in response.headers.items()}
                    cookies = response.cookies
                    
                    waf_name = None
                    
                    # Check for Cloudflare
                    if 'cf-ray' in headers or 'cloudflare' in headers.get('server', ''):
                        waf_name = "Cloudflare"
                    elif '__cfduid' in cookies or 'cf_clearance' in cookies:
                        waf_name = "Cloudflare"
                        
                    # Check for AWS WAF / CloudFront
                    elif 'x-amz-cf-id' in headers or 'cloudfront' in headers.get('via', ''):
                        waf_name = "AWS WAF / CloudFront"
                        
                    # Check for Sucuri
                    elif 'x-sucuri-id' in headers or 'sucuri' in headers.get('server', ''):
                        waf_name = "Sucuri WAF"
                        
                    # Check for Akamai
                    elif 'akamai' in headers.get('server', '') or 'x-akamai-transformed' in headers:
                        waf_name = "Akamai"
                        
                    # Check for Imperva / Incapsula
                    elif 'x-iinfo' in headers or 'incapsula' in headers.get('x-cdn', ''):
                        waf_name = "Imperva / Incapsula"
                        
                    if waf_name:
                        findings.append(self._make_finding(
                            severity="info",
                            category="Information Gathering",
                            finding=f"WAF/CDN Detected: {waf_name}",
                            affected_url=url,
                            description=f"The application appears to be protected by {waf_name}.",
                            potential_impact="Indicates an active security perimeter. Attackers will need to bypass the WAF before reaching the origin server.",
                            recommended_fix="Ensure the origin server IP is hidden and only accepts traffic from the WAF IP ranges to prevent direct attacks.",
                            owasp_reference="Information Gathering",
                            cwe_id=None
                        ))
                    else:
                        findings.append(self._make_finding(
                            severity="medium",
                            category="A05:2021 - Security Misconfiguration",
                            finding="No WAF/CDN Detected",
                            affected_url=url,
                            description="Could not detect a Web Application Firewall (WAF) or CDN protecting the site.",
                            potential_impact="The origin server may be directly exposed to DDoS attacks, malicious bots, and zero-day exploits.",
                            recommended_fix="Implement a WAF (like Cloudflare, AWS WAF, or Sucuri) to filter malicious traffic before it hits the server.",
                            owasp_reference="A05:2021",
                            cwe_id="CWE-16"
                        ))

        except Exception:
            pass
        return findings
