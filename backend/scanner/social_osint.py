import re
from utils.safe_http import safe_session
from typing import List
from scanner.base import BaseScanner
from api.schemas import Finding
from utils.attack_surface import discover

class SocialOSINTScanner(BaseScanner):
    name = "Email & Social Media OSINT"
    description = "Passively extracts exposed email addresses and social media links from public pages."

    async def scan(self, url: str, hostname: str, ip: str) -> List[Finding]:
        findings = []
        
        # Regex patterns
        # Extract emails. Note: This regex is simplified for speed and general use.
        email_pattern = re.compile(r'[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}')
        
        pages_to_scan = (await discover(url, max_pages=3)).pages
        
        if not pages_to_scan:
            self.mark_incomplete("no page could be loaded")

        emails_found = set()
        
        try:
            async with safe_session() as session:
                for page_url in pages_to_scan:
                    try:
                        async with session.get(page_url, headers={"User-Agent": "ParthAI-Scanner/1.0"}, timeout=10) as response:
                            if response.status != 200:
                                continue
                            
                            # Only parse HTML pages
                            content_type = response.headers.get('Content-Type', '')
                            if 'text/html' not in content_type:
                                continue
                                
                            text = await response.text()
                            
                            # Find emails
                            matches = email_pattern.findall(text)
                            for match in matches:
                                # Filter out common false positives (e.g., placeholder emails or image names)
                                match_lower = match.lower()
                                if not match_lower.endswith(('.png', '.jpg', '.jpeg', '.gif', '.svg', '.webp')):
                                    if "sentry" not in match_lower and "example" not in match_lower:
                                        emails_found.add(match_lower)
                                        
                    except Exception as exc:
                        self.mark_incomplete(exc)
                        continue
                        
        except Exception as exc:
            self.mark_incomplete(exc)
            
        if emails_found:
            email_list = ", ".join(list(emails_found)[:5]) # Show up to 5 emails
            if len(emails_found) > 5:
                email_list += f" (and {len(emails_found) - 5} more...)"
                
            findings.append(self._make_finding(
                severity="info",
                category="Information Gathering",
                finding="Exposed Email Addresses Detected",
                affected_url=url,
                description=f"Found {len(emails_found)} email addresses exposed in the public HTML source: {email_list}.",
                potential_impact="Exposed email addresses are highly valuable to attackers for crafting targeted Spear Phishing campaigns against employees.",
                recommended_fix="Consider obfuscating email addresses on public pages or using contact forms instead of raw `mailto:` links.",
                owasp_reference="Information Gathering",
                cwe_id=None
            ))
            
        return findings
