import asyncio
from datetime import datetime, timezone
from typing import List, Dict, Type

from api.schemas import ScanScope, Finding, ScanStatus
from config import QUICK_SCANNERS, STANDARD_SCANNERS, DEEP_SCANNERS, MAX_CONCURRENT_SCANNERS, SCANNER_TIMEOUT_SECONDS
from scanner.base import BaseScanner

# Import scanners
from scanner.http_headers import HTTPHeadersScanner
from scanner.cookie_analyzer import CookieAnalyzerScanner
from scanner.cors_checker import CORSCheckerScanner
from scanner.csp_analyzer import CSPAnalyzerScanner
from scanner.clickjacking import ClickjackingScanner
from scanner.ssl_analyzer import SSLAnalyzerScanner
from scanner.xss_detector import XSSDetectorScanner
from scanner.sqli_detector import SQLiDetectorScanner
from scanner.open_redirect import OpenRedirectScanner
from scanner.input_validator import InputValidatorScanner
from scanner.error_exposure import ErrorExposureScanner
from scanner.server_fingerprint import ServerFingerprintScanner
from scanner.email_security import EmailSecurityScanner
from scanner.subdomain_takeover import SubdomainTakeoverScanner
from scanner.dns_subdomain import DNSSubdomainScanner
from scanner.port_scanner import PortScanner
from scanner.nuclei_engine import NucleiEngineScanner
from scanner.http_methods import HTTPMethodsScanner
from scanner.sensitive_exposure import SensitiveExposureScanner
from scanner.robots_sitemap import RobotsSitemapScanner
from scanner.directory_listing import DirectoryListingScanner
from scanner.rate_limit_detector import RateLimitDetectorScanner
from scanner.access_control import AccessControlScanner
from scanner.api_security import APISecurityScanner
from scanner.cms_detector import CMSDetectorScanner
from scanner.broken_links import BrokenLinksScanner
from scanner.password_policy import PasswordPolicyScanner
from scanner.file_upload import FileUploadScanner
from scanner.csrf_checker import CSRFCheckerScanner
from scanner.auth_session import AuthSessionScanner
from scanner.misconfig_detector import MisconfigDetectorScanner
from scanner.dependency_vuln import DependencyVulnScanner
from scanner.outdated_software import OutdatedSoftwareScanner
from scanner.performance_review import PerformanceReviewScanner
from scanner.waf_detector import WAFDetectorScanner
from scanner.whois_analyzer import WHOISAnalyzerScanner
from scanner.favicon_hash import FaviconHashScanner
from scanner.social_osint import SocialOSINTScanner

# Map scanner ID to class
SCANNER_REGISTRY: Dict[str, Type[BaseScanner]] = {
    "http_headers": HTTPHeadersScanner,
    "cookie_analyzer": CookieAnalyzerScanner,
    "cors_checker": CORSCheckerScanner,
    "csp_analyzer": CSPAnalyzerScanner,
    "clickjacking": ClickjackingScanner,
    "ssl_analyzer": SSLAnalyzerScanner,
    "xss_detector": XSSDetectorScanner,
    "sqli_detector": SQLiDetectorScanner,
    "input_validator": InputValidatorScanner,
    "open_redirect": OpenRedirectScanner,
    "error_exposure": ErrorExposureScanner,
    "server_fingerprint": ServerFingerprintScanner,
    "email_security": EmailSecurityScanner,
    "subdomain_takeover": SubdomainTakeoverScanner,
    "dns_subdomain": DNSSubdomainScanner,
    "port_scanner": PortScanner,
    "http_methods": HTTPMethodsScanner,
    "sensitive_exposure": SensitiveExposureScanner,
    "robots_sitemap": RobotsSitemapScanner,
    "directory_listing": DirectoryListingScanner,
    "rate_limit_detector": RateLimitDetectorScanner,
    "access_control": AccessControlScanner,
    "api_security": APISecurityScanner,
    "cms_detector": CMSDetectorScanner,
    "broken_links": BrokenLinksScanner,
    "password_policy": PasswordPolicyScanner,
    "file_upload": FileUploadScanner,
    "csrf_checker": CSRFCheckerScanner,
    "auth_session": AuthSessionScanner,
    "misconfig_detector": MisconfigDetectorScanner,
    "dependency_vuln": DependencyVulnScanner,
    "outdated_software": OutdatedSoftwareScanner,
    "performance_review": PerformanceReviewScanner,
    "waf_detector": WAFDetectorScanner,
    "whois_analyzer": WHOISAnalyzerScanner,
    "favicon_hash": FaviconHashScanner,
    "social_osint": SocialOSINTScanner,
    "nuclei_engine": NucleiEngineScanner,
}

class ScanOrchestrator:
    def __init__(self, url: str, hostname: str, ip: str, scope: ScanScope):
        self.url = url
        self.hostname = hostname
        self.ip = ip
        self.scope = scope
        self.findings: List[Finding] = []
        self.completed: List[str] = []
        self.failed: List[str] = []
        self.skipped: List[str] = []
        
    async def run(self):
        if self.scope == ScanScope.QUICK:
            scanner_ids = QUICK_SCANNERS
        elif self.scope == ScanScope.STANDARD:
            scanner_ids = STANDARD_SCANNERS
        else:
            scanner_ids = DEEP_SCANNERS
            
        # Filter to only implemented scanners for now
        active_scanners = []
        for sid in scanner_ids:
            if sid in SCANNER_REGISTRY:
                active_scanners.append(sid)
            else:
                self.skipped.append(sid)
        
        semaphore = asyncio.Semaphore(MAX_CONCURRENT_SCANNERS)
        
        async def run_scanner(scanner_id: str):
            scanner_class = SCANNER_REGISTRY[scanner_id]
            scanner_instance = scanner_class()
            async with semaphore:
                try:
                    # Run with timeout (Python 3.10 compatible)
                    results = await asyncio.wait_for(
                        scanner_instance.scan(self.url, self.hostname, self.ip),
                        timeout=getattr(scanner_instance, "timeout", SCANNER_TIMEOUT_SECONDS)
                    )
                    self.findings.extend(results)
                    self.completed.append(scanner_instance.name)
                except asyncio.TimeoutError:
                    self.failed.append(f"{scanner_instance.name} (Timeout)")
                except Exception as e:
                    self.failed.append(f"{scanner_instance.name} (Error: {str(e)})")
                    
        tasks = [run_scanner(sid) for sid in active_scanners]
        await asyncio.gather(*tasks, return_exceptions=True)
