"""Application configuration — loads env vars and defines constants."""

import os
from pathlib import Path
from dotenv import load_dotenv

# Load .env from backend directory
_env_path = Path(__file__).parent / ".env"
load_dotenv(_env_path, override=True)


# --- API Keys ---
GEMINI_API_KEY = os.getenv("GEMINI_API_KEY", "").strip()
if not GEMINI_API_KEY or GEMINI_API_KEY == "your-gemini-api-key-here":
    print("[WARNING] GEMINI_API_KEY not set. AI solutions will be unavailable.")

GEMINI_MODEL = "gemini-flash-lite-latest"

# --- Server ---
BACKEND_HOST = "0.0.0.0"
BACKEND_PORT = 8000
FRONTEND_ORIGIN = os.getenv("FRONTEND_ORIGIN", "http://localhost:5173")

# --- Scan Limits ---
MAX_URL_LENGTH = 2048
SCANNER_TIMEOUT_SECONDS = 30
TOTAL_SCAN_TIMEOUT_SECONDS = 300  # 5 minutes
MAX_CONCURRENT_SCANNERS = 4
MAX_SCANS_PER_MINUTE = 5
MAX_REQUEST_BODY_BYTES = 4096

# --- Scoring ---
SCORE_PENALTY_CRITICAL = 25
SCORE_PENALTY_HIGH = 15
SCORE_PENALTY_MEDIUM = 8
SCORE_PENALTY_LOW = 3
SCORE_PENALTY_INFO = 0

# --- Scan Scopes ---
SCAN_SCOPE_QUICK = "quick"
SCAN_SCOPE_STANDARD = "standard"
SCAN_SCOPE_DEEP = "deep"

QUICK_SCANNERS = [
    "http_headers",
    "ssl_analyzer",
    "cookie_analyzer",
    "csp_analyzer",
    "cors_checker",
]

STANDARD_SCANNERS = QUICK_SCANNERS + [
    "clickjacking",
    "xss_detector",
    "sqli_detector",
    "input_validator",
    "open_redirect",
    "error_exposure",
    "port_scanner",
    "dns_subdomain",
    "email_security",
    "server_fingerprint",
    "subdomain_takeover",
]

DEEP_SCANNERS = STANDARD_SCANNERS + [
    "csrf_checker",
    "auth_session",
    "access_control",
    "file_upload",
    "directory_listing",
    "http_methods",
    "cms_detector",
    "sensitive_exposure",
    "misconfig_detector",
    "api_security",
    "dependency_vuln",
    "outdated_software",
    "password_policy",
    "broken_links",
    "performance_review",
    "robots_sitemap",
    "rate_limit_detector",
    "waf_detector",
    "whois_analyzer",
    "favicon_hash",
    "social_osint",
    "nuclei_engine",
]

# --- SSRF Protection ---
BLOCKED_IP_PREFIXES = [
    "127.", "10.", "0.",
    "169.254.", "192.168.",
]
BLOCKED_IP_RANGES_CIDR = [
    "172.16.0.0/12",
]
BLOCKED_HOSTS = ["localhost", "metadata.google.internal"]
ALLOWED_SCHEMES = ["http", "https"]
