"""Application configuration — loads env vars and defines constants."""

import os
from pathlib import Path
from dotenv import load_dotenv

# Load .env from backend directory
_env_path = Path(__file__).parent / ".env"
load_dotenv(_env_path, override=True)


# --- API Keys ---
GEMINI_API_KEY = os.getenv("GEMINI_API_KEY", "").strip()
GEMINI_CONFIGURED = bool(GEMINI_API_KEY) and GEMINI_API_KEY != "your-gemini-api-key-here"
if not GEMINI_CONFIGURED:
    print("[WARNING] GEMINI_API_KEY not set. AI solutions will use fallback mode.")

GEMINI_MODEL = "gemini-flash-lite-latest"

# --- Server ---
FRONTEND_ORIGIN = os.getenv("FRONTEND_ORIGIN", "http://localhost:5173")

# --- Scan Limits ---
MAX_URL_LENGTH = 2048
SCANNER_TIMEOUT_SECONDS = 30
MAX_CONCURRENT_SCANNERS = 4

# --- Scoring ---
SCORE_PENALTY_CRITICAL = 25
SCORE_PENALTY_HIGH = 15
SCORE_PENALTY_MEDIUM = 8
SCORE_PENALTY_LOW = 3
SCORE_PENALTY_INFO = 0

# --- Scan Scopes ---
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
BLOCKED_HOSTS = ["localhost", "metadata.google.internal"]
ALLOWED_SCHEMES = ["http", "https"]
