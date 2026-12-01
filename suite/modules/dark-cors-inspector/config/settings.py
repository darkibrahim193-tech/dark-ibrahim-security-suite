"""DARK CORS INSPECTOR — central settings.

Single source of truth for version, identity, network defaults and
scoring. Every module imports from here so the tool stays consistent.
"""

__version__ = "4.0.4"
__author__ = "DARK IBRAHIM"
__title__ = "Bug Bounty Hunter & Cyber Security Expert"

GITHUB_URL = "https://github.com/darkibrahim193-tech"
GITHUB_REPO = "https://github.com/darkibrahim193-tech/dark-cors-inspector"
TELEGRAM_URL = "https://t.me/Hunter_1B4H14"
TELEGRAM_USER = "@Hunter_1B4H14"

USER_AGENT = "DARK-CORS-INSPECTOR/4.0.4"

# Network defaults
DEFAULT_TIMEOUT = 10.0        # seconds per request
DEFAULT_DELAY = 0.2           # seconds between probes (rate limiting)
DEFAULT_THREADS = 1
MAX_WORKERS = 5               # hard cap on concurrent threads
MAX_REDIRECTS = 5             # max redirect hops followed
MAX_URL_LENGTH = 2048

# Risk scoring: score starts at 100, each finding deducts its weight.
SEVERITY_ORDER = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}
SEVERITY_DEDUCTIONS = {"CRITICAL": 40, "HIGH": 25, "MEDIUM": 15, "LOW": 5, "INFO": 0}

# Methods that must never be open to untrusted origins via preflight.
RISKY_METHODS = {"PUT", "DELETE", "PATCH"}
# Headers whose exposure via preflight is dangerous.
RISKY_HEADERS = {"AUTHORIZATION", "COOKIE", "X-API-KEY", "*"}

# Origins used as attack probes (never sent to any other party).
EVIL_ORIGIN = "https://evil.com"
NULL_ORIGIN = "null"

# Headers that must never be stored in a report.
SENSITIVE_HEADERS = {"authorization", "cookie", "set-cookie", "proxy-authorization"}
