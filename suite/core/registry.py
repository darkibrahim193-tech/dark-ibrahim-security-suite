"""Tool registry for the DARK IBRAHIM SECURITY SUITE v4.0.4.

Each entry describes one of the 17 bundled tools. The tool sources live
verbatim under suite/modules/<slug>/ — this registry only points at them.
"""

from __future__ import annotations

VERSION = "4.0.4"
GITHUB_ORG = "darkibrahim193-tech"
BASE_URL = f"https://github.com/{GITHUB_ORG}"

# slug, display name, one-line description, entry file,
# run mode ("python" | "bash-installer" | "flask-app"), category, repo name.
TOOLS = [
    {
        "slug": "ssl-inspector",
        "name": "SSL-INSPECTOR",
        "description": "Inspect SSL/TLS certificates and configuration of any host.",
        "entry": "ssl_inspector.py",
        "mode": "python",
        "category": "SSL / TLS",
        "repo": "ssl-inspector",
    },
    {
        "slug": "phish_guard",
        "name": "PHISH-GUARD",
        "description": "Detect phishing URLs with heuristic and homograph checks.",
        "entry": "phish_guard.py",
        "mode": "python",
        "category": "Phishing Defence",
        "repo": "phish_guard",
    },
    {
        "slug": "dark_ibrahim_b64",
        "name": "DARK IBRAHIM Base64 Toolkit",
        "description": "Encode, decode and analyse Base64 data from text, files or stdin.",
        "entry": "dark_ibrahim_b64.py",
        "mode": "python",
        "category": "Encoding",
        "repo": "dark_ibrahim_b64",
    },
    {
        "slug": "DARK-JWT-INSPECTOR",
        "name": "DARK-JWT-INSPECTOR",
        "description": "Decode, inspect and test JSON Web Tokens for weak security.",
        "entry": "main.py",
        "mode": "python",
        "category": "Web Security",
        "repo": "DARK-JWT-INSPECTOR",
    },
    {
        "slug": "dark_recon_suite",
        "name": "DARK RECON SUITE",
        "description": "Reconnaissance toolkit: IP intel, network monitor and Wi-Fi checks.",
        "entry": "dark_recon_suite.py",
        "mode": "python",
        "category": "Reconnaissance",
        "repo": "dark_recon_suite",
    },
    {
        "slug": "dark_network_scanner",
        "name": "DARK NETWORK SCANNER",
        "description": "Discover hosts, scan ports and report on your local network.",
        "entry": "dark_network_scanner.py",
        "mode": "python",
        "category": "Network",
        "repo": "dark_network_scanner",
    },
    {
        "slug": "dark_prompt_studio",
        "name": "DARK PROMPT STUDIO",
        "description": "Build, refine and package security prompts and prompt packs.",
        "entry": "dark_prompt_studio.py",
        "mode": "python",
        "category": "Prompting",
        "repo": "dark_prompt_studio",
    },
    {
        "slug": "dark-ibrahim-toolkit",
        "name": "DARK IBRAHIM Bug Bounty Toolkit",
        "description": "Bug bounty toolkit with recon modules and wordlists.",
        "entry": "darkrecon.py",
        "mode": "python",
        "category": "Bug Bounty",
        "repo": "dark-ibrahim-toolkit",
    },
    {
        "slug": "ibrahim-security-framework",
        "name": "IBRAHIM SECURITY FRAMEWORK (ISF)",
        "description": "All-in-one framework: 20 modules for network, OSINT, web and system checks.",
        "entry": "main.py",
        "mode": "python",
        "category": "Framework",
        "repo": "ibrahim-security-framework",
    },
    {
        "slug": "dark-ibrahim-insta-eye",
        "name": "DARK IBRAHIM INSTA EYE",
        "description": "Look up public Instagram profile information (no password needed).",
        "entry": "main.py",
        "mode": "python",
        "category": "OSINT",
        "repo": "dark-ibrahim-insta-eye",
    },
    {
        "slug": "dark-ibrahim-recon-suite",
        "name": "DARK IBRAHIM RECON SUITE",
        "description": "Install the recon toolset on Kali Linux (needs sudo).",
        "entry": "install.sh",
        "mode": "bash-installer",
        "category": "Reconnaissance",
        "repo": "dark-ibrahim-recon-suite",
    },
    {
        "slug": "dark-http-headers-scanner",
        "name": "DARK HTTP SECURITY HEADERS SCANNER",
        "description": "Scan a website's HTTP security headers and score them 0-100 (web dashboard).",
        "entry": "main.py",
        "mode": "flask-app",
        "category": "Web Security",
        "repo": "dark-http-headers-scanner",
    },
    {
        "slug": "dark-ibrahim-http-headers-scanner",
        "name": "DARK IBRAHIM HTTP SECURITY HEADERS SCANNER",
        "description": "Scan a website's HTTP security headers from the terminal.",
        "entry": "main.py",
        "mode": "python",
        "category": "Web Security",
        "repo": "dark-ibrahim-http-headers-scanner",
    },
    {
        "slug": "dark-ibrahim-cors-checker",
        "name": "DARK IBRAHIM CORS MISCONFIGURATION CHECKER",
        "description": "Check a website for CORS misconfigurations.",
        "entry": "main.py",
        "mode": "python",
        "category": "Web Security",
        "repo": "dark-ibrahim-cors-checker",
    },
    {
        "slug": "dark-cors-inspector",
        "name": "DARK CORS INSPECTOR",
        "description": "Deep CORS inspection with preflight analysis and risk scoring.",
        "entry": "main.py",
        "mode": "python",
        "category": "Web Security",
        "repo": "dark-cors-inspector",
    },
    {
        "slug": "dark-cookie-flags-analyzer",
        "name": "COOKIE FLAGS ANALYZER",
        "description": "Analyse cookie security flags (Secure, HttpOnly, SameSite) and score them.",
        "entry": "main.py",
        "mode": "python",
        "category": "Web Security",
        "repo": "dark-cookie-flags-analyzer",
    },
    {
        "slug": "dark-subdomain-enumerator",
        "name": "SUBDOMAIN ENUMERATOR",
        "description": "Enumerate subdomains passively via certificate transparency logs.",
        "entry": "main.py",
        "mode": "python",
        "category": "Reconnaissance",
        "repo": "dark-subdomain-enumerator",
    },
]


def repo_url(tool: dict) -> str:
    """GitHub URL of a tool's own repository."""
    return f"{BASE_URL}/{tool['repo']}"


def get_tool(slug: str) -> dict | None:
    """Return the registry entry for a slug, or None if unknown."""
    for tool in TOOLS:
        if tool["slug"] == slug:
            return tool
    return None


def list_tools() -> list[dict]:
    """Return all registered tools in menu order."""
    return list(TOOLS)
