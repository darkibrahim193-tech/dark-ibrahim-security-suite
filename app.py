#!/usr/bin/env python3
"""DARK IBRAHIM SECURITY SUITE — web dashboard (Flask) v4.0.4.

Serves the 17 bundled tools at http://127.0.0.1:5000 (local only).

  /               dashboard — one card per tool
  /tool/<slug>    form page for a tool (GET shows the form, POST runs it)
  /api/run/<slug> POST JSON -> runs the tool, returns its output as JSON
  /health         liveness check

Safety rules enforced here:
  * Every URL input passes through suite.core.ssrf.validate_url
    (public hosts only, every redirect hop re-validated, TLS verify ON).
  * Host inputs pass through validate_host (public only, except the
    network scanner, which may scan the user's own LAN but never
    loopback / link-local / metadata addresses).
  * Per-IP rate limit: 10 run requests per minute.
  * Tool runs are subprocesses with a 60 s timeout, via the shared
    loader (run_tool_capture) — the dashboard never imports tool code.
  * Tools that are interactive-only or installers get a card with
    terminal instructions and NO server-side Run button:
      - ibrahim-security-framework (interactive 20-module menu)
      - dark-ibrahim-toolkit (interactive menu, no CLI run mode)
      - dark-ibrahim-recon-suite (bash installer, needs sudo — never
        run from a web UI)
  * dark-ibrahim-insta-eye: public profile lookup ONLY. The form asks
    for a username and nothing else — it NEVER asks for or stores an
    Instagram password. Login module (menu 7) is not reachable.
  * dark-http-headers-scanner is itself a Flask app; it is NOT nested
    inside this one — the dashboard runs its CLI (main.py <url> --json)
    as a subprocess instead.

No Facebook link anywhere in this dashboard (account banned; a new
account link will only be added when MD shares it).
"""

from __future__ import annotations

import os
import re
import subprocess
import sys
import time
from collections import defaultdict
from pathlib import Path

from flask import Flask, abort, jsonify, render_template, request

sys.path.insert(0, str(Path(__file__).resolve().parent))

VERSION = "4.0.4"
RUN_TIMEOUT = 60          # seconds per tool run
RATE_LIMIT = 10           # run requests per IP per minute
RATE_WINDOW = 60          # seconds
MAX_OUTPUT_CHARS = 20000  # truncation cap for displayed tool output

WEBSITE_URL = "https://darkibrahim193-tech.github.io/"
TELEGRAM_URL = "https://t.me/Hunter_1B4H14"

# ---------------------------------------------------------------------------
# Registry / loader — lazy import so the UI can be built (and tested) even
# if the CLI agent has not finished copying modules yet. Falls back to a
# built-in copy of the registry + a direct subprocess runner.
# ---------------------------------------------------------------------------
try:
    from suite.core.registry import TOOLS as _REGISTRY_TOOLS
    from suite.core.registry import get_tool as _registry_get_tool
    from suite.core.loader import build_command as _build_command
    from suite.core.loader import module_dir as _module_dir
    from suite.core.loader import run_tool_capture as _run_tool_capture
    from suite.core.ssrf import validate_host as _validate_host
    from suite.core.ssrf import validate_url as _validate_url
    _REGISTRY_OK = True
except Exception:  # pragma: no cover - fallback path
    _REGISTRY_OK = False

if not _REGISTRY_OK:  # fallback registry (same 17 tools, same order)
    _REGISTRY_TOOLS = [
        {"slug": "ssl-inspector", "name": "SSL-INSPECTOR",
         "description": "Inspect SSL/TLS certificates and configuration of any host.",
         "entry": "ssl_inspector.py", "mode": "python", "category": "SSL / TLS",
         "repo": "ssl-inspector"},
        {"slug": "phish_guard", "name": "PHISH-GUARD",
         "description": "Detect phishing URLs with heuristic and homograph checks.",
         "entry": "phish_guard.py", "mode": "python", "category": "Phishing Defence",
         "repo": "phish_guard"},
        {"slug": "dark_ibrahim_b64", "name": "DARK IBRAHIM Base64 Toolkit",
         "description": "Encode, decode and analyse Base64 data from text, files or stdin.",
         "entry": "dark_ibrahim_b64.py", "mode": "python", "category": "Encoding",
         "repo": "dark_ibrahim_b64"},
        {"slug": "DARK-JWT-INSPECTOR", "name": "DARK-JWT-INSPECTOR",
         "description": "Decode, inspect and test JSON Web Tokens for weak security.",
         "entry": "main.py", "mode": "python", "category": "Web Security",
         "repo": "DARK-JWT-INSPECTOR"},
        {"slug": "dark_recon_suite", "name": "DARK RECON SUITE",
         "description": "Reconnaissance toolkit: IP intel, network monitor and Wi-Fi checks.",
         "entry": "dark_recon_suite.py", "mode": "python", "category": "Reconnaissance",
         "repo": "dark_recon_suite"},
        {"slug": "dark_network_scanner", "name": "DARK NETWORK SCANNER",
         "description": "Discover hosts, scan ports and report on your local network.",
         "entry": "dark_network_scanner.py", "mode": "python", "category": "Network",
         "repo": "dark_network_scanner"},
        {"slug": "dark_prompt_studio", "name": "DARK PROMPT STUDIO",
         "description": "Build, refine and package security prompts and prompt packs.",
         "entry": "dark_prompt_studio.py", "mode": "python", "category": "Prompting",
         "repo": "dark_prompt_studio"},
        {"slug": "dark-ibrahim-toolkit", "name": "DARK IBRAHIM Bug Bounty Toolkit",
         "description": "Bug bounty toolkit with recon modules and wordlists.",
         "entry": "darkrecon.py", "mode": "python", "category": "Bug Bounty",
         "repo": "dark-ibrahim-toolkit"},
        {"slug": "ibrahim-security-framework", "name": "IBRAHIM SECURITY FRAMEWORK (ISF)",
         "description": "All-in-one framework: 20 modules for network, OSINT, web and system checks.",
         "entry": "main.py", "mode": "python", "category": "Framework",
         "repo": "ibrahim-security-framework"},
        {"slug": "dark-ibrahim-insta-eye", "name": "DARK IBRAHIM INSTA EYE",
         "description": "Look up public Instagram profile information (no password needed).",
         "entry": "main.py", "mode": "python", "category": "OSINT",
         "repo": "dark-ibrahim-insta-eye"},
        {"slug": "dark-ibrahim-recon-suite", "name": "DARK IBRAHIM RECON SUITE",
         "description": "Install the recon toolset on Kali Linux (needs sudo).",
         "entry": "install.sh", "mode": "bash-installer", "category": "Reconnaissance",
         "repo": "dark-ibrahim-recon-suite"},
        {"slug": "dark-http-headers-scanner", "name": "DARK HTTP SECURITY HEADERS SCANNER",
         "description": "Scan a website's HTTP security headers and score them 0-100 (web dashboard).",
         "entry": "main.py", "mode": "flask-app", "category": "Web Security",
         "repo": "dark-http-headers-scanner"},
        {"slug": "dark-ibrahim-http-headers-scanner", "name": "DARK IBRAHIM HTTP SECURITY HEADERS SCANNER",
         "description": "Scan a website's HTTP security headers from the terminal.",
         "entry": "main.py", "mode": "python", "category": "Web Security",
         "repo": "dark-ibrahim-http-headers-scanner"},
        {"slug": "dark-ibrahim-cors-checker", "name": "DARK IBRAHIM CORS MISCONFIGURATION CHECKER",
         "description": "Check a website for CORS misconfigurations.",
         "entry": "main.py", "mode": "python", "category": "Web Security",
         "repo": "dark-ibrahim-cors-checker"},
        {"slug": "dark-cors-inspector", "name": "DARK CORS INSPECTOR",
         "description": "Deep CORS inspection with preflight analysis and risk scoring.",
         "entry": "main.py", "mode": "python", "category": "Web Security",
         "repo": "dark-cors-inspector"},
        {"slug": "dark-cookie-flags-analyzer", "name": "COOKIE FLAGS ANALYZER",
         "description": "Analyse cookie security flags (Secure, HttpOnly, SameSite) and score them.",
         "entry": "main.py", "mode": "python", "category": "Web Security",
         "repo": "dark-cookie-flags-analyzer"},
        {"slug": "dark-subdomain-enumerator", "name": "SUBDOMAIN ENUMERATOR",
         "description": "Enumerate subdomains passively via certificate transparency logs.",
         "entry": "main.py", "mode": "python", "category": "Reconnaissance",
         "repo": "dark-subdomain-enumerator"},
    ]

    def _registry_get_tool(slug):
        for t in _REGISTRY_TOOLS:
            if t["slug"] == slug:
                return t
        return None

    def _module_dir(slug):
        return Path(__file__).resolve().parent / "suite" / "modules" / slug

    def _build_command(slug, argv=None):
        tool = _registry_get_tool(slug)
        if tool is None:
            raise ValueError("Unknown tool: %r" % slug)
        entry = _module_dir(slug) / tool["entry"]
        if not entry.exists():
            raise FileNotFoundError("Entry point not found for %r: %s" % (slug, entry))
        if tool["mode"] == "bash-installer":
            return ["bash", str(entry), *(argv or [])]
        return [sys.executable, str(entry), *(argv or [])]

    def _run_tool_capture(slug, argv=None, timeout=RUN_TIMEOUT):
        cmd = _build_command(slug, argv)
        return subprocess.run(
            cmd, cwd=str(_module_dir(slug)), capture_output=True, text=True,
            timeout=timeout, env={**os.environ, "PYTHONUNBUFFERED": "1"},
        )

    # Minimal SSRF fallback (same rules as suite.core.ssrf).
    import ipaddress
    import socket
    from urllib.parse import urlparse as _urlparse

    def _ip_blocked(ip_str):
        try:
            ip = ipaddress.ip_address(ip_str)
        except ValueError:
            return True
        return (ip.is_private or ip.is_loopback or ip.is_link_local
                or ip.is_multicast or ip.is_reserved or ip.is_unspecified
                or ip in ipaddress.ip_network("100.64.0.0/10"))

    def _resolve_ok(hostname):
        try:
            ip = ipaddress.ip_address(hostname)
            return (not _ip_blocked(str(ip))), None
        except ValueError:
            pass
        try:
            infos = socket.getaddrinfo(hostname, None, proto=socket.IPPROTO_TCP)
        except Exception:  # noqa: BLE001 - any DNS failure fails closed
            return False, "Could not resolve hostname: %s" % hostname
        ips = sorted({i[4][0] for i in infos})
        if not ips:
            return False, "Could not resolve hostname: %s" % hostname
        for ip in ips:
            if _ip_blocked(ip):
                return False, "Hostname %s resolves to blocked address %s" % (hostname, ip)
        return True, None

    def _validate_url(raw_url):
        if raw_url is None:
            return False, "URL is required.", None
        url = str(raw_url).strip()
        if not url:
            return False, "URL is required.", None
        if len(url) > 2048:
            return False, "URL is too long (max 2048 characters).", None
        if "://" not in url:
            url = "https://" + url
        parsed = _urlparse(url)
        if parsed.scheme.lower() not in ("http", "https"):
            return False, "Only http:// and https:// URLs are allowed.", None
        if not parsed.hostname:
            return False, "URL has no hostname.", None
        if parsed.username or parsed.password:
            return False, "URLs with embedded credentials are not allowed.", None
        ok, err = _resolve_ok(parsed.hostname)
        if not ok:
            return False, err, None
        return True, None, parsed._replace(
            scheme=parsed.scheme.lower(), netloc=parsed.netloc.lower(),
            fragment="").geturl()

    def _validate_host(hostname, allow_private=False):
        if hostname is None:
            return False, "Host is required.", None
        host = str(hostname).strip().lower()
        if not host:
            return False, "Host is required.", None
        if "/" in host:
            return False, "CIDR ranges are not accepted here.", None
        bare = host
        if bare.startswith("[") and "]" in bare:
            bare = bare[1:bare.index("]")]
        elif bare.count(":") == 1:
            bare = bare.rsplit(":", 1)[0]
        if allow_private:
            try:
                ip = ipaddress.ip_address(bare)
                if (ip.is_loopback or ip.is_link_local or ip.is_multicast
                        or ip.is_reserved or ip.is_unspecified
                        or str(ip) == "169.254.169.254"):
                    return False, "Blocked IP address: %s" % bare, None
                return True, None, bare
            except ValueError:
                pass
        ok, err = _resolve_ok(bare)
        if not ok:
            return False, err, None
        return True, None, bare


TOOLS = _REGISTRY_TOOLS

# ---------------------------------------------------------------------------
# Web metadata per tool: how it runs from the dashboard.
#   web_mode: "run" (form + Run button) | "terminal" (instructions only)
#             | "install-only" (warning card, no run at all)
#   fields: form fields shown on the tool page.
#   terminal: commands shown for terminal-only / install-only cards.
# ---------------------------------------------------------------------------
TERMINAL_ONLY = {"ibrahim-security-framework", "dark-ibrahim-toolkit"}
INSTALL_ONLY = {"dark-ibrahim-recon-suite"}

WEB_META = {
    "ibrahim-security-framework": {
        "web_mode": "terminal",
        "note": "ISF is an interactive 20-module menu. Run it in a terminal — it cannot run from a web page.",
        "terminal": [
            "cd suite/modules/ibrahim-security-framework",
            "python3 main.py",
        ],
    },
    "dark-ibrahim-toolkit": {
        "web_mode": "terminal",
        "note": "The toolkit is an interactive menu with no non-interactive mode, so it runs in a terminal only.",
        "terminal": [
            "cd suite/modules/dark-ibrahim-toolkit",
            "python3 darkrecon.py",
        ],
    },
    "dark-ibrahim-recon-suite": {
        "web_mode": "install-only",
        "note": "This is a Bash installer that installs system packages with sudo. It is NEVER run from the web dashboard — install it yourself in a terminal, only on a machine you own.",
        "terminal": [
            "cd suite/modules/dark-ibrahim-recon-suite",
            "sudo bash install.sh",
        ],
    },
}

# Form field spec per runnable tool.
# kind: url | domain | host | host_or_url | network_target | username |
#       token | text | textarea | select | checkbox
FIELDS = {
    "ssl-inspector": [
        {"name": "target", "label": "Target host", "kind": "host_or_url",
         "placeholder": "example.com  or  example.com:8443  or  https://example.com",
         "required": True,
         "help": "Public host only — private / loopback addresses are blocked."},
    ],
    "phish_guard": [
        {"name": "url", "label": "URL to check", "kind": "url",
         "placeholder": "https://example.com/login", "required": True,
         "help": "Public URL only — the SSRF guard blocks internal addresses."},
    ],
    "dark_ibrahim_b64": [
        {"name": "mode", "label": "Operation", "kind": "select",
         "options": [("encode", "Encode"), ("decode", "Decode")],
         "required": True, "help": ""},
        {"name": "text", "label": "Text", "kind": "textarea",
         "placeholder": "Type or paste text here…", "required": True, "help": ""},
        {"name": "url_safe", "label": "URL-safe alphabet (- and _)", "kind": "checkbox",
         "required": False, "help": ""},
    ],
    "DARK-JWT-INSPECTOR": [
        {"name": "token", "label": "JWT", "kind": "token",
         "placeholder": "eyJhbGciOi…", "required": True,
         "help": "Your token is sent only to this local dashboard run and is never stored or logged."},
    ],
    "dark_recon_suite": [
        {"name": "command", "label": "Module", "kind": "select",
         "options": [("ip", "IP-Intel — look up an IP / hostname"),
                     ("wifi", "Wi-Fi Recon — current connection (this machine)"),
                     ("netmon", "Net-Monitor — bandwidth / connections (this machine)")],
         "required": True, "help": ""},
        {"name": "target", "label": "IP / hostname (IP-Intel only)", "kind": "host",
         "placeholder": "8.8.8.8  or  example.com", "required": False,
         "help": "Leave empty to look up your own public IP. Public addresses only."},
        {"name": "offline", "label": "Offline only (skip the online geolocation lookup)",
         "kind": "checkbox", "required": False, "help": ""},
    ],
    "dark_network_scanner": [
        {"name": "target", "label": "Target host or network", "kind": "network_target",
         "placeholder": "192.168.1.0/24  or  192.168.1.1  or  example.com",
         "required": True,
         "help": "Only scan networks you own or are authorized to test. Loopback and cloud-metadata addresses are blocked."},
        {"name": "ports", "label": "Ports (optional)", "kind": "text",
         "placeholder": "80,443,8080  or  1-1024", "required": False,
         "help": "Leave empty for the tool's default port set."},
        {"name": "discover_only", "label": "Discover live hosts only (skip the port scan)",
         "kind": "checkbox", "required": False, "help": ""},
        {"name": "authorized", "label": "I own this network or am authorized to scan it",
         "kind": "checkbox", "required": True,
         "help": "Required — never scan a network without authorization."},
    ],
    "dark_prompt_studio": [
        {"name": "prompt", "label": "Project prompt", "kind": "textarea",
         "placeholder": "Describe the security prompt pack you want to build…",
         "required": True, "help": ""},
    ],
    "dark-ibrahim-insta-eye": [
        {"name": "username", "label": "Instagram username (public profile)",
         "kind": "username", "placeholder": "username (without @)", "required": True,
         "help": "Public profile lookup only. This form NEVER asks for an Instagram password — do not enter one anywhere here."},
    ],
    "dark-http-headers-scanner": [
        {"name": "url", "label": "Website URL", "kind": "url",
         "placeholder": "https://example.com", "required": True,
         "help": "Runs the headers scanner's own CLI (main.py) — no second web server is started."},
    ],
    "dark-ibrahim-http-headers-scanner": [
        {"name": "url", "label": "Website URL", "kind": "url",
         "placeholder": "https://example.com", "required": True,
         "help": "Public URL only — the SSRF guard blocks internal addresses."},
    ],
    "dark-ibrahim-cors-checker": [
        {"name": "url", "label": "Website URL", "kind": "url",
         "placeholder": "https://example.com", "required": True,
         "help": "Public URL only — the SSRF guard blocks internal addresses."},
    ],
    "dark-cors-inspector": [
        {"name": "url", "label": "Website URL", "kind": "url",
         "placeholder": "https://example.com", "required": True,
         "help": "Public URL only — the SSRF guard blocks internal addresses."},
    ],
    "dark-cookie-flags-analyzer": [
        {"name": "url", "label": "Website URL", "kind": "url",
         "placeholder": "https://example.com", "required": True,
         "help": "Public URL only — the SSRF guard blocks internal addresses."},
    ],
    "dark-subdomain-enumerator": [
        {"name": "domain", "label": "Domain", "kind": "domain",
         "placeholder": "example.com", "required": True,
         "help": "Passive enumeration via certificate transparency logs — the target itself is never contacted."},
        {"name": "resolve", "label": "Resolve found subdomains to IP addresses",
         "kind": "checkbox", "required": False, "help": ""},
    ],
}

DOMAIN_RE = re.compile(r"^(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.[A-Za-z0-9-]{1,63})*\.[A-Za-z]{2,63}$")
USERNAME_RE = re.compile(r"^[A-Za-z0-9._]{1,30}$")
PORTS_RE = re.compile(r"^[0-9,\- ]+$")


def web_mode(tool):
    """How a tool is presented on the dashboard."""
    meta = WEB_META.get(tool["slug"])
    if meta:
        return meta["web_mode"]
    return "run"


def tool_with_meta(tool):
    """Registry entry plus dashboard metadata (a plain dict for templates)."""
    out = dict(tool)
    out["web_mode"] = web_mode(tool)
    out["fields"] = FIELDS.get(tool["slug"], [])
    meta = WEB_META.get(tool["slug"], {})
    out["note"] = meta.get("note", "")
    out["terminal"] = meta.get("terminal", [])
    out["repo_url"] = "https://github.com/darkibrahim193-tech/%s" % tool["repo"]
    return out


# ---------------------------------------------------------------------------
# Input validation + argv building (one function per tool family)
# ---------------------------------------------------------------------------
def _require(data, name, label):
    value = (data.get(name) or "").strip()
    if not value:
        return None, "%s is required." % label
    return value, None


def _validate_url_field(data, name, label):
    value, err = _require(data, name, label)
    if err:
        return None, err
    ok, verr, normalized = _validate_url(value)
    if not ok:
        return None, verr
    return normalized, None


def _validate_domain_field(data, name, label):
    value, err = _require(data, name, label)
    if err:
        return None, err
    domain = value.lower().rstrip(".")
    if not DOMAIN_RE.match(domain):
        return None, "Not a valid domain name: %s" % value
    return domain, None


def _validate_network_target(value):
    """Host or CIDR for the network scanner.

    Loopback, link-local (incl. 169.254.169.254), multicast, reserved and
    unspecified addresses are always blocked. Private LAN ranges are
    allowed — scanning your own LAN is what this tool is for — but only
    with the authorization checkbox ticked (checked by the caller).
    """
    import ipaddress

    value = (value or "").strip()
    if not value:
        return None, "Target is required."
    if "/" in value:
        try:
            net = ipaddress.ip_network(value, strict=False)
        except ValueError:
            return None, "Not a valid network: %s" % value
        if (net.is_loopback or net.is_link_local or net.is_multicast
                or net.is_reserved or net.is_unspecified):
            return None, "Blocked network: %s" % value
        return str(net), None
    # Single host: reuse the SSRF host check with private ranges allowed.
    ok, err, host = _validate_host(value, allow_private=True)
    if not ok:
        return None, err
    return host, None


def build_run(slug, data):
    """Validate dashboard form data and build the tool run.

    Returns (argv, stdin_text, error). ``argv`` is None when validation
    fails; ``error`` is a human-readable message in that case.
    """
    get = lambda name: (data.get(name) or "").strip()  # noqa: E731

    if slug == "ssl-inspector":
        target = get("target")
        if not target:
            return None, None, "Target host is required."
        if "://" in target:
            url, err = _validate_url_field(data, "target", "Target host")
            if err:
                return None, None, err
            return [url], None, None
        ok, err, host = _validate_host(target)
        if not ok:
            return None, None, err
        return [host], None, None

    if slug in ("phish_guard", "dark-http-headers-scanner",
                "dark-ibrahim-http-headers-scanner", "dark-ibrahim-cors-checker",
                "dark-cookie-flags-analyzer"):
        url, err = _validate_url_field(data, "url", "URL")
        if err:
            return None, None, err
        argv = [url, "--json"] if slug in (
            "dark-http-headers-scanner", "dark-ibrahim-http-headers-scanner",
            "dark-ibrahim-cors-checker", "dark-cookie-flags-analyzer") else [url]
        if slug == "phish_guard":
            argv = [url, "--no-banner", "--no-color"]
        return argv, None, None

    if slug == "dark-cors-inspector":
        url, err = _validate_url_field(data, "url", "URL")
        if err:
            return None, None, err
        # NOTE: --json would write report files into the module dir, so
        # the dashboard relies on the tool's stdout summary instead.
        return [url, "--yes"], None, None

    if slug == "dark_ibrahim_b64":
        mode = get("mode") or "encode"
        if mode not in ("encode", "decode"):
            return None, None, "Operation must be encode or decode."
        text, err = _require(data, "text", "Text")
        if err:
            return None, None, err
        argv = ["-e" if mode == "encode" else "-d", text,
                "--raw", "--no-banner", "--no-color"]
        if data.get("url_safe"):
            argv.append("--url-safe")
        return argv, None, None

    if slug == "DARK-JWT-INSPECTOR":
        token, err = _require(data, "token", "JWT")
        if err:
            return None, None, err
        return [token, "--json", "--no-color", "--no-banner"], None, None

    if slug == "dark_recon_suite":
        command = get("command") or "ip"
        if command not in ("ip", "wifi", "netmon"):
            return None, None, "Unknown module: %s" % command
        if command == "wifi":
            return ["wifi", "--json"], None, None
        if command == "netmon":
            return ["netmon", "--duration", "1"], None, None
        target = get("target")
        argv = ["ip"]
        if target:
            ok, err, host = _validate_host(target)
            if not ok:
                return None, None, err
            argv.append(host)
        else:
            argv.append("--me")
        if data.get("offline"):
            argv.append("--offline")
        argv.append("--json")
        return argv, None, None

    if slug == "dark_network_scanner":
        if not data.get("authorized"):
            return None, None, (
                "Tick the authorization box — only scan networks you own "
                "or are authorized to test.")
        target, err = _validate_network_target(get("target"))
        if err:
            return None, None, err
        argv = [target, "--yes"]
        ports = get("ports")
        if ports:
            if not PORTS_RE.match(ports):
                return None, None, "Ports must look like 80,443 or 1-1024."
            argv += ["--ports", ports.replace(" ", "")]
        if data.get("discover_only"):
            argv.append("--discover-only")
        return argv, None, None

    if slug == "dark_prompt_studio":
        prompt, err = _require(data, "prompt", "Project prompt")
        if err:
            return None, None, err
        return [prompt], None, None

    if slug == "dark-ibrahim-insta-eye":
        username = get("username")
        if not username:
            return None, None, "Instagram username is required."
        username = username.lstrip("@")
        if not USERNAME_RE.match(username):
            return None, None, (
                "Not a valid Instagram username (letters, digits, . and _ only).")
        # Scripted stdin drives ONLY menu 1 (public Profile Info Scraper):
        #   1 -> username -> answer "n" to any login prompt -> Enter ->
        #   99 exits. Menu 7 (login) is never selected, so no password
        #   is ever asked for or typed.
        stdin_text = "1\n%s\nn\n\n99\n" % username
        return [], stdin_text, None

    if slug == "dark-subdomain-enumerator":
        domain, err = _validate_domain_field(data, "domain", "Domain")
        if err:
            return None, None, err
        argv = [domain, "--json"]
        if data.get("resolve"):
            argv.append("--resolve")
        return argv, None, None

    return None, None, "This tool cannot be run from the dashboard."


def _redacted_command(slug, argv):
    """Command line shown to the user — the JWT itself is never echoed."""
    if slug == "DARK-JWT-INSPECTOR" and argv:
        argv = ["<jwt>"] + list(argv[1:])
    return " ".join(argv)


def _truncate(text, limit=MAX_OUTPUT_CHARS):
    if len(text) > limit:
        return text[:limit] + "\n\n… [output truncated at %d characters]" % limit
    return text


def execute_run(slug, data):
    """Validate + run a tool. Returns a dict for the result page / API."""
    tool = _registry_get_tool(slug)
    if tool is None:
        return {"ok": False, "error": "Unknown tool: %s" % slug,
                "returncode": None, "stdout": "", "stderr": "",
                "command": "", "tool": None}
    meta = tool_with_meta(tool)
    if meta["web_mode"] != "run":
        return {"ok": False,
                "error": "This tool cannot be run from the dashboard. "
                         "Run it in a terminal instead.",
                "returncode": None, "stdout": "", "stderr": "",
                "command": "", "tool": meta}
    argv, stdin_text, error = build_run(slug, data)
    if error:
        return {"ok": False, "error": error, "returncode": None,
                "stdout": "", "stderr": "", "command": "", "tool": meta}
    try:
        if stdin_text is not None:
            # insta-eye is menu-driven, so feed it scripted stdin. The
            # shared loader has no stdin support, so run it directly
            # with the same command/cwd the loader would use.
            cmd = _build_command(slug, argv)
            result = subprocess.run(
                cmd, cwd=str(_module_dir(slug)), input=stdin_text,
                capture_output=True, text=True, timeout=RUN_TIMEOUT,
                env={**os.environ, "PYTHONUNBUFFERED": "1"},
            )
        else:
            result = _run_tool_capture(slug, argv, timeout=RUN_TIMEOUT)
    except FileNotFoundError as exc:
        return {"ok": False, "error": "Tool entry point missing: %s" % exc,
                "returncode": None, "stdout": "", "stderr": "",
                "command": _redacted_command(slug, argv), "tool": meta}
    except subprocess.TimeoutExpired:
        return {"ok": False,
                "error": "Timed out after %d seconds." % RUN_TIMEOUT,
                "returncode": None, "stdout": "", "stderr": "",
                "command": _redacted_command(slug, argv), "tool": meta}
    except Exception as exc:  # noqa: BLE001 - surface any runner failure
        return {"ok": False, "error": "Could not run tool: %s" % exc,
                "returncode": None, "stdout": "", "stderr": "",
                "command": _redacted_command(slug, argv), "tool": meta}
    return {"ok": result.returncode == 0,
            "error": "" if result.returncode == 0 else
                     "Tool exited with code %d." % result.returncode,
            "returncode": result.returncode,
            "stdout": _truncate(result.stdout or ""),
            "stderr": _truncate(result.stderr or ""),
            "command": _redacted_command(slug, argv), "tool": meta}


# ---------------------------------------------------------------------------
# Rate limiting: 10 run requests per IP per minute (in-memory window).
# ---------------------------------------------------------------------------
_rate_hits = defaultdict(list)


def _rate_limited(ip):
    now = time.monotonic()
    hits = [t for t in _rate_hits[ip] if now - t < RATE_WINDOW]
    if len(hits) >= RATE_LIMIT:
        _rate_hits[ip] = hits
        return True
    hits.append(now)
    _rate_hits[ip] = hits
    # Prune IPs with no recent hits so the table cannot grow forever.
    if len(_rate_hits) > 1000:
        for old_ip in [k for k, v in _rate_hits.items()
                       if not v or now - v[-1] >= RATE_WINDOW]:
            del _rate_hits[old_ip]
    return False


# ---------------------------------------------------------------------------
# Flask app
# ---------------------------------------------------------------------------
app = Flask(__name__)
app.config["JSON_SORT_KEYS"] = False


@app.context_processor
def _brand():
    return {"version": VERSION, "website_url": WEBSITE_URL,
            "telegram_url": TELEGRAM_URL}


@app.route("/")
def dashboard():
    tools = [tool_with_meta(t) for t in TOOLS]
    return render_template("dashboard.html", tools=tools)


@app.route("/tool/<slug>", methods=["GET", "POST"])
def tool_page(slug):
    tool = _registry_get_tool(slug)
    if tool is None:
        abort(404)
    meta = tool_with_meta(tool)
    if request.method == "POST":
        if meta["web_mode"] != "run":
            abort(405)
        if _rate_limited(request.remote_addr or "unknown"):
            return render_template(
                "result.html", tool=meta, result={
                    "ok": False,
                    "error": "Rate limit: at most %d runs per minute per IP. "
                             "Please wait a moment and try again." % RATE_LIMIT,
                    "returncode": None, "stdout": "", "stderr": "",
                    "command": ""},
            ), 429
        result = execute_run(slug, request.form)
        status = 200 if result["ok"] else 400
        return render_template("result.html", tool=meta, result=result), status
    return render_template("tool.html", tool=meta)


@app.route("/api/run/<slug>", methods=["POST"])
def api_run(slug):
    tool = _registry_get_tool(slug)
    if tool is None:
        return jsonify({"ok": False, "error": "Unknown tool: %s" % slug}), 404
    meta = tool_with_meta(tool)
    if meta["web_mode"] != "run":
        return jsonify({"ok": False,
                        "error": "This tool cannot be run from the dashboard."}), 405
    if _rate_limited(request.remote_addr or "unknown"):
        return jsonify({"ok": False,
                        "error": "Rate limit: at most %d runs per minute per IP."
                                 % RATE_LIMIT}), 429
    data = request.get_json(silent=True) or {}
    if not isinstance(data, dict):
        return jsonify({"ok": False, "error": "JSON object expected."}), 400
    result = execute_run(slug, data)
    status = 200 if result["ok"] else 400
    return jsonify({
        "ok": result["ok"],
        "error": result["error"],
        "tool": slug,
        "command": result["command"],
        "returncode": result["returncode"],
        "stdout": result["stdout"],
        "stderr": result["stderr"],
    }), status


@app.route("/health")
def health():
    return jsonify({"status": "ok", "version": VERSION,
                    "tools": len(TOOLS), "registry": "live" if _REGISTRY_OK else "fallback"})


@app.errorhandler(404)
def _not_found(_exc):
    return render_template("error.html", code=404,
                           message="That page or tool does not exist."), 404


@app.errorhandler(405)
def _not_allowed(_exc):
    return render_template("error.html", code=405,
                           message="That tool cannot be run from the dashboard."), 405


if __name__ == "__main__":
    print("DARK IBRAHIM SECURITY SUITE v%s — dashboard at "
          "http://127.0.0.1:5000" % VERSION)
    app.run(host="127.0.0.1", port=5000, debug=False)
