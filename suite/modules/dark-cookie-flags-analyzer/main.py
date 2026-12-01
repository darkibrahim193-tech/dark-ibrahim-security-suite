#!/usr/bin/env python3
"""
DARK IBRAHIM COOKIE FLAGS ANALYZER v4.0.4
==========================================
Fetches a website and analyzes every cookie it sets: Secure,
HttpOnly, SameSite, Domain, Path and expiry. Each cookie gets a
0-100 score and an A+ to F grade, with severity-rated findings.

Real HTTP requests, real Set-Cookie parsing. No demo data.
Only analyze websites you own or are authorized to test.

Usage:
    python3 main.py                        # interactive menu
    python3 main.py <url>                  # analyze one URL
    python3 main.py <url> --json           # JSON report to stdout
    python3 main.py --file urls.txt        # one URL per line
    python3 main.py --version              # print 4.0.4
"""

__version__ = "4.0.4"
__author__ = "DARK IBRAHIM"

import argparse
import datetime
import email.utils
import ipaddress
import json
import socket
import sys
import urllib.parse

import requests
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from pyfiglet import figlet_format

console = Console()

TIMEOUT = 10
MAX_REDIRECTS = 5
MAX_URL_LENGTH = 2048
MAX_BODY_BYTES = 1_000_000
# A normal browser User-Agent: some sites set different cookies
# for browsers than for bots, and we want the real user cookies.
USER_AGENT = (
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
)

SEVERITY_ORDER = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}
SEVERITY_STYLE = {
    "CRITICAL": "bold red",
    "HIGH": "red",
    "MEDIUM": "yellow",
    "LOW": "cyan",
    "INFO": "green",
}

# Hosts that must never be contacted (cloud metadata endpoints).
BLOCKED_HOSTS = {
    "metadata.google.internal",
    "metadata.google",
    "instance-data",
}
# Carrier-grade NAT range — ipaddress.is_private does not cover it
# on every Python version, so block it explicitly.
BLOCKED_NETWORKS = [ipaddress.ip_network("100.64.0.0/10")]

# A small shield holding a cookie — drawn above the big title.
SHIELD_COOKIE = r"""
        ___________
       /           \
      |   .-~~~-.   |  /  o o  \  | | o     o |
      |  \  o o  /  |   '-...-'   |
       \           /
        \_________/
""".strip("\n")


def show_banner():
    """Beautiful ASCII banner: shield + cookie, big slant title."""
    for line in SHIELD_COOKIE.splitlines():
        console.print(f"[bold amber]{line.center(69)}[/bold amber]")
    console.print(f"[bold cyan]{figlet_format('COOKIE FLAGS', font='slant')}[/bold cyan]")
    console.print("[bold red]  [ COOKIE FLAGS ANALYZER ][/bold red]")
    console.print("[dim]  Secure  •  HttpOnly  •  SameSite  —  Check Every Cookie Flag[/dim]")
    console.print("[bold]  v4.0.4 by DARK IBRAHIM[/bold]\n")


# ---------------------------------------------------------------------------
# URL validation + SSRF protection
# ---------------------------------------------------------------------------

def normalize_url(raw: str) -> str:
    """Add https:// when no scheme is given."""
    raw = raw.strip()
    if "://" not in raw:
        raw = "https://" + raw
    return raw


def _ip_is_blocked(ip_str: str) -> bool:
    """True if an IP must never be contacted by a public scanner."""
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return True  # unparseable -> treat as unsafe
    if any(ip in net for net in BLOCKED_NETWORKS):
        return True
    return (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    )


def resolve_and_validate(hostname: str):
    """Resolve a hostname and ensure EVERY resolved address is public.

    Returns (ok: bool, error: str | None, ips: list[str]).
    """
    if not hostname:
        return False, "Empty hostname.", []
    if hostname.lower() in BLOCKED_HOSTS:
        return False, f"Blocked host: {hostname}", []
    # Literal IP in the URL itself
    try:
        ip = ipaddress.ip_address(hostname)
        if _ip_is_blocked(str(ip)):
            return False, (
                f"Blocked IP address: {hostname} "
                "(private/loopback/reserved)"
            ), []
        return True, None, [str(ip)]
    except ValueError:
        pass
    try:
        infos = socket.getaddrinfo(hostname, None, proto=socket.IPPROTO_TCP)
    except socket.gaierror:
        return False, f"Could not resolve hostname: {hostname}", []
    ips = sorted({info[4][0] for info in infos})
    if not ips:
        return False, f"Could not resolve hostname: {hostname}", []
    for ip in ips:
        if _ip_is_blocked(ip):
            return False, (
                f"Hostname {hostname} resolves to blocked address {ip} "
                "(private/loopback/reserved — possible SSRF / DNS rebinding)"
            ), []
    return True, None, ips


def validate_url(raw_url: str) -> str:
    """Validate a target URL. Returns the cleaned URL or raises ValueError.

    Rejects non-http(s) schemes, empty hosts, embedded credentials,
    over-long URLs, and any host that resolves to a non-public IP.
    """
    if raw_url is None:
        raise ValueError("URL is required.")
    url = str(raw_url).strip()
    if not url:
        raise ValueError("URL is empty.")
    if len(url) > MAX_URL_LENGTH:
        raise ValueError("URL is too long (max 2048 characters).")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in url):
        raise ValueError("URL contains invalid characters.")
    if "://" not in url:
        url = "https://" + url
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme.lower() not in ("http", "https"):
        raise ValueError(
            f"Only http:// and https:// URLs are allowed "
            f"(got '{parsed.scheme}')."
        )
    if not parsed.hostname:
        raise ValueError("URL must include a host name (example: https://example.com).")
    if parsed.username or parsed.password:
        raise ValueError("URLs with embedded credentials are not allowed.")
    try:
        port = parsed.port
    except ValueError:
        raise ValueError("Invalid port in URL.")
    if port is not None and not (1 <= port <= 65535):
        raise ValueError("Invalid port in URL.")
    ok, err, _ips = resolve_and_validate(parsed.hostname)
    if not ok:
        raise ValueError(err)
    # Normalise: lowercase scheme+host, drop fragment.
    normalized = parsed._replace(
        scheme=parsed.scheme.lower(),
        netloc=parsed.netloc.lower(),
        fragment="",
    ).geturl()
    return normalized


# ---------------------------------------------------------------------------
# Cookie parsing
# ---------------------------------------------------------------------------

def _split_cookie_parts(header: str) -> list:
    """Split a Set-Cookie header on ';' without breaking quoted values."""
    parts, buf, in_quotes = [], "", False
    for ch in header:
        if ch == '"':
            in_quotes = not in_quotes
            buf += ch
        elif ch == ";" and not in_quotes:
            parts.append(buf.strip())
            buf = ""
        else:
            buf += ch
    if buf.strip():
        parts.append(buf.strip())
    return parts


def _unquote(value: str) -> str:
    value = value.strip()
    if len(value) >= 2 and value[0] == '"' and value[-1] == '"':
        return value[1:-1]
    return value


def parse_set_cookie_header(header: str) -> dict:
    """Parse one Set-Cookie header into a cookie dict.

    Handles attributes with/without values, quoted values, and
    case-insensitive attribute names.
    """
    parts = _split_cookie_parts(header)
    if not parts:
        return {}
    name, _sep, value = parts[0].partition("=")
    name = name.strip()
    value = _unquote(value)
    attrs = {}
    flags = set()
    for part in parts[1:]:
        if "=" in part:
            key, _, val = part.partition("=")
            attrs[key.strip().lower()] = _unquote(val)
        else:
            flags.add(part.strip().lower())
    raw_samesite = attrs.get("samesite")
    if raw_samesite is None:
        samesite = "missing"
    elif raw_samesite.lower() in ("strict", "lax", "none"):
        samesite = raw_samesite.capitalize()
    else:
        samesite = raw_samesite  # invalid value — reported as-is
    return {
        "name": name,
        "value": value,
        "secure": "secure" in flags,
        "httponly": "httponly" in flags,
        "samesite": samesite,
        "domain": attrs.get("domain", ""),
        "path": attrs.get("path", ""),
        "expires": attrs.get("expires", ""),
        "max_age": attrs.get("max-age", ""),
    }


def _expiry_info(cookie: dict):
    """Return (persistent: bool, expired: bool, days: float | None)."""
    now = datetime.datetime.now(datetime.timezone.utc)
    max_age = cookie.get("max_age", "")
    if max_age != "":
        try:
            seconds = int(max_age)
        except ValueError:
            return True, False, None
        return True, seconds <= 0, seconds / 86400.0
    expires = cookie.get("expires", "")
    if expires:
        try:
            dt = email.utils.parsedate_to_datetime(expires)
        except (TypeError, ValueError):
            return True, False, None
        if dt is None:
            return True, False, None
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=datetime.timezone.utc)
        delta = (dt - now).total_seconds()
        return True, delta <= 0, delta / 86400.0
    return False, False, None  # session cookie


def value_preview(value: str) -> str:
    """First 12 chars of a cookie value — the full value is never shown."""
    if not value:
        return "(empty)"
    if len(value) <= 12:
        return value
    return value[:12] + "…"


# ---------------------------------------------------------------------------
# Cookie analysis + scoring
# ---------------------------------------------------------------------------

def analyze_cookie(cookie: dict, scheme: str) -> dict:
    """Score one cookie (0-100) and rate its findings by severity.

    Scoring: Secure 30 + HttpOnly 30 + SameSite 25 + expiry/path
    hygiene 15. A CRITICAL finding caps the score at 25.
    """
    findings = []

    def add(severity, message):
        findings.append({"severity": severity, "message": message})

    secure = cookie["secure"]
    httponly = cookie["httponly"]
    samesite = cookie["samesite"]
    persistent, expired, days = _expiry_info(cookie)
    name = cookie["name"]

    # --- SameSite / Secure interaction (the dangerous one) ---
    if samesite == "None" and not secure:
        add("CRITICAL",
            "SameSite=None WITHOUT Secure — the cookie is sent on "
            "cross-site requests AND over plain HTTP. Browsers reject "
            "this combination; attackers can steal it.")
    elif samesite == "None":
        add("LOW",
            "SameSite=None — the cookie is intentionally sent cross-site. "
            "Only use it when an embed really needs it.")
    elif samesite == "Strict":
        add("INFO", "SameSite=Strict — strongest CSRF protection.")
    elif samesite == "Lax":
        add("INFO", "SameSite=Lax — good default, blocks most cross-site sending.")
    elif samesite == "missing":
        add("MEDIUM",
            "Missing SameSite — the cookie is sent on cross-site requests "
            "by default (CSRF risk). Set SameSite=Lax or Strict.")
    else:
        add("MEDIUM",
            f"Invalid SameSite value '{samesite}' — browsers treat it as "
            "Lax. Set SameSite=Strict or Lax.")

    # --- Secure ---
    if scheme == "https" and not secure:
        add("HIGH",
            "Missing Secure flag — the cookie can be sent over plain HTTP "
            "and stolen on the network.")
    elif scheme == "http" and not secure:
        add("MEDIUM",
            "Site is plain HTTP — the Secure flag cannot protect cookies "
            "here. Serve the site over HTTPS.")

    # --- HttpOnly ---
    if not httponly:
        add("HIGH",
            "Missing HttpOnly — JavaScript can read this cookie, so an XSS "
            "flaw can steal it.")

    # --- Scope ---
    if cookie["domain"]:
        add("LOW",
            f"Domain attribute set ({cookie['domain']}) — the cookie is "
            "sent to all subdomains.")
    if cookie["path"] == "":
        add("INFO", "No Path — defaults to the request directory.")
    elif cookie["path"] != "/":
        add("LOW",
            f"Path restricts the cookie to '{cookie['path']}' — note that "
            "Path is not a security boundary.")

    # --- Lifetime ---
    if expired:
        add("MEDIUM", "Cookie is already expired (Max-Age/Expires in the past).")
    elif persistent and days is not None and days > 365:
        add("LOW",
            f"Very long lifetime ({days:.0f} days) — a stolen cookie stays "
            "valid for a long time. Prefer 90 days or less for sessions.")
    elif persistent:
        add("INFO", f"Persistent cookie — lives about {days:.0f} day(s).")
    else:
        add("INFO", "Session cookie — deleted when the browser closes.")

    # --- Value / name-prefix rules ---
    if not cookie["value"]:
        add("LOW", "Empty cookie value.")
    if name.startswith("__Secure-") and not secure:
        add("HIGH",
            "__Secure- prefix requires the Secure flag — browsers will "
            "reject this cookie.")
    if name.startswith("__Host-") and (
        not secure or cookie["domain"] or cookie["path"] != "/"
    ):
        add("HIGH",
            "__Host- prefix requires Secure, no Domain and Path=/ — "
            "browsers will reject this cookie.")

    # --- Score ---
    score = 0
    if secure:
        score += 30
    if httponly:
        score += 30
    if samesite == "Strict":
        score += 25
    elif samesite == "Lax":
        score += 20
    elif samesite == "None" and secure:
        score += 10
    hygiene = 15
    if cookie["domain"]:
        hygiene -= 5
    if persistent and days is not None and days > 365:
        hygiene -= 5
    if expired:
        hygiene = 0
    score += max(hygiene, 0)
    if any(f["severity"] == "CRITICAL" for f in findings):
        score = min(score, 25)

    return {
        "name": name,
        "value_preview": value_preview(cookie["value"]),
        "secure": secure,
        "httponly": httponly,
        "samesite": samesite,
        "domain": cookie["domain"] or "—",
        "path": cookie["path"] or "—",
        "expires": cookie["expires"] or cookie["max_age"] or "—",
        "persistent": persistent,
        "expired": expired,
        "lifetime_days": round(days, 1) if days is not None else None,
        "score": score,
        "findings": findings,
    }


def grade_for(score):
    """A+ to F grade for an overall score (None -> N/A)."""
    if score is None:
        return "N/A"
    if score >= 95:
        return "A+"
    if score >= 85:
        return "A"
    if score >= 70:
        return "B"
    if score >= 50:
        return "C"
    if score >= 30:
        return "D"
    return "F"


def worst_severity(analyses: list) -> str:
    worst = "INFO"
    for a in analyses:
        for f in a["findings"]:
            if SEVERITY_ORDER[f["severity"]] > SEVERITY_ORDER[worst]:
                worst = f["severity"]
    return worst


def verdict_for(worst: str) -> str:
    if worst in ("CRITICAL", "HIGH"):
        return "AT RISK"
    if worst == "MEDIUM":
        return "NEEDS HARDENING"
    return "SECURE"


# ---------------------------------------------------------------------------
# Fetching (with redirect-hop SSRF validation)
# ---------------------------------------------------------------------------

def _get_set_cookie_headers(resp) -> list:
    """Every Set-Cookie header value, in order (urllib3 getlist)."""
    raw = getattr(resp, "raw", None)
    headers = getattr(raw, "headers", None)
    if headers is not None and hasattr(headers, "getlist"):
        values = headers.getlist("Set-Cookie")
        if values:
            return list(values)
    single = resp.headers.get("Set-Cookie")
    return [single] if single else []


def fetch_response(url: str):
    """GET a URL, following at most 5 redirects, validating every hop.

    Returns (response, final_url, error). Only one of response/error
    is set. The response body is never downloaded (headers only).
    """
    current = url
    for _hop in range(MAX_REDIRECTS + 1):
        try:
            current = validate_url(current)
        except ValueError as exc:
            return None, current, str(exc)
        try:
            resp = requests.get(
                current,
                headers={"User-Agent": USER_AGENT},
                timeout=TIMEOUT,
                allow_redirects=False,
                verify=True,
                stream=True,
            )
        except requests.exceptions.SSLError:
            return None, current, "SSL error — certificate not trusted"
        except requests.exceptions.ConnectTimeout:
            return None, current, "Connection timed out"
        except requests.exceptions.ConnectionError as exc:
            return None, current, f"Could not connect: {exc}"
        except requests.exceptions.Timeout:
            return None, current, "Request timed out"
        except requests.exceptions.RequestException as exc:
            return None, current, f"Request failed: {exc}"

        if resp.status_code in (301, 302, 303, 307, 308):
            location = resp.headers.get("Location")
            resp.close()
            if not location:
                return None, current, "Redirect without a Location header."
            if _hop == MAX_REDIRECTS:
                return None, current, (
                    f"Too many redirects (max {MAX_REDIRECTS})."
                )
            current = urllib.parse.urljoin(current, location)
            continue
        return resp, current, None
    return None, current, f"Too many redirects (max {MAX_REDIRECTS})."


def analyze_url(raw_url: str, as_json: bool = False):
    """Analyze one URL. Returns (report, exit_code).

    exit codes: 0 = ok, 1 = request failed, 2 = invalid/blocked URL.
    """
    try:
        url = validate_url(normalize_url(raw_url))
    except ValueError as exc:
        console.print(f"[red][!] Invalid URL: {exc}[/red]")
        return None, 2

    resp, final_url, error = fetch_response(url)
    if error is not None:
        console.print(f"[red][!] {error}[/red]")
        return None, 1

    scheme = urllib.parse.urlparse(final_url).scheme
    headers = _get_set_cookie_headers(resp)
    resp.close()
    parsed = [parse_set_cookie_header(h) for h in headers]
    parsed = [c for c in parsed if c.get("name")]
    analyses = [analyze_cookie(c, scheme) for c in parsed]

    if analyses:
        overall = round(sum(a["score"] for a in analyses) / len(analyses))
    else:
        overall = None
    grade = grade_for(overall)
    worst = worst_severity(analyses) if analyses else "INFO"
    verdict = "NO COOKIES" if not analyses else verdict_for(worst)
    counts = {}
    for a in analyses:
        for f in a["findings"]:
            counts[f["severity"]] = counts.get(f["severity"], 0) + 1

    report = {
        "tool": "DARK IBRAHIM COOKIE FLAGS ANALYZER",
        "version": __version__,
        "url": url,
        "final_url": final_url,
        "status": resp.status_code,
        "cookies": analyses,
        "cookie_count": len(analyses),
        "overall_score": overall,
        "grade": grade,
        "verdict": verdict,
        "worst_severity": worst,
        "finding_counts": counts,
    }

    if as_json:
        print(json.dumps(report, indent=2, ensure_ascii=False))
    else:
        print_human_report(report)
    return report, 0


def print_human_report(report: dict):
    """Rich console report for one analyzed URL."""
    vcolor = {"AT RISK": "red", "NEEDS HARDENING": "yellow",
              "SECURE": "green", "NO COOKIES": "cyan"}[report["verdict"]]
    score = report["overall_score"]
    score_text = f"{score}/100" if score is not None else "N/A"
    console.print(Panel(
        f"URL: {report['final_url']}\n"
        f"Status: {report['status']}   Cookies: {report['cookie_count']}\n"
        f"Score: [bold]{score_text}[/bold]   Grade: [bold]{report['grade']}[/bold]\n"
        f"Verdict: [{vcolor}][bold]{report['verdict']}[/bold][/{vcolor}]   "
        f"Worst: {report['worst_severity']}",
        title="COOKIE FLAGS — RESULT", border_style=vcolor,
    ))
    if not report["cookies"]:
        console.print(
            "\n[yellow]This URL sets no cookies. Nothing to score — "
            "score is N/A, not 0.[/yellow]"
        )
        return

    table = Table(title="Cookies", show_lines=False)
    table.add_column("Cookie", style="cyan")
    table.add_column("Value", style="dim")
    table.add_column("Secure", justify="center")
    table.add_column("HttpOnly", justify="center")
    table.add_column("SameSite", justify="center")
    table.add_column("Domain", style="white")
    table.add_column("Path", justify="center")
    table.add_column("Lifetime", justify="center")
    table.add_column("Score", justify="center")
    for c in report["cookies"]:
        lifetime = (
            "expired" if c["expired"]
            else f"{c['lifetime_days']:.0f}d" if c["persistent"]
            else "session"
        )
        table.add_row(
            c["name"], c["value_preview"],
            "[green]Yes[/green]" if c["secure"] else "[red]No[/red]",
            "[green]Yes[/green]" if c["httponly"] else "[red]No[/red]",
            c["samesite"], c["domain"], c["path"], lifetime,
            str(c["score"]),
        )
    console.print(table)

    console.print("\n[bold]Findings:[/bold]")
    for c in report["cookies"]:
        for f in c["findings"]:
            style = SEVERITY_STYLE[f["severity"]]
            console.print(
                f"  [{style}][{f['severity']}][/{style}] "
                f"[cyan]{c['name']}[/cyan] — {f['message']}"
            )
    console.print(
        "\n[dim]Fix: add Secure + HttpOnly to every cookie, set "
        "SameSite=Lax (or Strict), and keep lifetimes short.[/dim]"
    )


def analyze_from_file(path: str, as_json: bool = False):
    """Analyze every URL in a file (one per line, '#' comments allowed)."""
    try:
        with open(path, encoding="utf-8") as fh:
            urls = [line.strip() for line in fh
                    if line.strip() and not line.strip().startswith("#")]
    except OSError as exc:
        console.print(f"[red][!] Cannot read file: {exc}[/red]")
        return 1
    if not urls:
        console.print("[yellow][!] File is empty.[/yellow]")
        return 1

    reports = []
    worst_code = 0
    for raw in urls:
        report, code = analyze_url(raw, as_json=False)
        if code > worst_code:
            worst_code = code
        if report:
            reports.append(report)
    if as_json:
        print(json.dumps(reports, indent=2, ensure_ascii=False))
    if reports:
        console.print("\n[bold]Summary:[/bold]")
        table = Table()
        table.add_column("URL", style="cyan")
        table.add_column("Cookies", justify="center")
        table.add_column("Score", justify="center")
        table.add_column("Grade", justify="center")
        table.add_column("Verdict", justify="center")
        for r in reports:
            vcolor = {"AT RISK": "red", "NEEDS HARDENING": "yellow",
                      "SECURE": "green", "NO COOKIES": "cyan"}[r["verdict"]]
            table.add_row(
                r["final_url"], str(r["cookie_count"]),
                str(r["overall_score"]) if r["overall_score"] is not None else "N/A",
                r["grade"], f"[{vcolor}]{r['verdict']}[/{vcolor}]",
            )
        console.print(table)
    return worst_code


def show_about():
    console.print(Panel(
        "DARK IBRAHIM COOKIE FLAGS ANALYZER v4.0.4\n\n"
        "Fetches a website and reads its real Set-Cookie headers:\n"
        " • Secure flag — cookie only sent over HTTPS\n"
        " • HttpOnly flag — JavaScript cannot read the cookie\n"
        " • SameSite — Strict / Lax / None / missing\n"
        " • Domain, Path, Expires / Max-Age (session vs persistent)\n\n"
        "Each cookie scores 0-100 (Secure 30, HttpOnly 30, SameSite 25,\n"
        "expiry & path hygiene 15). Overall score is the average;\n"
        "grade A+ (95+) to F (below 30). SameSite=None without Secure\n"
        "is CRITICAL and caps the cookie score at 25.\n\n"
        "SSRF protection: localhost, private, reserved, link-local and\n"
        "cloud-metadata targets are blocked, including every redirect hop.\n\n"
        "GitHub: https://github.com/darkibrahim193-tech/dark-cookie-flags-analyzer\n"
        "Website: https://darkibrahim193-tech.github.io/\n"
        "Telegram: https://t.me/Hunter_1B4H14\n\n"
        "Only analyze websites you own or are authorized to test.",
        title="About", border_style="cyan",
    ))


# ---------------------------------------------------------------------------
# CLI / interactive menu
# ---------------------------------------------------------------------------

def build_parser():
    parser = argparse.ArgumentParser(
        prog="main.py",
        description=(
            "DARK IBRAHIM COOKIE FLAGS ANALYZER v4.0.4 — fetch a URL, "
            "read its Set-Cookie headers and grade every cookie's "
            "security flags (Secure, HttpOnly, SameSite, Domain, Path, "
            "expiry)."
        ),
    )
    parser.add_argument("url", nargs="?", help="URL to analyze (https://example.com)")
    parser.add_argument("--json", action="store_true",
                        help="Print the JSON report to stdout")
    parser.add_argument("--file", metavar="FILE",
                        help="File with one URL per line")
    parser.add_argument("--version", action="version", version="4.0.4",
                        help="Print the version and exit")
    return parser


def interactive_menu():
    show_banner()
    while True:
        table = Table(title="MAIN MENU")
        table.add_column("No.", justify="center", style="cyan")
        table.add_column("Option", style="white")
        table.add_row("1", "Analyze a URL (Cookie Flags)")
        table.add_row("2", "Analyze Multiple URLs from a File")
        table.add_row("3", "About This Tool")
        table.add_row("99", "Exit")
        console.print(table)
        try:
            choice = console.input(
                "\n[bold green]┌─[DARK IBRAHIM@Cookie]─[~]\n└──╼ $ [/bold green]"
            ).strip()
        except (KeyboardInterrupt, EOFError):
            console.print("\n[yellow]Exiting...[/yellow]")
            break
        if choice == "1":
            target = console.input("[bold cyan]Enter URL to analyze: [/bold cyan]").strip()
            if target:
                analyze_url(target)
                console.input("\n[dim]Press Enter to continue...[/dim]")
        elif choice == "2":
            path = console.input(
                "[bold cyan]Path to file with URLs (one per line): [/bold cyan]"
            ).strip()
            if path:
                analyze_from_file(path)
                console.input("\n[dim]Press Enter to continue...[/dim]")
        elif choice == "3":
            show_about()
            console.input("\n[dim]Press Enter to continue...[/dim]")
        elif choice == "99":
            console.print(
                "\n[bold green]Thanks for using DARK IBRAHIM Cookie Flags "
                "Analyzer. Stay secure![/bold green]"
            )
            break
        else:
            console.print("[red][!] Invalid choice. Try 1, 2, 3 or 99.[/red]")


def main(argv=None):
    args = build_parser().parse_args(argv)
    if args.file:
        return analyze_from_file(args.file, as_json=args.json)
    if args.url:
        _report, code = analyze_url(args.url, as_json=args.json)
        return code
    interactive_menu()
    return 0


if __name__ == "__main__":
    sys.exit(main())
