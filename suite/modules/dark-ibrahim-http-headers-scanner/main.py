#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
DARK IBRAHIM HTTP SECURITY HEADERS SCANNER v4.0.4
=================================================
Scan any website's HTTP security headers (CSP, HSTS, X-Frame-Options
and more), score it 0-100 and grade it A+ to F.

Author : DARK IBRAHIM
GitHub : https://github.com/darkibrahim193-tech
Telegram: https://t.me/Hunter_1B4H14

For educational purposes and authorized security testing only.
DARK IBRAHIM is not responsible for any misuse.
"""

import json
import re
import sys
import time
from datetime import datetime
from urllib.parse import urlparse

import requests

try:
    import pyfiglet
except ImportError:
    pyfiglet = None

from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

__version__ = "4.0.4"
__author__ = "DARK IBRAHIM"
__github__ = "https://github.com/darkibrahim193-tech"
__telegram__ = "https://t.me/Hunter_1B4H14"

console = Console()
LAST_REPORT = None

# ---------------------------------------------------------------------------
# Header checks: name -> (max points, checker function)
# Total possible score = 100
# ---------------------------------------------------------------------------

def check_hsts(value):
    """Strict-Transport-Security: 25 pts."""
    if value is None:
        return 0, "Missing — site can be downgraded to plain HTTP."
    score, notes = 0, []
    m = re.search(r"max-age\s*=\s*(\d+)", value, re.I)
    max_age = int(m.group(1)) if m else 0
    if max_age >= 31536000:
        score += 15
    elif max_age >= 2592000:
        score += 10
        notes.append("max-age is short (under 1 year)")
    elif max_age > 0:
        score += 5
        notes.append("max-age is very short")
    else:
        notes.append("max-age missing or 0")
    if re.search(r"includeSubDomains", value, re.I):
        score += 5
    else:
        notes.append("includeSubDomains missing")
    if re.search(r"preload", value, re.I):
        score += 5
    else:
        notes.append("preload missing")
    return score, "; ".join(notes) if notes else "Strong HSTS policy."


def check_csp(value):
    """Content-Security-Policy: 25 pts."""
    if value is None:
        return 0, "Missing — site is open to XSS and injection attacks."
    score, notes = 25, []
    low = value.lower()
    if "unsafe-inline" in low:
        score -= 8
        notes.append("allows 'unsafe-inline' (weakens XSS protection)")
    if "unsafe-eval" in low:
        score -= 8
        notes.append("allows 'unsafe-eval'")
    if re.search(r"(default-src|script-src|style-src|img-src|connect-src|font-src|object-src|media-src|frame-src)[^;]*\*", low):
        score -= 5
        notes.append("wildcard (*) source allows any origin")
    if "http:" in low and "https:" in low:
        score -= 3
        notes.append("allows plain http: sources")
    if "default-src" not in low:
        notes.append("no default-src fallback directive")
    return max(score, 0), "; ".join(notes) if notes else "Solid CSP policy."


def check_nosniff(value):
    """X-Content-Type-Options: 10 pts."""
    if value is None:
        return 0, "Missing — browsers may MIME-sniff responses."
    if value.strip().lower() == "nosniff":
        return 10, "Correctly set to nosniff."
    return 0, f"Unexpected value: {value}"


def check_frame_options(value):
    """X-Frame-Options: 10 pts."""
    if value is None:
        return 0, "Missing — site can be framed (clickjacking risk)."
    v = value.strip().upper()
    if v in ("DENY", "SAMEORIGIN"):
        return 10, f"Set to {v}."
    if v.startswith("ALLOW-FROM"):
        return 5, "ALLOW-FROM is obsolete — use frame-ancestors in CSP."
    return 0, f"Unexpected value: {value}"


def check_present(value, points, ok_msg, missing_msg):
    """Generic presence check."""
    if value is None:
        return 0, missing_msg
    return points, ok_msg


HEADER_CHECKS = [
    ("Strict-Transport-Security", 25, check_hsts),
    ("Content-Security-Policy", 25, check_csp),
    ("X-Content-Type-Options", 10, check_nosniff),
    ("X-Frame-Options", 10, check_frame_options),
    ("Referrer-Policy", 5, lambda v: check_present(
        v, 5, "Referrer policy is set.",
        "Missing — referrer leaks to third parties.")),
    ("Permissions-Policy", 5, lambda v: check_present(
        v, 5, "Permissions policy is set.",
        "Missing — browser features are not restricted.")),
    ("Cross-Origin-Opener-Policy", 5, lambda v: check_present(
        v, 5, "COOP is set.",
        "Missing — cross-origin window attacks possible.")),
    ("Cross-Origin-Embedder-Policy", 5, lambda v: check_present(
        v, 5, "COEP is set.",
        "Missing — cross-origin resources not isolated.")),
    ("Cross-Origin-Resource-Policy", 5, lambda v: check_present(
        v, 5, "CORP is set.",
        "Missing — resources can be loaded cross-origin.")),
    ("X-XSS-Protection", 5, lambda v: check_present(
        v, 5, "Legacy XSS filter is enabled.",
        "Missing (legacy header — CSP is the modern fix).")),
]


def grade_for(score):
    if score >= 90:
        return "A+", "green"
    if score >= 80:
        return "A", "green"
    if score >= 70:
        return "B", "cyan"
    if score >= 60:
        return "C", "yellow"
    if score >= 50:
        return "D", "orange3"
    return "F", "red"


# ---------------------------------------------------------------------------
# UI
# ---------------------------------------------------------------------------

def show_banner():
    console.clear()
    if pyfiglet:
        try:
            art = pyfiglet.figlet_format("DARK IBRAHIM", font="slant")
            console.print(Text(art, style="bold cyan"))
        except Exception:
            console.print(Text("DARK IBRAHIM", style="bold cyan"))
    else:
        console.print(Text("DARK IBRAHIM", style="bold cyan"))
    console.print(Text("  [ HTTP SECURITY HEADERS SCANNER ]", style="bold red"))
    console.print(Text("  Scan  •  Score  •  Secure  —  CSP, HSTS & more", style="dim"))
    console.print()
    console.print(Panel(
        f"[bold]Version:[/bold] {__version__}   "
        f"[bold]Author:[/bold] {__author__}\n"
        f"[bold]GitHub:[/bold] {__github__}\n"
        f"[bold]Telegram:[/bold] {__telegram__}",
        title="[bold green]DARK IBRAHIM[/bold green]",
        border_style="green",
    ))


def show_menu():
    table = Table(title="[bold]MAIN MENU[/bold]", show_header=True,
                  header_style="bold magenta", border_style="cyan",
                  expand=False, padding=(0, 1))
    table.add_column("No.", style="bold yellow", justify="center", no_wrap=True)
    table.add_column("Option", style="white")
    table.add_row("1", "Scan a Website (CSP, HSTS, Score)")
    table.add_row("2", "Scan Multiple URLs from a File")
    table.add_row("3", "About This Tool")
    table.add_row("99", "Exit")
    console.print(table)


# ---------------------------------------------------------------------------
# Scanning
# ---------------------------------------------------------------------------

def normalize_url(raw):
    raw = raw.strip()
    if not raw:
        return None
    if not re.match(r"^https?://", raw, re.I):
        raw = "https://" + raw
    parsed = urlparse(raw)
    if not parsed.netloc or "." not in parsed.netloc:
        return None
    return raw


def scan_url(raw_url, save_json=False):
    """Fetch headers, score them, print a rich report. Returns the report dict."""
    global LAST_REPORT
    url = normalize_url(raw_url)
    if not url:
        console.print("[bold red][!] Invalid URL. Example: example.com or https://example.com[/bold red]")
        return None

    console.print(f"\n[bold cyan][*] Scanning:[/bold cyan] {url}")
    with console.status("[bold green]Fetching headers...[/bold green]", spinner="dots"):
        try:
            resp = requests.get(
                url,
                timeout=15,
                allow_redirects=True,
                headers={"User-Agent": f"DARK-IBRAHIM-Headers-Scanner/{__version__}"},
            )
        except requests.exceptions.SSLError as exc:
            console.print(f"[bold red][!] SSL error: {exc}[/bold red]")
            console.print("[dim]Hint: the site may have an invalid or expired certificate.[/dim]")
            return None
        except requests.exceptions.ConnectTimeout:
            console.print("[bold red][!] Connection timed out after 15s.[/bold red]")
            return None
        except requests.exceptions.TooManyRedirects:
            console.print("[bold red][!] Too many redirects — possible redirect loop.[/bold red]")
            return None
        except requests.exceptions.ConnectionError as exc:
            console.print(f"[bold red][!] Could not connect: {exc}[/bold red]")
            return None
        except requests.exceptions.RequestException as exc:
            console.print(f"[bold red][!] Request failed: {exc}[/bold red]")
            return None

    headers = resp.headers
    findings = []
    score = 0
    for name, max_pts, checker in HEADER_CHECKS:
        value = headers.get(name)
        pts, advice = checker(value)
        score += pts
        findings.append({
            "header": name,
            "present": value is not None,
            "value": value,
            "points": pts,
            "max_points": max_pts,
            "advice": advice,
        })

    # Penalty: server software disclosure
    penalty = 0
    disclosures = []
    for h in ("Server", "X-Powered-By", "X-AspNet-Version"):
        if headers.get(h):
            disclosures.append(f"{h}: {headers[h]}")
    if disclosures:
        penalty = 5
        score = max(score - penalty, 0)

    # Cookie flags (informational)
    cookie_notes = []
    for cookie in resp.cookies:
        flags = []
        if not cookie.secure:
            flags.append("missing Secure")
        if not cookie.has_nonstandard_attr("HttpOnly") and "httponly" not in str(cookie._rest).lower():
            flags.append("missing HttpOnly")
        if flags:
            cookie_notes.append(f"{cookie.name}: {', '.join(flags)}")

    grade, color = grade_for(score)
    missing = [f["header"] for f in findings if not f["present"]]

    report = {
        "tool": "DARK IBRAHIM HTTP SECURITY HEADERS SCANNER",
        "version": __version__,
        "url": url,
        "final_url": resp.url,
        "status_code": resp.status_code,
        "redirects": len(resp.history),
        "score": score,
        "grade": grade,
        "missing_headers": missing,
        "server_disclosure": disclosures,
        "cookie_issues": cookie_notes,
        "findings": findings,
        "scanned_at": datetime.now().isoformat(timespec="seconds"),
    }
    LAST_REPORT = report

    # ---- print report ----
    console.print()
    console.print(Panel(
        f"[bold]URL:[/bold] {url}\n"
        f"[bold]Final URL:[/bold] {resp.url}\n"
        f"[bold]Status:[/bold] {resp.status_code}   "
        f"[bold]Redirects:[/bold] {len(resp.history)}",
        title="[bold green]TARGET[/bold green]", border_style="cyan",
    ))

    table = Table(title="[bold]SECURITY HEADERS[/bold]", show_header=True,
                  header_style="bold magenta", border_style="cyan", expand=False)
    table.add_column("Header", style="white", no_wrap=True)
    table.add_column("Status", justify="center")
    table.add_column("Value", style="dim", max_width=45)
    table.add_column("Pts", justify="center", style="bold yellow")
    table.add_column("Advice", style="white", max_width=50)
    for f in findings:
        status = "[green]✓ Present[/green]" if f["present"] else "[red]✗ Missing[/red]"
        value = (f["value"] or "—")
        if len(value) > 45:
            value = value[:42] + "..."
        table.add_row(f["header"], status, value,
                      f"{f['points']}/{f['max_points']}", f["advice"])
    console.print(table)

    if disclosures:
        console.print(f"[bold yellow][!] Server disclosure (-{penalty} pts):[/bold yellow] {'; '.join(disclosures)}")
    if cookie_notes:
        console.print("[bold yellow][!] Cookie flag issues:[/bold yellow]")
        for note in cookie_notes:
            console.print(f"    • {note}")

    console.print()
    console.print(Panel(
        f"[bold {color}]SCORE: {score}/100   GRADE: {grade}[/bold {color}]\n"
        f"[bold]Missing headers ({len(missing)}):[/bold] "
        f"{', '.join(missing) if missing else 'None — all headers present!'}",
        title="[bold green]RESULT[/bold green]", border_style=color,
    ))

    if missing:
        console.print("\n[bold]Top fixes:[/bold]")
        for f in findings:
            if not f["present"]:
                console.print(f"  • Add [cyan]{f['header']}[/cyan] — {f['advice']}")

    if save_json:
        save_report(report)
    return report


def save_report(report, filename=None):
    if filename is None:
        host = urlparse(report["url"]).netloc.replace(":", "_")
        filename = f"headers-report-{host}-{report['grade']}.json"
    try:
        with open(filename, "w", encoding="utf-8") as fh:
            json.dump(report, fh, indent=2)
        console.print(f"\n[green][✓] Report saved to {filename}[/green]")
    except OSError as exc:
        console.print(f"[red][!] Could not save report: {exc}[/red]")


def scan_from_file():
    path = console.input("\n[bold yellow]Path to file with URLs (one per line): [/bold yellow]").strip()
    try:
        with open(path, encoding="utf-8") as fh:
            urls = [line.strip() for line in fh if line.strip()]
    except OSError as exc:
        console.print(f"[bold red][!] Cannot read file: {exc}[/bold red]")
        return
    if not urls:
        console.print("[bold red][!] File is empty.[/bold red]")
        return
    console.print(f"[bold cyan][*] {len(urls)} URLs to scan...[/bold cyan]")
    results = []
    for raw in urls:
        report = scan_url(raw)
        if report:
            results.append((report["url"], report["score"], report["grade"]))
        time.sleep(0.5)
    if results:
        console.print("\n[bold]Summary:[/bold]")
        table = Table(show_header=True, header_style="bold magenta",
                      border_style="cyan", expand=False)
        table.add_column("URL", style="white")
        table.add_column("Score", justify="center", style="bold yellow")
        table.add_column("Grade", justify="center")
        for url, score, grade in results:
            _, color = grade_for(score)
            table.add_row(url, str(score), f"[{color}]{grade}[/{color}]")
        console.print(table)


def show_about():
    console.print(Panel(
        "[bold]DARK IBRAHIM HTTP SECURITY HEADERS SCANNER[/bold]\n\n"
        "Checks 10 security headers on any website, scores each one\n"
        "and grades the site from A+ to F:\n\n"
        "• Strict-Transport-Security (HSTS) — 25 pts\n"
        "• Content-Security-Policy (CSP) — 25 pts\n"
        "• X-Content-Type-Options — 10 pts\n"
        "• X-Frame-Options — 10 pts\n"
        "• Referrer-Policy, Permissions-Policy — 5 pts each\n"
        "• COOP, COEP, CORP — 5 pts each\n"
        "• X-XSS-Protection — 5 pts\n"
        "• -5 pts if the server discloses its software\n\n"
        f"Version {__version__} | Author {__author__}\n"
        f"GitHub: {__github__}",
        title="[bold green]ABOUT[/bold green]", border_style="green",
    ))


# ---------------------------------------------------------------------------
# Main loop
# ---------------------------------------------------------------------------

def print_usage():
    """Print the banner + short usage (for --help)."""
    show_banner()
    console.print(
        "Usage:\n"
        "  python3 main.py                          # interactive menu\n"
        "  python3 main.py https://example.com      # scan one site\n"
        "  python3 main.py https://example.com --json  # scan + save JSON report\n"
        "  python3 main.py --help                   # show this help\n"
        "  python3 main.py --version                # show the version\n\n"
        "Only test websites you own or are authorized to test.",
    )


def main():
    # Flags first: without this, "--help" was silently swallowed by the
    # dash-filter below and dropped the user into the menu instead.
    if "--help" in sys.argv or "-h" in sys.argv:
        print_usage()
        return
    if "--version" in sys.argv or "-V" in sys.argv:
        console.print(
            f"DARK IBRAHIM HTTP SECURITY HEADERS SCANNER {__version__}"
        )
        return
    args = [a for a in sys.argv[1:] if not a.startswith("-")]
    save_json = "--json" in sys.argv or "--save" in sys.argv

    if args:
        # Direct CLI mode: python3 main.py https://example.com [--json]
        show_banner()
        scan_url(args[0], save_json=save_json)
        return

    show_banner()
    while True:
        try:
            show_menu()
            choice = console.input(
                "\n[bold green]┌─[DARK IBRAHIM@Headers]─[~]\n└──╼ $ [/bold green]"
            ).strip()
        except (EOFError, KeyboardInterrupt):
            console.print("\n[bold yellow]\n[!] Exiting... Stay secure.[/bold yellow]")
            break

        if choice == "1":
            target = console.input("[bold yellow]Enter website URL: [/bold yellow]").strip()
            report = scan_url(target)
            if report:
                save = console.input("[dim]Save JSON report? (y/n): [/dim]").strip().lower()
                if save == "y":
                    save_report(report)
        elif choice == "2":
            scan_from_file()
        elif choice == "3":
            show_about()
        elif choice in ("99", "0", "exit", "quit"):
            console.print("\n[bold green]Thanks for using DARK IBRAHIM Headers Scanner. Stay secure![/bold green]")
            break
        else:
            console.print("[bold red][!] Invalid choice. Pick 1, 2, 3 or 99.[/bold red]")

        try:
            console.input("\n[dim]Press Enter to continue...[/dim]")
        except (EOFError, KeyboardInterrupt):
            console.print("\n[bold yellow]\n[!] Exiting... Stay secure.[/bold yellow]")
            break
        show_banner()


if __name__ == "__main__":
    main()
