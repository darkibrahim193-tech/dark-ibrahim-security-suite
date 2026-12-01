#!/usr/bin/env python3
"""
DARK IBRAHIM CORS MISCONFIGURATION CHECKER v4.0.4
==================================================
Tests a website for Cross-Origin Resource Sharing (CORS)
misconfigurations: arbitrary origin reflection, null origin,
subdomain bypass, wildcard + credentials, and preflight abuse.

Real checks, real HTTP requests. No demo data.

Usage:
    python3 main.py                  # interactive menu
    python3 main.py <url>            # check one site
    python3 main.py <url> --json     # check one site + save JSON report
    python3 main.py --help           # show this help
    python3 main.py --version        # show the version
"""

__version__ = "4.0.4"
__author__ = "DARK IBRAHIM"

import json
import sys
import time
import urllib.parse

import requests
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from pyfiglet import figlet_format

console = Console()

TIMEOUT = 10
USER_AGENT = "DARK-IBRAHIM-CORS-Checker/4.0.4"

SEVERITY_ORDER = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}
SEVERITY_STYLE = {
    "CRITICAL": "bold red",
    "HIGH": "red",
    "MEDIUM": "yellow",
    "LOW": "cyan",
    "INFO": "green",
}


def show_banner():
    console.print(f"[bold cyan]{figlet_format('CORS CHECKER', font='slant')}[/bold cyan]")
    console.print("[bold red]  [ CORS MISCONFIGURATION CHECKER ][/bold red]")
    console.print("[dim]  Reflect  •  Test  •  Secure  —  Origin, Credentials & Preflight[/dim]\n")
    console.print(Panel(
        f"Version: {__version__}   Author: {__author__}\n"
        "GitHub: https://github.com/darkibrahim193-tech\n"
        "Telegram: https://t.me/Hunter_1B4H14",
        title="DARK IBRAHIM", border_style="cyan",
    ))


def normalize_url(raw: str) -> str:
    """Add https:// when no scheme is given."""
    raw = raw.strip()
    if "://" not in raw:
        raw = "https://" + raw
    return raw


def validate_url(url: str) -> str:
    """Validate a target URL. Returns the cleaned URL or raises ValueError."""
    url = url.strip()
    if not url:
        raise ValueError("URL is empty.")
    if len(url) > 2048:
        raise ValueError("URL is too long (max 2048 characters).")
    if any(ch.isspace() for ch in url):
        raise ValueError("URL must not contain spaces.")
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme not in ("http", "https"):
        raise ValueError("URL must start with http:// or https://.")
    if not parsed.netloc or not parsed.hostname:
        raise ValueError("URL must include a host name (example: https://example.com).")
    if parsed.username or parsed.password:
        raise ValueError("URLs with embedded credentials are not allowed.")
    return url


def get_host(url: str) -> str:
    return urllib.parse.urlparse(url).netloc.split(":")[0]


def build_origin_tests(url: str) -> list:
    """Origins to test against the target. Each is a real attack probe."""
    host = get_host(url)
    scheme = urllib.parse.urlparse(url).scheme
    tests = [
        ("Arbitrary origin", "https://evil.com"),
        ("Null origin", "null"),
        ("Subdomain bypass", f"https://{host}.evil.com"),
        ("Sibling domain", f"https://evil{host}"),
    ]
    if scheme == "https":
        tests.append(("Scheme downgrade", f"http://{host}"))
    tests.append(("Legit origin (control)", f"{scheme}://{host}"))
    return tests


def probe_origin(url: str, origin: str) -> dict:
    """Send one GET with the given Origin header and read the CORS reply."""
    try:
        resp = requests.get(
            url,
            headers={"Origin": origin, "User-Agent": USER_AGENT},
            timeout=TIMEOUT, allow_redirects=True, verify=True,
        )
    except requests.exceptions.SSLError:
        return {"origin": origin, "error": "SSL error — certificate not trusted"}
    except requests.exceptions.ConnectTimeout:
        return {"origin": origin, "error": "Connection timed out"}
    except requests.exceptions.ConnectionError as exc:
        return {"origin": origin, "error": f"Could not connect: {exc}"}
    except requests.exceptions.RequestException as exc:
        return {"origin": origin, "error": f"Request failed: {exc}"}

    headers = {k.lower(): v for k, v in resp.headers.items()}
    return {
        "origin": origin,
        "status": resp.status_code,
        "final_url": resp.url,
        "acao": headers.get("access-control-allow-origin"),
        "acac": headers.get("access-control-allow-credentials"),
        "acam": headers.get("access-control-allow-methods"),
        "acah": headers.get("access-control-allow-headers"),
        "vary": headers.get("vary"),
    }


def analyse_probe(name: str, probe: dict) -> dict:
    """Turn one probe result into a severity-rated finding."""
    origin = probe["origin"]
    acao = probe.get("acao")
    creds = (probe.get("acac") or "").strip().lower() == "true"
    is_control = name.startswith("Legit origin")

    if "error" in probe:
        return {"test": name, "origin": origin, "acao": "—",
                "credentials": "—", "severity": "INFO",
                "note": probe["error"]}

    if not acao:
        return {"test": name, "origin": origin, "acao": "—",
                "credentials": "Yes" if creds else "No",
                "severity": "INFO",
                "note": "No Access-Control-Allow-Origin — CORS not enabled (secure)."}

    reflected = acao.strip() == origin
    wildcard = acao.strip() == "*"

    if is_control:
        if reflected:
            return {"test": name, "origin": origin, "acao": acao,
                    "credentials": "Yes" if creds else "No",
                    "severity": "INFO",
                    "note": "Own origin reflected — correct behaviour."}
        return {"test": name, "origin": origin, "acao": acao,
                "credentials": "Yes" if creds else "No",
                "severity": "INFO",
                "note": "Own origin NOT reflected — strict CORS policy."}

    if reflected and creds:
        return {"test": name, "origin": origin, "acao": acao,
                "credentials": "Yes", "severity": "CRITICAL",
                "note": "Origin reflected WITH credentials — any site can read "
                        "authenticated responses (account takeover risk)."}
    if reflected:
        return {"test": name, "origin": origin, "acao": acao,
                "credentials": "No", "severity": "HIGH",
                "note": "Arbitrary origin reflected — any site can read responses."}
    if wildcard and creds:
        return {"test": name, "origin": origin, "acao": acao,
                "credentials": "Yes", "severity": "MEDIUM",
                "note": "Wildcard * with credentials — browsers ignore credentials "
                        "with *, but the config is still wrong."}
    if wildcard:
        return {"test": name, "origin": origin, "acao": acao,
                "credentials": "No", "severity": "LOW",
                "note": "Wildcard * — any site can read public responses."}
    return {"test": name, "origin": origin, "acao": acao,
            "credentials": "Yes" if creds else "No", "severity": "INFO",
            "note": "Origin not reflected — this probe is blocked."}


def probe_preflight(url: str) -> dict:
    """OPTIONS preflight with an evil origin — what methods/headers are allowed?"""
    try:
        resp = requests.options(
            url,
            headers={
                "Origin": "https://evil.com",
                "Access-Control-Request-Method": "PUT",
                "Access-Control-Request-Headers": "X-Custom-Header, Authorization",
                "User-Agent": USER_AGENT,
            },
            timeout=TIMEOUT, allow_redirects=True, verify=True,
        )
    except requests.exceptions.RequestException as exc:
        return {"test": "Preflight (OPTIONS)", "origin": "https://evil.com",
                "acao": "—", "credentials": "—", "severity": "INFO",
                "note": f"Preflight request failed: {exc}"}

    headers = {k.lower(): v for k, v in resp.headers.items()}
    acao = headers.get("access-control-allow-origin")
    acam = headers.get("access-control-allow-methods", "")
    if not acao:
        return {"test": "Preflight (OPTIONS)", "origin": "https://evil.com",
                "acao": "—", "credentials": "—", "severity": "INFO",
                "note": "Preflight not answered with CORS headers."}
    methods = [m.strip().upper() for m in acam.split(",") if m.strip()]
    risky = [m for m in methods if m in ("PUT", "DELETE", "PATCH")]
    if risky:
        return {"test": "Preflight (OPTIONS)", "origin": "https://evil.com",
                "acao": acao, "credentials": "—", "severity": "MEDIUM",
                "note": f"Preflight allows evil origin with risky methods: {', '.join(risky)}."}
    return {"test": "Preflight (OPTIONS)", "origin": "https://evil.com",
            "acao": acao, "credentials": "—", "severity": "LOW",
            "note": f"Preflight answers evil origin. Allowed methods: {acam or 'none listed'}."}


def check_vary(url: str, findings: list) -> None:
    """Missing Vary: Origin lets caches serve one origin's reply to another."""
    if not any(f["acao"] not in ("—", None) for f in findings):
        return
    try:
        resp = requests.get(url, headers={"Origin": "https://evil.com",
                                          "User-Agent": USER_AGENT},
                            timeout=TIMEOUT, allow_redirects=True, verify=True)
        vary = (resp.headers.get("Vary") or "").lower()
        if "origin" not in vary:
            findings.append({
                "test": "Cache check", "origin": "https://evil.com",
                "acao": resp.headers.get("Access-Control-Allow-Origin", "—"),
                "credentials": "—", "severity": "LOW",
                "note": "Vary: Origin missing — caches may serve one origin's "
                        "CORS reply to another origin.",
            })
    except requests.exceptions.RequestException:
        pass


def worst_severity(findings: list) -> str:
    return max((f["severity"] for f in findings),
               key=lambda s: SEVERITY_ORDER[s], default="INFO")


def verdict_for(severity: str) -> str:
    if severity in ("CRITICAL", "HIGH"):
        return "VULNERABLE"
    if severity == "MEDIUM":
        return "MISCONFIGURED"
    return "SECURE"


def check_url(raw_url: str, save_json: bool = False) -> dict | None:
    """Run the full CORS check on one URL. Returns the report dict."""
    try:
        url = validate_url(normalize_url(raw_url))
    except ValueError as exc:
        console.print(f"[red][!] Invalid URL: {exc}[/red]")
        return None
    console.print(f"\n[*] Checking: [bold]{url}[/bold]")
    with console.status("[cyan]Sending origin probes...[/cyan]"):
        findings = []
        for name, origin in build_origin_tests(url):
            probe = probe_origin(url, origin)
            findings.append(analyse_probe(name, probe))
            time.sleep(0.2)
        findings.append(probe_preflight(url))
        check_vary(url, findings)

    # If every probe errored, the target is unreachable.
    if all("Could not connect" in f["note"] or "timed out" in f["note"]
           for f in findings if f["test"] != "Preflight (OPTIONS)"):
        console.print(f"[red][!] Could not reach {url} — check the URL and your connection.[/red]")
        return None

    table = Table(title=f"CORS CHECK — {url}", show_lines=False)
    table.add_column("Test", style="cyan", no_wrap=False)
    table.add_column("Origin Sent", style="dim")
    table.add_column("Allow-Origin", style="white")
    table.add_column("Creds", justify="center")
    table.add_column("Severity", justify="center")
    table.add_column("Note", style="white")
    for f in findings:
        style = SEVERITY_STYLE[f["severity"]]
        table.add_row(f["test"], f["origin"], str(f["acao"]),
                      f["credentials"], f"[{style}]{f['severity']}[/{style}]",
                      f["note"])
    console.print(table)

    worst = worst_severity(findings)
    verdict = verdict_for(worst)
    counts = {s: sum(1 for f in findings if f["severity"] == s)
              for s in ("CRITICAL", "HIGH", "MEDIUM", "LOW") if
              any(f["severity"] == s for f in findings)}
    summary = ", ".join(f"{n} {s}" for s, n in counts.items()) or "no issues found"
    vcolor = {"VULNERABLE": "red", "MISCONFIGURED": "yellow",
              "SECURE": "green"}[verdict]
    console.print(Panel(
        f"VERDICT: [{vcolor}][bold]{verdict}[/bold][/{vcolor}]   "
        f"Worst: {worst}\nFindings: {summary}",
        title="RESULT", border_style=vcolor,
    ))

    fixes = [f for f in findings if f["severity"] in ("CRITICAL", "HIGH", "MEDIUM")]
    if fixes:
        console.print("\n[bold]Top fixes:[/bold]")
        for f in fixes:
            console.print(f"  • [red]{f['test']}[/red] — {f['note']}")
        console.print("  • Fix: allow-list only trusted origins, never reflect "
                      "Origin blindly; send Vary: Origin; keep credentials off "
                      "wildcard origins.")
    else:
        console.print("\n[green]No dangerous CORS misconfiguration found.[/green]")

    report = {
        "tool": "DARK IBRAHIM CORS MISCONFIGURATION CHECKER",
        "version": __version__,
        "url": url,
        "verdict": verdict,
        "worst_severity": worst,
        "findings": findings,
    }
    if save_json:
        filename = "cors-report-" + re.sub(r"[^A-Za-z0-9]+", "-",
                                           urllib.parse.urlparse(url).netloc
                                           ).strip("-") + f"-{verdict}.json"
        with open(filename, "w", encoding="utf-8") as fh:
            json.dump(report, fh, indent=2, ensure_ascii=False)
        console.print(f"\n[green][✓] Report saved to {filename}[/green]")
    return report


def check_from_file():
    path = console.input("\n[bold cyan]Path to file with URLs (one per line): [/bold cyan]").strip()
    try:
        with open(path, encoding="utf-8") as fh:
            urls = [line.strip() for line in fh if line.strip()]
    except OSError as exc:
        console.print(f"[red][!] Cannot read file: {exc}[/red]")
        return
    if not urls:
        console.print("[yellow][!] File is empty.[/yellow]")
        return
    results = []
    for raw in urls:
        report = check_url(raw)
        if report:
            results.append((report["url"], report["verdict"], report["worst_severity"]))
        time.sleep(0.5)
    if results:
        console.print("\n[bold]Summary:[/bold]")
        table = Table()
        table.add_column("URL", style="cyan")
        table.add_column("Verdict", justify="center")
        table.add_column("Worst", justify="center")
        for url, verdict, worst in results:
            color = {"VULNERABLE": "red", "MISCONFIGURED": "yellow",
                     "SECURE": "green"}[verdict]
            table.add_row(url, f"[{color}]{verdict}[/{color}]", worst)
        console.print(table)


def show_about():
    console.print(Panel(
        "DARK IBRAHIM CORS MISCONFIGURATION CHECKER v4.0.4\n\n"
        "Probes a website with hostile Origin headers and reads the\n"
        "real Access-Control-* reply:\n"
        " • Arbitrary origin reflection (https://evil.com)\n"
        " • Null origin reflection\n"
        " • Subdomain & sibling-domain bypass\n"
        " • Scheme downgrade (https → http)\n"
        " • Wildcard * with credentials\n"
        " • OPTIONS preflight abuse\n"
        " • Missing Vary: Origin (cache risk)\n\n"
        "Verdict: VULNERABLE / MISCONFIGURED / SECURE.\n\n"
        "Only test websites you own or are authorized to test.",
        title="About", border_style="cyan",
    ))


def print_usage():
    """Print the banner + short usage (for --help)."""
    show_banner()
    console.print(
        "Usage:\n"
        "  python3 main.py                  # interactive menu\n"
        "  python3 main.py <url>            # check one site\n"
        "  python3 main.py <url> --json     # check one site + save JSON report\n"
        "  python3 main.py --help           # show this help\n"
        "  python3 main.py --version        # show the version\n\n"
        "Only test websites you own or are authorized to test.",
    )


def main():
    args = sys.argv[1:]
    if args:
        # Flags must never be mistaken for a URL to check: an earlier
        # version treated "--help" as a target and tried to fetch
        # https://--help. Handle every flag first.
        if args[0] in ("-h", "--help"):
            print_usage()
            return
        if args[0] in ("-V", "--version"):
            console.print(
                f"DARK IBRAHIM CORS MISCONFIGURATION CHECKER {__version__}"
            )
            return
        if args[0].startswith("-"):
            console.print(f"[red][!] Unknown option: {args[0]}. Use --help.[/red]")
            sys.exit(2)
        target = args[0]
        save = "--json" in args
        check_url(target, save_json=save)
        return

    show_banner()
    while True:
        table = Table(title="MAIN MENU")
        table.add_column("No.", justify="center", style="cyan")
        table.add_column("Option", style="white")
        table.add_row("1", "Check a Website (CORS Misconfiguration)")
        table.add_row("2", "Check Multiple URLs from a File")
        table.add_row("3", "About This Tool")
        table.add_row("99", "Exit")
        console.print(table)
        try:
            choice = console.input(
                "\n[bold green]┌─[DARK IBRAHIM@CORS]─[~]\n└──╼ $ [/bold green]").strip()
        except (KeyboardInterrupt, EOFError):
            console.print("\n[yellow]Exiting...[/yellow]")
            break
        if choice == "1":
            target = console.input("[bold cyan]Enter URL to check: [/bold cyan]").strip()
            if target:
                check_url(target)
                console.input("\n[dim]Press Enter to continue...[/dim]")
        elif choice == "2":
            check_from_file()
            console.input("\n[dim]Press Enter to continue...[/dim]")
        elif choice == "3":
            show_about()
            console.input("\n[dim]Press Enter to continue...[/dim]")
        elif choice == "99":
            console.print("\n[bold green]Thanks for using DARK IBRAHIM CORS Checker. Stay secure![/bold green]")
            break
        else:
            console.print("[red][!] Invalid choice. Try 1, 2, 3 or 99.[/red]")


if __name__ == "__main__":
    main()
