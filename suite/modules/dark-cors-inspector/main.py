#!/usr/bin/env python3
"""
DARK CORS INSPECTOR v4.0.4
===========================
Cross-Origin Resource Sharing (CORS) misconfiguration scanner.

  python3 main.py                  # interactive menu
  python3 main.py --url https://example.com
  python3 main.py --url https://example.com --json --html --csv
  python3 main.py --file urls.txt --threads 3
  python3 main.py --url https://example.com --raw

Only test websites you own or are authorized to test.
"""

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from config.settings import __version__
from core.scanner import Scanner
from core.validator import load_allowlist
from reports import csv_report, html_report, json_report
from utils import banner as banner_mod
from utils.colors import set_color_enabled, styled_severity, styled_verdict

console = Console()
session = {"report": None, "reports": []}


# ------------------------------------------------------------------ display
def display_report(report: dict) -> None:
    """Print the findings table + result panel for one scan."""
    if report.get("error"):
        console.print(Panel(
            f"[red]{report['error']}[/red]",
            title=f"ERROR — {report.get('target')}", border_style="red"))
        return
    table = Table(title=f"CORS CHECK — {report['target']}")
    table.add_column("Test", style="cyan")
    table.add_column("Origin Sent", style="dim")
    table.add_column("Allow-Origin", style="white")
    table.add_column("Creds", justify="center")
    table.add_column("Severity", justify="center")
    table.add_column("Note", style="white")
    for f in report["findings"]:
        table.add_row(f["test"], str(f["origin"]), str(f["acao"]),
                      str(f["credentials"]), styled_severity(f["severity"]),
                      f["title"])
    console.print(table)
    counts = ", ".join(f"{n} {s}" for s, n in report["counts"].items()) \
        or "no issues found"
    console.print(Panel(
        f"VERDICT: {styled_verdict(report['verdict'])}   "
        f"SCORE: [bold]{report['score']}/100[/bold]   "
        f"Worst: {report['worst_severity']}\nFindings: {counts}",
        title="RESULT",
        border_style={"VULNERABLE": "red", "MISCONFIGURED": "yellow",
                      "SECURE": "green"}.get(report["verdict"], "white"),
    ))
    fixes = [f for f in report["findings"]
             if f["severity"] in ("CRITICAL", "HIGH", "MEDIUM")]
    if fixes:
        console.print("\n[bold]Top fixes:[/bold]")
        for f in fixes:
            console.print(f"  • [red]{f['title']}[/red] — {f['remediation']}")
    else:
        console.print("\n[green]No dangerous CORS misconfiguration found.[/green]")


def display_detailed(report: dict) -> None:
    """Print every field of every finding (menu option [4])."""
    if report.get("error"):
        console.print(f"[red][!] {report['error']}[/red]")
        return
    for f in report["findings"]:
        console.print(Panel(
            f"[bold]{f['title']}[/bold]\n"
            f"Severity: {styled_severity(f['severity'])}\n"
            f"Header: {f['header']}\n"
            f"Evidence: {f['evidence']}\n"
            f"Impact: {f['impact']}\n"
            f"Exploitability: {f['exploitability']}\n"
            f"Remediation: {f['remediation']}",
            title=f["test"], border_style="cyan",
        ))


def display_summary_table(reports: list) -> None:
    """Summary table for a multi-URL batch."""
    table = Table(title="BATCH SUMMARY")
    table.add_column("URL", style="cyan")
    table.add_column("Score", justify="center")
    table.add_column("Verdict", justify="center")
    table.add_column("Worst", justify="center")
    for r in reports:
        table.add_row(r["target"], str(r["score"]),
                      styled_verdict(r["verdict"]), r["worst_severity"])
    console.print(table)


# ------------------------------------------------------------------ exports
def export_report(report: dict, kind: str, path: str | None) -> str | None:
    """Write a report file. kind is json/html/csv. Returns the path."""
    if report is None:
        console.print("[yellow][!] No scan yet — run a scan first (options 1-3).[/yellow]")
        return None
    writer = {"json": json_report, "html": html_report, "csv": csv_report}[kind]
    if path in (None, "auto"):
        path = writer.default_filename(report)
    out = writer.write_report(report, path)
    console.print(f"[green][✓] {kind.upper()} report saved to {out}[/green]")
    return out


def read_url_file(path: str) -> list:
    """Read one URL per line from a file."""
    try:
        lines = Path(path).read_text(encoding="utf-8").splitlines()
    except OSError as exc:
        console.print(f"[red][!] Cannot read file: {exc}[/red]")
        return []
    urls = [line.strip() for line in lines
            if line.strip() and not line.strip().startswith("#")]
    if not urls:
        console.print("[yellow][!] File is empty.[/yellow]")
    return urls


# ------------------------------------------------------------------ scanner
def make_scanner(args) -> Scanner:
    """Build a Scanner from CLI/menu options."""
    allowlist = None
    if args.allowlist:
        try:
            allowlist = load_allowlist(args.allowlist)
        except ValueError as exc:
            console.print(f"[red][!] {exc}[/red]")
            sys.exit(2)
    return Scanner(timeout=args.timeout, delay=args.delay,
                   max_workers=args.threads, allowlist=allowlist,
                   auto_yes=args.yes)


def run_exports(report: dict, args) -> None:
    """Handle --json/--html/--csv flags after a CLI scan."""
    if args.json is not None:
        export_report(report, "json", args.json)
    if args.html is not None:
        export_report(report, "html", args.html)
    if args.csv is not None:
        export_report(report, "csv", args.csv)


# ------------------------------------------------------------------ menu
def menu_loop(scanner: Scanner) -> None:
    banner_mod.show_banner(console)
    while True:
        table = Table(title="MAIN MENU")
        table.add_column("No.", justify="center", style="cyan")
        table.add_column("Option", style="white")
        table.add_row("1", "Scan Single URL")
        table.add_row("2", "Scan Multiple URLs from File")
        table.add_row("3", "Custom Origin Testing")
        table.add_row("4", "View Detailed Findings")
        table.add_row("5", "Export JSON Report")
        table.add_row("6", "Export HTML Report")
        table.add_row("7", "Export CSV Report")
        table.add_row("8", "About This Tool")
        table.add_row("0", "Exit")
        console.print(table)
        try:
            choice = console.input(
                "\n[bold green]┌─[DARK IBRAHIM@CORS]─[~]\n└──╼ $ [/bold green]").strip()
        except (KeyboardInterrupt, EOFError):
            console.print("\n[yellow]Exiting...[/yellow]")
            break

        if choice == "1":
            target = console.input("[bold cyan]Enter URL to scan: [/bold cyan]").strip()
            if target:
                report = scanner.scan(target)
                session["report"] = report
                session["reports"] = [report]
                display_report(report)
                console.input("\n[dim]Press Enter to continue...[/dim]")
        elif choice == "2":
            path = console.input("[bold cyan]Path to file with URLs (one per line): [/bold cyan]").strip()
            urls = read_url_file(path)
            if urls:
                reports = scanner.scan_many(urls)
                session["reports"] = reports
                session["report"] = reports[-1] if reports else None
                display_summary_table(reports)
                console.input("\n[dim]Press Enter to continue...[/dim]")
        elif choice == "3":
            target = console.input("[bold cyan]Enter URL to test: [/bold cyan]").strip()
            origin = console.input("[bold cyan]Enter custom Origin (e.g. https://evil.com): [/bold cyan]").strip()
            if target and origin:
                report = scanner.custom_origin_scan(target, origin)
                session["report"] = report
                session["reports"] = [report]
                display_report(report)
                console.input("\n[dim]Press Enter to continue...[/dim]")
        elif choice == "4":
            if session["report"] is None:
                console.print("[yellow][!] No scan yet — run a scan first (options 1-3).[/yellow]")
            else:
                display_detailed(session["report"])
            console.input("\n[dim]Press Enter to continue...[/dim]")
        elif choice == "5":
            path = console.input("[bold cyan]Output path (Enter for default): [/bold cyan]").strip()
            export_report(session["report"], "json", path or "auto")
            console.input("\n[dim]Press Enter to continue...[/dim]")
        elif choice == "6":
            path = console.input("[bold cyan]Output path (Enter for default): [/bold cyan]").strip()
            export_report(session["report"], "html", path or "auto")
            console.input("\n[dim]Press Enter to continue...[/dim]")
        elif choice == "7":
            path = console.input("[bold cyan]Output path (Enter for default): [/bold cyan]").strip()
            export_report(session["report"], "csv", path or "auto")
            console.input("\n[dim]Press Enter to continue...[/dim]")
        elif choice == "8":
            console.print(Panel(banner_mod.about_text(), title="About", border_style="cyan"))
            console.input("\n[dim]Press Enter to continue...[/dim]")
        elif choice == "0":
            console.print("\n[bold green]Thanks for using DARK CORS INSPECTOR. Stay secure![/bold green]")
            break
        else:
            console.print("[red][!] Invalid choice. Try 1-8 or 0.[/red]")


# ------------------------------------------------------------------ CLI
def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="dark-cors-inspector",
        description="DARK CORS INSPECTOR v4.0.4 — Cross-Origin Resource Sharing "
                    "(CORS) misconfiguration scanner by DARK IBRAHIM.",
        epilog="Examples:\n"
               "  python3 main.py --url https://example.com\n"
               "  python3 main.py --url https://example.com --json --html --csv\n"
               "  python3 main.py --file urls.txt --threads 3 --delay 0.5\n"
               "  python3 main.py --url https://example.com --raw\n"
               "  python3 main.py --url https://example.com --allowlist domains.txt --yes\n\n"
               "Only test websites you own or are authorized to test.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("url", nargs="?", help="Target URL to scan")
    parser.add_argument("--url", dest="url_opt",
                        help="Target URL to scan")
    parser.add_argument("--version", action="version",
                        version=f"DARK CORS INSPECTOR {__version__}")
    parser.add_argument("--file", help="File with one URL per line")
    parser.add_argument("--timeout", type=float, default=10.0,
                        help="Request timeout in seconds (default: 10)")
    parser.add_argument("--threads", type=int, default=1,
                        help="Concurrent threads for --file mode, max 5 (default: 1)")
    parser.add_argument("--delay", type=float, default=0.2,
                        help="Delay in seconds between probes (default: 0.2)")
    parser.add_argument("--json", nargs="?", const="auto", default=None,
                        help="Write a JSON report (optional output path)")
    parser.add_argument("--html", nargs="?", const="auto", default=None,
                        help="Write an HTML report (optional output path)")
    parser.add_argument("--csv", nargs="?", const="auto", default=None,
                        help="Write a CSV report (optional output path)")
    parser.add_argument("--no-color", action="store_true",
                        help="Disable coloured output")
    parser.add_argument("--no-banner", action="store_true",
                        help="Do not show the ASCII banner")
    parser.add_argument("--raw", action="store_true",
                        help="Print raw JSON findings to stdout")
    parser.add_argument("--yes", action="store_true",
                        help="Skip the authorization prompt (use only for targets "
                             "you own or are authorized to test)")
    parser.add_argument("--allowlist",
                        help="File with allowed domains (one per line); "
                             "targets outside it are refused")
    return parser


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    global console
    if args.no_color:
        set_color_enabled(False)
        console = Console(no_color=True)

    scanner = make_scanner(args)
    target = args.url_opt or args.url

    if target or args.file:
        if not args.no_banner:
            banner_mod.show_banner(console)
        if args.file:
            urls = read_url_file(args.file)
            if not urls:
                return 2
            if args.threads > 1:
                reports = scanner.scan_many(urls)
            else:
                reports = [scanner.scan(u) for u in urls]
            session["reports"] = reports
            session["report"] = reports[-1] if reports else None
            if args.raw:
                print(json.dumps(reports, indent=2, ensure_ascii=False))
            else:
                display_summary_table(reports)
                for r in reports:
                    run_exports(r, args)
        else:
            report = scanner.scan(target)
            session["report"] = report
            session["reports"] = [report]
            if args.raw:
                print(json.dumps(report, indent=2, ensure_ascii=False))
            else:
                display_report(report)
                run_exports(report, args)
        return 0

    menu_loop(scanner)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
