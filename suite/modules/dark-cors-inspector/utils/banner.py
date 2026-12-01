"""ASCII banner for DARK CORS INSPECTOR."""

from pyfiglet import figlet_format
from rich.console import Console
from rich.panel import Panel

from config.settings import (
    __author__,
    __title__,
    __version__,
    GITHUB_URL,
    TELEGRAM_URL,
)


def banner_text() -> str:
    """Return the raw pyfiglet banner text (used by --help output too)."""
    return figlet_format("CORS INSPECTOR", font="slant")


def show_banner(console: Console) -> None:
    """Print the coloured banner + identity panel."""
    console.print(f"[bold cyan]{banner_text()}[/bold cyan]")
    console.print("[bold red]  [ DARK CORS INSPECTOR ][/bold red]")
    console.print("[dim]  Origin  •  Credentials  •  Preflight  —  Reflect. Test. Secure.[/dim]\n")
    console.print(Panel(
        f"Version: {__version__}   Author: {__author__}\n"
        f"{__title__}\n"
        f"Website: https://darkibrahim193-tech.github.io/\n"
        f"GitHub: {GITHUB_URL}\n"
        f"Telegram: {TELEGRAM_URL}",
        title="DARK IBRAHIM", border_style="cyan",
    ))


def about_text() -> str:
    """Short about text shown by menu option [8] and --help epilog."""
    return (
        f"DARK CORS INSPECTOR v{__version__}\n"
        f"Developer: {__author__} — {__title__}\n"
        f"Website: https://darkibrahim193-tech.github.io/\n"
        f"GitHub: {GITHUB_URL}\n"
        f"Telegram: {TELEGRAM_URL}\n\n"
        "Probes a website with hostile Origin headers and reads the real\n"
        "Access-Control-* reply:\n"
        " • Arbitrary origin reflection (https://evil.com)\n"
        " • Null origin reflection\n"
        " • Subdomain & sibling-domain bypass\n"
        " • Scheme downgrade (https -> http)\n"
        " • Wildcard * with credentials\n"
        " • OPTIONS preflight abuse (risky methods / headers)\n"
        " • Missing Vary: Origin (cache risk)\n\n"
        "Verdict: VULNERABLE / MISCONFIGURED / SECURE.\n"
        "Score: 0-100 (CRITICAL -40, HIGH -25, MEDIUM -15, LOW -5).\n\n"
        "Only test websites you own or are authorized to test."
    )
