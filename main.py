"""DARK IBRAHIM SECURITY SUITE v4.0.4 — one launcher for all 17 tools.

Usage:
    python3 main.py                  Interactive menu
    python3 main.py <tool> [args]    Run a tool directly, e.g. main.py ssl-inspector --help
    python3 main.py --list           List all bundled tools
    python3 main.py --help           Show this help
    python3 main.py --version        Print the suite version

For educational purposes and authorized security testing only.
"""

from __future__ import annotations

import sys
from pathlib import Path

try:
    from pyfiglet import Figlet
except ImportError:  # pragma: no cover - pyfiglet is a hard dependency
    Figlet = None

try:
    from rich.console import Console
    from rich.table import Table
except ImportError:  # pragma: no cover - rich is a hard dependency
    Console = None
    Table = None

sys.path.insert(0, str(Path(__file__).resolve().parent))

from suite.core.loader import run_tool  # noqa: E402
from suite.core.registry import VERSION, get_tool, list_tools, repo_url  # noqa: E402

PROMPT = "┌─[DARK IBRAHIM@Suite]─[~]\n└──╼ $ "

BANNER_SUBTITLE = "S E C U R I T Y   S U I T E"
TAGLINE = "17 tools. One launcher. For education & authorized testing only."
WEBSITE = "https://darkibrahim193-tech.github.io/"
TELEGRAM = "https://t.me/Hunter_1B4H14"


def print_banner() -> None:
    if Figlet is not None:
        print(Figlet(font="slant").renderText("DARK IBRAHIM"))
    else:
        print("DARK IBRAHIM")
    print(BANNER_SUBTITLE)
    print(f"v{VERSION}  |  {TAGLINE}")
    print(f"Website: {WEBSITE}  |  Telegram: {TELEGRAM}")
    print("=" * 60)


def print_menu() -> None:
    tools = list_tools()
    # The rich table truncates long tool names on narrow screens (phones),
    # so only use it when the terminal is wide enough to fit every name
    # in full. Otherwise print plain lines, which never truncate.
    width = 80
    if Console is not None:
        try:
            width = Console().width or 80
        except Exception:  # noqa: BLE001 - fall back to plain lines
            width = 80
    longest_name = max(len(tool["name"]) for tool in tools)
    if Table is not None and Console is not None and width >= longest_name + 70:
        console = Console()
        table = Table(show_header=True, header_style="bold cyan")
        table.add_column("No.", style="bold green", width=4)
        table.add_column("Tool", style="bold white")
        table.add_column("Description", style="dim")
        for i, tool in enumerate(tools, start=1):
            table.add_row(str(i), tool["name"], tool["description"])
        table.add_row("0", "Exit", "Close the suite")
        console.print(table)
    else:
        for i, tool in enumerate(tools, start=1):
            print(f"[{i:>2}] {tool['name']} — {tool['description']}")
        print("[ 0] Exit — Close the suite")


def print_list() -> None:
    for i, tool in enumerate(list_tools(), start=1):
        print(f"{i:>2}. {tool['slug']} — {tool['name']} [{tool['category']}]")
        print(f"    {tool['description']}")
        print(f"    {repo_url(tool)}")


def print_help() -> None:
    print_banner()
    print(__doc__.strip())
    print()
    print("Available tools:")
    print_list()


def tool_by_number(choice: str):
    try:
        number = int(choice.strip())
    except ValueError:
        return None
    tools = list_tools()
    if 1 <= number <= len(tools):
        return tools[number - 1]
    return None


def run_menu() -> int:
    print_banner()
    while True:
        print()
        print_menu()
        print()
        try:
            choice = input(PROMPT)
        except (EOFError, KeyboardInterrupt):
            print("\nGoodbye.")
            return 0
        choice = choice.strip()
        if choice == "0":
            print("Goodbye.")
            return 0
        tool = tool_by_number(choice)
        if tool is None:
            print(f"Invalid choice: {choice!r}. Enter a number 1-17, or 0 to exit.")
            continue
        print()
        print(f"--- Running {tool['name']} ---")
        if tool["mode"] == "bash-installer":
            print("This installs the recon toolset on your system (needs sudo).")
        try:
            code = run_tool(tool["slug"])
        except FileNotFoundError as exc:
            print(f"Error: {exc}")
            continue
        except KeyboardInterrupt:
            print("\nTool interrupted.")
            continue
        print(f"--- {tool['name']} exited with code {code} ---")
    return 0


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if not args:
        return run_menu()
    if args[0] in ("--version", "-v"):
        print(VERSION)
        return 0
    if args[0] in ("--help", "-h"):
        print_help()
        return 0
    if args[0] == "--list":
        print_list()
        return 0
    slug = args[0]
    tool = get_tool(slug)
    if tool is None:
        # Also accept a menu number as a direct argument.
        numbered = tool_by_number(slug)
        if numbered is not None:
            tool = numbered
            slug = tool["slug"]
    if tool is None:
        print(f"Unknown tool: {slug!r}")
        print("Run `python3 main.py --list` to see all bundled tools.")
        return 2
    try:
        return run_tool(slug, args[1:])
    except FileNotFoundError as exc:
        print(f"Error: {exc}")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
