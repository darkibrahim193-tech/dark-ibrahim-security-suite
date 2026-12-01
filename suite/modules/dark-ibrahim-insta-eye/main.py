#!/usr/bin/env python3
"""
DARK IBRAHIM INSTA EYE - Instagram OSINT & Scraper Suite
=========================================================

Author  : DARK IBRAHIM
Version : 4.0.4
License : MIT

This tool is for educational and ethical OSINT purposes only.
DARK IBRAHIM is not responsible for any misuse or violation of
Instagram's Terms of Service.

Only gather data from PUBLIC profiles, and only for lawful,
authorized research. Never use this tool to harass, stalk or
collect private data. Instagram rate-limits anonymous requests -
log in with your own account when a module asks for it.
"""

import getpass
import os
import re
import sys
import time

import requests

try:
    import instaloader
    from instaloader.exceptions import (
        BadCredentialsException,
        ConnectionException,
        LoginRequiredException,
        PrivateProfileNotFollowedException,
        ProfileNotExistsException,
        QueryReturnedForbiddenException,
        QueryReturnedNotFoundException,
        TwoFactorAuthRequiredException,
    )
except ImportError:
    instaloader = None

try:
    import pyfiglet
except ImportError:
    pyfiglet = None

from colorama import Fore, Style, init as colorama_init
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

__version__ = "4.0.4"
__author__ = "DARK IBRAHIM"

colorama_init(autoreset=True)
console = Console()

BROWSER_UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/124.0.0.0 Safari/537.36"
)

EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
PHONE_RE = re.compile(r"\+?\d[\d\s\-()]{7,}\d")

PROMPT = (
    "\033[1;31m┌─[\033[1;36mDARK IBRAHIM@InstaEye\033[1;31m]─[~]\n"
    "└──╼ $ \033[0m"
)

EYE_ART = r"""
      .-~~~~~~~~-.
     /  .-""-.   \
    |  /  (o)  \  |  \_.--._/  |
     \   '--'   /
      '-______-'
"""

MENU = [
    ("1", "Profile Info Scraper", "OSINT", "profile_info"),
    ("2", "Download Profile Picture (HD)", "Downloader", "download_profile_pic"),
    ("3", "Download Posts / Reels", "Downloader", "download_posts"),
    ("4", "Download Stories (Anonymous)", "Downloader", "download_stories"),
    ("5", "Email / Phone Extractor", "OSINT", "email_phone_extractor"),
    ("6", "Followers / Following List", "OSINT", "followers_following"),
    ("7", "Login to Instagram", "Session", "login_instagram"),
    ("99", "Exit Tool", "System", "exit_tool"),
]


def make_loader():
    """Create a fresh Instaloader instance with sane defaults."""
    loader = instaloader.Instaloader(
        download_pictures=True,
        download_videos=True,
        download_video_thumbnails=False,
        download_geotags=False,
        download_comments=False,
        save_metadata=False,
        compress_json=False,
        quiet=True,
    )
    return loader


LOADER = None


def get_loader():
    """Return the shared Instaloader instance, creating it on demand."""
    global LOADER
    if LOADER is None:
        if instaloader is None:
            console.print(
                "[red][!] instaloader is not installed. Run: "
                "pip install -r requirements.txt[/red]"
            )
            return None
        LOADER = make_loader()
    return LOADER


def is_logged_in():
    """True when the current session is authenticated."""
    loader = get_loader()
    if loader is None:
        return False
    try:
        return loader.context.is_logged_in
    except Exception:
        return False


def handle_insta_error(exc):
    """Translate an Instaloader error into a plain-language message."""
    text = str(exc)
    if isinstance(exc, ProfileNotExistsException):
        console.print("[red][!] User Not Found - check the username spelling.[/red]")
    elif isinstance(exc, PrivateProfileNotFollowedException):
        console.print("[red][!] This account is PRIVATE. Log in and follow it first.[/red]")
    elif isinstance(exc, LoginRequiredException):
        console.print("[red][!] Instagram needs a login for this. Use option [7] first.[/red]")
    elif isinstance(exc, (QueryReturnedForbiddenException, QueryReturnedNotFoundException)):
        console.print("[red][!] Instagram refused this request (login or follow needed).[/red]")
    elif isinstance(exc, ConnectionException) or "429" in text:
        console.print("[yellow][!] Rate limited by Instagram (429). Wait a while and try again.[/yellow]")
    elif isinstance(exc, BadCredentialsException):
        console.print("[red][!] Wrong username or password.[/red]")
    elif isinstance(exc, TwoFactorAuthRequiredException):
        console.print("[yellow][!] This account needs a 2FA code.[/yellow]")
    else:
        console.print(f"[red][!] Error: {text or exc}[/red]")


def clear_screen():
    """Clear the terminal screen."""
    os.system("cls" if os.name == "nt" else "clear")


def show_banner():
    """Print the INSTA EYE banner."""
    clear_screen()
    if pyfiglet is not None:
        banner = pyfiglet.figlet_format("DARK IBRAHIM", font="small")
        console.print(f"[bold cyan]{banner}[/bold cyan]")
    else:
        console.print("[bold cyan]DARK IBRAHIM[/bold cyan]")
    console.print(f"[bold red]{EYE_ART}[/bold red]")
    console.print(
        "[bold white]     Instagram OSINT & Scraper Suite[/bold white]"
    )
    console.print(
        Panel(
            f"[bold cyan]Version :[/bold cyan] v{__version__}    "
            f"[bold cyan]Author  :[/bold cyan] {__author__}\n"
            "[bold cyan]GitHub  :[/bold cyan] https://github.com/darkibrahim193-tech\n"
            "[bold cyan]Telegram:[/bold cyan] https://t.me/Hunter_1B4H14",
            border_style="cyan",
            title="[bold red]DARK IBRAHIM[/bold red]",
        )
    )


def show_menu():
    """Print the categorized, bordered menu table (2 columns, phone-friendly)."""
    table = Table(
        title="[bold cyan]— INSTA EYE MAIN MENU —[/bold cyan]",
        show_header=True,
        header_style="bold white on red",
        border_style="cyan",
        expand=False,
        padding=(0, 1),
    )
    table.add_column("No.", style="bold yellow", width=5, justify="center")
    table.add_column("Module", style="bold white", no_wrap=True)
    current_category = None
    for number, name, category, _ in MENU:
        if category != current_category:
            table.add_row("", f"[bold cyan]── {category} ──[/bold cyan]")
            current_category = category
        table.add_row(number, name)
    console.print(table)


def loading_animation(text="Loading module"):
    """Short loading animation before a module runs."""
    with console.status(f"[bold cyan]{text} ...[/bold cyan]", spinner="dots"):
        time.sleep(1.0)


def ask_username():
    """Prompt for a target Instagram username."""
    username = input("\n[?] Enter target username (without @): ").strip().lstrip("@")
    return username or None


def get_profile(username):
    """Fetch an Instagram profile, or None after printing the error."""
    loader = get_loader()
    if loader is None:
        return None
    try:
        return instaloader.Profile.from_username(loader.context, username)
    except Exception as exc:  # noqa: BLE001 - mapped to a friendly message
        handle_insta_error(exc)
        return None


def ensure_login():
    """Log in interactively when the session is anonymous. Returns bool."""
    if is_logged_in():
        return True
    loader = get_loader()
    if loader is None:
        return False
    console.print("[yellow][!] This module needs an Instagram login.[/yellow]")
    answer = input("[?] Log in now? (y/n): ").strip().lower()
    if answer != "y":
        return False
    return do_login()


def do_login():
    """Interactive Instagram login; saves a session file for reuse."""
    loader = get_loader()
    if loader is None:
        return False
    try:
        username = input("[?] Instagram username: ").strip()
        if not username:
            console.print("[red][!] No username entered.[/red]")
            return False
        try:
            loader.load_session_from_file(username)
            if loader.context.is_logged_in:
                console.print(f"[green][+] Logged in as @{username} (saved session).[/green]")
                return True
        except Exception:
            pass
        password = getpass.getpass("[?] Instagram password (hidden): ")
        loader.login(username, password)
        loader.save_session_to_file()
        console.print(f"[green][+] Logged in as @{username}. Session saved.[/green]")
        return True
    except TwoFactorAuthRequiredException:
        try:
            code = input("[?] Enter the 2FA code from your app/SMS: ").strip()
            loader.two_factor_login(code)
            loader.save_session_to_file()
            console.print("[green][+] Logged in with 2FA. Session saved.[/green]")
            return True
        except Exception as exc:  # noqa: BLE001
            handle_insta_error(exc)
            return False
    except Exception as exc:  # noqa: BLE001
        handle_insta_error(exc)
        return False


def login_instagram():
    """[7] Show session status, log in, or log out."""
    try:
        loader = get_loader()
        if loader is None:
            return
        if is_logged_in():
            console.print(f"[green][+] Currently logged in as @{loader.context.username}[/green]")
            answer = input("[?] Log out? (y/n): ").strip().lower()
            if answer == "y":
                loader.context.log_out()
                console.print("[yellow][-] Logged out.[/yellow]")
            return
        console.print("[yellow][-] Not logged in (anonymous session).[/yellow]")
        do_login()
    except Exception as exc:  # noqa: BLE001
        handle_insta_error(exc)


def fmt_num(value):
    """Format a count safely - Instagram sometimes returns None."""
    return f"{value:,}" if isinstance(value, int) else "N/A"


def profile_info():
    """[1] Fetch public profile details and save them to a text file."""
    try:
        username = ask_username()
        if not username:
            console.print("[red][!] No username entered.[/red]")
            return
        console.print(f"[cyan][*] Fetching @{username} ...[/cyan]")
        profile = get_profile(username)
        if profile is None:
            return
        lines = [
            f"Username       : @{profile.username}",
            f"Full Name      : {profile.full_name or 'N/A'}",
            f"User ID        : {profile.userid}",
            f"Bio            : {profile.biography or 'N/A'}",
            f"External URL   : {profile.external_url or 'N/A'}",
            f"Followers      : {fmt_num(profile.followers)}",
            f"Following      : {fmt_num(profile.followees)}",
            f"Posts          : {fmt_num(profile.mediacount)}",
            f"Private        : {'Yes' if profile.is_private else 'No'}",
            f"Verified       : {'Yes' if profile.is_verified else 'No'}",
            f"Business       : {'Yes' if profile.is_business_account else 'No'}",
            f"Profile Pic URL: {profile.profile_pic_url}",
        ]
        for line in lines:
            console.print(f"[green]{line}[/green]")
        folder = username
        os.makedirs(folder, exist_ok=True)
        info_path = os.path.join(folder, f"{username}_info.txt")
        with open(info_path, "w", encoding="utf-8") as fh:
            fh.write("DARK IBRAHIM INSTA EYE - Profile Info\n")
            fh.write(f"Target: @{username}\n\n")
            fh.write("\n".join(lines))
            fh.write("\n")
        console.print(f"[green][+] Saved to {info_path}[/green]")
    except Exception as exc:  # noqa: BLE001
        handle_insta_error(exc)


def download_profile_pic():
    """[2] Download the target's profile picture in HD."""
    try:
        username = ask_username()
        if not username:
            console.print("[red][!] No username entered.[/red]")
            return
        console.print(f"[cyan][*] Fetching @{username} ...[/cyan]")
        profile = get_profile(username)
        if profile is None:
            return
        url = profile.profile_pic_url
        console.print("[cyan][*] Downloading profile picture ...[/cyan]")
        response = requests.get(url, headers={"User-Agent": BROWSER_UA}, timeout=30)
        response.raise_for_status()
        folder = username
        os.makedirs(folder, exist_ok=True)
        out_path = os.path.join(folder, "profile_pic.jpg")
        with open(out_path, "wb") as fh:
            fh.write(response.content)
        size_kb = len(response.content) / 1024
        console.print(f"[green][+] Saved to {out_path} ({size_kb:.0f} KB)[/green]")
    except requests.exceptions.ConnectionError:
        console.print("[red][!] No internet connection.[/red]")
    except requests.exceptions.Timeout:
        console.print("[red][!] Download timed out.[/red]")
    except Exception as exc:  # noqa: BLE001
        handle_insta_error(exc)


def download_posts():
    """[3] Bulk download the latest public posts/reels from a profile."""
    try:
        username = ask_username()
        if not username:
            console.print("[red][!] No username entered.[/red]")
            return
        raw = input("[?] How many latest posts? (default 5, max 20): ").strip()
        try:
            limit = int(raw) if raw else 5
        except ValueError:
            limit = 5
        limit = max(1, min(limit, 20))
        loader = get_loader()
        if loader is None:
            return
        console.print(f"[cyan][*] Fetching @{username} ...[/cyan]")
        profile = get_profile(username)
        if profile is None:
            return
        if profile.is_private and not is_logged_in():
            console.print("[red][!] Private account - log in and follow it first.[/red]")
            return
        console.print(f"[cyan][*] Downloading latest {limit} post(s) ...[/cyan]")
        count = 0
        for post in profile.get_posts():
            if count >= limit:
                break
            try:
                loader.download_post(post, target=os.path.join(username, "posts"))
                count += 1
                kind = "Reel/Video" if post.is_video else "Photo"
                console.print(f"[green][+] {count}. {kind} - {post.date_utc}[/green]")
            except Exception as exc:  # noqa: BLE001 - keep downloading the rest
                console.print(f"[yellow][!] Skipped one post: {exc}[/yellow]")
        console.print(f"[green][+] Done: {count} post(s) saved in {username}/posts/[/green]")
    except Exception as exc:  # noqa: BLE001
        handle_insta_error(exc)


def download_stories():
    """[4] Download public stories from a target username."""
    try:
        username = ask_username()
        if not username:
            console.print("[red][!] No username entered.[/red]")
            return
        loader = get_loader()
        if loader is None:
            return
        console.print(f"[cyan][*] Fetching @{username} ...[/cyan]")
        profile = get_profile(username)
        if profile is None:
            return
        if not is_logged_in():
            console.print("[yellow][!] Stories usually need a login.[/yellow]")
            if not ensure_login():
                console.print("[red][!] Cannot fetch stories without login.[/red]")
                return
        console.print(f"[cyan][*] Fetching stories of @{username} ...[/cyan]")
        count = 0
        for story in loader.get_stories(userids=[profile.userid]):
            for item in story.get_items():
                try:
                    loader.download_storyitem(item, target=os.path.join(username, "stories"))
                    count += 1
                except Exception as exc:  # noqa: BLE001
                    console.print(f"[yellow][!] Skipped one story item: {exc}[/yellow]")
        if count:
            console.print(f"[green][+] Done: {count} story item(s) saved in {username}/stories/[/green]")
        else:
            console.print("[yellow][-] No active stories found for this user.[/yellow]")
    except Exception as exc:  # noqa: BLE001
        handle_insta_error(exc)


def email_phone_extractor():
    """[5] Scan bio + recent captions for emails and phone numbers."""
    try:
        username = ask_username()
        if not username:
            console.print("[red][!] No username entered.[/red]")
            return
        console.print(f"[cyan][*] Fetching @{username} ...[/cyan]")
        profile = get_profile(username)
        if profile is None:
            return
        texts = [profile.biography or ""]
        console.print("[cyan][*] Reading latest captions ...[/cyan]")
        checked = 0
        try:
            for post in profile.get_posts():
                if checked >= 10:
                    break
                texts.append(post.caption or "")
                checked += 1
        except Exception as exc:  # noqa: BLE001 - captions are a bonus, bio is enough
            console.print(f"[yellow][!] Could not read all captions: {exc}[/yellow]")
        joined = "\n".join(texts)
        emails = sorted(set(EMAIL_RE.findall(joined)))
        phones = sorted({p.strip() for p in PHONE_RE.findall(joined)})
        console.print(f"[green]Captions scanned: {checked}[/green]")
        if emails:
            console.print("[bold]Emails found:[/bold]")
            for email in emails:
                console.print(f"  [green]{email}[/green]")
        else:
            console.print("[yellow][-] No email address found.[/yellow]")
        if phones:
            console.print("[bold]Phone numbers found:[/bold]")
            for phone in phones:
                console.print(f"  [green]{phone}[/green]")
        else:
            console.print("[yellow][-] No phone number found.[/yellow]")
        folder = username
        os.makedirs(folder, exist_ok=True)
        out_path = os.path.join(folder, "emails_phones.txt")
        with open(out_path, "w", encoding="utf-8") as fh:
            fh.write(f"DARK IBRAHIM INSTA EYE - Contacts for @{username}\n\n")
            fh.write("Emails:\n")
            fh.write("\n".join(emails) if emails else "None found")
            fh.write("\n\nPhone numbers:\n")
            fh.write("\n".join(phones) if phones else "None found")
            fh.write("\n")
        console.print(f"[green][+] Saved to {out_path}[/green]")
    except Exception as exc:  # noqa: BLE001
        handle_insta_error(exc)


def followers_following():
    """[6] Extract public followers / following lists (login required)."""
    try:
        username = ask_username()
        if not username:
            console.print("[red][!] No username entered.[/red]")
            return
        if not is_logged_in():
            console.print("[yellow][!] Follower lists need an Instagram login.[/yellow]")
            if not ensure_login():
                console.print("[red][!] Cannot fetch lists without login.[/red]")
                return
        loader = get_loader()
        if loader is None:
            return
        console.print(f"[cyan][*] Fetching @{username} ...[/cyan]")
        profile = get_profile(username)
        if profile is None:
            return
        which = input("[?] [1] Followers  [2] Following  [3] Both: ").strip()
        if which not in ("1", "2", "3"):
            console.print("[red][!] Invalid choice. Enter 1, 2 or 3.[/red]")
            return
        folder = username
        os.makedirs(folder, exist_ok=True)
        if which in ("1", "3"):
            console.print("[cyan][*] Fetching followers (this can be slow) ...[/cyan]")
            followers = []
            try:
                for follower in profile.get_followers():
                    followers.append(follower.username)
                    if len(followers) % 50 == 0:
                        console.print(f"  ... {len(followers)} followers so far")
            except Exception as exc:  # noqa: BLE001 - keep what we got
                handle_insta_error(exc)
            with open(os.path.join(folder, "followers.txt"), "w", encoding="utf-8") as fh:
                fh.write("\n".join(followers))
            console.print(f"[green][+] {len(followers)} follower(s) saved to {folder}/followers.txt[/green]")
        if which in ("2", "3"):
            console.print("[cyan][*] Fetching following ...[/cyan]")
            following = []
            try:
                for followee in profile.get_followees():
                    following.append(followee.username)
                    if len(following) % 50 == 0:
                        console.print(f"  ... {len(following)} following so far")
            except Exception as exc:  # noqa: BLE001 - keep what we got
                handle_insta_error(exc)
            with open(os.path.join(folder, "following.txt"), "w", encoding="utf-8") as fh:
                fh.write("\n".join(following))
            console.print(f"[green][+] {len(following)} following saved to {folder}/following.txt[/green]")
    except Exception as exc:  # noqa: BLE001
        handle_insta_error(exc)


MODULES = {
    "1": ("Profile Info Scraper", profile_info),
    "2": ("Download Profile Picture (HD)", download_profile_pic),
    "3": ("Download Posts / Reels", download_posts),
    "4": ("Download Stories (Anonymous)", download_stories),
    "5": ("Email / Phone Extractor", email_phone_extractor),
    "6": ("Followers / Following List", followers_following),
    "7": ("Login to Instagram", login_instagram),
}


def exit_tool():
    """[99] Graceful exit."""
    console.print("\n[bold cyan]Thank you for using DARK IBRAHIM INSTA EYE.[/bold cyan]")
    console.print("[bold white]Stay safe. Stay ethical. — DARK IBRAHIM[/bold white]\n")
    sys.exit(0)


def main():
    """Main menu loop."""
    # Flags first: without this, "--help" fell through to the interactive
    # menu instead of printing help.
    if "--version" in sys.argv or "-V" in sys.argv:
        console.print(f"DARK IBRAHIM INSTA EYE {__version__}")
        return
    if "--help" in sys.argv or "-h" in sys.argv:
        console.print(
            "DARK IBRAHIM INSTA EYE — Instagram OSINT & Scraper Suite\n\n"
            "Usage:\n"
            "  python3 main.py            # interactive menu (7 modules)\n"
            "  python3 main.py --help     # show this help\n"
            "  python3 main.py --version  # show the version\n\n"
            "Public profiles only. For educational and authorized OSINT only."
        )
        return
    try:
        if instaloader is None:
            console.print(
                "[red][!] instaloader is not installed. Run:\n"
                "    pip install -r requirements.txt[/red]"
            )
            sys.exit(1)
        show_banner()
        while True:
            show_menu()
            try:
                choice = input(PROMPT).strip()
            except EOFError:
                exit_tool()
            if not choice:
                continue
            if choice in ("99", "exit", "quit", "q"):
                exit_tool()
            match = MODULES.get(choice)
            if match is None:
                console.print("[red][!] Invalid choice. Enter 1-7 or 99.[/red]\n")
                continue
            name, func = match
            loading_animation(f"Starting {name}")
            try:
                func()
            except KeyboardInterrupt:
                console.print("\n[yellow][!] Module interrupted.[/yellow]")
            except Exception as exc:  # noqa: BLE001 - keep the tool alive
                console.print(f"[red][!] Module error: {exc}[/red]")
            try:
                input("\nPress Enter to return to the menu...")
            except (EOFError, KeyboardInterrupt):
                pass
            show_banner()
    except KeyboardInterrupt:
        console.print("\n\n[yellow][!] Interrupted by user. Exiting cleanly...[/yellow]")
        sys.exit(0)


if __name__ == "__main__":
    main()
