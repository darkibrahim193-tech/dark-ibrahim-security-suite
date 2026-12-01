<div align="center">

<img src="logo.jpg" alt="DARK IBRAHIM Logo" width="400">

# DARK IBRAHIM INSTA EYE v4.0.4

**Instagram OSINT & Scraper Suite**

![Python](https://img.shields.io/badge/python-3.8%2B-blue)
![License](https://img.shields.io/badge/license-MIT-green)
![Version](https://img.shields.io/badge/version-4.0.4-red)
![Role](https://img.shields.io/badge/role-Cyber%20Security%20Expert-orange)
[![GitHub](https://img.shields.io/badge/GitHub-darkibrahim193--tech-black?logo=github)](https://github.com/darkibrahim193-tech)
[![Telegram](https://img.shields.io/badge/Telegram-@Hunter_1B4H14-blue?logo=telegram)](https://t.me/Hunter_1B4H14)

```
Developer : DARK IBRAHIM
Title     : Cyber Security Expert & Bug Hunter
GitHub    : https://github.com/darkibrahim193-tech
Telegram  : https://t.me/Hunter_1B4H14
```

</div>

## What is INSTA EYE?

**DARK IBRAHIM INSTA EYE** is a terminal-based Instagram OSINT and scraping suite. It fetches public profile data, downloads profile pictures, posts, reels and stories, extracts emails and phone numbers from public bios and captions, and lists followers/following — all through a clean, color-coded menu with the signature `DARK IBRAHIM@InstaEye` prompt.

## Modules

| No. | Module | Category |-----|--------|----------| 1 | Profile Info Scraper | OSINT | 2 | Download Profile Picture (HD) | Downloader | 3 | Download Posts / Reels | Downloader | 4 | Download Stories | Downloader | 5 | Email / Phone Extractor | OSINT | 6 | Followers / Following List | OSINT | 7 | Login to Instagram | Session | 99 | Exit Tool | System |

## Installation

```bash
git clone https://github.com/darkibrahim193-tech/dark-ibrahim-insta-eye.git
cd dark-ibrahim-insta-eye
pip install -r requirements.txt
```

## Usage

```bash
python3 main.py
```

Pick a module number from the menu, enter the target username when asked, and press Enter to return to the menu. Press `Ctrl+C` any time to exit cleanly.

### Login

Modules [4] Stories and [6] Followers/Following usually need an Instagram login. Use option **[7] Login to Instagram** — your password is typed hidden and is never stored; only a session file is saved so you do not have to log in every time. To remove it, delete the session file (`session-<username>`).

### Output

Everything is saved in a folder named after the target username:

```
<username>/
├── <username>_info.txt     # profile details
├── profile_pic.jpg          # HD profile picture
├── emails_phones.txt        # extracted contacts
├── followers.txt            # followers list
├── following.txt            # following list
├── posts/                   # downloaded posts & reels
└── stories/                 # downloaded stories
```

## Requirements

- Python 3.8+
- `requests`, `instaloader`, `beautifulsoup4`, `colorama`, `pyfiglet`, `rich` (see `requirements.txt`)

## Notes

- Instagram rate-limits anonymous requests. If you see a rate-limit message, wait a while before trying again.
- Private accounts cannot be scraped unless you log in and follow them.
- Downloading large profiles takes time — start with a small number of posts.

## License and disclaimer

This project is licensed under the [MIT LICENSE](LICENSE).

This tool is for educational and ethical OSINT purposes only. Only gather data from public profiles, and only for lawful, authorized research. DARK IBRAHIM is not responsible for any misuse or violation of Instagram's Terms of Service.

<div align="center">

Made by **DARK IBRAHIM** - Cyber Security Expert & Bug Hunter - [GitHub](https://github.com/darkibrahim193-tech) - [Telegram](https://t.me/Hunter_1B4H14)

</div>
