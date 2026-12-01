<div align="center">

<img src="logo.jpg" alt="DARK IBRAHIM Logo" width="400">

# DARK IBRAHIM — Bug Bounty Toolkit v4.0.4

**Cyber Security Expert & Bug Hunter**

![Python](https://img.shields.io/badge/python-3.8%2B-blue)
![License](https://img.shields.io/badge/license-MIT-green)
![Version](https://img.shields.io/badge/version-4.0.4-orange)
![Role](https://img.shields.io/badge/Cyber%20Security%20Expert%20%26%20Bug%20Hunter-red)
[![GitHub](https://img.shields.io/badge/GitHub-darkibrahim193--tech-black?logo=github)](https://github.com/darkibrahim193-tech)
[![Telegram](https://img.shields.io/badge/Telegram-@Hunter_1B4H14-blue?logo=telegram)](https://t.me/Hunter_1B4H14)

```
Developer : DARK IBRAHIM
Title     : Cyber Security Expert & Bug Hunter
GitHub    : https://github.com/darkibrahim193-tech
Telegram  : https://t.me/Hunter_1B4H14
```

</div>

```
 ____    _    ____  _  __
|  _ \  / \  |  _ \|/ /
| |/ _ \ |_) | ' /
|_| / ___ \|  _ <| . \
|____/_/   \_\_| \_\_|\_\
```

**CYBER SECURITY EXPERT · BUG BOUNTY TOOLKIT**

> Darkness is my kingdom,
> Cyber world my weapon.
> I speak in code & rule shadows.

A lightweight terminal **Recon Dashboard** for bug bounty beginners and security learners.
Works on Kali Linux, Kali NetHunter and any system with Python 3.8+.

## Features

| #  | Tool                     | What it does                                                      |----|--------------------------|-------------------------------------------------------------------| 01 | DNS Lookup               | A, AAAA, CNAME, MX, NS, TXT, SOA records                          | 02 | WHOIS Lookup             | IANA → registry referral, RDAP fallback                           | 03 | Subdomain Enumeration    | crt.sh (certificate transparency) + wordlist brute force          | 04 | HTTP Probe               | Status, redirects, server, title, response time                   | 05 | Web Technology Detection | Headers, cookies, HTML signatures, security-header check          | 06 | Directory Discovery      | Threaded wordlist scan with soft-404 filtering                    | 07 | Localhost Port Scanner   | Scans only `127.0.0.1` (your own device)                          | 08 | View Saved Report        | Every scan is saved automatically to `reports/`                   |

## Installation

```bash
git clone https://github.com/darkibrahim193-tech/dark-ibrahim-toolkit.git
cd dark-ibrahim-toolkit
pip install -r requirements.txt
python3 darkrecon.py
```

Android terminal: `pkg install python git && pip install -r requirements.txt`

> `dnspython` is optional. Without it, DNS Lookup falls back to A/AAAA only.

## Usage

```bash
python3 darkrecon.py --help     # Show help
python3 darkrecon.py --version  # Show version (4.0.4)
python3 darkrecon.py            # Open the Recon Dashboard
```

Pick a tool from the menu (01–08), enter the target domain when asked, and confirm you have permission to test it. Every scan is saved automatically to `reports/`.

## Project structure

```
darkrecon.py        main dashboard
modules/            one file per tool (+ ui.py, report.py)
wordlists/          subdomains.txt, directories.txt (edit freely)
reports/            saved scan reports (git-ignored)
logo.jpg            DARK IBRAHIM banner / logo
```

## License and disclaimer

This tool is released under the [MIT License](LICENSE).

This toolkit is for **educational use and authorised security testing only**.
Only scan domains you own or that are explicitly **in scope** of a bug bounty
program / written permission. Subdomain and directory scans ask for confirmation
before running. DARK IBRAHIM is not responsible for any misuse.

---

<div align="center">

Made by **DARK IBRAHIM** - Cyber Security Expert & Bug Hunter - [GitHub](https://github.com/darkibrahim193-tech) - [Telegram](https://t.me/Hunter_1B4H14)

</div>
