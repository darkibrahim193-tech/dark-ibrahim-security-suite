<div align="center">

<img src="logo.jpg" alt="DARK IBRAHIM Logo" width="400">

# COOKIE FLAGS ANALYZER v4.0.4

```
   __________  ____  __ __ __________   ________    ___   ___________
  / ____/ __ \/ __ \/ //_//  _/ ____/  / ____/ /   /   | / ____/ ___/
 / /   / / / / / / / ,<   / // __/    / /_  / /   / /|/ / __ \__ \
/ /___/ /_/ / /_/ / /|_/ // /___   / __/ / /___/ ___ / /_/ /___/ /
\____/\____/\____/_/ |_/___/_____/  /_/   /_____/_/  |_\____//____/
```

**Cyber Security Expert & Bug Hunter**

![Python](https://img.shields.io/badge/python-3.9%2B-blue)
![License](https://img.shields.io/badge/license-MIT-green)
![Version](https://img.shields.io/badge/version-4.0.4-orange)
![Role](https://img.shields.io/badge/Cyber%20Security%20Expert%20%26%20Bug%20Hunter-red)
[![GitHub](https://img.shields.io/badge/GitHub-darkibrahim193--tech-black?logo=github)](https://github.com/darkibrahim193-tech)
[![Website](https://img.shields.io/badge/Website-darkibrahim193--tech.github.io-blue)](https://darkibrahim193-tech.github.io/)
[![Telegram](https://img.shields.io/badge/Telegram-%40Hunter__1B4H14-blue?logo=telegram)](https://t.me/Hunter_1B4H14)

```
Developer : DARK IBRAHIM
Title     : Cyber Security Expert & Bug Hunter
GitHub    : https://github.com/darkibrahim193-tech
Website   : https://darkibrahim193-tech.github.io/
Telegram  : https://t.me/Hunter_1B4H14
```

</div>

**COOKIE FLAGS ANALYZER** fetches a website and reads its real `Set-Cookie`
headers, then grades every cookie's security flags: **Secure**, **HttpOnly**,
**SameSite** (Strict / Lax / None / missing), **Domain**, **Path** and
**Expires / Max-Age**. Each cookie gets a 0–100 score and an A+ to F grade,
with severity-rated findings (CRITICAL / HIGH / MEDIUM / LOW / INFO) and a
clear fix for every problem. Cookie values are never printed in full — only
the first 12 characters are shown.

## Features

| Area | What it checks |------|----------------| Secure | Cookie only sent over HTTPS; missing on an HTTPS site = HIGH | HttpOnly | JavaScript cannot read the cookie; missing = HIGH (XSS can steal it) | SameSite | Strict / Lax / None / missing; `None` without Secure = CRITICAL | Domain | Cookie sent to all subdomains when set | Path | Scope of the cookie (note: Path is not a security boundary) | Expiry | Session vs persistent, lifetime in days; expired or > 365 days flagged | Prefixes | `__Secure-` needs Secure, `__Host-` needs Secure + no Domain + Path=/ | Scoring | Per-cookie 0–100, overall = average, grade A+ to F | Output | Colour console report, JSON to stdout | Safety | SSRF protection on every URL and every redirect hop | Exit codes | `0` ok — `1` request failed — `2` invalid / blocked URL |

## Scoring

| Component | Points |-----------|--------| Secure flag present | 30 | HttpOnly flag present | 30 | SameSite: Strict 25 / Lax 20 / None+Secure 10 / missing 0 | 25 | Expiry & path hygiene (session or short-lived, no Domain) | 15 |

A CRITICAL finding (SameSite=None without Secure) caps that cookie's score
at 25. A URL that sets no cookies reports score **N/A** — not 0.

| Grade | Meaning |-------|---------| **A+** | 95+ — every flag set, short lifetime | **A** | 85+ — strong cookie security | **B** | 70+ — good, minor gaps | **C** | 50+ — missing flags, needs hardening | **D** | 30+ — weak cookie security | **F** | Below 30 — cookies exposed to theft / CSRF |

## Installation

```bash
git clone https://github.com/darkibrahim193-tech/dark-cookie-flags-analyzer.git
cd dark-cookie-flags-analyzer
pip install -r requirements.txt
```

Requires Python 3.9 or newer. Works on Kali Linux, Kali NetHunter and Arch Linux, macOS and Windows.

## Usage

```bash
# Interactive menu
python3 main.py

# Analyze one URL
python3 main.py https://example.com

# JSON report to stdout
python3 main.py https://example.com --json

# Several URLs from a file (one per line, '#' comments allowed)
python3 main.py --file urls.txt

# Print the version
python3 main.py --version
```

| Option | Description |--------|-------------| `URL` | URL to analyze (`https://example.com`) | `--json` | Print the JSON report to stdout | `--file FILE` | File with one URL per line | `--version` | Print `4.0.4` and exit | `--help` | Show all flags |

### Sample output

```
COOKIE FLAGS — RESULT
URL: https://example.com/
Status: 200   Cookies: 2
Score: 58/100   Grade: C
Verdict: AT RISK   Worst: HIGH

Cookies
┏━━━━━━━━━━━┳━━━━━━━━━━┳━━━━━━━━┳━━━━━━━━━━┳━━━━━━━━━━┳━━━━━━━━┳━━━━━━┳━━━━━━━━━━┳━━━━━━━┓
┃ Cookie    ┃ Value    ┃ Secure ┃ HttpOnly ┃ SameSite ┃ Domain ┃ Path ┃ Lifetime ┃ Score ┃
┡━━━━━━━━━━━╇━━━━━━━━━━╇━━━━━━━━╇━━━━━━━━━━╇━━━━━━━━━━╇━━━━━━━━╇━━━━━━╇━━━━━━━━━━╇━━━━━━━┩
│ session   │ abc123se…│  Yes   │   Yes    │  Strict  │   —    │  /   │ session  │  100  │
│ track     │ xyz      │  No    │   No     │ missing  │   —    │  —   │ session  │  15   │
└───────────┴──────────┴────────┴──────────┴──────────┴────────┴──────┴──────────┴───────┘

Findings:
  [HIGH] track — Missing Secure flag — the cookie can be sent over plain
  HTTP and stolen on the network.
  [HIGH] track — Missing HttpOnly — JavaScript can read this cookie, so an
  XSS flaw can steal it.
  [MEDIUM] track — Missing SameSite — the cookie is sent on cross-site
  requests by default (CSRF risk). Set SameSite=Lax or Strict.
```

## Project structure

```
dark-cookie-flags-analyzer/
├── main.py               # CLI entry point (menu + analyzer)
├── logo.jpg              # DARK IBRAHIM banner / logo
├── tests/
│   └── test_main.py      # pytest suite (all mocked, no live network)
├── requirements.txt
├── LICENSE
└── README.md
```

## Running the tests

```bash
pip install -r requirements.txt
pip install pytest
python3 -m pytest tests/ -v
```

All tests are mocked — `requests.get` and `socket.getaddrinfo` are faked,
so the suite never touches a real website.

## Limitations

- Only the cookies set by the first response are analyzed; cookies set by
  JavaScript after page load are not visible to a plain HTTP request.
- The scanner sends one GET with a browser User-Agent and never logs in, so
  cookies that require an authenticated session are not seen.
- A site behind a login wall or bot protection may set no cookies at all for
  an anonymous request — that means "no cookies observed", not "secure".

## License and disclaimer

Released under the [MIT License](LICENSE).

This tool is strictly for educational purposes and authorized penetration
testing only. **Only analyze websites that you own or are explicitly
authorized to test.** DARK IBRAHIM is not responsible for any misuse.
Unauthorized testing may be illegal.

---

<div align="center">

Made by **DARK IBRAHIM** - Cyber Security Expert & Bug Hunter - [GitHub](https://github.com/darkibrahim193-tech) - [Website](https://darkibrahim193-tech.github.io/) - [Telegram](https://t.me/Hunter_1B4H14)

</div>
