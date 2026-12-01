<div align="center">

<img src="logo.jpg" alt="DARK IBRAHIM Logo" width="400">

# DARK IBRAHIM SECURITY SUITE v4.0.4

```
    ____  ___    ____  __ __    ________  ____  ___    __  ________  ___
   / __ \/   |  / __ \/ //_/   /  _/ __ )/ __ \/   |  / / / /  _/  |/  /
  / / / / /| | / /_/ / ,<      / // __  / /_/ / /| | / /_/ // // /|_/ /
 / /_/ / ___ |/ _, _/ /| |   _/ // /_/ / _, _/ ___ |/ __  // // /  / /
/_____/_/  |_/_/ |_/_/ |_|  /___/_____/_/ |_/_/  |_/_/ /_/___/_/  /_/

   _____ ______________  ______  ____________  __
  / ___// ____/ ____/ / / / __ \/  _/_  __/\ \/ /
  \__ \/ __/ / /   / / / / /_/ // /  / /    \  /
 ___/ / /___/ /___/ /_/ / _, _// /  / /     / /
/____/____/\____/\____/_/ |_/___/ /_/     /_/
   _____ __  __________________
  / ___// / / /  _/_  __/ ____/
  \__ \/ / / // /  / / / __/
 ___/ / /_/ // /  / / / /___
/____/\____/___/ /_/ /_____/
```

**Cyber Security Expert & Bug Hunter**

![Python](https://img.shields.io/badge/python-3.10%2B-blue)
![License](https://img.shields.io/badge/license-MIT-green)
![Version](https://img.shields.io/badge/version-4.0.4-orange)
![Role](https://img.shields.io/badge/Cyber%20Security%20Expert%20%26%20Bug%20Hunter-red)
[![GitHub](https://img.shields.io/badge/GitHub-darkibrahim193--tech-black?logo=github)](https://github.com/darkibrahim193-tech/dark-ibrahim-security-suite)
[![Website](https://img.shields.io/badge/Website-darkibrahim193--tech.github.io-blue)](https://darkibrahim193-tech.github.io/)
[![Telegram](https://img.shields.io/badge/Telegram-%40Hunter__1B4H14-blue?logo=telegram)](https://t.me/Hunter_1B4H14)

```
Developer : DARK IBRAHIM
Title     : Cyber Security Expert & Bug Hunter
GitHub    : https://github.com/darkibrahim193-tech/dark-ibrahim-security-suite
Website   : https://darkibrahim193-tech.github.io/
Telegram  : https://t.me/Hunter_1B4H14
```

</div>

**DARK IBRAHIM SECURITY SUITE** bundles all 17 of DARK IBRAHIM's security
tools into one package — one terminal launcher and one local web dashboard.
Every tool is real, working code (no demos), tested with mocked tests, and
versioned **4.0.4**.

Runs on Kali Linux, Kali NetHunter and Arch Linux (Python 3.10+).

## What's inside

| # | Tool | Category | What it does |
|---|------|----------|--------------|
| 1 | **SSL-INSPECTOR** (`ssl-inspector`) | SSL / TLS | Inspect SSL/TLS certificates and configuration of any host. |
| 2 | **PHISH-GUARD** (`phish_guard`) | Phishing Defence | Detect phishing URLs with heuristic and homograph checks. |
| 3 | **DARK IBRAHIM Base64 Toolkit** (`dark_ibrahim_b64`) | Encoding | Encode, decode and analyse Base64 data from text, files or stdin. |
| 4 | **DARK-JWT-INSPECTOR** (`DARK-JWT-INSPECTOR`) | Web Security | Decode, inspect and test JSON Web Tokens for weak security. |
| 5 | **DARK RECON SUITE** (`dark_recon_suite`) | Reconnaissance | Reconnaissance toolkit: IP intel, network monitor and Wi-Fi checks. |
| 6 | **DARK NETWORK SCANNER** (`dark_network_scanner`) | Network | Discover hosts, scan ports and report on your local network. |
| 7 | **DARK PROMPT STUDIO** (`dark_prompt_studio`) | Prompting | Build, refine and package security prompts and prompt packs. |
| 8 | **DARK IBRAHIM Bug Bounty Toolkit** (`dark-ibrahim-toolkit`) | Bug Bounty | Bug bounty toolkit with recon modules and wordlists. |
| 9 | **IBRAHIM SECURITY FRAMEWORK (ISF)** (`ibrahim-security-framework`) | Framework | All-in-one framework: 20 modules for network, OSINT, web and system checks. |
| 10 | **DARK IBRAHIM INSTA EYE** (`dark-ibrahim-insta-eye`) | OSINT | Look up public Instagram profile information (no password needed). |
| 11 | **DARK IBRAHIM RECON SUITE** (`dark-ibrahim-recon-suite`) | Reconnaissance | Install the recon toolset on Kali Linux (needs sudo). |
| 12 | **DARK HTTP SECURITY HEADERS SCANNER** (`dark-http-headers-scanner`) | Web Security | Scan a website's HTTP security headers and score them 0–100 (web dashboard). |
| 13 | **DARK IBRAHIM HTTP SECURITY HEADERS SCANNER** (`dark-ibrahim-http-headers-scanner`) | Web Security | Scan a website's HTTP security headers from the terminal. |
| 14 | **DARK IBRAHIM CORS MISCONFIGURATION CHECKER** (`dark-ibrahim-cors-checker`) | Web Security | Check a website for CORS misconfigurations. |
| 15 | **DARK CORS INSPECTOR** (`dark-cors-inspector`) | Web Security | Deep CORS inspection with preflight analysis and risk scoring. |
| 16 | **COOKIE FLAGS ANALYZER** (`dark-cookie-flags-analyzer`) | Web Security | Analyse cookie security flags (Secure, HttpOnly, SameSite) and score them. |
| 17 | **SUBDOMAIN ENUMERATOR** (`dark-subdomain-enumerator`) | Reconnaissance | Enumerate subdomains passively via certificate transparency logs. |

## Installation

```bash
git clone https://github.com/darkibrahim193-tech/dark-ibrahim-security-suite.git
cd dark-ibrahim-security-suite
bash install.sh
```

`install.sh` checks your Python version (3.10+), installs everything in
`requirements.txt`, and prints the run instructions. Or install manually:

```bash
pip install -r requirements.txt
```

## Usage

### Terminal launcher

```bash
python3 main.py
```

Pick a tool from the menu (1–17, 0 exits), or run one directly:

```bash
python3 main.py ssl-inspector --help
python3 main.py phish_guard https://example.com
python3 main.py --list
python3 main.py --version
```

### Web dashboard

```bash
python3 app.py
```

Then open **http://127.0.0.1:5000** in your browser. The dashboard is local
only — it never leaves your machine.

- Every tool gets a card; runnable tools have a form and a Run button.
- URL inputs are protected by an SSRF guard: only public hosts, every
  redirect hop re-validated, TLS verification always on.
- Runs are rate-limited to 10 per minute per IP.
- Interactive-only tools (ISF, Bug Bounty Toolkit) and the Bash installer
  (Recon Suite) show terminal instructions instead of a Run button — they
  are never run from the web UI.
- INSTA EYE does public profile lookup only. The dashboard never asks for
  or stores an Instagram password.

## Running the tests

```bash
pip install -r requirements-dev.txt
python3 -m pytest tests/ -v
```

The suite-level tests are all mocked — no live network, no live probing of
real sites. The vendored tools keep their own test suites under
`suite/modules/<tool>/tests/` (or a `test_*.py` file next to the tool).

## Project layout

```
dark-ibrahim-security-suite/
├── main.py                 # terminal launcher (menu 1–17 + passthrough)
├── app.py                  # Flask web dashboard (http://127.0.0.1:5000)
├── run.sh                  # ./run.sh [tool] [args...]
├── install.sh              # Python check + pip install + instructions
├── requirements.txt        # union of all 17 tools' dependencies
├── requirements-dev.txt    # pytest
├── logo.jpg                # DARK IBRAHIM logo
├── templates/              # dashboard HTML templates
├── static/                 # dashboard CSS + logo
├── suite/
│   ├── core/
│   │   ├── registry.py     # the 17 tools: slug, entry, mode, repo
│   │   ├── loader.py       # run a tool as a subprocess
│   │   └── ssrf.py         # shared SSRF guard for the dashboard
│   └── modules/<slug>/     # each tool's real source, verbatim
└── tests/                  # suite-level pytest suite (all mocked)
```

## License and disclaimer

MIT License — see [LICENSE](LICENSE).

**For educational purposes and authorized security testing only.**
These tools are strictly for learning, research, and testing systems you
own or have explicit written permission to test. Unauthorized scanning,
probing, or accessing systems you do not own is illegal in most countries.
DARK IBRAHIM is not responsible for any misuse of this software.

---

<div align="center">

**DARK IBRAHIM SECURITY SUITE v4.0.4**

Developer: **DARK IBRAHIM** — Cyber Security Expert & Bug Hunter

🌐 Website: https://darkibrahim193-tech.github.io/ · 💬 Telegram: https://t.me/Hunter_1B4H14 · 💻 GitHub: https://github.com/darkibrahim193-tech

</div>
