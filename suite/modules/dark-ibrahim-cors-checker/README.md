<div align="center">

![DARK IBRAHIM](logo.jpg)

# DARK IBRAHIM CORS MISCONFIGURATION CHECKER v4.0.4

**Probe any website with hostile Origin headers and find real CORS misconfigurations — origin reflection, null origin, wildcard + credentials, preflight abuse.**

![Python](https://img.shields.io/badge/Python-3.9%2B-blue)
![License](https://img.shields.io/badge/License-MIT-green)
![Version](https://img.shields.io/badge/Version-4.0.4-red)
![Author](https://img.shields.io/badge/Author-DARK%20IBRAHIM-black)

[![GitHub](https://img.shields.io/badge/GitHub-darkibrahim193--tech-black)](https://github.com/darkibrahim193-tech)
[![Telegram](https://img.shields.io/badge/Telegram-%40Hunter__1B4H14-blue)](https://t.me/Hunter_1B4H14)

```
Developer: DARK IBRAHIM
GitHub:    https://github.com/darkibrahim193-tech
Telegram:  https://t.me/Hunter_1B4H14
```

</div>

## What It Does

Sends real HTTP requests with hostile `Origin` headers and reads the site's real `Access-Control-*` reply:

| Test | What it proves |---|---| Arbitrary origin (`https://evil.com`) | Any website can read responses | Null origin | Sandboxed/redirected pages can read responses | Subdomain bypass (`<host>.evil.com`) | Wildcard subdomain trust is abused | Sibling domain (`evil<host>`) | Loose suffix matching is abused | Scheme downgrade (`http://<host>`) | HTTPS site trusts plain HTTP origins | Wildcard `*` + credentials | Broken credential handling | OPTIONS preflight | Risky methods (PUT / DELETE / PATCH) open to evil origins | Missing `Vary: Origin` | Caches may serve one origin's reply to another |

**Severity:** CRITICAL (reflected origin + credentials), HIGH, MEDIUM, LOW, INFO.
**Verdict:** VULNERABLE / MISCONFIGURED / SECURE.

## Installation

```bash
git clone https://github.com/darkibrahim193-tech/dark-ibrahim-cors-checker.git
cd dark-ibrahim-cors-checker
pip install -r requirements.txt
```

## Usage

**Interactive menu:**

```bash
python3 main.py
```

```
[1] Check a Website (CORS Misconfiguration)
[2] Check Multiple URLs from a File
[3] About This Tool
[99] Exit
```

**Direct check from the command line:**

```bash
python3 main.py https://example.com
python3 main.py example.com --json
```

**Check many sites at once** — put one URL per line in a file, then pick option `[2]`.

## Example Output

```
TARGET: https://vulnerable.example.com
Arbitrary origin   https://evil.com  https://evil.com  Yes  CRITICAL  Origin reflected WITH credentials
Null origin        null              null              Yes  HIGH      Null origin reflected with credentials
...
VERDICT: VULNERABLE   Worst: CRITICAL
Top fixes: never reflect Origin blindly, allow-list trusted origins...
```

## Automated Tests

29 tests, all passing — no live website is touched (all HTTP is mocked):

```bash
pip install pytest
python -m pytest tests/ -v
```

Covered: URL normalisation + validation (empty, bad scheme, no host, spaces, embedded credentials), all origin probes, severity ratings (CRITICAL → INFO), verdict mapping, preflight abuse, graceful connection errors, and end-to-end checks of a vulnerable server (VULNERABLE) vs a secure server (SECURE) with mocked responses.

## Safety

- **TLS verification is ON** (`verify=True`) on every request — no insecure TLS.
- **Input validation** — every URL is validated (http/https only, host required, no spaces, no embedded credentials, max 2048 chars) before any request is sent.
- **Timeouts** — 10 seconds per request, with graceful error handling.

## Requirements

- Python 3.9+
- requests, rich, pyfiglet (see `requirements.txt`)

## License and disclaimer

This project is licensed under the [MIT LICENSE](LICENSE).

This tool is for educational purposes and authorized security testing only. Only test websites you own or are authorized to test. DARK IBRAHIM is not responsible for any misuse.

<div align="center">

Made by **DARK IBRAHIM** - Cyber Security Expert & Bug Hunter - [GitHub](https://github.com/darkibrahim193-tech) - [Telegram](https://t.me/Hunter_1B4H14)

</div>
