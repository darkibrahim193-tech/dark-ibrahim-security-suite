<div align="center">

![DARK IBRAHIM](logo.jpg)

# DARK IBRAHIM HTTP SECURITY HEADERS SCANNER v4.0.4

**Scan any website's HTTP security headers — CSP, HSTS, X-Frame-Options and more — score it 0–100 and grade it A+ to F.**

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

Fetches a website's HTTP response headers and checks **10 security headers**, giving each one points and grading the whole site:

| Header | Points | Why it matters |---|---|---| Strict-Transport-Security (HSTS) | 25 | Forces HTTPS, stops SSL-strip downgrade attacks | Content-Security-Policy (CSP) | 25 | Blocks XSS and injection (penalises `unsafe-inline`, `unsafe-eval`, `*`) | X-Content-Type-Options | 10 | `nosniff` stops MIME-sniffing attacks | X-Frame-Options | 10 | `DENY` / `SAMEORIGIN` stops clickjacking | Referrer-Policy | 5 | Controls referrer leaks to third parties | Permissions-Policy | 5 | Restricts powerful browser features | Cross-Origin-Opener-Policy | 5 | Isolates cross-origin windows | Cross-Origin-Embedder-Policy | 5 | Isolates cross-origin resources | Cross-Origin-Resource-Policy | 5 | Controls cross-origin loading | X-XSS-Protection | 5 | Legacy XSS filter |

**Extras:** −5 points if the server discloses its software (`Server`, `X-Powered-By`), cookie `Secure` / `HttpOnly` flag warnings, redirect chain tracking, and per-header fix advice.

**Grading:** 90+ = A+, 80+ = A, 70+ = B, 60+ = C, 50+ = D, below 50 = F.

## Installation

```bash
git clone https://github.com/darkibrahim193-tech/dark-ibrahim-http-headers-scanner.git
cd dark-ibrahim-http-headers-scanner
pip install -r requirements.txt
```

## Usage

**Interactive menu:**

```bash
python3 main.py
```

```
[1] Scan a Website (CSP, HSTS, Score)
[2] Scan Multiple URLs from a File
[3] About This Tool
[99] Exit
```

**Direct scan from the command line:**

```bash
python3 main.py https://example.com
python3 main.py example.com --json
```

**Scan many sites at once** — put one URL per line in a file, then pick option `[2]`.

## Example Output

```
TARGET: https://example.com — Status 200
Strict-Transport-Security   ✗ Missing    0/25
Content-Security-Policy     ✗ Missing    0/25
X-Content-Type-Options      ✗ Missing    0/10
...
SCORE: 15/100   GRADE: F
Top fixes: Add Strict-Transport-Security, Add Content-Security-Policy...
```

## Requirements

- Python 3.9+
- requests, rich, pyfiglet (see `requirements.txt`)

## License and disclaimer

This project is licensed under the [MIT LICENSE](LICENSE).

This tool is for educational purposes and authorized security testing only. Only test websites you own or are authorized to test. DARK IBRAHIM is not responsible for any misuse.

<div align="center">

Made by **DARK IBRAHIM** - Cyber Security Expert & Bug Hunter - [GitHub](https://github.com/darkibrahim193-tech) - [Telegram](https://t.me/Hunter_1B4H14)

</div>
