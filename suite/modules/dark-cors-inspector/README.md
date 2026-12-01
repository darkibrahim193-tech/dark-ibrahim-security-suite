<div align="center">

![DARK IBRAHIM](logo.jpg)

# DARK CORS INSPECTOR v4.0.4

**Cross-Origin Resource Sharing (CORS) misconfiguration scanner — probe any website with hostile Origin headers, score it 0–100 and get a real verdict: VULNERABLE, MISCONFIGURED or SECURE.**

![Python](https://img.shields.io/badge/Python-3.10%2B-blue)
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

## Features

- **CORS configuration analysis** — `Access-Control-Allow-Origin`, `Allow-Credentials`, `Allow-Methods`, `Allow-Headers`, `Expose-Headers`, `Max-Age`, `Vary: Origin`.
- **Misconfiguration detection** — wildcard `*`, wildcard + credentials, arbitrary origin reflection, null origin, insecure allowlists, HTTP origin allowed on HTTPS sites, untrusted subdomain trust, overly permissive methods/headers, missing `Vary: Origin`, inconsistent preflight responses, dangerous credentialed policies.
- **Honest impact analysis** — a wildcard policy is NOT automatically labelled exploitable. Each finding explains the actual security impact and the browser restrictions that apply (e.g. browsers ignore credentials when the origin is `*`).
- **Risk assessment** — CRITICAL / HIGH / MEDIUM / LOW / INFO, each finding with title, evidence, affected header, impact, exploitability conditions and remediation.
- **Security score 0–100** — starts at 100; CRITICAL −40, HIGH −25, MEDIUM −15, LOW −5, INFO −0.
- **Professional CLI** — coloured ASCII banner, progress indicators, clean tables, scan summary, interactive menu + full argparse CLI.
- **Reports** — JSON, HTML (standalone, dark theme) and CSV, with timestamps (UTC), response headers, findings and remediation. Sensitive headers are never stored.
- **Security first** — TLS verification ON by default, input validation, SSRF protection (private/loopback/link-local/reserved IPs blocked, including redirect hops), redirect handling (max 5 hops), rate limiting, safe concurrency (max 5 threads), non-destructive GET/OPTIONS requests only, explicit authorization prompt, `--allowlist` domain restriction.

## Installation

```bash
git clone https://github.com/darkibrahim193-tech/dark-cors-inspector.git
cd dark-cors-inspector
bash install.sh
```

Or manually:

```bash
git clone https://github.com/darkibrahim193-tech/dark-cors-inspector.git
cd dark-cors-inspector
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

Works on Kali Linux, Kali NetHunter (rootless), Arch Linux, Ubuntu/Debian and macOS. Python 3.10+, ARM64 and x86_64. No root required.

## Usage

**Interactive menu:**

```bash
./run.sh
```

```
[1] Scan Single URL
[2] Scan Multiple URLs from File
[3] Custom Origin Testing
[4] View Detailed Findings
[5] Export JSON Report
[6] Export HTML Report
[7] Export CSV Report
[8] About This Tool
[0] Exit
```

**Command line:**

```bash
./run.sh --url https://example.com
./run.sh --url https://example.com --json --html --csv
./run.sh --file urls.txt --threads 3 --delay 0.5
./run.sh --url https://example.com --raw
./run.sh --url https://example.com --allowlist domains.txt --yes
```

**CLI options:**

| Option | Description |---|---| `--url` | Target URL to scan | `--file` | File with one URL per line | `--timeout` | Request timeout in seconds (default: 10) | `--threads` | Concurrent threads for `--file` mode, max 5 (default: 1) | `--delay` | Delay in seconds between probes (default: 0.2) | `--json [path]` | Write a JSON report (optional output path) | `--html [path]` | Write an HTML report (optional output path) | `--csv [path]` | Write a CSV report (optional output path) | `--no-color` | Disable coloured output | `--no-banner` | Do not show the ASCII banner | `--raw` | Print raw JSON findings to stdout | `--yes` | Skip the authorization prompt (only for targets you own or are authorized to test) | `--allowlist` | File with allowed domains; targets outside it are refused | `--version` | Show version | `--help` | Show help |

## Sample Scan Output

```
TARGET: https://vulnerable.example.com
Arbitrary origin   https://evil.com   https://evil.com   Yes  CRITICAL  Arbitrary Origin Reflection with Credentials
Null origin        null               null               Yes  CRITICAL  Null Origin Accepted with Credentials
Preflight          https://evil.com   https://evil.com   —    MEDIUM    Overly Permissive Preflight
...
VERDICT: VULNERABLE   SCORE: 5/100   Worst: CRITICAL
```

## Risk Classification Methodology

| Severity | Meaning | Score deduction |---|---|---| CRITICAL | Confirmed misconfiguration, directly exploitable (e.g. origin reflected with credentials) | −40 | HIGH | Confirmed misconfiguration, exploitable with conditions (e.g. arbitrary origin reflected) | −25 | MEDIUM | Dangerous configuration or policy weakness (e.g. wildcard + credentials, risky preflight methods) | −15 | LOW | Weakness with limited practical impact (e.g. wildcard `*` alone, missing `Vary: Origin`) | −5 | INFO | No issue, correct behaviour, or probe failure (not a finding) | −0 |

Confirmed misconfiguration is distinguished from potential risk: every finding states its exploitability conditions and the browser restrictions that apply.

## Automated Tests

All tests use mocked HTTP responses — no internet access needed:

```bash
pip install pytest
python -m pytest tests/ -v
```

Covered: wildcard, wildcard + credentials, arbitrary reflection, null origin, missing `Vary`, allowed/rejected origins, preflight behaviour, invalid URLs, connection failures, TLS failures, redirect handling, SSRF protection, and JSON/HTML/CSV report generation.

## Security Limitations

- This tool only reads CORS headers with non-destructive GET/OPTIONS requests. It never steals cookies, extracts private data, bypasses authentication, or accesses another user's data.
- A scan result is only as good as the server's response at scan time — CORS policies can differ per path, per header and per authenticated state.
- The tool cannot prove exploitability in a real browser context; findings marked MEDIUM/LOW may be browser-restricted.

## Authorization Disclaimer

Only test websites you own or are authorized to test. The tool asks for explicit confirmation before every scan (unless `--yes` is passed) and can be restricted to authorized domains with `--allowlist`. Unauthorized testing may be illegal. DARK IBRAHIM is not responsible for any misuse.

## Requirements

- Python 3.10+
- requests, rich, pyfiglet (see `requirements.txt`)

## License and disclaimer

This project is licensed under the [MIT LICENSE](LICENSE).

This tool is for educational purposes and authorized security testing only. Only test websites you own or are authorized to test. DARK IBRAHIM is not responsible for any misuse.

<div align="center">

Made by **DARK IBRAHIM** - Bug Bounty Hunter & Cyber Security Expert - [GitHub](https://github.com/darkibrahim193-tech) - [Telegram](https://t.me/Hunter_1B4H14)

</div>
