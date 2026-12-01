<div align="center">

<img src="logo.jpg" alt="DARK IBRAHIM Logo" width="400">

# DARK IBRAHIM RECON SUITE v4.0.4

**Automated Reconnaissance Suite Installer for Kali Linux & Ubuntu**

![Bash](https://img.shields.io/badge/bash-5.x-green)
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

## What is it?

**DARK IBRAHIM RECON SUITE** is a one-command installer that sets up a complete bug bounty reconnaissance environment on Kali Linux or Ubuntu — Go, subdomain enumeration tools and the MassDNS resolver — with beautiful progress output and safe re-runs (already-installed tools are skipped).

## What gets installed

| Category | Tools |----------|-------| Environment | `git`, `curl`, `wget`, `python3`, `pip`, `build-essential`, Go 1.23 (with GOPATH on your shell PATH) | Subdomain Enumeration | Subfinder, Assetfinder, Findomain, Amass, Github-subdomains, Gitlab-subdomains, Crobat | DNS Resolver | MassDNS |

## Installation

```bash
git clone https://github.com/darkibrahim193-tech/dark-ibrahim-recon-suite.git
cd dark-ibrahim-recon-suite
chmod +x install.sh
sudo ./install.sh
```

Preview what it would do first (installs nothing):

```bash
sudo ./install.sh --dry-run
```

## Usage

After the install, open a new terminal (or run `source ~/.bashrc`) so Go is on your PATH, then use the tools as usual:

```bash
subfinder -d example.com
assetfinder --subs-only example.com
amass enum -d example.com
massdns -r lists/resolvers.txt -t A domains.txt
```

Tools that need API tokens at runtime:

```bash
export GITHUB_TOKEN='your_github_token'   # github-subdomains
export GITLAB_TOKEN='your_gitlab_token'   # gitlab-subdomains
```

## Requirements

- Kali Linux or Ubuntu (Debian-based)
- Root / sudo access
- Internet connection

## License and disclaimer

This project is licensed under the [MIT LICENSE](LICENSE).

This script is for educational purposes and authorized bug bounty hunting only. Only use these tools on targets you own or are authorized to test. DARK IBRAHIM is not responsible for any illegal activities.

<div align="center">

Made by **DARK IBRAHIM** - Cyber Security Expert & Bug Hunter - [GitHub](https://github.com/darkibrahim193-tech) - [Telegram](https://t.me/Hunter_1B4H14)

</div>
