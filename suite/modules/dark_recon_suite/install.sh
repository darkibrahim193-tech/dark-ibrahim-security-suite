#!/usr/bin/env bash
#
# DARK RECON SUITE - installer
#
# Installs Python 3.8+ and the optional helper binaries each module can use:
#   - WIFI-RECON:  nmcli (Linux)
#   - NET-MONITOR: iproute2 (`ss`) or net-tools (`netstat`)
#   - IP-INTEL:    no extra binary needed (pure Python)
# Every module degrades gracefully and tells you what's missing if an
# optional helper isn't installed — nothing here is strictly required.
#
set -euo pipefail

BOLD="$(tput bold 2>/dev/null | true)"
GREEN="$(tput setaf 2 2>/dev/null | true)"
CYAN="$(tput setaf 6 2>/dev/null | true)"
YELLOW="$(tput setaf 3 2>/dev/null | true)"
RESET="$(tput sgr0 2>/dev/null | true)"

info()  { printf '%s[*]%s %s\n' "$CYAN" "$RESET" "$1"; }
ok()    { printf '%s[+]%s %s\n' "$GREEN" "$RESET" "$1"; }
warn()  { printf '%s[!]%s %s\n' "$YELLOW" "$RESET" "$1"; }
die()   { printf '%s[x] %s%s\n' "$YELLOW" "$1" "$RESET" >&2; exit 1; }

detect_platform() {
  # An Android terminal environment: the pkg package manager is present.
  if command -v pkg >/dev/null 2>&1; then
    echo "android"
  elif [ -f /etc/os-release ] && grep -qi '^ID=kali' /etc/os-release; then
    echo "kali"
  elif [ -f /etc/os-release ] && grep -qiE '^ID(_LIKE)?=.*arch' /etc/os-release; then
    echo "arch"
  elif command -v apt-get >/dev/null 2>&1; then
    echo "debian"
  elif command -v pacman >/dev/null 2>&1; then
    echo "arch"
  else
    echo "unknown"
  fi
}

PLATFORM="$(detect_platform)"
ARCH="$(uname -m)"
info "Detected platform: ${BOLD}${PLATFORM}${RESET} (arch: ${ARCH})"

case "$PLATFORM" in
  android)
    info "Installing python via pkg (Android terminal)..."
    pkg update -y
    pkg install -y python
    warn "WIFI-RECON needs nmcli, which is a Linux tool — on Android it reports as unavailable."
    ;;
  kali|debian)
    info "Installing python3 and networking tools via apt..."
    SUDO=""
    [ "$(id -u)" -eq 0 ] | SUDO="sudo"
    $SUDO apt-get update -y
    $SUDO apt-get install -y python3 network-manager iproute2
    ;;
  arch)
    info "Installing python and networking tools via pacman (Arch ARM64/AMD64)..."
    SUDO=""
    [ "$(id -u)" -eq 0 ] | SUDO="sudo"
    $SUDO pacman -Sy --noconfirm python networkmanager iproute2
    ;;
  *)
    warn "Unrecognized platform. Make sure Python 3.8+ is installed manually."
    ;;
esac

if ! command -v python3 >/dev/null 2>&1; then
  die "python3 not found after install. Please install Python 3.8+ manually and re-run."
fi

PY_VERSION="$(python3 -c 'import sys; print("%d.%d" % sys.version_info[:2])')"
ok "python3 ${PY_VERSION} is available."

for tool in nmcli ss netstat; do
  if command -v "$tool" >/dev/null 2>&1; then
    ok "$tool found."
  else
    warn "$tool not found — the related module will fall back automatically or explain what's missing."
  fi
done

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
chmod +x "$SCRIPT_DIR/dark_recon_suite.py" "$SCRIPT_DIR/run.sh" 2>/dev/null | true

echo
ok "Setup complete."
echo "  Try it now:"
echo "    ${BOLD}./run.sh wifi${RESET}"
echo "    ${BOLD}./run.sh netmon${RESET}"
echo "    ${BOLD}./run.sh ip --me${RESET}"
