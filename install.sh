#!/usr/bin/env bash
# DARK IBRAHIM SECURITY SUITE v4.0.4 — installer
#
# Checks Python 3.10+, installs everything in requirements.txt, then
# prints how to run the suite (terminal launcher + web dashboard).
#
# Usage:
#   bash install.sh
#
set -e
cd "$(dirname "$0")"

BOLD="$(tput bold 2>/dev/null || true)"
GREEN="$(tput setaf 2 2>/dev/null || true)"
CYAN="$(tput setaf 6 2>/dev/null || true)"
YELLOW="$(tput setaf 3 2>/dev/null || true)"
RED="$(tput setaf 1 2>/dev/null || true)"
RESET="$(tput sgr0 2>/dev/null || true)"

info() { printf '%s[*]%s %s\n' "$CYAN" "$RESET" "$1"; }
ok()   { printf '%s[+]%s %s\n' "$GREEN" "$RESET" "$1"; }
warn() { printf '%s[!]%s %s\n' "$YELLOW" "$RESET" "$1"; }
die()  { printf '%s[x]%s %s\n' "$RED" "$RESET" "$1" >&2; exit 1; }

echo "==============================================="
echo " DARK IBRAHIM SECURITY SUITE v4.0.4"
echo " Developer: DARK IBRAHIM"
echo "==============================================="
echo

# --- Python check -------------------------------------------------------
if ! command -v python3 >/dev/null 2>&1; then
    die "python3 not found. Install Python 3.10+ first:
    Kali / Debian / Ubuntu : sudo apt install python3 python3-pip python3-venv
    Arch Linux             : sudo pacman -S python python-pip
    Kali NetHunter         : apt install python3 python3-pip (inside the NetHunter terminal)"
fi

PY_VERSION="$(python3 -c 'import sys; print("%d.%d" % sys.version_info[:2])')"
PY_MAJOR="$(python3 -c 'import sys; print(sys.version_info[0])')"
PY_MINOR="$(python3 -c 'import sys; print(sys.version_info[1])')"
if [ "$PY_MAJOR" -lt 3 ] || { [ "$PY_MAJOR" -eq 3 ] && [ "$PY_MINOR" -lt 10 ]; }; then
    die "Python 3.10+ is required (found ${PY_VERSION}). Please upgrade Python and re-run."
fi
ok "Python ${PY_VERSION} found."

# --- Dependencies -------------------------------------------------------
# Prefer an existing suite venv, else system pip. On systems where pip
# refuses (PEP 668 "externally managed environment", e.g. Debian 12 /
# Kali), fall back to creating a local .venv instead of failing.
PY="python3"
PIP_CMD=""
if [ -x ".venv/bin/pip" ]; then
    PIP_CMD=".venv/bin/pip"
    PY=".venv/bin/python"
elif python3 -m pip --version >/dev/null 2>&1; then
    PIP_CMD="python3 -m pip"
else
    die "pip is not available for python3. Install it first:
    Kali / Debian / Ubuntu : sudo apt install python3-pip python3-venv
    Arch Linux             : sudo pacman -S python-pip"
fi

info "Installing dependencies from requirements.txt..."
if $PIP_CMD install -r requirements.txt; then
    ok "Dependencies installed."
else
    warn "System pip refused (externally managed environment). Creating a local virtual environment (.venv)..."
    python3 -m venv .venv || die "Could not create .venv. Install python3-venv first:
    Kali / Debian / Ubuntu : sudo apt install python3-venv"
    .venv/bin/pip install -r requirements.txt
    ok "Dependencies installed into .venv."
    PY=".venv/bin/python"
fi

# --- Executable bits ----------------------------------------------------
chmod +x run.sh main.py app.py install.sh 2>/dev/null || true

echo
ok "Setup complete."
echo
echo "  Run the terminal launcher:"
echo "    ${BOLD}${PY} main.py${RESET}          (menu of all 17 tools)"
echo "    ${BOLD}./run.sh${RESET}                 (same launcher)"
echo "    ${BOLD}${PY} main.py --list${RESET}   (list all tools)"
echo
echo "  Run the web dashboard:"
echo "    ${BOLD}${PY} app.py${RESET}"
echo "    -> open http://127.0.0.1:5000 in your browser"
echo
echo "  Run the tests:"
echo "    ${BOLD}${PY} -m pip install -r requirements-dev.txt${RESET}"
echo "    ${BOLD}${PY} -m pytest tests/ -v${RESET}"
echo
warn "Reminder: only test systems you own or are explicitly authorized to test."
