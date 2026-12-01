#!/usr/bin/env bash
# DARK CORS INSPECTOR v4.0.4 — installer
# Works on Kali Linux, Kali NetHunter (rootless), Arch Linux,
# Ubuntu/Debian and macOS. No root required.
set -e

echo "==============================================="
echo " DARK CORS INSPECTOR v4.0.4"
echo " Developer: DARK IBRAHIM"
echo "==============================================="

# --- Python check ---------------------------------------------------
if ! command -v python3 >/dev/null 2>&1; then
    echo "[!] python3 not found. Install Python 3.10+ first:"
    echo "    Kali/Debian/Ubuntu : sudo apt install python3 python3-pip python3-venv"
    echo "    Arch               : sudo pacman -S python python-pip"
    echo "    Android terminal   : pkg install python"
    exit 1
fi

# --- Virtual environment --------------------------------------------
if [ ! -d ".venv" ]; then
    echo "[*] Creating virtual environment (.venv)..."
    python3 -m venv .venv
fi

echo "[*] Installing dependencies..."
.venv/bin/pip install --upgrade pip
.venv/bin/pip install -r requirements.txt

chmod +x run.sh main.py
echo ""
echo "[✓] Installation complete."
echo "    Run the tool with:  ./run.sh"
echo "    Or:                 ./run.sh --url https://example.com"
