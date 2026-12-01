#!/usr/bin/env bash
# DARK CORS INSPECTOR v4.0.4 — launcher
# Activates the virtual environment when present, then runs the tool.
set -e
cd "$(dirname "$0")"
if [ -d ".venv" ]; then
    # shellcheck disable=SC1091
    . .venv/bin/activate
fi
exec python3 main.py "$@"
