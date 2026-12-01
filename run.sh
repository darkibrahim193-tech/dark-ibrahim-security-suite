#!/usr/bin/env bash
# DARK IBRAHIM SECURITY SUITE v4.0.4 — launcher
# Usage: ./run.sh [tool] [args...]   (no args = interactive menu)
set -e
cd "$(dirname "$0")"
if [ -x "$HOME/workspace/isf-test-venv/bin/python" ]; then
  PY="$HOME/workspace/isf-test-venv/bin/python"
else
  PY="python3"
fi
exec "$PY" main.py "$@"
