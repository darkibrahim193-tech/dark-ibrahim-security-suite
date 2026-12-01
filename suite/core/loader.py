"""Tool loader for the DARK IBRAHIM SECURITY SUITE v4.0.4.

Runs a bundled tool as a subprocess with its own module directory as the
working directory, so each tool's relative imports and data files keep
working exactly as they do standalone.
"""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

from .registry import get_tool

SUITE_ROOT = Path(__file__).resolve().parent.parent.parent
MODULES_DIR = SUITE_ROOT / "suite" / "modules"


def module_dir(slug: str) -> Path:
    """Filesystem path of a tool's vendored module directory."""
    return MODULES_DIR / slug


def build_command(slug: str, argv: list[str] | None = None) -> list[str]:
    """Build the command used to run a tool.

    Python tools run under the current interpreter; the Bash installer
    (#11) runs through bash; Flask apps run as plain Python tools and
    start their own server.
    """
    tool = get_tool(slug)
    if tool is None:
        raise ValueError(f"Unknown tool: {slug!r}")
    entry = module_dir(slug) / tool["entry"]
    if not entry.exists():
        raise FileNotFoundError(f"Entry point not found for {slug!r}: {entry}")
    args = list(argv or [])
    if tool["mode"] == "bash-installer":
        return ["bash", str(entry), *args]
    return [sys.executable, str(entry), *args]


def run_tool(slug: str, argv: list[str] | None = None, timeout: float | None = None) -> int:
    """Run a tool interactively (stdio inherited) and return its exit code.

    Raises ValueError for an unknown slug, FileNotFoundError for a missing
    entry point, and subprocess.TimeoutExpired when the timeout elapses.
    """
    cmd = build_command(slug, argv)
    result = subprocess.run(
        cmd,
        cwd=str(module_dir(slug)),
        timeout=timeout,
    )
    return result.returncode


def run_tool_capture(
    slug: str,
    argv: list[str] | None = None,
    timeout: float | None = 60,
) -> subprocess.CompletedProcess:
    """Run a tool with captured stdout/stderr and return the CompletedProcess.

    Used by the web dashboard so tool output can be shown on a page.
    """
    cmd = build_command(slug, argv)
    return subprocess.run(
        cmd,
        cwd=str(module_dir(slug)),
        capture_output=True,
        text=True,
        timeout=timeout,
        env={**os.environ, "PYTHONUNBUFFERED": "1"},
    )
