"""Module smoke tests: every vendored tool runs --help / --version.

No live network is touched here: --help and --version print and exit
before any tool fetches anything. The two offline tools (Base64 and
PHISH-GUARD) also get a real functional run.
"""

import py_compile
import subprocess
import sys
from pathlib import Path

import pytest

from suite.core.registry import TOOLS, get_tool

SUITE_ROOT = Path(__file__).resolve().parent.parent
MODULES_DIR = SUITE_ROOT / "suite" / "modules"
VENV_PYTHON = Path(sys.executable)

# Tools whose entry point is a Python CLI (bash-installer excluded).
PYTHON_TOOLS = [t for t in TOOLS if t["mode"] in ("python", "flask-app")]


def _run_entry(tool, args, timeout=20):
    entry = MODULES_DIR / tool["slug"] / tool["entry"]
    return subprocess.run(
        [str(VENV_PYTHON), str(entry), *args],
        cwd=str(MODULES_DIR / tool["slug"]),
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=timeout,
    )


@pytest.mark.parametrize("tool", PYTHON_TOOLS, ids=lambda t: t["slug"])
def test_help_exits_zero(tool):
    result = _run_entry(tool, ["--help"])
    assert result.returncode == 0, (
        f"{tool['slug']} --help failed (rc={result.returncode}):\n"
        f"{result.stdout[-500:]}\n{result.stderr[-500:]}"
    )


@pytest.mark.parametrize("tool", PYTHON_TOOLS, ids=lambda t: t["slug"])
def test_version_exits_zero_and_reports_4_0_4(tool):
    result = _run_entry(tool, ["--version"])
    combined = result.stdout + result.stderr
    assert result.returncode == 0, (
        f"{tool['slug']} --version failed (rc={result.returncode}):\n{combined[-500:]}"
    )
    assert "4.0.4" in combined, f"{tool['slug']} --version lacks 4.0.4: {combined!r}"


def test_bash_installer_script_parses():
    entry = MODULES_DIR / "dark-ibrahim-recon-suite" / "install.sh"
    assert entry.is_file()
    result = subprocess.run(
        ["bash", "-n", str(entry)], capture_output=True, text=True, timeout=10
    )
    assert result.returncode == 0, result.stderr


def test_every_python_file_compiles():
    py_files = sorted(MODULES_DIR.rglob("*.py"))
    assert len(py_files) > 100  # the vendored tree is large; a tiny count means a bad glob
    failures = []
    for path in py_files:
        try:
            py_compile.compile(str(path), doraise=True, quiet=1)
        except py_compile.PyCompileError as exc:
            failures.append(f"{path.relative_to(SUITE_ROOT)}: {exc}")
    assert not failures, "\n".join(failures)


def test_b64_encode_decode_roundtrip():
    tool = get_tool("dark_ibrahim_b64")
    enc = _run_entry(tool, ["-e", "Hello World", "--raw", "--no-banner", "--no-color"])
    assert enc.returncode == 0
    assert enc.stdout.strip() == "SGVsbG8gV29ybGQ="
    dec = _run_entry(tool, ["-d", "SGVsbG8gV29ybGQ=", "--raw", "--no-banner", "--no-color"])
    assert dec.returncode == 0
    assert dec.stdout.strip() == "Hello World"


def test_phish_guard_flags_obvious_phish_offline():
    tool = get_tool("phish_guard")
    result = _run_entry(
        tool,
        ["https://paypal-login.verify-account.com", "--raw", "--no-banner", "--no-color"],
    )
    assert result.returncode == 0
    assert "verify-account.com" in result.stdout
    assert "SUSPICIOUS" in result.stdout or "HIGH RISK" in result.stdout


def test_phish_guard_passes_clean_url_offline():
    tool = get_tool("phish_guard")
    result = _run_entry(
        tool, ["https://example.com", "--raw", "--no-banner", "--no-color"]
    )
    assert result.returncode == 0
    assert "SAFE" in result.stdout or "LOW" in result.stdout
