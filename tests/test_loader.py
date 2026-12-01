"""Loader: command building and run_tool_capture (subprocess mocked)."""

import subprocess
import sys

import pytest

from suite.core import loader
from suite.core.registry import get_tool


def test_build_command_python_tool():
    cmd = loader.build_command("ssl-inspector", ["example.com"])
    assert cmd[0] == sys.executable
    assert cmd[1].endswith("suite/modules/ssl-inspector/ssl_inspector.py")
    assert cmd[2:] == ["example.com"]


def test_build_command_bash_installer():
    cmd = loader.build_command("dark-ibrahim-recon-suite")
    assert cmd[0] == "bash"
    assert cmd[1].endswith("suite/modules/dark-ibrahim-recon-suite/install.sh")


def test_build_command_flask_app_is_plain_python():
    cmd = loader.build_command("dark-http-headers-scanner", ["https://example.com"])
    assert cmd[0] == sys.executable
    assert cmd[1].endswith("suite/modules/dark-http-headers-scanner/main.py")


def test_build_command_unknown_slug():
    with pytest.raises(ValueError, match="Unknown tool"):
        loader.build_command("no-such-tool")


def test_build_command_missing_entry(monkeypatch):
    tool = dict(get_tool("ssl-inspector"))
    tool["entry"] = "does-not-exist.py"
    monkeypatch.setattr(loader, "get_tool", lambda slug: tool)
    with pytest.raises(FileNotFoundError, match="Entry point not found"):
        loader.build_command("ssl-inspector")


def test_module_dir_layout():
    assert loader.module_dir("phish_guard").name == "phish_guard"
    assert loader.module_dir("phish_guard").parent.name == "modules"


def _fake_run(monkeypatch, returncode=0, stdout="MOCKED-OUT", stderr=""):
    calls = {}

    def fake_run(cmd, **kwargs):
        calls["cmd"] = cmd
        calls["kwargs"] = kwargs
        return subprocess.CompletedProcess(cmd, returncode, stdout, stderr)

    monkeypatch.setattr(loader.subprocess, "run", fake_run)
    return calls


def test_run_tool_capture_uses_cwd_env_and_timeout(monkeypatch):
    calls = _fake_run(monkeypatch, returncode=0, stdout="ok\n")
    result = loader.run_tool_capture("phish_guard", ["https://example.com"], timeout=30)
    assert result.returncode == 0
    assert result.stdout == "ok\n"
    assert calls["kwargs"]["capture_output"] is True
    assert calls["kwargs"]["text"] is True
    assert calls["kwargs"]["timeout"] == 30
    assert calls["kwargs"]["cwd"].endswith("suite/modules/phish_guard")
    assert calls["kwargs"]["env"]["PYTHONUNBUFFERED"] == "1"


def test_run_tool_capture_default_timeout_60(monkeypatch):
    calls = _fake_run(monkeypatch)
    loader.run_tool_capture("dark_ibrahim_b64", ["-e", "hi"])
    assert calls["kwargs"]["timeout"] == 60


def test_run_tool_inherits_stdio(monkeypatch):
    calls = _fake_run(monkeypatch)
    assert loader.run_tool("dark_ibrahim_b64", ["--version"]) == 0
    assert "capture_output" not in calls["kwargs"]
    assert calls["kwargs"]["cwd"].endswith("suite/modules/dark_ibrahim_b64")


def test_run_tool_propagates_nonzero_exit(monkeypatch):
    _fake_run(monkeypatch, returncode=3)
    assert loader.run_tool("phish_guard", []) == 3


def test_run_tool_capture_propagates_timeout(monkeypatch):
    def boom(cmd, **kwargs):
        raise subprocess.TimeoutExpired(cmd, timeout=5)

    monkeypatch.setattr(loader.subprocess, "run", boom)
    with pytest.raises(subprocess.TimeoutExpired):
        loader.run_tool_capture("ssl-inspector", ["example.com"], timeout=5)
