"""Launcher menu routing: choices dispatch to the right tool."""

import pytest

import main as launcher
from suite.core.registry import list_tools


def _run_menu(monkeypatch, capsys, inputs, run_tool_impl=None):
    """Drive run_menu() with scripted stdin; run_tool is always mocked."""
    calls = []
    if run_tool_impl is None:
        def run_tool_impl(slug, argv=None, timeout=None):
            calls.append((slug, list(argv or [])))
            return 0
    monkeypatch.setattr(launcher, "run_tool", run_tool_impl)
    answers = iter(inputs)

    def fake_input(prompt=""):
        # Real input() echoes the prompt to stdout; mirror that so the
        # captured output matches what a user actually sees.
        print(prompt, end="")
        try:
            return next(answers)
        except StopIteration:
            raise EOFError

    monkeypatch.setattr("builtins.input", fake_input)
    code = launcher.run_menu()
    return code, calls, capsys.readouterr().out


def test_zero_exits(monkeypatch, capsys):
    code, calls, out = _run_menu(monkeypatch, capsys, ["0"])
    assert code == 0
    assert calls == []
    assert "Goodbye" in out


def test_eof_exits(monkeypatch, capsys):
    code, calls, out = _run_menu(monkeypatch, capsys, [])
    assert code == 0
    assert "Goodbye" in out


def test_every_menu_number_dispatches(monkeypatch, capsys):
    tools = list_tools()
    for i, tool in enumerate(tools, start=1):
        code, calls, _out = _run_menu(monkeypatch, capsys, [str(i), "0"])
        assert code == 0
        assert calls == [(tool["slug"], [])], f"menu {i} should run {tool['slug']}"


def test_invalid_choice_then_valid(monkeypatch, capsys):
    code, calls, out = _run_menu(monkeypatch, capsys, ["99", "abc", "", "2", "0"])
    assert code == 0
    assert calls == [("phish_guard", [])]
    assert out.count("Invalid choice") == 3


def test_menu_lists_all_17_tools(monkeypatch, capsys):
    _code, _calls, out = _run_menu(monkeypatch, capsys, ["0"])
    for tool in list_tools():
        assert tool["name"] in out


def test_banner_shows_version_and_brand(monkeypatch, capsys):
    _code, _calls, out = _run_menu(monkeypatch, capsys, ["0"])
    assert "DARK IBRAHIM" in out  # from the echoed menu prompt
    assert "v4.0.4" in out
    assert "S E C U R I T Y   S U I T E" in out
    assert "17 tools. One launcher." in out


def test_version_flag(capsys):
    assert launcher.main(["--version"]) == 0
    assert capsys.readouterr().out.strip() == "4.0.4"


def test_help_flag_lists_tools(capsys):
    assert launcher.main(["--help"]) == 0
    out = capsys.readouterr().out
    assert "DARK IBRAHIM" in out
    assert "ssl-inspector" in out
    assert "dark-subdomain-enumerator" in out


def test_list_flag(capsys):
    assert launcher.main(["--list"]) == 0
    out = capsys.readouterr().out
    assert out.count("https://github.com/darkibrahim193-tech/") == 17


def test_unknown_tool_exits_2(capsys):
    assert launcher.main(["no-such-tool"]) == 2
    assert "Unknown tool" in capsys.readouterr().out


def test_passthrough_by_slug(monkeypatch, capsys):
    calls = []

    def fake_run(slug, argv=None, timeout=None):
        calls.append((slug, list(argv or [])))
        return 0

    monkeypatch.setattr(launcher, "run_tool", fake_run)
    assert launcher.main(["ssl-inspector", "--help"]) == 0
    assert calls == [("ssl-inspector", ["--help"])]


def test_passthrough_by_menu_number(monkeypatch):
    calls = []

    def fake_run(slug, argv=None, timeout=None):
        calls.append(slug)
        return 0

    monkeypatch.setattr(launcher, "run_tool", fake_run)
    assert launcher.main(["17"]) == 0
    assert calls == ["dark-subdomain-enumerator"]


def test_run_tool_error_is_reported_not_crash(monkeypatch, capsys):
    def failing_run(slug, argv=None, timeout=None):
        raise FileNotFoundError("Entry point not found for 'x'")

    code, calls, out = _run_menu(
        monkeypatch, capsys, ["1", "0"], run_tool_impl=failing_run
    )
    assert code == 0
    assert "Error:" in out


def test_tool_by_number():
    assert launcher.tool_by_number("1")["slug"] == "ssl-inspector"
    assert launcher.tool_by_number("17")["slug"] == "dark-subdomain-enumerator"
    assert launcher.tool_by_number("0") is None
    assert launcher.tool_by_number("18") is None
    assert launcher.tool_by_number("abc") is None
    assert launcher.tool_by_number(" 3 ")["slug"] == "dark_ibrahim_b64"


def test_no_banned_words_in_launcher_source():
    source = (launcher.__file__ and open(launcher.__file__, encoding="utf-8").read()) or ""
    assert "".join(["facebook", ".com"]) not in source.lower()
    assert "".join(["ter", "mux"]) not in source.lower()
