"""Registry completeness: all 17 tools, every entry point real."""

from pathlib import Path

from suite.core.registry import BASE_URL, TOOLS, VERSION, get_tool, list_tools, repo_url

SUITE_ROOT = Path(__file__).resolve().parent.parent
MODULES_DIR = SUITE_ROOT / "suite" / "modules"

EXPECTED_SLUGS = [
    "ssl-inspector",
    "phish_guard",
    "dark_ibrahim_b64",
    "DARK-JWT-INSPECTOR",
    "dark_recon_suite",
    "dark_network_scanner",
    "dark_prompt_studio",
    "dark-ibrahim-toolkit",
    "ibrahim-security-framework",
    "dark-ibrahim-insta-eye",
    "dark-ibrahim-recon-suite",
    "dark-http-headers-scanner",
    "dark-ibrahim-http-headers-scanner",
    "dark-ibrahim-cors-checker",
    "dark-cors-inspector",
    "dark-cookie-flags-analyzer",
    "dark-subdomain-enumerator",
]

ALLOWED_MODES = {"python", "bash-installer", "flask-app"}


def test_version_is_4_0_4():
    assert VERSION == "4.0.4"


def test_exactly_17_tools_in_menu_order():
    assert [t["slug"] for t in list_tools()] == EXPECTED_SLUGS
    assert len(TOOLS) == 17


def test_slugs_unique():
    slugs = [t["slug"] for t in TOOLS]
    assert len(set(slugs)) == len(slugs)


def test_every_tool_has_required_fields():
    for tool in TOOLS:
        for key in ("slug", "name", "description", "entry", "mode", "category", "repo"):
            assert tool.get(key), f"{tool.get('slug')}: missing/empty {key!r}"
        assert tool["mode"] in ALLOWED_MODES, f"{tool['slug']}: bad mode {tool['mode']!r}"


def test_every_entry_file_exists():
    for tool in TOOLS:
        entry = MODULES_DIR / tool["slug"] / tool["entry"]
        assert entry.is_file(), f"{tool['slug']}: entry missing: {entry}"


def test_repo_urls_point_at_the_new_account():
    for tool in TOOLS:
        url = repo_url(tool)
        assert url == f"{BASE_URL}/{tool['repo']}"
        assert url.startswith("https://github.com/darkibrahim193-tech/")
        assert "facebook" not in url.lower()


def test_get_tool_roundtrip():
    for tool in TOOLS:
        assert get_tool(tool["slug"]) is tool
    assert get_tool("no-such-tool") is None
    assert get_tool("") is None


def test_bash_installer_and_flask_app_modes():
    assert get_tool("dark-ibrahim-recon-suite")["mode"] == "bash-installer"
    assert get_tool("dark-http-headers-scanner")["mode"] == "flask-app"
    python_tools = [t for t in TOOLS if t["mode"] == "python"]
    assert len(python_tools) == 15
