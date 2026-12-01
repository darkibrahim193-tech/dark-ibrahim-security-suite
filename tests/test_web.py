"""Web dashboard: routes, validation, rate limit (backends mocked)."""

import subprocess

import pytest

import app as app_module
from suite.core.registry import TOOLS

RUNNABLE = [
    "ssl-inspector",
    "phish_guard",
    "dark_ibrahim_b64",
    "DARK-JWT-INSPECTOR",
    "dark_recon_suite",
    "dark_network_scanner",
    "dark_prompt_studio",
    "dark-ibrahim-insta-eye",
    "dark-http-headers-scanner",
    "dark-ibrahim-http-headers-scanner",
    "dark-ibrahim-cors-checker",
    "dark-cors-inspector",
    "dark-cookie-flags-analyzer",
    "dark-subdomain-enumerator",
]
NON_RUNNABLE = [
    "ibrahim-security-framework",
    "dark-ibrahim-toolkit",
    "dark-ibrahim-recon-suite",
]

VALID_DATA = {
    "ssl-inspector": {"target": "example.com"},
    "phish_guard": {"url": "https://example.com/login"},
    "dark_ibrahim_b64": {"mode": "encode", "text": "Hello"},
    "DARK-JWT-INSPECTOR": {"token": "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig"},
    "dark_recon_suite": {"command": "ip"},
    "dark_network_scanner": {"target": "192.168.1.0/24", "authorized": "on"},
    "dark_prompt_studio": {"prompt": "build a recon prompt pack"},
    "dark-ibrahim-insta-eye": {"username": "someuser"},
    "dark-http-headers-scanner": {"url": "https://example.com"},
    "dark-ibrahim-http-headers-scanner": {"url": "https://example.com"},
    "dark-ibrahim-cors-checker": {"url": "https://example.com"},
    "dark-cors-inspector": {"url": "https://example.com"},
    "dark-cookie-flags-analyzer": {"url": "https://example.com"},
    "dark-subdomain-enumerator": {"domain": "example.com"},
}


@pytest.fixture()
def mock_runner(monkeypatch):
    """Fake _run_tool_capture: records argv, returns success output."""
    calls = []

    def fake_capture(slug, argv=None, timeout=None):
        calls.append((slug, list(argv or [])))
        return subprocess.CompletedProcess(
            ["python3", "main.py"], 0, "MOCKED TOOL OUTPUT\n", ""
        )

    monkeypatch.setattr(app_module, "_run_tool_capture", fake_capture)
    return calls


@pytest.fixture()
def mock_subprocess_run(monkeypatch):
    """Fake subprocess.run (used only by the insta-eye stdin path)."""
    calls = []

    def fake_run(cmd, **kwargs):
        calls.append((cmd, kwargs))
        return subprocess.CompletedProcess(cmd, 0, "MOCKED INSTA OUTPUT\n", "")

    monkeypatch.setattr(subprocess, "run", fake_run)
    return calls


# --- dashboard + health --------------------------------------------------------

def test_dashboard_lists_all_17_tools(client):
    resp = client.get("/")
    assert resp.status_code == 200
    html = resp.get_data(as_text=True)
    assert "DARK IBRAHIM" in html
    assert "v4.0.4" in html
    for tool in TOOLS:
        assert tool["name"] in html, tool["slug"]
    assert "".join(["facebook", ".com"]) not in html.lower()


def test_health(client):
    resp = client.get("/health")
    assert resp.status_code == 200
    data = resp.get_json()
    assert data["status"] == "ok"
    assert data["version"] == "4.0.4"
    assert data["tools"] == 17


# --- tool pages -----------------------------------------------------------------

@pytest.mark.parametrize("slug", [t["slug"] for t in TOOLS])
def test_tool_page_get_200(client, slug):
    resp = client.get(f"/tool/{slug}")
    assert resp.status_code == 200, slug
    html = resp.get_data(as_text=True)
    tool = next(t for t in TOOLS if t["slug"] == slug)
    assert tool["name"] in html


def test_tool_page_unknown_slug_404(client):
    assert client.get("/tool/no-such-tool").status_code == 404


@pytest.mark.parametrize("slug", NON_RUNNABLE)
def test_non_runnable_tool_page_has_no_run_button(client, slug):
    html = client.get(f"/tool/{slug}").get_data(as_text=True)
    assert "<form" not in html
    assert 'type="submit"' not in html
    assert "terminal" in html.lower()


def test_install_only_page_warns_about_sudo(client):
    html = client.get("/tool/dark-ibrahim-recon-suite").get_data(as_text=True)
    assert "sudo" in html.lower()
    assert "NEVER run from the web" in html


# --- API runs (mocked backends) --------------------------------------------------

@pytest.mark.parametrize("slug", RUNNABLE)
def test_api_run_200_for_every_runnable_tool(
    client, mock_dns, mock_runner, mock_subprocess_run, slug
):
    resp = client.post(f"/api/run/{slug}", json=VALID_DATA[slug])
    assert resp.status_code == 200, (slug, resp.get_data(as_text=True))
    data = resp.get_json()
    assert data["ok"] is True, (slug, data)
    assert data["tool"] == slug
    assert "MOCKED" in data["stdout"]


def test_api_run_b64_builds_correct_argv(client, mock_dns, mock_runner):
    resp = client.post(
        "/api/run/dark_ibrahim_b64",
        json={"mode": "decode", "text": "SGVsbG8=", "url_safe": True},
    )
    assert resp.status_code == 200
    slug, argv = mock_runner[0]
    assert slug == "dark_ibrahim_b64"
    assert argv[0] == "-d"
    assert argv[1] == "SGVsbG8="
    assert "--url-safe" in argv


def test_api_run_insta_eye_uses_scripted_stdin_only(
    client, mock_dns, mock_runner, mock_subprocess_run
):
    resp = client.post(
        "/api/run/dark-ibrahim-insta-eye", json={"username": "someuser"}
    )
    assert resp.status_code == 200
    assert resp.get_json()["ok"] is True
    # The stdin path runs subprocess directly, not the shared capture runner.
    assert mock_runner == []
    assert len(mock_subprocess_run) == 1
    _cmd, kwargs = mock_subprocess_run[0]
    assert kwargs["input"] == "1\nsomeuser\nn\n\n99\n"
    # Menu 7 (login) is never selected, so no password is ever typed.
    assert "7\n" not in kwargs["input"]


def test_api_run_jwt_token_is_redacted_in_command(client, mock_dns, mock_runner):
    resp = client.post(
        "/api/run/DARK-JWT-INSPECTOR",
        json={"token": "SECRET.TOKEN.VALUE"},
    )
    assert resp.status_code == 200
    data = resp.get_json()
    assert "SECRET.TOKEN.VALUE" not in data["command"]
    assert "<jwt>" in data["command"]


def test_api_run_unknown_slug_404(client, mock_dns, mock_runner):
    resp = client.post("/api/run/no-such-tool", json={})
    assert resp.status_code == 404
    assert resp.get_json()["ok"] is False


@pytest.mark.parametrize("slug", NON_RUNNABLE)
def test_api_run_non_runnable_405(client, mock_dns, mock_runner, slug):
    resp = client.post("/api/run/" + slug, json={})
    assert resp.status_code == 405
    assert resp.get_json()["ok"] is False


@pytest.mark.parametrize("slug", NON_RUNNABLE)
def test_tool_page_post_non_runnable_405(client, mock_dns, slug):
    resp = client.post(f"/tool/{slug}", data={})
    assert resp.status_code == 405


def test_api_run_missing_field_400(client, mock_dns, mock_runner):
    resp = client.post("/api/run/phish_guard", json={})
    assert resp.status_code == 400
    assert resp.get_json()["ok"] is False
    assert mock_runner == []


def test_api_run_ssrf_blocked_url_400(client, mock_dns, mock_runner):
    resp = client.post(
        "/api/run/phish_guard", json={"url": "http://127.0.0.1/admin"}
    )
    assert resp.status_code == 400
    assert resp.get_json()["ok"] is False
    assert mock_runner == []  # the tool was never launched


def test_api_run_rejects_unchecked_network_scan(client, mock_dns, mock_runner):
    resp = client.post(
        "/api/run/dark_network_scanner",
        json={"target": "192.168.1.0/24"},  # no "authorized" checkbox
    )
    assert resp.status_code == 400
    assert mock_runner == []


def test_api_run_rejects_loopback_scan_target(client, mock_dns, mock_runner):
    resp = client.post(
        "/api/run/dark_network_scanner",
        json={"target": "127.0.0.1", "authorized": "on"},
    )
    assert resp.status_code == 400
    assert mock_runner == []


def test_api_run_bad_json_body_400(client, mock_runner):
    resp = client.post(
        "/api/run/phish_guard",
        data="[1, 2, 3]",
        content_type="application/json",
    )
    assert resp.status_code == 400


def test_rate_limit_429_after_10_runs(client, mock_dns, mock_runner):
    for _ in range(10):
        resp = client.post(
            "/api/run/phish_guard", json={"url": "https://example.com/"}
        )
        assert resp.status_code == 200
    resp = client.post("/api/run/phish_guard", json={"url": "https://example.com/"})
    assert resp.status_code == 429
    assert resp.get_json()["ok"] is False


def test_tool_page_post_rate_limit_429(client, mock_dns, mock_runner):
    for _ in range(10):
        resp = client.post(
            "/tool/phish_guard", data={"url": "https://example.com/"}
        )
        assert resp.status_code == 200
    resp = client.post("/tool/phish_guard", data={"url": "https://example.com/"})
    assert resp.status_code == 429


def test_tool_page_post_runs_tool_and_shows_result(client, mock_dns, mock_runner):
    resp = client.post("/tool/phish_guard", data={"url": "https://example.com/"})
    assert resp.status_code == 200
    assert "MOCKED TOOL OUTPUT" in resp.get_data(as_text=True)


def test_failed_tool_run_returns_400(client, mock_dns, monkeypatch):
    def failing_capture(slug, argv=None, timeout=None):
        return subprocess.CompletedProcess(["python3"], 1, "", "boom\n")

    monkeypatch.setattr(app_module, "_run_tool_capture", failing_capture)
    resp = client.post("/api/run/phish_guard", json={"url": "https://example.com/"})
    assert resp.status_code == 400
    data = resp.get_json()
    assert data["ok"] is False
    assert data["returncode"] == 1
    assert "boom" in data["stderr"]
