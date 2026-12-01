"""Tests for DARK IBRAHIM COOKIE FLAGS ANALYZER v4.0.4.

ALL MOCKED — no real network calls. requests.get and
socket.getaddrinfo are faked everywhere.
"""

import email.utils
import json
import socket
import sys
import time
import types
from pathlib import Path

import pytest
import requests

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import main  # noqa: E402


# ---------------------------------------------------------------------------
# Fakes
# ---------------------------------------------------------------------------

class FakeRawHeaders:
    def __init__(self, items):
        self._items = list(items)

    def getlist(self, name, default=None):
        vals = [v for k, v in self._items if k.lower() == name.lower()]
        return vals if vals else (default if default is not None else [])

    def get(self, name, default=None):
        for k, v in self._items:
            if k.lower() == name.lower():
                return v
        return default


class FakeResponse:
    def __init__(self, status=200, url="https://example.com/",
                 set_cookies=(), location=None):
        self.status_code = status
        self.url = url
        self.raw = types.SimpleNamespace(
            headers=FakeRawHeaders([("Set-Cookie", c) for c in set_cookies])
        )
        self.headers = {"Location": location} if location else {}
        self.closed = False

    def close(self):
        self.closed = True


def make_getaddrinfo(mapping):
    """Fake socket.getaddrinfo: hostname -> IP (gaierror otherwise)."""
    def fake(host, *args, **kwargs):
        ip = mapping.get(host)
        if ip is None:
            raise socket.gaierror(f"Name or service not known: {host}")
        family = socket.AF_INET6 if ":" in ip else socket.AF_INET
        return [(family, socket.SOCK_STREAM, 6, "", (ip, 0))]
    return fake


PUBLIC_DNS = {"example.com": "93.184.216.34"}


@pytest.fixture(autouse=True)
def public_dns(monkeypatch):
    monkeypatch.setattr(socket, "getaddrinfo", make_getaddrinfo(PUBLIC_DNS))


def future_expires(days):
    return email.utils.formatdate(time.time() + days * 86400, usegmt=True)


def past_expires(days):
    return email.utils.formatdate(time.time() - days * 86400, usegmt=True)


# ---------------------------------------------------------------------------
# Cookie parsing
# ---------------------------------------------------------------------------

def test_parse_full_flags():
    c = main.parse_set_cookie_header(
        "sessionid=abc123; Path=/; Domain=example.com; "
        "Secure; HttpOnly; SameSite=Strict; Max-Age=3600"
    )
    assert c["name"] == "sessionid"
    assert c["value"] == "abc123"
    assert c["secure"] is True
    assert c["httponly"] is True
    assert c["samesite"] == "Strict"
    assert c["domain"] == "example.com"
    assert c["path"] == "/"
    assert c["max_age"] == "3600"


def test_parse_bare_cookie():
    c = main.parse_set_cookie_header("id=xyz")
    assert c["name"] == "id"
    assert c["secure"] is False
    assert c["httponly"] is False
    assert c["samesite"] == "missing"
    assert c["domain"] == ""
    assert c["path"] == ""


def test_parse_quoted_value_with_semicolon():
    c = main.parse_set_cookie_header(
        'prefs="theme=dark;lang=en"; Path=/; Secure'
    )
    assert c["name"] == "prefs"
    assert c["value"] == "theme=dark;lang=en"
    assert c["secure"] is True


def test_parse_samesite_none():
    c = main.parse_set_cookie_header("x=1; SameSite=None; Secure")
    assert c["samesite"] == "None"


def test_parse_attribute_case_insensitive():
    c = main.parse_set_cookie_header("x=1; SECURE; httponly; samesite=lax")
    assert c["secure"] is True
    assert c["httponly"] is True
    assert c["samesite"] == "Lax"


def test_parse_invalid_samesite_kept():
    c = main.parse_set_cookie_header("x=1; SameSite=Banana")
    assert c["samesite"] == "Banana"


def test_parse_max_age_and_expires():
    c = main.parse_set_cookie_header(
        f"a=1; Max-Age=7200; Expires={future_expires(30)}"
    )
    assert c["max_age"] == "7200"
    assert c["expires"] != ""


def test_value_preview_truncates():
    long_value = "supersecretcookietoken123456789"
    assert main.value_preview(long_value) == "supersecretc…"
    assert long_value not in main.value_preview(long_value)
    assert main.value_preview("short") == "short"
    assert main.value_preview("") == "(empty)"


# ---------------------------------------------------------------------------
# Scoring + findings
# ---------------------------------------------------------------------------

def _cookie(header):
    return main.parse_set_cookie_header(header)


def test_score_perfect_cookie_is_100():
    a = main.analyze_cookie(
        _cookie("session=xyz; Secure; HttpOnly; SameSite=Strict; Path=/"),
        "https",
    )
    assert a["score"] == 100
    assert all(f["severity"] == "INFO" for f in a["findings"])


def test_score_bare_cookie_is_low():
    a = main.analyze_cookie(_cookie("id=xyz"), "https")
    assert a["score"] == 15
    assert any(f["severity"] == "HIGH" for f in a["findings"])
    assert any(f["severity"] == "MEDIUM" for f in a["findings"])


def test_score_samesite_none_without_secure_is_critical_and_capped():
    a = main.analyze_cookie(_cookie("id=xyz; SameSite=None"), "https")
    assert any(f["severity"] == "CRITICAL" for f in a["findings"])
    assert a["score"] <= 25


def test_score_missing_secure_on_https():
    a = main.analyze_cookie(
        _cookie("sessionid=abc; HttpOnly; SameSite=Lax"), "https"
    )
    assert a["score"] == 65  # 0 + 30 + 20 + 15
    assert any(
        f["severity"] == "HIGH" and "Secure" in f["message"]
        for f in a["findings"]
    )


def test_score_long_lived_cookie_loses_hygiene():
    a = main.analyze_cookie(
        _cookie("id=abc; Secure; HttpOnly; SameSite=Strict; Max-Age=34560000"),
        "https",
    )
    assert a["score"] == 95  # hygiene 15 -> 10
    assert any(
        f["severity"] == "LOW" and "long lifetime" in f["message"]
        for f in a["findings"]
    )


def test_score_expired_cookie_loses_all_hygiene():
    a = main.analyze_cookie(
        _cookie("id=abc; Secure; HttpOnly; SameSite=Strict; Max-Age=0"),
        "https",
    )
    assert a["score"] == 85  # 30 + 30 + 25 + 0
    assert a["expired"] is True
    assert any(f["severity"] == "MEDIUM" for f in a["findings"])


def test_finding_missing_httponly_is_high():
    a = main.analyze_cookie(
        _cookie("id=abc; Secure; SameSite=Strict"), "https"
    )
    assert any(
        f["severity"] == "HIGH" and "HttpOnly" in f["message"]
        for f in a["findings"]
    )


def test_finding_missing_samesite_is_medium():
    a = main.analyze_cookie(
        _cookie("id=abc; Secure; HttpOnly"), "https"
    )
    assert any(
        f["severity"] == "MEDIUM" and "SameSite" in f["message"]
        for f in a["findings"]
    )


def test_finding_secure_prefix_without_secure():
    a = main.analyze_cookie(
        _cookie("__Secure-id=abc; HttpOnly; SameSite=Lax"), "https"
    )
    assert any(
        f["severity"] == "HIGH" and "__Secure-" in f["message"]
        for f in a["findings"]
    )


def test_finding_host_prefix_with_domain():
    a = main.analyze_cookie(
        _cookie("__Host-id=abc; Secure; HttpOnly; SameSite=Strict; "
                "Domain=example.com; Path=/"),
        "https",
    )
    assert any(
        f["severity"] == "HIGH" and "__Host-" in f["message"]
        for f in a["findings"]
    )


def test_finding_domain_is_low():
    a = main.analyze_cookie(
        _cookie("id=abc; Secure; HttpOnly; SameSite=Strict; "
                "Domain=example.com; Path=/"),
        "https",
    )
    assert a["score"] == 95  # hygiene 15 -> 10
    assert any(
        f["severity"] == "LOW" and "subdomains" in f["message"]
        for f in a["findings"]
    )


def test_expiry_info_session_vs_persistent():
    _p, _e, d = main._expiry_info(_cookie("id=abc"))
    assert _p is False and d is None
    _p, _e, d = main._expiry_info(_cookie("id=abc; Max-Age=86400"))
    assert _p is True and d == pytest.approx(1.0)
    _p, _e, d = main._expiry_info(
        _cookie(f"id=abc; Expires={future_expires(30)}")
    )
    assert _p is True and d == pytest.approx(30.0, abs=0.01)
    _p, expired, _d = main._expiry_info(
        _cookie(f"id=abc; Expires={past_expires(1)}")
    )
    assert expired is True


def test_grade_boundaries():
    assert main.grade_for(100) == "A+"
    assert main.grade_for(95) == "A+"
    assert main.grade_for(94) == "A"
    assert main.grade_for(85) == "A"
    assert main.grade_for(84) == "B"
    assert main.grade_for(70) == "B"
    assert main.grade_for(69) == "C"
    assert main.grade_for(50) == "C"
    assert main.grade_for(49) == "D"
    assert main.grade_for(30) == "D"
    assert main.grade_for(29) == "F"
    assert main.grade_for(None) == "N/A"


def test_verdict_from_worst_severity():
    assert main.verdict_for("CRITICAL") == "AT RISK"
    assert main.verdict_for("HIGH") == "AT RISK"
    assert main.verdict_for("MEDIUM") == "NEEDS HARDENING"
    assert main.verdict_for("LOW") == "SECURE"
    assert main.verdict_for("INFO") == "SECURE"


# ---------------------------------------------------------------------------
# URL validation + SSRF protection
# ---------------------------------------------------------------------------

def test_validate_rejects_ftp():
    with pytest.raises(ValueError):
        main.validate_url("ftp://example.com/file")


def test_validate_rejects_javascript_scheme():
    with pytest.raises(ValueError):
        main.validate_url("javascript:alert(1)")


def test_validate_rejects_empty_host():
    with pytest.raises(ValueError):
        main.validate_url("https://")


def test_validate_rejects_embedded_credentials():
    with pytest.raises(ValueError):
        main.validate_url("https://user:pass@example.com/")


def test_validate_adds_https_scheme():
    assert main.validate_url("example.com") == "https://example.com"


def test_ssrf_blocks_loopback_literal():
    with pytest.raises(ValueError, match="Blocked IP"):
        main.validate_url("http://127.0.0.1/admin")


def test_ssrf_blocks_private_10():
    with pytest.raises(ValueError, match="Blocked IP"):
        main.validate_url("http://10.0.0.5/")


def test_ssrf_blocks_metadata_ip():
    with pytest.raises(ValueError, match="Blocked IP"):
        main.validate_url("http://169.254.169.254/latest/meta-data/")


def test_ssrf_blocks_cgnat_range():
    with pytest.raises(ValueError, match="Blocked IP"):
        main.validate_url("http://100.64.0.5/")


def test_ssrf_blocks_ipv6_link_local():
    with pytest.raises(ValueError, match="Blocked IP"):
        main.validate_url("http://[fe80::1]/")


def test_ssrf_blocks_metadata_hostname():
    with pytest.raises(ValueError, match="Blocked host"):
        main.validate_url("http://metadata.google.internal/")


def test_ssrf_blocks_dns_resolving_to_private(monkeypatch):
    monkeypatch.setattr(
        socket, "getaddrinfo",
        make_getaddrinfo({"internal.example": "192.168.1.1"}),
    )
    with pytest.raises(ValueError, match="blocked address"):
        main.validate_url("https://internal.example/")


def test_ssrf_allows_public_ip_and_host():
    assert main.validate_url("https://93.184.216.34/") == "https://93.184.216.34/"
    assert main.validate_url("https://example.com/") == "https://example.com/"


# ---------------------------------------------------------------------------
# Fetching + end-to-end analysis (mocked)
# ---------------------------------------------------------------------------

def _mock_get(response):
    def fake(url, **kwargs):
        return response
    return fake


def test_analyze_url_with_cookies(monkeypatch):
    resp = FakeResponse(set_cookies=[
        "session=abc123secret; Path=/; Secure; HttpOnly; SameSite=Strict",
        "track=xyz; Path=/",
    ])
    monkeypatch.setattr(requests, "get", _mock_get(resp))
    report, code = main.analyze_url("https://example.com")
    assert code == 0
    assert report["cookie_count"] == 2
    assert report["url"] == "https://example.com"
    assert report["status"] == 200
    assert report["cookies"][0]["score"] == 100
    assert report["cookies"][0]["value_preview"] == "abc123secret"
    assert report["cookies"][1]["score"] == 15
    assert report["overall_score"] == 57 or report["overall_score"] == 58
    assert report["grade"] == "C"
    assert report["verdict"] == "AT RISK"
    assert report["worst_severity"] == "HIGH"


def test_analyze_url_no_cookies(monkeypatch):
    resp = FakeResponse(set_cookies=[])
    monkeypatch.setattr(requests, "get", _mock_get(resp))
    report, code = main.analyze_url("https://example.com")
    assert code == 0
    assert report["cookie_count"] == 0
    assert report["overall_score"] is None
    assert report["grade"] == "N/A"
    assert report["verdict"] == "NO COOKIES"


def test_analyze_url_connection_error(monkeypatch):
    def fake(url, **kwargs):
        raise requests.exceptions.ConnectionError("boom")
    monkeypatch.setattr(requests, "get", fake)
    report, code = main.analyze_url("https://example.com")
    assert report is None
    assert code == 1


def test_redirect_to_private_is_blocked(monkeypatch):
    calls = {"n": 0}

    def fake(url, **kwargs):
        calls["n"] += 1
        if calls["n"] == 1:
            return FakeResponse(status=302, location="http://127.0.0.1/admin")
        raise AssertionError("second request must never happen")

    monkeypatch.setattr(requests, "get", fake)
    report, code = main.analyze_url("https://example.com")
    assert report is None
    assert code == 1
    assert calls["n"] == 1


def test_too_many_redirects(monkeypatch):
    def fake(url, **kwargs):
        return FakeResponse(status=302, location="https://example.com/next")
    monkeypatch.setattr(requests, "get", fake)
    report, code = main.analyze_url("https://example.com")
    assert report is None
    assert code == 1


def test_fetch_sends_browser_user_agent(monkeypatch):
    seen = {}

    def fake(url, **kwargs):
        seen.update(kwargs.get("headers", {}))
        assert kwargs.get("verify") is True
        assert kwargs.get("timeout") == 10
        return FakeResponse(set_cookies=["a=1; Secure"])
    monkeypatch.setattr(requests, "get", fake)
    report, code = main.analyze_url("https://example.com")
    assert code == 0
    assert "Mozilla/5.0" in seen["User-Agent"]


def test_analyze_from_file(monkeypatch, tmp_path):
    f = tmp_path / "urls.txt"
    f.write_text("https://example.com\n# comment\n\nhttps://example.com\n")
    monkeypatch.setattr(
        requests, "get",
        _mock_get(FakeResponse(set_cookies=["a=1; Secure; HttpOnly; SameSite=Lax"])),
    )
    code = main.analyze_from_file(str(f))
    assert code == 0


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def test_cli_version(capsys):
    with pytest.raises(SystemExit) as exc:
        main.main(["--version"])
    assert exc.value.code == 0
    assert capsys.readouterr().out.strip() == "4.0.4"


def test_cli_help(capsys):
    with pytest.raises(SystemExit) as exc:
        main.main(["--help"])
    assert exc.value.code == 0
    assert "--json" in capsys.readouterr().out


def test_cli_json_output_shape(monkeypatch, capsys):
    resp = FakeResponse(set_cookies=[
        "session=abc123secretTOKEN987654321; Path=/; Secure; HttpOnly; SameSite=Strict",
    ])
    monkeypatch.setattr(requests, "get", _mock_get(resp))
    code = main.main(["https://example.com", "--json"])
    assert code == 0
    out = capsys.readouterr().out
    data = json.loads(out)
    assert data["tool"].startswith("DARK IBRAHIM")
    assert data["version"] == "4.0.4"
    assert data["cookie_count"] == 1
    assert data["overall_score"] == 100
    assert data["grade"] == "A+"
    assert data["verdict"] == "SECURE"
    assert data["cookies"][0]["value_preview"] == "abc123secret…"
    assert "TOKEN987654321" not in out  # full values never leak into output


def test_cli_blocked_url_exits_nonzero(monkeypatch):
    code = main.main(["http://127.0.0.1/"])
    assert code == 2
