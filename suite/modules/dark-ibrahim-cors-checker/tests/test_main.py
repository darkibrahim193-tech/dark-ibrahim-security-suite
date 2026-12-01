"""Automated tests for DARK IBRAHIM CORS MISCONFIGURATION CHECKER v4.0.4.

All network access is mocked — these tests never touch a real website.
Run:  python -m pytest tests/ -v
"""
import sys
from pathlib import Path
from unittest.mock import Mock, patch

import pytest
import requests

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import main


# ---------------------------------------------------------------- normalize
def test_normalize_url_adds_https():
    assert main.normalize_url("example.com") == "https://example.com"


def test_normalize_url_keeps_http():
    assert main.normalize_url("http://example.com") == "http://example.com"


def test_normalize_url_strips_spaces():
    assert main.normalize_url("  https://example.com  ") == "https://example.com"


# ---------------------------------------------------------------- validate
def test_validate_url_ok():
    assert main.validate_url("https://example.com") == "https://example.com"
    assert main.validate_url("http://127.0.0.1:8000") == "http://127.0.0.1:8000"


def test_validate_url_rejects_empty():
    with pytest.raises(ValueError):
        main.validate_url("   ")


def test_validate_url_rejects_bad_scheme():
    with pytest.raises(ValueError):
        main.validate_url("ftp://example.com")


def test_validate_url_rejects_no_host():
    with pytest.raises(ValueError):
        main.validate_url("https://")


def test_validate_url_rejects_spaces():
    with pytest.raises(ValueError):
        main.validate_url("https://exa mple.com")


def test_validate_url_rejects_embedded_credentials():
    with pytest.raises(ValueError):
        main.validate_url("https://user:pass@example.com")


# ------------------------------------------------------------ origin tests
def test_build_origin_tests_covers_attacks():
    origins = [o for _, o in main.build_origin_tests("https://example.com")]
    assert "https://evil.com" in origins
    assert "null" in origins
    assert "https://example.com.evil.com" in origins
    assert "https://evilexample.com" in origins
    assert "http://example.com" in origins          # scheme downgrade (https target)
    assert "https://example.com" in origins         # legit control


def test_build_origin_tests_no_downgrade_for_http():
    origins = [o for _, o in main.build_origin_tests("http://example.com")]
    assert "http://example.com" in origins
    assert origins.count("http://example.com") == 1  # control only, no extra downgrade


# ------------------------------------------------------------ analyse_probe
def _probe(origin, acao, acac=None):
    return {"origin": origin, "acao": acao, "acac": acac}


def test_analyse_reflected_with_credentials_is_critical():
    f = main.analyse_probe("Arbitrary origin",
                           _probe("https://evil.com", "https://evil.com", "true"))
    assert f["severity"] == "CRITICAL"


def test_analyse_reflected_without_credentials_is_high():
    f = main.analyse_probe("Arbitrary origin",
                           _probe("https://evil.com", "https://evil.com"))
    assert f["severity"] == "HIGH"


def test_analyse_null_with_credentials_is_critical():
    f = main.analyse_probe("Null origin", _probe("null", "null", "true"))
    assert f["severity"] == "CRITICAL"


def test_analyse_wildcard_with_credentials_is_medium():
    f = main.analyse_probe("Arbitrary origin",
                           _probe("https://evil.com", "*", "true"))
    assert f["severity"] == "MEDIUM"


def test_analyse_wildcard_alone_is_low():
    f = main.analyse_probe("Arbitrary origin",
                           _probe("https://evil.com", "*"))
    assert f["severity"] == "LOW"


def test_analyse_no_acao_is_info():
    f = main.analyse_probe("Arbitrary origin",
                           _probe("https://evil.com", None))
    assert f["severity"] == "INFO"


def test_analyse_legit_control_reflected_is_info():
    f = main.analyse_probe("Legit origin (control)",
                           _probe("https://example.com", "https://example.com"))
    assert f["severity"] == "INFO"


def test_analyse_error_probe_is_info():
    f = main.analyse_probe("Arbitrary origin",
                           {"origin": "https://evil.com",
                            "error": "Could not connect: boom"})
    assert f["severity"] == "INFO"


# ------------------------------------------------------------ verdicts
def test_verdict_mapping():
    assert main.verdict_for("CRITICAL") == "VULNERABLE"
    assert main.verdict_for("HIGH") == "VULNERABLE"
    assert main.verdict_for("MEDIUM") == "MISCONFIGURED"
    assert main.verdict_for("LOW") == "SECURE"
    assert main.verdict_for("INFO") == "SECURE"


def test_worst_severity():
    findings = [{"severity": "LOW"}, {"severity": "CRITICAL"}, {"severity": "INFO"}]
    assert main.worst_severity(findings) == "CRITICAL"


# ------------------------------------------------------------ mocked network
def _fake_response(url="https://example.com/", headers=None, status=200):
    resp = Mock()
    resp.status_code = status
    resp.url = url
    resp.headers = headers or {}
    return resp


def test_probe_origin_reflects_with_credentials_mocked():
    def fake_get(url, headers=None, **kwargs):
        assert kwargs.get("verify") is True          # TLS verification ON
        assert kwargs.get("timeout") == main.TIMEOUT
        return _fake_response(headers={
            "Access-Control-Allow-Origin": headers["Origin"],
            "Access-Control-Allow-Credentials": "true",
        })
    with patch.object(main.requests, "get", side_effect=fake_get):
        probe = main.probe_origin("https://example.com", "https://evil.com")
    assert probe["acao"] == "https://evil.com"
    assert probe["acac"] == "true"


def test_probe_origin_connection_error_is_graceful():
    with patch.object(main.requests, "get",
                      side_effect=requests.exceptions.ConnectionError("boom")):
        probe = main.probe_origin("https://example.com", "https://evil.com")
    assert "error" in probe
    assert "Could not connect" in probe["error"]


def test_probe_preflight_risky_methods_mocked():
    def fake_options(url, headers=None, **kwargs):
        assert kwargs.get("verify") is True          # TLS verification ON
        return _fake_response(headers={
            "Access-Control-Allow-Origin": "https://evil.com",
            "Access-Control-Allow-Methods": "GET, PUT, DELETE",
        })
    with patch.object(main.requests, "options", side_effect=fake_options):
        f = main.probe_preflight("https://example.com")
    assert f["severity"] == "MEDIUM"
    assert "PUT" in f["note"]


def test_probe_preflight_no_cors_is_info():
    with patch.object(main.requests, "options",
                      side_effect=lambda *a, **k: _fake_response(headers={})):
        f = main.probe_preflight("https://example.com")
    assert f["severity"] == "INFO"


# ------------------------------------------------------------ end-to-end (mocked)
def _mocked_get_reflect(url, headers=None, **kwargs):
    """A vulnerable server: reflects any Origin with credentials."""
    return _fake_response(url=url, headers={
        "Access-Control-Allow-Origin": (headers or {}).get("Origin", "*"),
        "Access-Control-Allow-Credentials": "true",
        "Vary": "Origin",
    })


def _mocked_get_secure(url, headers=None, **kwargs):
    """A secure server: no CORS headers at all."""
    return _fake_response(url=url, headers={})


def _mocked_options_open(url, headers=None, **kwargs):
    return _fake_response(headers={
        "Access-Control-Allow-Origin": "https://evil.com",
        "Access-Control-Allow-Methods": "GET, POST",
    })


def test_check_url_vulnerable_end_to_end_mocked():
    with patch.object(main.requests, "get", side_effect=_mocked_get_reflect), \
         patch.object(main.requests, "options", side_effect=_mocked_options_open):
        report = main.check_url("https://vuln.test")
    assert report is not None
    assert report["verdict"] == "VULNERABLE"
    assert report["worst_severity"] == "CRITICAL"


def test_check_url_secure_end_to_end_mocked():
    with patch.object(main.requests, "get", side_effect=_mocked_get_secure), \
         patch.object(main.requests, "options",
                      side_effect=lambda *a, **k: _fake_response(headers={})):
        report = main.check_url("https://example.com")
    assert report is not None
    assert report["verdict"] == "SECURE"
    assert report["worst_severity"] == "INFO"


def test_check_url_unreachable_returns_none():
    with patch.object(main.requests, "get",
                      side_effect=requests.exceptions.ConnectionError("boom")), \
         patch.object(main.requests, "options",
                      side_effect=requests.exceptions.ConnectionError("boom")):
        assert main.check_url("https://down.test") is None


def test_check_url_invalid_returns_none():
    assert main.check_url("not a url") is None
    assert main.check_url("ftp://example.com") is None
    assert main.check_url("") is None
