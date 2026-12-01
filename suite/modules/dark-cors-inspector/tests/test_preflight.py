"""Tests for core/preflight.py — OPTIONS probing (mocked only)."""

from unittest.mock import Mock

import pytest
import requests

from core.preflight import probe_preflight


def _resp(headers=None, status=200, url="https://example.com/"):
    r = Mock()
    r.status_code = status
    r.url = url
    r.headers = headers or {}
    return r


def test_preflight_returns_cors_headers():
    fn = lambda url, headers=None, **kw: _resp({
        "Access-Control-Allow-Origin": "https://evil.com",
        "Access-Control-Allow-Methods": "GET, PUT",
        "Access-Control-Allow-Headers": "Authorization",
    })
    result = probe_preflight("https://example.com", request_fn=fn)
    assert result["acao"] == "https://evil.com"
    assert result["acam"] == "GET, PUT"
    assert result["acah"] == "Authorization"
    assert result["status"] == 200


def test_preflight_uses_tls_verification():
    seen = {}

    def fn(url, headers=None, **kw):
        seen.update(kw)
        return _resp()
    probe_preflight("https://example.com", request_fn=fn)
    assert seen.get("verify") is True
    assert seen.get("timeout") == 10.0


def test_preflight_sends_evil_origin_and_put():
    seen = {}

    def fn(url, headers=None, **kw):
        seen.update(headers or {})
        return _resp()
    probe_preflight("https://example.com", request_fn=fn)
    assert seen.get("Origin") == "https://evil.com"
    assert seen.get("Access-Control-Request-Method") == "PUT"


def test_preflight_no_cors_headers():
    fn = lambda url, headers=None, **kw: _resp(headers={})
    result = probe_preflight("https://example.com", request_fn=fn)
    assert result["acao"] is None


def test_preflight_ssl_error_is_graceful():
    fn = lambda url, headers=None, **kw: (_ for _ in ()).throw(
        requests.exceptions.SSLError("bad cert"))
    result = probe_preflight("https://example.com", request_fn=fn)
    assert "SSL error" in result["error"]


def test_preflight_connection_error_is_graceful():
    fn = lambda url, headers=None, **kw: (_ for _ in ()).throw(
        requests.exceptions.ConnectionError("refused"))
    result = probe_preflight("https://example.com", request_fn=fn)
    assert "Could not connect" in result["error"]


def test_preflight_timeout_is_graceful():
    fn = lambda url, headers=None, **kw: (_ for _ in ()).throw(
        requests.exceptions.ConnectTimeout("slow"))
    result = probe_preflight("https://example.com", request_fn=fn)
    assert "timed out" in result["error"]


def test_preflight_ssrf_value_error_is_graceful():
    def fn(url, headers=None, **kw):
        raise ValueError("SSRF protection: blocked")
    result = probe_preflight("https://example.com", request_fn=fn)
    assert "SSRF protection" in result["error"]
