"""Tests for core/scanner.py and reports/*.py.

All HTTP and DNS are mocked — no internet access, no live scans.
"""

import csv
import json
import socket
from unittest.mock import Mock, patch

import pytest
import requests

from core.scanner import Scanner, redact_headers
from reports import csv_report, html_report, json_report


# ------------------------------------------------------------------ helpers
def _resp(headers=None, status=200, url="https://example.com/"):
    r = Mock()
    r.status_code = status
    r.url = url
    r.headers = headers or {}
    return r


def _public_dns(*args, **kwargs):
    return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))]


def _vulnerable_request(method, url, headers=None, **kw):
    """A vulnerable server: reflects any Origin with credentials."""
    assert kw.get("verify") is True  # TLS verification ON
    origin = (headers or {}).get("Origin")
    if method == "OPTIONS":
        return _resp({"Access-Control-Allow-Origin": "https://evil.com",
                      "Access-Control-Allow-Methods": "GET, POST"}, url=url)
    if origin:
        return _resp({"Access-Control-Allow-Origin": origin,
                      "Access-Control-Allow-Credentials": "true",
                      "Vary": "Origin"}, url=url)
    return _resp({"Server": "nginx"}, url=url)  # baseline, no CORS


def _secure_request(method, url, headers=None, **kw):
    """A secure server: no CORS headers at all."""
    assert kw.get("verify") is True
    return _resp({}, url=url)


def _scanner(**kwargs):
    kwargs.setdefault("delay", 0)
    kwargs.setdefault("auto_yes", True)
    return Scanner(**kwargs)


# ------------------------------------------------------------------ scans
@patch("socket.getaddrinfo", _public_dns)
@patch("core.scanner.requests.request", side_effect=_vulnerable_request)
def test_scan_vulnerable_mocked(mock_request):
    report = _scanner().scan("https://vuln.test")
    assert report["error"] is None
    assert report["verdict"] == "VULNERABLE"
    assert report["worst_severity"] == "CRITICAL"
    assert report["score"] < 100
    assert any(f["severity"] == "CRITICAL" for f in report["findings"])
    assert report["status"] == 200
    assert report["target"] == "https://vuln.test"


@patch("socket.getaddrinfo", _public_dns)
@patch("core.scanner.requests.request", side_effect=_secure_request)
def test_scan_secure_mocked(mock_request):
    report = _scanner().scan("https://example.com")
    assert report["error"] is None
    assert report["verdict"] == "SECURE"
    assert report["score"] == 100
    assert report["worst_severity"] == "INFO"


def test_scan_invalid_url_no_request():
    with patch("core.scanner.requests.request") as mock_request:
        report = _scanner().scan("not a url")
    assert report["verdict"] == "ERROR"
    assert "Invalid URL" in report["error"]
    mock_request.assert_not_called()


@patch("socket.getaddrinfo", _public_dns)
@patch("core.scanner.requests.request",
       side_effect=requests.exceptions.ConnectionError("refused"))
def test_scan_connection_failure(mock_request):
    report = _scanner().scan("https://example.com")
    assert report["verdict"] == "ERROR"
    assert "Could not connect" in report["error"]


@patch("socket.getaddrinfo", _public_dns)
@patch("core.scanner.requests.request",
       side_effect=requests.exceptions.SSLError("bad cert"))
def test_scan_tls_failure(mock_request):
    report = _scanner().scan("https://example.com")
    assert report["verdict"] == "ERROR"
    assert "SSL error" in report["error"]


def test_scan_ssrf_blocked_before_request():
    def _loopback_dns(*args, **kwargs):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 443))]
    with patch("socket.getaddrinfo", _loopback_dns), \
         patch("core.scanner.requests.request") as mock_request:
        report = _scanner().scan("https://internal.example.com")
    assert report["verdict"] == "ERROR"
    assert "SSRF protection" in report["error"]
    mock_request.assert_not_called()


def test_scan_allowlist_rejects():
    with patch("core.scanner.requests.request") as mock_request:
        report = _scanner(allowlist={"example.com"}).scan("https://evil.com")
    assert report["verdict"] == "ERROR"
    assert "not on the allowlist" in report["error"]
    mock_request.assert_not_called()


@patch("socket.getaddrinfo", _public_dns)
@patch("core.scanner.requests.request", side_effect=_secure_request)
def test_scan_authorization_denied(mock_request):
    with patch("builtins.input", return_value="n"):
        report = Scanner(delay=0, auto_yes=False).scan("https://example.com")
    assert report["verdict"] == "ERROR"
    assert "Authorization denied" in report["error"]
    mock_request.assert_not_called()


@patch("socket.getaddrinfo", _public_dns)
@patch("core.scanner.requests.request", side_effect=_secure_request)
def test_scan_authorization_accepted(mock_request):
    with patch("builtins.input", return_value="y"):
        report = Scanner(delay=0, auto_yes=False).scan("https://example.com")
    assert report["verdict"] == "SECURE"


# ------------------------------------------------------------------ redirects
@patch("socket.getaddrinfo", _public_dns)
def test_redirect_followed():
    r302 = _resp({"Location": "https://example.com/final"}, status=302,
                 url="https://example.com/")
    r200 = _resp({}, status=200, url="https://example.com/final")
    with patch("core.scanner.requests.request", side_effect=[r302, r200]) as m:
        resp, hops = _scanner()._request("GET", "https://example.com", {})
    assert resp.status_code == 200
    assert hops == ["https://example.com", "https://example.com/final"]
    assert m.call_count == 2


@patch("socket.getaddrinfo", _public_dns)
def test_redirect_to_private_ip_blocked():
    r302 = _resp({"Location": "http://169.254.169.254/latest/meta-data/"},
                 status=302, url="https://example.com/")
    with patch("core.scanner.requests.request", side_effect=[r302]) as m:
        with pytest.raises(ValueError, match="SSRF protection"):
            _scanner()._request("GET", "https://example.com", {})
    assert m.call_count == 1  # the redirect target was never requested


@patch("socket.getaddrinfo", _public_dns)
def test_redirect_too_many_raises():
    chain = [_resp({"Location": "https://example.com/a"}, status=302,
                   url="https://example.com/") for _ in range(6)]
    with patch("core.scanner.requests.request", side_effect=chain):
        with pytest.raises(ValueError, match="Too many redirects"):
            _scanner()._request("GET", "https://example.com", {})


# ------------------------------------------------------------------ batch / custom
@patch("socket.getaddrinfo", _public_dns)
@patch("core.scanner.requests.request", side_effect=_secure_request)
def test_scan_many_threads(mock_request):
    reports = _scanner(max_workers=2).scan_many(
        ["https://a.test", "https://b.test", "https://c.test"])
    assert len(reports) == 3
    assert all(r["verdict"] == "SECURE" for r in reports)


@patch("socket.getaddrinfo", _public_dns)
@patch("core.scanner.requests.request", side_effect=_vulnerable_request)
def test_custom_origin_scan(mock_request):
    report = _scanner().custom_origin_scan("https://vuln.test", "https://evil.com")
    assert report["verdict"] == "VULNERABLE"
    assert report["findings"][0]["severity"] == "CRITICAL"


def test_redact_headers():
    headers = {"Content-Type": "text/html", "Authorization": "Bearer x",
               "Cookie": "session=1", "Set-Cookie": "a=b", "Server": "nginx"}
    clean = redact_headers(headers)
    assert "Authorization" not in clean
    assert "Cookie" not in clean
    assert "Set-Cookie" not in clean
    assert clean["Server"] == "nginx"


# ------------------------------------------------------------------ reports
@patch("socket.getaddrinfo", _public_dns)
@patch("core.scanner.requests.request", side_effect=_vulnerable_request)
def test_json_report_written_and_parsed(mock_request, tmp_path):
    report = _scanner().scan("https://vuln.test")
    path = json_report.write_report(report, str(tmp_path / "out.json"))
    data = json.loads(open(path, encoding="utf-8").read())
    assert data["verdict"] == "VULNERABLE"
    assert data["target"] == "https://vuln.test"
    assert data["score"] == report["score"]
    assert len(data["findings"]) == len(report["findings"])
    assert "Authorization" not in json.dumps(data["response_headers"])
    assert json_report.default_filename(report).endswith(".json")


@patch("socket.getaddrinfo", _public_dns)
@patch("core.scanner.requests.request", side_effect=_vulnerable_request)
def test_html_report_contains_verdict(mock_request, tmp_path):
    report = _scanner().scan("https://vuln.test")
    path = html_report.write_report(report, str(tmp_path / "out.html"))
    text = open(path, encoding="utf-8").read()
    assert "VULNERABLE" in text
    assert "DARK CORS INSPECTOR" in text
    assert "https://vuln.test" in text
    assert "<script>" not in text.replace("&lt;script&gt;", "")
    assert html_report.default_filename(report).endswith(".html")


@patch("socket.getaddrinfo", _public_dns)
@patch("core.scanner.requests.request", side_effect=_vulnerable_request)
def test_csv_report_rows_match_findings(mock_request, tmp_path):
    report = _scanner().scan("https://vuln.test")
    path = csv_report.write_report(report, str(tmp_path / "out.csv"))
    with open(path, encoding="utf-8", newline="") as fh:
        rows = list(csv.DictReader(fh))
    assert len(rows) == len(report["findings"])
    assert rows[0]["target"] == "https://vuln.test"
    assert rows[0]["verdict"] == "VULNERABLE"
    assert "severity" in rows[0] and "remediation" in rows[0]
    assert csv_report.default_filename(report).endswith(".csv")


def test_csv_report_empty_findings_still_writes_header(tmp_path):
    report = {"target": "https://example.com", "timestamp_utc": "2026-11-30T00:00:00+00:00",
              "score": 100, "verdict": "SECURE", "findings": []}
    path = csv_report.write_report(report, str(tmp_path / "out.csv"))
    with open(path, encoding="utf-8", newline="") as fh:
        rows = list(csv.DictReader(fh))
    assert len(rows) == 1  # one placeholder row for the scan itself
