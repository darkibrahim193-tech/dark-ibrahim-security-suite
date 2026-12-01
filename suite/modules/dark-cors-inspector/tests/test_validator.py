"""Tests for core/validator.py — input validation and SSRF protection.

No network access: DNS resolution is mocked.
"""

import socket
from unittest.mock import patch

import pytest

from core.validator import (
    check_allowlist,
    check_ssrf,
    get_host,
    get_port,
    is_blocked_ip,
    load_allowlist,
    normalize_url,
    resolve_host,
    validate_url,
)


def _fake_getaddrinfo(ip):
    def _fake(host, port, proto=0):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, port))]
    return _fake


# ------------------------------------------------------------ normalize
def test_normalize_url_adds_https():
    assert normalize_url("example.com") == "https://example.com"


def test_normalize_url_keeps_scheme():
    assert normalize_url("http://example.com") == "http://example.com"
    assert normalize_url("https://example.com") == "https://example.com"


def test_normalize_url_rejects_nothing_yet():
    # normalize only fixes the scheme; validate_url does the rejecting.
    assert normalize_url("  example.com  ") == "https://example.com"


# ------------------------------------------------------------ validate
def test_validate_url_ok():
    assert validate_url("https://example.com") == "https://example.com"
    assert validate_url("http://127.0.0.1:8000/x") == "http://127.0.0.1:8000/x"


def test_validate_url_rejects_empty():
    with pytest.raises(ValueError):
        validate_url("   ")


def test_validate_url_rejects_bad_scheme():
    with pytest.raises(ValueError):
        validate_url("ftp://example.com")
    with pytest.raises(ValueError):
        validate_url("javascript:alert(1)")


def test_validate_url_rejects_no_host():
    with pytest.raises(ValueError):
        validate_url("https://")
    with pytest.raises(ValueError):
        validate_url("https:///path")


def test_validate_url_rejects_spaces():
    with pytest.raises(ValueError):
        validate_url("https://exa mple.com")


def test_validate_url_rejects_embedded_credentials():
    with pytest.raises(ValueError):
        validate_url("https://user:pass@example.com")


def test_validate_url_rejects_too_long():
    with pytest.raises(ValueError):
        validate_url("https://" + "a" * 2048 + ".com")


def test_get_host_and_port():
    assert get_host("https://sub.example.com:8443/x") == "sub.example.com"
    assert get_port("https://example.com") == 443
    assert get_port("http://example.com") == 80
    assert get_port("https://example.com:8443") == 8443


# ------------------------------------------------------------ blocked IPs
@pytest.mark.parametrize("ip", [
    "127.0.0.1", "10.0.0.5", "192.168.1.1", "172.16.0.1",
    "169.254.169.254", "::1", "0.0.0.0", "224.0.0.1", "240.0.0.1",
])
def test_is_blocked_ip_private_ranges(ip):
    assert is_blocked_ip(ip) is True


@pytest.mark.parametrize("ip", ["93.184.216.34", "8.8.8.8", "1.1.1.1"])
def test_is_blocked_ip_public_ok(ip):
    assert is_blocked_ip(ip) is False


def test_is_blocked_ip_garbage_is_blocked():
    assert is_blocked_ip("not-an-ip") is True


# ------------------------------------------------------------ SSRF
def test_resolve_host_returns_ips():
    with patch("socket.getaddrinfo", _fake_getaddrinfo("93.184.216.34")):
        assert resolve_host("example.com", 443) == ["93.184.216.34"]


def test_resolve_host_failure_raises():
    with patch("socket.getaddrinfo", side_effect=socket.gaierror("nope")):
        with pytest.raises(ValueError, match="Cannot resolve host"):
            resolve_host("nonexistent.invalid", 443)


def test_check_ssrf_public_host_ok():
    with patch("socket.getaddrinfo", _fake_getaddrinfo("93.184.216.34")):
        check_ssrf("https://example.com")  # must not raise


def test_check_ssrf_loopback_dns_blocked():
    with patch("socket.getaddrinfo", _fake_getaddrinfo("127.0.0.1")):
        with pytest.raises(ValueError, match="SSRF protection"):
            check_ssrf("https://evil.example.com")


def test_check_ssrf_metadata_ip_blocked():
    with patch("socket.getaddrinfo", _fake_getaddrinfo("169.254.169.254")):
        with pytest.raises(ValueError, match="SSRF protection"):
            check_ssrf("https://metadata.internal")


def test_check_ssrf_literal_private_ip_blocked():
    # No DNS needed — literal IP is checked directly.
    with pytest.raises(ValueError, match="SSRF protection"):
        check_ssrf("http://192.168.1.1/admin")


def test_check_ssrf_literal_public_ip_ok():
    check_ssrf("https://93.184.216.34/")  # must not raise


# ------------------------------------------------------------ allowlist
def test_load_allowlist(tmp_path):
    f = tmp_path / "domains.txt"
    f.write_text("# comment\n\nexample.com\n  sub.example.org  \n", encoding="utf-8")
    assert load_allowlist(str(f)) == {"example.com", "sub.example.org"}


def test_load_allowlist_missing_file():
    with pytest.raises(ValueError, match="Cannot read allowlist"):
        load_allowlist("/nonexistent/domains.txt")


def test_load_allowlist_empty_file(tmp_path):
    f = tmp_path / "empty.txt"
    f.write_text("# nothing here\n", encoding="utf-8")
    with pytest.raises(ValueError, match="no domains"):
        load_allowlist(str(f))


def test_check_allowlist_exact_and_subdomain():
    allow = {"example.com"}
    check_allowlist("https://example.com", allow)
    check_allowlist("https://api.example.com/x", allow)


def test_check_allowlist_rejects_outsiders():
    allow = {"example.com"}
    with pytest.raises(ValueError, match="not on the allowlist"):
        check_allowlist("https://evil.com", allow)
    with pytest.raises(ValueError, match="not on the allowlist"):
        check_allowlist("https://example.com.evil.com", allow)
