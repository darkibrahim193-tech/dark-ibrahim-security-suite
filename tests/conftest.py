"""Shared fixtures for the DARK IBRAHIM SECURITY SUITE test suite.

Everything here is mocked: no live network, no live probing of real
sites. DNS is faked, HTTP is faked, tool subprocesses are faked.
"""

import socket
import sys
from pathlib import Path

import pytest

SUITE_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(SUITE_ROOT))

# ---------------------------------------------------------------------------
# Fake DNS: example.com and friends resolve to public IPs; anything else
# raises, exactly like a real NXDOMAIN. "evil.example" resolves to a
# private address so DNS-rebinding cases can be tested.
# ---------------------------------------------------------------------------
FAKE_DNS = {
    "example.com": ["93.184.216.34"],
    "www.example.com": ["93.184.216.34"],
    "google.com": ["142.250.80.14"],
    "evil.example": ["10.0.0.5"],
    "localhost": ["127.0.0.1"],
}


def fake_getaddrinfo(host, port, family=0, type=0, proto=0, flags=0):
    if host in FAKE_DNS:
        return [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, port or 0))
            for ip in FAKE_DNS[host]
        ]
    raise socket.gaierror(socket.EAI_NONAME, "Name or service not known")


@pytest.fixture()
def mock_dns(monkeypatch):
    """Replace socket.getaddrinfo with the fake table above."""
    monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo)
    yield fake_getaddrinfo


@pytest.fixture()
def client():
    """Flask test client for the suite dashboard."""
    import app as app_module

    app_module.app.config["TESTING"] = True
    # Fresh rate-limit table for every test that uses the client.
    app_module._rate_hits.clear()
    with app_module.app.test_client() as test_client:
        yield test_client
    app_module._rate_hits.clear()
