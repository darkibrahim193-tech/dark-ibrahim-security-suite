"""SSRF guard: blocks internal addresses, bad schemes, redirect tricks.

DNS is mocked (see conftest): example.com -> 93.184.216.34 (public),
evil.example -> 10.0.0.5 (private), localhost -> 127.0.0.1.
"""

import pytest

from suite.core.ssrf import (
    SSRFError,
    fetch_url_safe,
    validate_host,
    validate_url,
)


class FakeRaw:
    def __init__(self, body: bytes):
        self._body = body

    def read(self, n, decode_content=False):
        return self._body[:n]


class FakeResponse:
    def __init__(self, status_code=200, headers=None, body=b""):
        self.status_code = status_code
        self.headers = headers or {}
        self.raw = FakeRaw(body)
        self._content = b""
        self.closed = False

    @property
    def is_redirect(self):
        return self.status_code in (301, 302, 303, 307, 308)

    def close(self):
        self.closed = True


class FakeSession:
    """Stand-in for requests.Session; serves canned responses in order."""

    def __init__(self, responses):
        self._responses = list(responses)
        self.requests_made = []
        self.headers = {}

    def request(self, method, url, **kwargs):
        self.requests_made.append((method, url, kwargs))
        assert kwargs.get("verify") is True, "TLS verification must stay ON"
        assert kwargs.get("allow_redirects") is False, "redirects are manual"
        if not self._responses:
            raise AssertionError(f"unexpected request to {url}")
        return self._responses.pop(0)


@pytest.fixture()
def fake_session(monkeypatch):
    holder = {}

    def factory(responses):
        session = FakeSession(responses)
        holder["session"] = session
        monkeypatch.setattr("suite.core.ssrf.requests.Session", lambda: session)
        return session

    return factory


# --- validate_url: blocked inputs -------------------------------------------

@pytest.mark.parametrize(
    "url",
    [
        "http://127.0.0.1/",
        "http://127.0.0.1:5000/admin",
        "https://localhost/",
        "http://[::1]/",
        "http://10.0.0.5/",
        "http://192.168.1.1/",
        "http://172.16.0.9/",
        "http://169.254.169.254/latest/meta-data/",
        "http://100.64.0.1/",
        "http://0.0.0.0/",
        "http://[::]/",
        "ftp://example.com/file",
        "file:///etc/passwd",
        "gopher://example.com/",
        "http://user:pass@example.com/",
        "http://metadata.google.internal/",
    ],
)
def test_validate_url_blocks_bad_inputs(url, mock_dns):
    ok, err, _norm = validate_url(url)
    assert ok is False, f"{url} should be blocked"
    assert err


def test_validate_url_blocks_dns_rebinding(mock_dns):
    ok, err, _norm = validate_url("https://evil.example/")
    assert ok is False
    assert "10.0.0.5" in err


def test_validate_url_blocks_unresolvable_host(mock_dns):
    ok, err, _norm = validate_url("https://does-not-exist.invalid/")
    assert ok is False
    assert "Could not resolve" in err


@pytest.mark.parametrize("url", [None, "", "   "])
def test_validate_url_requires_a_url(url, mock_dns):
    ok, err, _norm = validate_url(url)
    assert ok is False


def test_validate_url_rejects_too_long_and_control_chars(mock_dns):
    ok, _err, _norm = validate_url("https://example.com/" + "a" * 2100)
    assert ok is False
    ok, _err, _norm = validate_url("https://example.com/\x01")
    assert ok is False


# --- validate_url: allowed inputs --------------------------------------------

def test_validate_url_allows_public_host(mock_dns):
    ok, err, norm = validate_url("https://example.com/path?q=1")
    assert ok is True, err
    assert norm.startswith("https://example.com/path")


def test_validate_url_adds_https_when_missing(mock_dns):
    ok, _err, norm = validate_url("example.com")
    assert ok is True
    assert norm.startswith("https://example.com")


def test_validate_url_strips_fragment_and_lowercases_scheme(mock_dns):
    ok, _err, norm = validate_url("HTTPS://Example.COM/page#frag")
    assert ok is True
    assert norm == "https://example.com/page"


# --- validate_host ------------------------------------------------------------

def test_validate_host_public_ok(mock_dns):
    ok, _err, host = validate_host("example.com")
    assert ok is True
    assert host == "example.com"


def test_validate_host_blocks_loopback_and_metadata(mock_dns):
    for bad in ("127.0.0.1", "localhost", "169.254.169.254", "10.1.2.3"):
        ok, _err, _host = validate_host(bad)
        assert ok is False, bad


def test_validate_host_allow_private_for_lan_tools(mock_dns):
    ok, _err, host = validate_host("192.168.1.1", allow_private=True)
    assert ok is True
    assert host == "192.168.1.1"
    ok, _err, _host = validate_host("192.168.1.0/24", allow_private=True)
    assert ok is False  # CIDR is rejected here; callers validate it separately


def test_validate_host_allow_private_still_blocks_loopback(mock_dns):
    for bad in ("127.0.0.1", "169.254.169.254", "::1"):
        ok, _err, _host = validate_host(bad, allow_private=True)
        assert ok is False, bad


# --- fetch_url_safe ------------------------------------------------------------

def test_fetch_url_safe_success(mock_dns, fake_session):
    fake_session([FakeResponse(200, body=b"hello world")])
    resp = fetch_url_safe("https://example.com/")
    assert resp.status_code == 200
    assert resp._content == b"hello world"
    assert resp.truncated is False


def test_fetch_url_safe_caps_body_at_1mb(mock_dns, fake_session):
    from suite.core.ssrf import MAX_BODY_BYTES

    fake_session([FakeResponse(200, body=b"x" * (MAX_BODY_BYTES + 500))])
    resp = fetch_url_safe("https://example.com/")
    assert len(resp._content) == MAX_BODY_BYTES
    assert resp.truncated is True


def test_fetch_url_safe_blocks_redirect_to_loopback(mock_dns, fake_session):
    session = fake_session([
        FakeResponse(302, headers={"Location": "http://127.0.0.1/admin"}),
        FakeResponse(200, body=b"should never be fetched"),
    ])
    with pytest.raises(SSRFError, match="Redirect target blocked"):
        fetch_url_safe("https://example.com/")
    # The loopback hop was never actually requested.
    assert len(session.requests_made) == 1
    assert session.requests_made[0][1].startswith("https://example.com")


def test_fetch_url_safe_blocks_redirect_to_metadata(mock_dns, fake_session):
    fake_session([
        FakeResponse(302, headers={"Location": "http://169.254.169.254/latest/"}),
    ])
    with pytest.raises(SSRFError, match="Redirect target blocked"):
        fetch_url_safe("https://example.com/")


def test_fetch_url_safe_follows_safe_redirect(mock_dns, fake_session):
    session = fake_session([
        FakeResponse(302, headers={"Location": "https://www.example.com/"}),
        FakeResponse(200, body=b"final"),
    ])
    resp = fetch_url_safe("https://example.com/")
    assert resp._content == b"final"
    assert len(session.requests_made) == 2


def test_fetch_url_safe_too_many_redirects(mock_dns, fake_session):
    fake_session([FakeResponse(302, headers={"Location": "https://example.com/loop"})] * 8)
    with pytest.raises(SSRFError, match="Too many redirects"):
        fetch_url_safe("https://example.com/")


def test_fetch_url_safe_rejects_blocked_start_url(mock_dns, fake_session):
    fake_session([])  # no request should ever be made
    with pytest.raises(SSRFError):
        fetch_url_safe("http://127.0.0.1/")
