"""Shared SSRF guard for the DARK IBRAHIM SECURITY SUITE web dashboard.

DARK IBRAHIM SECURITY SUITE v4.0.4 — DARK IBRAHIM

Written fresh for the suite. It follows the same safety pattern the
headers-scanner and cookie-flags tools use (resolve first, block every
non-public address, re-validate every redirect hop), but no code was
copied from those tools.

Rules enforced here:
  * Only http:// and https:// URLs.
  * No embedded credentials, no control characters, max 2048 chars.
  * The hostname is resolved with getaddrinfo and EVERY resolved address
    must be public: loopback, private (incl. CGNAT 100.64.0.0/10),
    link-local, reserved, multicast and unspecified addresses are blocked.
    This covers the cloud metadata address 169.254.169.254 explicitly.
  * Redirects are followed manually (max 5), and every hop's Location
    URL is re-validated before it is fetched — a redirect to an internal
    host cannot slip through (DNS-rebinding defence).
  * TLS certificate verification is always ON, timeout is 10 s, and the
    response body is capped at 1 MB.
"""

import ipaddress
import socket
from urllib.parse import urljoin, urlparse

import requests

VERSION = "4.0.4"

TIMEOUT = 10               # seconds per request
MAX_REDIRECTS = 5
MAX_URL_LENGTH = 2048
MAX_BODY_BYTES = 1_000_000  # 1 MB response cap

ALLOWED_SCHEMES = {"http", "https"}

USER_AGENT = (
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
)

# Cloud metadata endpoints that must never be contacted, even if a
# generic IP check ever missed them.
BLOCKED_HOSTS = {
    "metadata.google.internal",
    "metadata.google",
    "instance-data",
}

# Carrier-grade NAT range — ipaddress.is_private does not cover it
# on every Python version, so block it explicitly.
BLOCKED_NETWORKS = [ipaddress.ip_network("100.64.0.0/10")]

# The cloud metadata address, blocked explicitly for clarity.
METADATA_IP = "169.254.169.254"


class SSRFError(ValueError):
    """Raised when a URL fails the SSRF safety checks."""


def _ip_is_blocked(ip_str):
    """True if an IP must never be contacted by this dashboard."""
    if ip_str == METADATA_IP:
        return True
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return True  # unparseable -> treat as unsafe
    if any(ip in net for net in BLOCKED_NETWORKS):
        return True
    return (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    )


def resolve_and_validate(hostname):
    """Resolve a hostname and ensure EVERY resolved address is public.

    Returns (ok: bool, error: str | None, ips: list[str]).
    """
    if not hostname:
        return False, "Empty hostname.", []
    if hostname.lower() in BLOCKED_HOSTS:
        return False, "Blocked host: %s" % hostname, []
    # Literal IP in the URL itself
    try:
        ip = ipaddress.ip_address(hostname)
        if _ip_is_blocked(str(ip)):
            return False, (
                "Blocked IP address: %s (private/loopback/reserved)" % hostname
            ), []
        return True, None, [str(ip)]
    except ValueError:
        pass
    try:
        infos = socket.getaddrinfo(hostname, None, proto=socket.IPPROTO_TCP)
    except Exception:  # noqa: BLE001 - any DNS failure fails closed
        return False, "Could not resolve hostname: %s" % hostname, []
    ips = sorted({info[4][0] for info in infos})
    if not ips:
        return False, "Could not resolve hostname: %s" % hostname, []
    for ip in ips:
        if _ip_is_blocked(ip):
            return False, (
                "Hostname %s resolves to blocked address %s "
                "(private/loopback/reserved — possible SSRF / DNS rebinding)"
                % (hostname, ip)
            ), []
    return True, None, ips


def validate_url(raw_url):
    """Validate a user-supplied URL for safe fetching/scanning.

    Returns (ok: bool, error: str | None, normalized_url: str | None).
    The normalized URL has a lowercased scheme/host and no fragment.
    """
    if raw_url is None:
        return False, "URL is required.", None
    url = str(raw_url).strip()
    if not url:
        return False, "URL is required.", None
    if len(url) > MAX_URL_LENGTH:
        return False, "URL is too long (max %d characters)." % MAX_URL_LENGTH, None
    if any(ord(c) < 32 or ord(c) == 127 for c in url):
        return False, "URL contains invalid characters.", None
    if "://" not in url:
        url = "https://" + url
    parsed = urlparse(url)
    scheme = parsed.scheme.lower()
    if scheme not in ALLOWED_SCHEMES:
        return False, (
            "Only http:// and https:// URLs are allowed (got '%s')." % scheme
        ), None
    hostname = parsed.hostname
    if not hostname:
        return False, "URL has no hostname.", None
    if parsed.username or parsed.password:
        return False, "URLs with embedded credentials are not allowed.", None
    try:
        port = parsed.port
    except ValueError:
        return False, "Invalid port in URL.", None
    if port is not None and not (1 <= port <= 65535):
        return False, "Invalid port in URL.", None
    ok, err, _ips = resolve_and_validate(hostname)
    if not ok:
        return False, err, None
    normalized = parsed._replace(
        scheme=scheme, netloc=parsed.netloc.lower(), fragment=""
    ).geturl()
    return True, None, normalized


def validate_host(hostname, allow_private=False):
    """Validate a bare hostname/IP (for tools that take a host, not a URL).

    With allow_private=False (default) the host must resolve to public
    addresses only — same rule as validate_url. With allow_private=True
    (local network tools such as the network scanner, which is meant to
    scan the user's own LAN) private ranges are allowed, but loopback,
    link-local (incl. the 169.254.169.254 metadata address), multicast,
    reserved and unspecified addresses stay blocked.

    Returns (ok: bool, error: str | None, normalized_host: str | None).
    """
    if hostname is None:
        return False, "Host is required.", None
    host = str(hostname).strip().lower()
    if not host:
        return False, "Host is required.", None
    if any(ord(c) < 32 or ord(c) == 127 for c in host):
        return False, "Host contains invalid characters.", None
    if "/" in host:
        # Reject CIDR notation and stray paths here; callers that accept
        # CIDR ranges must validate them separately.
        return False, "CIDR ranges are not accepted here.", None
    # Strip a trailing :port if present (host:port form).
    bare = host
    if bare.startswith("["):  # IPv6 literal [::1]:port
        if "]" in bare:
            bare = bare[1:bare.index("]")]
    elif bare.count(":") == 1:
        bare = bare.rsplit(":", 1)[0]
    if allow_private:
        try:
            ip = ipaddress.ip_address(bare)
            if (
                ip.is_loopback
                or ip.is_link_local
                or ip.is_multicast
                or ip.is_reserved
                or ip.is_unspecified
                or str(ip) == METADATA_IP
            ):
                return False, "Blocked IP address: %s" % bare, []
            return True, None, bare
        except ValueError:
            pass
        # Hostname: resolve, then apply the same block list to each IP.
        try:
            infos = socket.getaddrinfo(bare, None, proto=socket.IPPROTO_TCP)
        except Exception:  # noqa: BLE001 - any DNS failure fails closed
            return False, "Could not resolve hostname: %s" % bare, None
        ips = sorted({info[4][0] for info in infos})
        if not ips:
            return False, "Could not resolve hostname: %s" % bare, None
        for ip_str in ips:
            ip = ipaddress.ip_address(ip_str)
            if (
                ip.is_loopback
                or ip.is_link_local
                or ip.is_multicast
                or ip.is_reserved
                or ip.is_unspecified
                or ip_str == METADATA_IP
            ):
                return False, (
                    "Hostname %s resolves to blocked address %s" % (bare, ip_str)
                ), None
        return True, None, bare
    ok, err, _ips = resolve_and_validate(bare)
    if not ok:
        return False, err, None
    return True, None, bare


def fetch_url_safe(raw_url, method="GET", headers=None, timeout=TIMEOUT):
    """Fetch a URL with full SSRF protection.

    Follows redirects manually (max MAX_REDIRECTS) and re-validates
    every hop. TLS verification is always on. The body is capped at
    MAX_BODY_BYTES. Returns the ``requests.Response`` (with a possibly
    truncated ``.content``); raises SSRFError on any safety failure
    and requests.RequestException on network errors.
    """
    ok, err, url = validate_url(raw_url)
    if not ok:
        raise SSRFError(err)
    session = requests.Session()
    session.headers.update({"User-Agent": USER_AGENT})
    if headers:
        session.headers.update(headers)
    current = url
    for _hop in range(MAX_REDIRECTS + 1):
        ok, err, current = validate_url(current)
        if not ok:
            raise SSRFError("Redirect target blocked: %s" % err)
        resp = session.request(
            method, current, timeout=timeout, allow_redirects=False,
            verify=True, stream=True,
        )
        if resp.is_redirect or resp.status_code in (301, 302, 303, 307, 308):
            location = resp.headers.get("Location")
            resp.close()
            if not location:
                raise SSRFError("Redirect without a Location header.")
            current = urljoin(current, location)
            continue
        # Read at most MAX_BODY_BYTES + 1 so we can tell it was cut off.
        content = resp.raw.read(MAX_BODY_BYTES + 1, decode_content=True)
        resp.close()
        truncated = len(content) > MAX_BODY_BYTES
        resp._content = content[:MAX_BODY_BYTES]
        resp.truncated = truncated
        return resp
    raise SSRFError("Too many redirects (max %d)." % MAX_REDIRECTS)
