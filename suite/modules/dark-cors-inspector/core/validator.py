"""Input validation and SSRF protection for DARK CORS INSPECTOR.

Every target URL passes through here before any network request is
made. SSRF protection resolves the hostname and blocks ALL resolved
IPs that are private, loopback, link-local, reserved, multicast or
unspecified — before the request is sent.
"""

import ipaddress
import socket
import urllib.parse
from pathlib import Path

from config.settings import MAX_URL_LENGTH


def normalize_url(raw: str) -> str:
    """Add https:// when no scheme is given."""
    raw = raw.strip()
    if "://" not in raw:
        raw = "https://" + raw
    return raw


def validate_url(url: str) -> str:
    """Validate a target URL. Returns the cleaned URL or raises ValueError."""
    url = url.strip()
    if not url:
        raise ValueError("URL is empty.")
    if len(url) > MAX_URL_LENGTH:
        raise ValueError(f"URL is too long (max {MAX_URL_LENGTH} characters).")
    if any(ch.isspace() for ch in url):
        raise ValueError("URL must not contain spaces.")
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme not in ("http", "https"):
        raise ValueError("URL must start with http:// or https://.")
    if not parsed.netloc or not parsed.hostname:
        raise ValueError("URL must include a host name (example: https://example.com).")
    if parsed.username or parsed.password:
        raise ValueError("URLs with embedded credentials are not allowed.")
    return url


def get_host(url: str) -> str:
    """Return the hostname of a URL (no port)."""
    return urllib.parse.urlparse(url).hostname or ""


def get_port(url: str) -> int:
    """Return the port of a URL (scheme default when absent)."""
    parsed = urllib.parse.urlparse(url)
    if parsed.port:
        return parsed.port
    return 443 if parsed.scheme == "https" else 80


def is_blocked_ip(ip_str: str) -> bool:
    """True when an IP must never be contacted (SSRF protection)."""
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return True  # unparseable is treated as blocked, fail closed
    return bool(
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_reserved
        or ip.is_multicast
        or ip.is_unspecified
    )


def resolve_host(host: str, port: int) -> list:
    """Resolve a hostname to its IP addresses (raises ValueError on failure)."""
    try:
        infos = socket.getaddrinfo(host, port, proto=socket.IPPROTO_TCP)
    except socket.gaierror as exc:
        raise ValueError(f"Cannot resolve host '{host}': {exc}") from exc
    ips = []
    for info in infos:
        sockaddr = info[4]
        if sockaddr and sockaddr[0] not in ips:
            ips.append(sockaddr[0])
    if not ips:
        raise ValueError(f"Cannot resolve host '{host}': no addresses returned.")
    return ips


def check_ssrf(url: str) -> None:
    """Block the URL when it resolves to a non-public IP.

    Raises ValueError with a clear reason. Must be called before every
    request, including every redirect hop.
    """
    host = get_host(url)
    if not host:
        raise ValueError("SSRF check failed: URL has no host.")
    # Literal IP in the URL — check it directly, no DNS needed.
    try:
        ipaddress.ip_address(host)
        ips = [host]
    except ValueError:
        ips = resolve_host(host, get_port(url))
    blocked = [ip for ip in ips if is_blocked_ip(ip)]
    if blocked:
        raise ValueError(
            f"SSRF protection: host '{host}' resolves to non-public IP(s): "
            f"{', '.join(blocked)}. Private/loopback targets are blocked."
        )


def load_allowlist(path: str) -> set:
    """Load allowed domains from a file (one domain per line).

    Lines starting with '#' and blank lines are ignored.
    Raises ValueError when the file cannot be read.
    """
    try:
        lines = Path(path).read_text(encoding="utf-8").splitlines()
    except OSError as exc:
        raise ValueError(f"Cannot read allowlist file '{path}': {exc}") from exc
    domains = set()
    for line in lines:
        domain = line.strip().lower()
        if not domain or domain.startswith("#"):
            continue
        domains.add(domain.lstrip("."))
    if not domains:
        raise ValueError(f"Allowlist file '{path}' contains no domains.")
    return domains


def check_allowlist(url: str, allowlist: set) -> None:
    """Raise ValueError when the URL's host is not on the allowlist.

    A host matches when it equals a listed domain or is a subdomain of
    one (e.g. api.example.com matches example.com).
    """
    host = get_host(url).lower()
    for domain in allowlist:
        if host == domain or host.endswith("." + domain):
            return
    raise ValueError(
        f"Target '{host}' is not on the allowlist. "
        "Add its domain to the allowlist file or remove --allowlist."
    )
