"""OPTIONS preflight probing for DARK CORS INSPECTOR.

Sends a single non-destructive OPTIONS request with an untrusted
Origin and reads the Access-Control-* reply. TLS verification is
always ON.
"""

import requests

from config.settings import DEFAULT_TIMEOUT, EVIL_ORIGIN, USER_AGENT


def probe_preflight(url: str, origin: str = EVIL_ORIGIN,
                    timeout: float = DEFAULT_TIMEOUT,
                    request_fn=None) -> dict:
    """Send an OPTIONS preflight probe. Returns a raw probe dict.

    `request_fn` exists for tests — production code always uses
    requests.options with verify=True.
    """
    headers = {
        "Origin": origin,
        "Access-Control-Request-Method": "PUT",
        "Access-Control-Request-Headers": "X-Custom-Header, Authorization",
        "User-Agent": USER_AGENT,
    }
    fn = request_fn or requests.options
    try:
        resp = fn(url, headers=headers, timeout=timeout,
                  allow_redirects=True, verify=True)
    except ValueError as exc:
        # SSRF protection (or redirect abuse) raised by the caller.
        return {"origin": origin, "error": str(exc)}
    except requests.exceptions.SSLError:
        return {"origin": origin, "error": "SSL error — certificate not trusted"}
    except requests.exceptions.ConnectTimeout:
        return {"origin": origin, "error": "Connection timed out"}
    except requests.exceptions.ConnectionError as exc:
        return {"origin": origin, "error": f"Could not connect: {exc}"}
    except requests.exceptions.RequestException as exc:
        return {"origin": origin, "error": f"Request failed: {exc}"}

    lowered = {k.lower(): v for k, v in resp.headers.items()}
    return {
        "origin": origin,
        "status": resp.status_code,
        "final_url": resp.url,
        "acao": lowered.get("access-control-allow-origin"),
        "acac": lowered.get("access-control-allow-credentials"),
        "acam": lowered.get("access-control-allow-methods"),
        "acah": lowered.get("access-control-allow-headers"),
        "max_age": lowered.get("access-control-max-age"),
    }
