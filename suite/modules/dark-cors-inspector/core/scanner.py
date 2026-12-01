"""Scanner for DARK CORS INSPECTOR.

Runs the full CORS check: baseline request, hostile-origin probes,
OPTIONS preflight and cache checks. All requests are non-destructive
GET/OPTIONS only, TLS verification is always ON, and every URL —
including every redirect hop — passes SSRF protection before it is
requested.
"""

import time
import urllib.parse
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone

import requests

from config.settings import (
    DEFAULT_DELAY,
    DEFAULT_TIMEOUT,
    EVIL_ORIGIN,
    MAX_REDIRECTS,
    MAX_WORKERS,
    SENSITIVE_HEADERS,
    USER_AGENT,
    __version__,
)
from core import cors_analyzer, preflight as preflight_mod
from core.risk_engine import summarize
from core.validator import (
    check_allowlist,
    check_ssrf,
    get_host,
    normalize_url,
    validate_url,
)

REDIRECT_STATUSES = {301, 302, 303, 307, 308}


def redact_headers(headers: dict) -> dict:
    """Return response headers with sensitive values removed."""
    return {k: v for k, v in headers.items()
            if k.lower() not in SENSITIVE_HEADERS}


class Scanner:
    """CORS scanner. Construct once, scan many targets."""

    def __init__(self, timeout: float = DEFAULT_TIMEOUT,
                 delay: float = DEFAULT_DELAY,
                 max_workers: int = MAX_WORKERS,
                 allowlist: set | None = None,
                 auto_yes: bool = False):
        self.timeout = timeout
        self.delay = delay
        self.max_workers = max(1, min(max_workers, MAX_WORKERS))
        self.allowlist = allowlist
        self.auto_yes = auto_yes

    # ------------------------------------------------------------- helpers
    def _headers(self, extra: dict | None = None) -> dict:
        headers = {"User-Agent": USER_AGENT}
        if extra:
            headers.update(extra)
        return headers

    def _request(self, method: str, url: str, headers: dict):
        """One request with manual, SSRF-checked redirect following.

        Returns the final response. Raises ValueError on SSRF, bad
        redirects or too many hops; requests exceptions pass through.
        """
        current_url = url
        current_method = method
        hops = [current_url]
        for _ in range(MAX_REDIRECTS + 1):
            check_ssrf(current_url)
            resp = requests.request(
                current_method, current_url, headers=headers,
                timeout=self.timeout, allow_redirects=False, verify=True,
            )
            if resp.status_code in REDIRECT_STATUSES:
                location = resp.headers.get("Location")
                if not location:
                    return resp, hops
                next_url = urllib.parse.urljoin(current_url, location)
                if len(hops) > MAX_REDIRECTS:
                    raise ValueError(
                        f"Too many redirects (max {MAX_REDIRECTS}).")
                if resp.status_code == 303 and current_method != "GET":
                    current_method = "GET"
                current_url = next_url
                hops.append(current_url)
                continue
            return resp, hops
        raise ValueError(f"Too many redirects (max {MAX_REDIRECTS}).")

    def _safe_request(self, method: str, url: str, headers: dict):
        """Request wrapper that converts failures into an error string."""
        try:
            resp, hops = self._request(method, url, headers)
            return resp, hops, None
        except ValueError as exc:
            return None, [], str(exc)
        except requests.exceptions.SSLError:
            return None, [], "SSL error — certificate not trusted"
        except requests.exceptions.ConnectTimeout:
            return None, [], "Connection timed out"
        except requests.exceptions.ConnectionError as exc:
            return None, [], f"Could not connect: {exc}"
        except requests.exceptions.RequestException as exc:
            return None, [], f"Request failed: {exc}"

    def _probe_origin(self, url: str, origin: str) -> dict:
        """GET with one Origin header; returns a raw probe dict."""
        resp, hops, error = self._safe_request(
            "GET", url, self._headers({"Origin": origin}))
        if error:
            return {"origin": origin, "error": error}
        lowered = {k.lower(): v for k, v in resp.headers.items()}
        return {
            "origin": origin,
            "status": resp.status_code,
            "final_url": resp.url,
            "redirects": hops,
            "acao": lowered.get("access-control-allow-origin"),
            "acac": lowered.get("access-control-allow-credentials"),
            "acam": lowered.get("access-control-allow-methods"),
            "acah": lowered.get("access-control-allow-headers"),
            "vary": lowered.get("vary"),
        }

    def ensure_authorized(self, url: str) -> None:
        """Ask for explicit authorization unless --yes was passed."""
        if self.auto_yes:
            return
        answer = input(
            f"\nDo you own {get_host(url)} or are you authorized to test it? [y/N] "
        ).strip().lower()
        if answer not in ("y", "yes"):
            raise PermissionError(
                "Authorization denied. Only test targets you own or are "
                "authorized to test.")

    # ------------------------------------------------------------- scanning
    def scan(self, raw_url: str) -> dict:
        """Full CORS scan of one URL. Returns the report dict."""
        try:
            url = validate_url(normalize_url(raw_url))
        except ValueError as exc:
            return self._error_report(raw_url, f"Invalid URL: {exc}")
        if self.allowlist is not None:
            try:
                check_allowlist(url, self.allowlist)
            except ValueError as exc:
                return self._error_report(url, str(exc))
        try:
            self.ensure_authorized(url)
        except PermissionError as exc:
            return self._error_report(url, str(exc))

        timestamp = datetime.now(timezone.utc).isoformat()

        # Baseline request (no Origin) — status + response headers.
        resp, hops, error = self._safe_request("GET", url, self._headers())
        if error:
            return self._error_report(url, error, timestamp)
        baseline_headers = {k.lower(): v for k, v in resp.headers.items()}
        status = resp.status_code
        final_url = resp.url

        findings = []
        probes = {}
        for name, origin in cors_analyzer.build_origin_tests(url):
            probes[name] = self._probe_origin(url, origin)
            findings.append(cors_analyzer.analyse_probe(name, probes[name]))
            if self.delay:
                time.sleep(self.delay)

        # Preflight probe (OPTIONS with an untrusted origin).
        # Routed through _request so redirect hops are SSRF-checked too.
        pre = preflight_mod.probe_preflight(
            url, origin=EVIL_ORIGIN, timeout=self.timeout,
            request_fn=lambda u, headers=None, **kw: self._request("OPTIONS", u, headers)[0])
        simple_acao = probes.get("Arbitrary origin", {}).get("acao")
        findings.append(cors_analyzer.analyse_preflight(pre, simple_acao))
        if self.delay:
            time.sleep(self.delay)

        # Missing Vary: Origin (from the arbitrary-origin probe).
        arbitrary = probes.get("Arbitrary origin", {})
        vary_finding = cors_analyzer.analyse_vary(
            arbitrary.get("vary"), bool(arbitrary.get("acao")))
        if vary_finding:
            findings.append(vary_finding)

        # Exposed headers / Max-Age from the baseline response.
        expose_finding = cors_analyzer.analyse_expose_headers(baseline_headers)
        if expose_finding:
            findings.append(expose_finding)
        max_age_finding = cors_analyzer.analyse_max_age(baseline_headers)
        if max_age_finding:
            findings.append(max_age_finding)

        # Unreachable: every origin probe failed.
        origin_probes = [probes[n] for n in probes if not n.startswith("Legit")]
        if origin_probes and all("error" in p for p in origin_probes):
            return self._error_report(
                url, "Could not reach target — all probes failed.", timestamp)

        summary = summarize(findings)
        return {
            "tool": "DARK CORS INSPECTOR",
            "version": __version__,
            "target": url,
            "timestamp_utc": timestamp,
            "status": status,
            "final_url": final_url,
            "redirects": hops,
            "response_headers": redact_headers(dict(resp.headers)),
            "cors_summary": {
                "allow_origin": baseline_headers.get("access-control-allow-origin"),
                "allow_credentials": baseline_headers.get("access-control-allow-credentials"),
                "allow_methods": baseline_headers.get("access-control-allow-methods"),
                "allow_headers": baseline_headers.get("access-control-allow-headers"),
                "expose_headers": baseline_headers.get("access-control-expose-headers"),
                "max_age": baseline_headers.get("access-control-max-age"),
                "vary": baseline_headers.get("vary"),
            },
            "findings": findings,
            "score": summary["score"],
            "verdict": summary["verdict"],
            "worst_severity": summary["worst_severity"],
            "counts": summary["counts"],
            "error": None,
        }

    def custom_origin_scan(self, raw_url: str, origin: str) -> dict:
        """Probe one URL with one custom Origin header."""
        try:
            url = validate_url(normalize_url(raw_url))
        except ValueError as exc:
            return self._error_report(raw_url, f"Invalid URL: {exc}")
        if self.allowlist is not None:
            try:
                check_allowlist(url, self.allowlist)
            except ValueError as exc:
                return self._error_report(url, str(exc))
        try:
            self.ensure_authorized(url)
        except PermissionError as exc:
            return self._error_report(url, str(exc))
        probe = self._probe_origin(url, origin)
        finding = cors_analyzer.analyse_probe("Custom origin", probe)
        summary = summarize([finding])
        return {
            "tool": "DARK CORS INSPECTOR",
            "version": __version__,
            "target": url,
            "timestamp_utc": datetime.now(timezone.utc).isoformat(),
            "status": probe.get("status"),
            "final_url": probe.get("final_url", url),
            "redirects": probe.get("redirects", []),
            "response_headers": {},
            "cors_summary": {
                "allow_origin": probe.get("acao"),
                "allow_credentials": probe.get("acac"),
                "allow_methods": probe.get("acam"),
                "allow_headers": probe.get("acah"),
                "expose_headers": None,
                "max_age": None,
                "vary": probe.get("vary"),
            },
            "findings": [finding],
            "score": summary["score"],
            "verdict": summary["verdict"],
            "worst_severity": summary["worst_severity"],
            "counts": summary["counts"],
            "error": probe.get("error"),
        }

    def scan_many(self, urls: list) -> list:
        """Scan several URLs with a bounded thread pool (max 5 workers)."""
        with ThreadPoolExecutor(max_workers=self.max_workers) as pool:
            return list(pool.map(self.scan, urls))

    # ------------------------------------------------------------- errors
    @staticmethod
    def _error_report(url: str, error: str, timestamp: str | None = None) -> dict:
        return {
            "tool": "DARK CORS INSPECTOR",
            "version": __version__,
            "target": url,
            "timestamp_utc": timestamp or datetime.now(timezone.utc).isoformat(),
            "status": None,
            "final_url": url,
            "redirects": [],
            "response_headers": {},
            "cors_summary": {
                "allow_origin": None,
                "allow_credentials": None,
                "allow_methods": None,
                "allow_headers": None,
                "expose_headers": None,
                "max_age": None,
                "vary": None,
            },
            "findings": [],
            "score": 0,
            "verdict": "ERROR",
            "worst_severity": "INFO",
            "counts": {},
            "error": error,
        }
