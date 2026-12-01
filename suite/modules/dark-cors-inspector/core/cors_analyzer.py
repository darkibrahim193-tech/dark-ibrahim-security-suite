"""CORS analysis for DARK CORS INSPECTOR.

Turns raw probe results into severity-rated findings. Every finding
carries: title, severity, evidence, affected header, security impact,
exploitability conditions and remediation.

A wildcard policy is NOT automatically labelled exploitable — the
finding explains the actual impact and the browser restrictions that
apply (e.g. browsers ignore credentials when the origin is '*').
"""

import urllib.parse

from config.settings import EVIL_ORIGIN, NULL_ORIGIN, RISKY_HEADERS, RISKY_METHODS
from core.validator import get_host


def build_origin_tests(url: str) -> list:
    """Origins to test against the target. Each is a real attack probe."""
    host = get_host(url)
    scheme = urllib.parse.urlparse(url).scheme
    tests = [
        ("Arbitrary origin", EVIL_ORIGIN),
        ("Null origin", NULL_ORIGIN),
        ("Subdomain bypass", f"https://{host}.evil.com"),
        ("Sibling domain", f"https://evil{host}"),
    ]
    if scheme == "https":
        tests.append(("Scheme downgrade", f"http://{host}"))
    tests.append(("Legit origin (control)", f"{scheme}://{host}"))
    return tests


def _base_finding(test: str, origin: str, probe: dict) -> dict:
    """Finding skeleton shared by every analysis result."""
    return {
        "id": test.lower().replace(" ", "_").replace("(", "").replace(")", ""),
        "test": test,
        "origin": origin,
        "acao": probe.get("acao"),
        "credentials": "Yes" if (probe.get("acac") or "").strip().lower() == "true" else "No",
        "header": "Access-Control-Allow-Origin",
        "title": "",
        "severity": "INFO",
        "evidence": "",
        "impact": "",
        "exploitability": "",
        "remediation": "",
    }


def analyse_probe(name: str, probe: dict) -> dict:
    """Turn one origin-probe result into a severity-rated finding."""
    origin = probe["origin"]
    acao = probe.get("acao")
    creds = (probe.get("acac") or "").strip().lower() == "true"
    is_control = name.startswith("Legit origin")
    finding = _base_finding(name, origin, probe)

    if "error" in probe:
        finding.update({
            "title": "Probe Failed",
            "severity": "INFO",
            "evidence": probe["error"],
            "impact": "This probe produced no result, so nothing can be concluded from it.",
            "exploitability": "Not applicable — no response was received.",
            "remediation": "Check the target URL and network connection, then re-run the scan.",
        })
        return finding

    if not acao:
        finding.update({
            "title": "CORS Not Enabled",
            "severity": "INFO",
            "evidence": f"Origin: {origin} → no Access-Control-Allow-Origin header returned.",
            "impact": "Browsers enforce the same-origin policy, so cross-origin reads are blocked.",
            "exploitability": "Not exploitable via CORS — no cross-origin access is granted.",
            "remediation": "No action needed. If cross-origin access is required, add an explicit allow-list.",
        })
        return finding

    reflected = acao.strip() == origin
    wildcard = acao.strip() == "*"
    evidence = (
        f"Origin: {origin} → Access-Control-Allow-Origin: {acao}"
        + (f", Access-Control-Allow-Credentials: {probe.get('acac')}" if probe.get("acac") else "")
    )
    finding["evidence"] = evidence

    if is_control:
        if reflected:
            finding.update({
                "title": "Trusted Origin Accepted",
                "severity": "INFO",
                "impact": "Only the site's own origin is reflected — correct behaviour.",
                "exploitability": "Not exploitable — untrusted origins are not reflected.",
                "remediation": "No action needed.",
            })
        else:
            finding.update({
                "title": "Strict CORS Policy",
                "severity": "INFO",
                "impact": "Even the site's own origin is not reflected — a strict policy.",
                "exploitability": "Not exploitable via CORS.",
                "remediation": "No action needed.",
            })
        return finding

    # --- real misconfigurations below -------------------------------------
    if reflected and creds:
        kind = {
            "Arbitrary origin": "Arbitrary Origin Reflection with Credentials",
            "Null origin": "Null Origin Accepted with Credentials",
            "Subdomain bypass": "Untrusted Subdomain Trusted with Credentials",
            "Sibling domain": "Untrusted Sibling Domain Trusted with Credentials",
            "Scheme downgrade": "HTTP Origin Allowed with Credentials",
        }.get(name, "Origin Reflection with Credentials")
        finding.update({
            "title": kind,
            "severity": "CRITICAL",
            "impact": "Any website can make credentialed cross-origin requests and read the "
                      "responses — including authenticated API data. This enables session "
                      "hijacking and account takeover when a victim visits an attacker's page.",
            "exploitability": "Highly exploitable: the attacker only needs the victim to visit "
                              "a malicious page while logged in. No user interaction beyond that.",
            "remediation": "Never reflect the Origin header blindly. Allow-list only trusted "
                           "origins, send Vary: Origin, and only send "
                           "Access-Control-Allow-Credentials: true for those origins.",
        })
        return finding

    if reflected:
        kind = {
            "Arbitrary origin": "Arbitrary Origin Reflection",
            "Null origin": "Null Origin Accepted",
            "Subdomain bypass": "Untrusted Subdomain Trusted",
            "Sibling domain": "Untrusted Sibling Domain Trusted",
            "Scheme downgrade": "HTTP Origin Allowed on HTTPS Site",
        }.get(name, "Origin Reflection")
        impact = (
            "Any website can read cross-origin responses. Without credentials this still "
            "exposes data that is available to any logged-in user, and it breaks the "
            "same-origin boundary the application may rely on."
        )
        if name == "Null origin":
            impact += (" Null origins arise from sandboxed iframes, redirects and data: URLs, "
                       "so an attacker can reach this from many contexts.")
        if name == "Scheme downgrade":
            impact += (" An HTTP origin can be injected by a network attacker, downgrading "
                       "the HTTPS site's protection.")
        finding.update({
            "title": kind,
            "severity": "HIGH",
            "impact": impact,
            "exploitability": "Exploitable by any website the victim visits; no credentials "
                              "are sent, so only data readable without cookies is exposed — "
                              "unless the application relies on IP or token headers.",
            "remediation": "Allow-list only trusted origins instead of reflecting any Origin. "
                           "Reject 'null' and http:// origins on HTTPS sites.",
        })
        return finding

    if wildcard and creds:
        finding.update({
            "title": "Wildcard Origin with Credentials",
            "severity": "MEDIUM",
            "impact": "The server claims to allow every origin with credentials. In practice "
                      "browsers IGNORE credentials when Access-Control-Allow-Origin is '*', so "
                      "credential theft via this exact header combination does not work in "
                      "modern browsers — but the configuration is wrong and may become "
                      "exploitable if the server later reflects origins.",
            "exploitability": "Browser-restricted: modern browsers refuse credentialed requests "
                              "to a wildcard origin. Treat as a misconfiguration, not a "
                              "confirmed exploit.",
            "remediation": "Replace '*' with an explicit allow-list of trusted origins when "
                           "credentials are involved.",
        })
        return finding

    if wildcard:
        finding.update({
            "title": "Wildcard Origin (*)",
            "severity": "LOW",
            "impact": "Any website can read responses, but only public data — browsers do not "
                      "send credentials to a wildcard origin, so authenticated data stays "
                      "protected. Risky only if the endpoint returns data that should not be "
                      "public.",
            "exploitability": "Low: only publicly accessible responses are readable, and no "
                              "credentials are attached by the browser.",
            "remediation": "If the endpoint serves non-public data, replace '*' with an "
                           "explicit allow-list of trusted origins.",
        })
        return finding

    finding.update({
        "title": "Origin Rejected",
        "severity": "INFO",
        "impact": "This origin is not trusted by the server — the probe was blocked.",
        "exploitability": "Not exploitable — the server refused this origin.",
        "remediation": "No action needed.",
    })
    return finding


def analyse_preflight(preflight: dict, simple_acao) -> dict:
    """Analyse an OPTIONS preflight probe into a finding."""
    finding = {
        "id": "preflight_options",
        "test": "Preflight (OPTIONS)",
        "origin": preflight.get("origin", EVIL_ORIGIN),
        "acao": preflight.get("acao"),
        "credentials": "—",
        "header": "Access-Control-Allow-Methods",
        "title": "",
        "severity": "INFO",
        "evidence": "",
        "impact": "",
        "exploitability": "",
        "remediation": "",
    }
    if "error" in preflight:
        finding.update({
            "title": "Preflight Failed",
            "severity": "INFO",
            "evidence": preflight["error"],
            "impact": "No preflight result — nothing can be concluded.",
            "exploitability": "Not applicable.",
            "remediation": "Check the target URL and network connection, then re-run.",
        })
        return finding

    acao = preflight.get("acao")
    acam = preflight.get("acam") or ""
    acah = preflight.get("acah") or ""
    if not acao:
        finding.update({
            "title": "Preflight Not Answered",
            "severity": "INFO",
            "evidence": "OPTIONS request returned no Access-Control-Allow-Origin header.",
            "impact": "Browsers will block the cross-origin request at the preflight step.",
            "exploitability": "Not exploitable — preflight denies the request.",
            "remediation": "No action needed.",
        })
        return finding

    methods = [m.strip().upper() for m in acam.split(",") if m.strip()]
    risky_methods = [m for m in methods if m in RISKY_METHODS]
    headers = [h.strip().upper() for h in acah.split(",") if h.strip()]
    risky_headers = [h for h in headers if h in RISKY_HEADERS]
    evidence = (
        f"Origin: {preflight.get('origin')} → Access-Control-Allow-Origin: {acao}"
        f", Access-Control-Allow-Methods: {acam or 'none'}"
        f", Access-Control-Allow-Headers: {acah or 'none'}"
    )
    finding["evidence"] = evidence

    if risky_methods or risky_headers:
        details = []
        if risky_methods:
            details.append(f"risky methods: {', '.join(risky_methods)}")
        if risky_headers:
            details.append(f"risky headers: {', '.join(risky_headers)}")
        finding.update({
            "title": "Overly Permissive Preflight",
            "severity": "MEDIUM",
            "impact": "The preflight lets an untrusted origin use state-changing methods "
                      "or sensitive headers, widening what a malicious site can do "
                      "cross-origin.",
            "exploitability": "Exploitable only together with an origin the server trusts; "
                              "on its own it widens the attack surface.",
            "remediation": "Allow only the methods and headers the API actually needs "
                           f"({', '.join(details)} should not be open to untrusted origins).",
        })
        return finding

    # Inconsistent preflight: preflight ACAO differs from the simple GET ACAO.
    if simple_acao and acao.strip() != str(simple_acao).strip():
        finding.update({
            "title": "Inconsistent Preflight Response",
            "severity": "MEDIUM",
            "evidence": evidence + f" (simple GET returned ACAO: {simple_acao})",
            "impact": "Preflight and simple requests disagree about which origins are "
                      "allowed, so the effective policy is unpredictable and may be "
                      "bypassed with simple requests.",
            "exploitability": "Depends on which response the browser enforces; simple "
                              "requests may escape the preflight policy.",
            "remediation": "Make the CORS policy identical for preflight and simple requests.",
        })
        return finding

    finding.update({
        "title": "Preflight Answers Untrusted Origin",
        "severity": "LOW",
        "impact": "Preflight answers an untrusted origin, but only with safe methods — "
                  "limited practical impact.",
        "exploitability": "Low: no state-changing methods or sensitive headers are open.",
        "remediation": "Restrict preflight answers to trusted origins where possible.",
    })
    return finding


def analyse_vary(vary_header, acao_present: bool) -> dict | None:
    """Return a Missing Vary: Origin finding, or None when fine."""
    if not acao_present:
        return None
    vary = (vary_header or "").lower()
    if "origin" in vary:
        return None
    return {
        "id": "missing_vary_origin",
        "test": "Cache check",
        "origin": EVIL_ORIGIN,
        "acao": "—",
        "credentials": "—",
        "header": "Vary",
        "title": "Missing Vary: Origin",
        "severity": "LOW",
        "evidence": "Response carries Access-Control-Allow-Origin but no Vary: Origin header.",
        "impact": "Caches may store one origin's CORS response and serve it to a "
                  "different origin, leaking access across origins.",
        "exploitability": "Requires a shared cache between victims and attackers; "
                          "practical risk is low but real on CDNs.",
        "remediation": "Always send 'Vary: Origin' whenever Access-Control-Allow-Origin is set.",
    }


def analyse_expose_headers(headers: dict) -> dict | None:
    """Flag overly broad Access-Control-Expose-Headers (INFO unless sensitive)."""
    expose = headers.get("access-control-expose-headers")
    if not expose:
        return None
    values = [v.strip() for v in expose.split(",") if v.strip()]
    sensitive = [v for v in values if v.lower() in ("authorization", "cookie", "set-cookie", "*")]
    finding = {
        "id": "exposed_headers",
        "test": "Exposed headers",
        "origin": "—",
        "acao": "—",
        "credentials": "—",
        "header": "Access-Control-Expose-Headers",
        "title": "Exposed Response Headers",
        "severity": "MEDIUM" if sensitive else "INFO",
        "evidence": f"Access-Control-Expose-Headers: {expose}",
        "impact": ("Sensitive headers are exposed to cross-origin JavaScript."
                   if sensitive else
                   "Response headers are exposed to cross-origin JavaScript."),
        "exploitability": ("Readable by any allowed origin."
                           if sensitive else
                           "Only matters for origins the server already trusts."),
        "remediation": "Expose only the headers the frontend actually needs.",
    }
    return finding


def analyse_max_age(headers: dict) -> dict | None:
    """Flag an excessive Access-Control-Max-Age (preflight cache)."""
    raw = headers.get("access-control-max-age")
    if raw is None:
        return None
    try:
        seconds = int(str(raw).strip())
    except ValueError:
        return None
    if seconds <= 86400:
        return None
    return {
        "id": "excessive_max_age",
        "test": "Preflight cache",
        "origin": "—",
        "acao": "—",
        "credentials": "—",
        "header": "Access-Control-Max-Age",
        "title": "Excessive Preflight Cache (Max-Age)",
        "severity": "LOW",
        "evidence": f"Access-Control-Max-Age: {seconds} seconds ({seconds // 3600} hours).",
        "impact": "A poisoned preflight result stays cached for a long time, delaying "
                  "recovery after the policy is fixed.",
        "exploitability": "Low: only matters after a misconfiguration is introduced.",
        "remediation": "Keep Access-Control-Max-Age at 86400 seconds (24h) or less.",
    }
