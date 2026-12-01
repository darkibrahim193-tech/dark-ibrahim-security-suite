"""Tests for core/cors_analyzer.py — severity rules and findings."""

from core.cors_analyzer import (
    analyse_expose_headers,
    analyse_max_age,
    analyse_preflight,
    analyse_probe,
    analyse_vary,
    build_origin_tests,
)


def _probe(origin, acao, acac=None):
    return {"origin": origin, "acao": acao, "acac": acac}


# ------------------------------------------------------------ origin tests
def test_build_origin_tests_covers_attacks():
    tests = dict(build_origin_tests("https://example.com"))
    assert tests["Arbitrary origin"] == "https://evil.com"
    assert tests["Null origin"] == "null"
    assert tests["Subdomain bypass"] == "https://example.com.evil.com"
    assert tests["Sibling domain"] == "https://evilexample.com"
    assert tests["Scheme downgrade"] == "http://example.com"
    assert tests["Legit origin (control)"] == "https://example.com"


def test_build_origin_tests_no_downgrade_for_http():
    origins = [o for _, o in build_origin_tests("http://example.com")]
    assert origins.count("http://example.com") == 1


# ------------------------------------------------------------ analyse_probe
def test_reflected_with_credentials_is_critical():
    f = analyse_probe("Arbitrary origin",
                      _probe("https://evil.com", "https://evil.com", "true"))
    assert f["severity"] == "CRITICAL"
    assert f["title"] == "Arbitrary Origin Reflection with Credentials"
    assert "evil.com" in f["evidence"]
    assert f["remediation"]


def test_reflected_without_credentials_is_high():
    f = analyse_probe("Arbitrary origin",
                      _probe("https://evil.com", "https://evil.com"))
    assert f["severity"] == "HIGH"
    assert f["title"] == "Arbitrary Origin Reflection"


def test_null_with_credentials_is_critical():
    f = analyse_probe("Null origin", _probe("null", "null", "true"))
    assert f["severity"] == "CRITICAL"
    assert "Null" in f["title"]


def test_null_without_credentials_is_high():
    f = analyse_probe("Null origin", _probe("null", "null"))
    assert f["severity"] == "HIGH"


def test_subdomain_bypass_reflected():
    f = analyse_probe("Subdomain bypass",
                      _probe("https://example.com.evil.com",
                             "https://example.com.evil.com"))
    assert f["severity"] == "HIGH"
    assert "Subdomain" in f["title"]


def test_scheme_downgrade_reflected():
    f = analyse_probe("Scheme downgrade",
                      _probe("http://example.com", "http://example.com"))
    assert f["severity"] == "HIGH"
    assert "HTTP" in f["title"]


def test_wildcard_with_credentials_is_medium_not_exploitable():
    f = analyse_probe("Arbitrary origin", _probe("https://evil.com", "*", "true"))
    assert f["severity"] == "MEDIUM"
    # Must explain the browser restriction, not claim exploitation.
    assert "browser" in (f["impact"] + f["exploitability"]).lower()


def test_wildcard_alone_is_low():
    f = analyse_probe("Arbitrary origin", _probe("https://evil.com", "*"))
    assert f["severity"] == "LOW"
    assert f["title"] == "Wildcard Origin (*)"


def test_no_acao_is_info():
    f = analyse_probe("Arbitrary origin", _probe("https://evil.com", None))
    assert f["severity"] == "INFO"
    assert f["title"] == "CORS Not Enabled"


def test_legit_control_reflected_is_info():
    f = analyse_probe("Legit origin (control)",
                      _probe("https://example.com", "https://example.com"))
    assert f["severity"] == "INFO"


def test_rejected_origin_is_info():
    f = analyse_probe("Arbitrary origin",
                      _probe("https://evil.com", "https://example.com"))
    assert f["severity"] == "INFO"
    assert f["title"] == "Origin Rejected"


def test_error_probe_is_info():
    f = analyse_probe("Arbitrary origin",
                      {"origin": "https://evil.com", "error": "Could not connect: x"})
    assert f["severity"] == "INFO"
    assert "Could not connect" in f["evidence"]


def test_finding_has_all_required_fields():
    f = analyse_probe("Arbitrary origin",
                      _probe("https://evil.com", "https://evil.com", "true"))
    for key in ("id", "test", "title", "severity", "evidence", "header",
                "impact", "exploitability", "remediation", "origin", "acao",
                "credentials"):
        assert key in f, f"missing field: {key}"


# ------------------------------------------------------------ preflight
def test_preflight_risky_methods_is_medium():
    pre = {"origin": "https://evil.com", "acao": "https://evil.com",
           "acam": "GET, PUT, DELETE", "acah": "Content-Type"}
    f = analyse_preflight(pre, "https://evil.com")
    assert f["severity"] == "MEDIUM"
    assert "PUT" in f["evidence"] or "PUT" in f["remediation"]


def test_preflight_risky_headers_is_medium():
    pre = {"origin": "https://evil.com", "acao": "https://evil.com",
           "acam": "GET, POST", "acah": "Authorization, X-Custom"}
    f = analyse_preflight(pre, "https://evil.com")
    assert f["severity"] == "MEDIUM"


def test_preflight_no_acao_is_info():
    pre = {"origin": "https://evil.com", "acao": None, "acam": None, "acah": None}
    f = analyse_preflight(pre, None)
    assert f["severity"] == "INFO"


def test_preflight_inconsistent_is_medium():
    pre = {"origin": "https://evil.com", "acao": "https://evil.com",
           "acam": "GET, POST", "acah": "Content-Type"}
    f = analyse_preflight(pre, "https://other.com")
    assert f["severity"] == "MEDIUM"
    assert "Inconsistent" in f["title"]


def test_preflight_safe_is_low():
    pre = {"origin": "https://evil.com", "acao": "https://evil.com",
           "acam": "GET, POST", "acah": "Content-Type"}
    f = analyse_preflight(pre, "https://evil.com")
    assert f["severity"] == "LOW"


def test_preflight_error_is_info():
    f = analyse_preflight({"origin": "https://evil.com", "error": "timeout"}, None)
    assert f["severity"] == "INFO"


# ------------------------------------------------------------ vary / expose / max-age
def test_missing_vary_is_low():
    f = analyse_vary(None, acao_present=True)
    assert f is not None
    assert f["severity"] == "LOW"
    assert "Vary" in f["title"]


def test_vary_present_is_none():
    assert analyse_vary("Origin, Accept-Encoding", True) is None
    assert analyse_vary(None, False) is None


def test_expose_headers_sensitive_is_medium():
    f = analyse_expose_headers({"access-control-expose-headers": "Authorization, X-Rate"})
    assert f is not None
    assert f["severity"] == "MEDIUM"


def test_expose_headers_plain_is_info():
    f = analyse_expose_headers({"access-control-expose-headers": "X-Rate-Limit"})
    assert f is not None
    assert f["severity"] == "INFO"


def test_expose_headers_absent_is_none():
    assert analyse_expose_headers({}) is None


def test_max_age_excessive_is_low():
    f = analyse_max_age({"access-control-max-age": "604800"})
    assert f is not None
    assert f["severity"] == "LOW"


def test_max_age_normal_is_none():
    assert analyse_max_age({"access-control-max-age": "86400"}) is None
    assert analyse_max_age({}) is None
    assert analyse_max_age({"access-control-max-age": "not-a-number"}) is None
