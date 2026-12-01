"""Tests for core/risk_engine.py — scoring and verdicts."""

from core.risk_engine import (
    compute_score,
    severity_counts,
    summarize,
    verdict_for,
    worst_severity,
)


def _f(severity):
    return {"severity": severity}


def test_score_starts_at_100():
    assert compute_score([]) == 100
    assert compute_score([_f("INFO")]) == 100


def test_score_deductions():
    assert compute_score([_f("CRITICAL")]) == 60
    assert compute_score([_f("HIGH")]) == 75
    assert compute_score([_f("MEDIUM")]) == 85
    assert compute_score([_f("LOW")]) == 95


def test_score_combines_findings():
    findings = [_f("CRITICAL"), _f("HIGH"), _f("MEDIUM"), _f("LOW")]
    assert compute_score(findings) == 100 - 40 - 25 - 15 - 5


def test_score_floors_at_zero():
    findings = [_f("CRITICAL")] * 5
    assert compute_score(findings) == 0


def test_worst_severity():
    assert worst_severity([]) == "INFO"
    assert worst_severity([_f("LOW"), _f("MEDIUM")]) == "MEDIUM"
    assert worst_severity([_f("HIGH"), _f("CRITICAL"), _f("LOW")]) == "CRITICAL"


def test_verdict_mapping():
    assert verdict_for("CRITICAL") == "VULNERABLE"
    assert verdict_for("HIGH") == "VULNERABLE"
    assert verdict_for("MEDIUM") == "MISCONFIGURED"
    assert verdict_for("LOW") == "SECURE"
    assert verdict_for("INFO") == "SECURE"


def test_severity_counts():
    findings = [_f("HIGH"), _f("HIGH"), _f("LOW")]
    assert severity_counts(findings) == {"HIGH": 2, "LOW": 1}
    assert severity_counts([]) == {}


def test_summarize():
    summary = summarize([_f("CRITICAL"), _f("LOW")])
    assert summary["score"] == 55
    assert summary["verdict"] == "VULNERABLE"
    assert summary["worst_severity"] == "CRITICAL"
    assert summary["total"] == 2
    assert summary["counts"] == {"CRITICAL": 1, "LOW": 1}
