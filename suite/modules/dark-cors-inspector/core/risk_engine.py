"""Risk engine for DARK CORS INSPECTOR.

Turns findings into a 0-100 security score and a verdict.
Score starts at 100; each finding deducts its severity weight.
"""

from config.settings import SEVERITY_DEDUCTIONS, SEVERITY_ORDER


def worst_severity(findings: list) -> str:
    """Return the worst severity among findings (INFO when none)."""
    if not findings:
        return "INFO"
    return max((f.get("severity", "INFO") for f in findings),
               key=lambda s: SEVERITY_ORDER.get(s, 0))


def compute_score(findings: list) -> int:
    """Security score 0-100: 100 minus severity deductions, floored at 0."""
    score = 100
    for finding in findings:
        score -= SEVERITY_DEDUCTIONS.get(finding.get("severity", "INFO"), 0)
    return max(0, score)


def verdict_for(worst: str) -> str:
    """Verdict from the worst severity: VULNERABLE / MISCONFIGURED / SECURE."""
    worst = worst.upper()
    if worst in ("CRITICAL", "HIGH"):
        return "VULNERABLE"
    if worst == "MEDIUM":
        return "MISCONFIGURED"
    return "SECURE"


def severity_counts(findings: list) -> dict:
    """Count findings per severity (only severities present)."""
    counts = {}
    for finding in findings:
        severity = finding.get("severity", "INFO")
        counts[severity] = counts.get(severity, 0) + 1
    return counts


def summarize(findings: list) -> dict:
    """One-line summary: score, verdict, worst severity, counts."""
    worst = worst_severity(findings)
    return {
        "score": compute_score(findings),
        "verdict": verdict_for(worst),
        "worst_severity": worst,
        "counts": severity_counts(findings),
        "total": len(findings),
    }
