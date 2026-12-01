"""Colour helpers for DARK CORS INSPECTOR.

Central place for severity colours so --no-color can disable them in
one place. Rich markup strings are returned; when colour is disabled
the functions return plain text.
"""

from config.settings import SEVERITY_ORDER

SEVERITY_STYLE = {
    "CRITICAL": "bold red",
    "HIGH": "red",
    "MEDIUM": "yellow",
    "LOW": "cyan",
    "INFO": "green",
}

VERDICT_STYLE = {
    "VULNERABLE": "bold red",
    "MISCONFIGURED": "yellow",
    "SECURE": "green",
    "ERROR": "red",
}

_color_enabled = True


def set_color_enabled(enabled: bool) -> None:
    """Globally enable/disable coloured output."""
    global _color_enabled
    _color_enabled = bool(enabled)


def color_enabled() -> bool:
    return _color_enabled


def styled_severity(severity: str) -> str:
    """Return the severity as a Rich-markup string (or plain text)."""
    severity = severity.upper()
    if not _color_enabled:
        return severity
    style = SEVERITY_STYLE.get(severity, "white")
    return f"[{style}]{severity}[/{style}]"


def styled_verdict(verdict: str) -> str:
    """Return the verdict as a Rich-markup string (or plain text)."""
    verdict = verdict.upper()
    if not _color_enabled:
        return verdict
    style = VERDICT_STYLE.get(verdict, "white")
    return f"[{style}]{verdict}[/{style}]"


def severity_rank(severity: str) -> int:
    """Numeric rank for ordering severities (higher = worse)."""
    return SEVERITY_ORDER.get(severity.upper(), 0)
