"""JSON report writer for DARK CORS INSPECTOR."""

import json
from pathlib import Path

from config.settings import __version__


def build_report_data(scan: dict) -> dict:
    """Assemble the full report payload from a scan result dict."""
    return {
        "tool": "DARK CORS INSPECTOR",
        "version": __version__,
        "target": scan.get("target"),
        "timestamp_utc": scan.get("timestamp_utc"),
        "status": scan.get("status"),
        "final_url": scan.get("final_url"),
        "redirects": scan.get("redirects", []),
        "response_headers": scan.get("response_headers", {}),
        "cors_summary": scan.get("cors_summary", {}),
        "score": scan.get("score"),
        "verdict": scan.get("verdict"),
        "worst_severity": scan.get("worst_severity"),
        "counts": scan.get("counts", {}),
        "findings": scan.get("findings", []),
        "error": scan.get("error"),
        "remediation": sorted({f.get("remediation", "")
                               for f in scan.get("findings", [])
                               if f.get("remediation")}),
    }


def default_filename(scan: dict) -> str:
    """Default JSON report filename for a scan."""
    host = (scan.get("target") or "target").replace("https://", "").replace("http://", "")
    host = "".join(ch if ch.isalnum() else "-" for ch in host).strip("-") or "target"
    return f"cors-report-{host}-{scan.get('verdict', 'UNKNOWN')}.json"


def write_report(scan: dict, path: str | None = None) -> str:
    """Write the JSON report. Returns the file path used."""
    path = path or default_filename(scan)
    data = build_report_data(scan)
    Path(path).write_text(json.dumps(data, indent=2, ensure_ascii=False),
                          encoding="utf-8")
    return path
