"""CSV report writer for DARK CORS INSPECTOR."""

import csv
from pathlib import Path

from config.settings import __version__


def default_filename(scan: dict) -> str:
    """Default CSV report filename for a scan."""
    host = (scan.get("target") or "target").replace("https://", "").replace("http://", "")
    host = "".join(ch if ch.isalnum() else "-" for ch in host).strip("-") or "target"
    return f"cors-report-{host}-{scan.get('verdict', 'UNKNOWN')}.csv"


def write_report(scan: dict, path: str | None = None) -> str:
    """Write one row per finding. Returns the file path used."""
    path = path or default_filename(scan)
    fieldnames = ["target", "timestamp_utc", "score", "verdict",
                  "test", "title", "severity", "header", "origin",
                  "allow_origin", "credentials", "evidence",
                  "impact", "exploitability", "remediation"]
    with open(path, "w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, fieldnames=fieldnames)
        writer.writeheader()
        findings = scan.get("findings") or [{}]
        for finding in findings:
            writer.writerow({
                "target": scan.get("target"),
                "timestamp_utc": scan.get("timestamp_utc"),
                "score": scan.get("score"),
                "verdict": scan.get("verdict"),
                "test": finding.get("test", ""),
                "title": finding.get("title", ""),
                "severity": finding.get("severity", ""),
                "header": finding.get("header", ""),
                "origin": finding.get("origin", ""),
                "allow_origin": finding.get("acao", ""),
                "credentials": finding.get("credentials", ""),
                "evidence": finding.get("evidence", ""),
                "impact": finding.get("impact", ""),
                "exploitability": finding.get("exploitability", ""),
                "remediation": finding.get("remediation", ""),
            })
    return path
