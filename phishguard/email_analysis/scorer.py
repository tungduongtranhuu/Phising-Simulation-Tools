"""Weighted scoring, verdict, and MITRE ATT&CK mapping for email reports."""

from __future__ import annotations

from ..config import email_thresholds, email_weights, scoring
from ..models import EmailReport, Finding, Severity


def _weight_key(f: Finding) -> str | None:
    t = f.title.lower()
    fid = f.id
    if fid == "B1":
        if "dmarc" in t:
            return "dmarc"
        if "spf" in t:
            return "spf"
        if "dkim" in t:
            return "dkim"
    if fid == "B2":
        return "no_auth"
    if fid == "B3":
        return "replyto_differs"
    if fid == "B4":
        return "display_name_spoof"
    if fid == "B6":
        return "malformed_from"
    if fid in ("B9", "B10"):
        return "lookalike_domain"
    if fid == "B11":
        return "abusable_hosting"
    if fid == "B12":
        return "link_text_mismatch"
    if fid == "B13":
        return "url_shortener"
    if fid in ("B20", "B21", "B19"):
        return "dangerous_attachment"
    # Threat-intel enrichment: one id and one weight per service
    if fid == "VT":
        return "vt_detected"
    if fid == "ABUSEIPDB":
        return "abuseipdb_high"
    if fid == "URLHAUS":
        return "urlhaus_listed"
    if fid == "B24":
        return "pressure_keywords"
    if fid == "B25":
        return "financial_keywords"
    if fid == "B26":
        return "generic_greeting"
    return None


# finding id -> MITRE technique
_MITRE = {
    "B1": ("T1684.002",),                       # Email Spoofing
    "B2": ("T1684.002",),
    "B3": ("T1684.002",),
    "B4": ("T1684.001",),                       # Impersonation
    "B9": ("T1583.001",),                       # Acquire Infrastructure: Domains
    "B10": ("T1583.001",),
    "B11": ("T1583.006", "T1566.002"),          # Web Services + Spearphishing Link
    "B12": ("T1566.002",),                      # Spearphishing Link
    "B13": ("T1566.002",),
    "B19": ("T1036.008", "T1566.001"),          # Masquerade File Type + Attachment
    "B20": ("T1566.001", "T1204.002"),          # Attachment + User Execution: Malicious File
    "B21": ("T1036.007", "T1566.001"),          # Double File Extension + Attachment
    # B5, B24-B26, VT, ABUSEIPDB, URLHAUS: no technique (IOC / too weak / enrichment)
}


def _severity_factor(sev: Severity) -> float:
    cfg = scoring().get("email", {}).get("auth_severity_factor", {}) or {}
    return float(cfg.get(sev.value, 1.0))

def score(report: EmailReport) -> EmailReport:
    weights = email_weights()
    thresholds = email_thresholds()
    cap = weights.get("keyword_cap", 15)

    total = 0
    keyword_total = 0
    mitre: set[str] = set()

    for f in report.findings:
        key = _weight_key(f)
        if key:
            pts = weights.get(key, 0)
            if key in ("pressure_keywords", "financial_keywords", "generic_greeting"):
                allowed = max(0, min(pts, cap - keyword_total))
                keyword_total += allowed
                f.points = allowed
                total += allowed
            else:
                if key in ("spf", "dkim", "dmarc"):
                    pts = round(pts * _severity_factor(f.severity))
                f.points = pts
                total += pts
        if f.points > 0:
            mitre.update(_MITRE.get(f.id, ()))

    report.score = total
    if total >= thresholds.get("phishing", 60):
        report.verdict = "phishing"
    elif total >= thresholds.get("suspicious", 30):
        report.verdict = "suspicious"
    else:
        report.verdict = "clean"
    report.mitre = sorted(mitre)
    return report
