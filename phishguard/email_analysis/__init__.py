"""Email analysis orchestrator"""

from __future__ import annotations

from pathlib import Path

from ..models import EmailReport, IOCs
from ..utils import registered_domain
from . import attachments, content, headers, scorer, sender, urls
from .parser import parse_file


def analyse_file(
    path: str | Path,
    *,
    allow_network: bool = True,
    enrich=None, #Hàm này nhận IOC và trả về thêm các Finding (VT, ABUSE…). Nếu là None thì không tra threat intel.
) -> EmailReport:
    """Analyse one .eml file and return a scored report.

    ``enrich`` is an optional callable (from phishguard.intel) that takes IOCs
    and returns extra Findings. ``allow_network`` gates threat-intel lookups.
    """
    parsed = parse_file(path)
    report = EmailReport(file=Path(path).name)
    report.subject = parsed.header("subject")

    auth = headers.parse_auth_results(parsed)
    report.auth = auth

    header_findings, hmeta = headers.analyse(parsed, auth)
    report.findings += header_findings
    report.sender = hmeta.get("from_addr", "")
    report.sender_domain = hmeta.get("from_domain", "")
    report.sender_ip = hmeta.get("sender_ip", "")

    # Sender domain analysis
    report.findings += sender.analyse(hmeta.get("from_name", ""), report.sender_domain)

    # URLs
    url_findings, found_urls = urls.analyse(parsed.text, parsed.html)
    report.findings += url_findings

    # Attachments
    att_findings, hashes = attachments.analyse(parsed.attachments)
    report.findings += att_findings

    # Content keywords
    report.findings += content.analyse(report.subject, parsed.text, parsed.html)

    # Collect IOCs (stored raw; output layers defang them)
    url_domains = sorted({registered_domain(u) for u in found_urls if registered_domain(u)})
    report.iocs = IOCs(
        urls=found_urls,
        ips=[report.sender_ip] if report.sender_ip else [],
        domains=url_domains,
        hashes=hashes,
    )

    # Threat-intel enrichment (optional, networked, cached)
    if enrich is not None and allow_network:
        try:
            report.findings += enrich(report.iocs, report.intel)
        except Exception:
            pass

    return scorer.score(report)

