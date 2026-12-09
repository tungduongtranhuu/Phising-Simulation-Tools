"""Threat-intelligence enrichment.

``build_enricher()`` returns a callable ``enrich(iocs) -> list[Finding]`` that
PhishGuard's email analyser calls. Enrichment is best-effort: a missing API key
or a failing API never stops the analysis.
"""

from __future__ import annotations

import os

from ..models import Finding, IOCs, Severity
from . import abuseipdb, urlhaus, virustotal
from .cache import Cache

try:
    import requests  # noqa: F401  (presence check)
    HAVE_REQUESTS = True
except ImportError:  # pragma: no cover
    HAVE_REQUESTS = False


def build_enricher(offline: bool = False):
    """Return an enrich callable, or None when enrichment is unavailable."""
    if offline or not HAVE_REQUESTS:
        return None

    vt_key = os.getenv("VT_API_KEY", "").strip()
    abuse_key = os.getenv("ABUSEIPDB_API_KEY", "").strip()
    urlhaus_key = os.getenv("URLHAUS_KEY", "").strip()

    if not any((vt_key, abuse_key, urlhaus_key)):
        return None

    cache = Cache()

    def enrich(iocs: IOCs, log: list[dict] | None = None) -> list[Finding]:
        """Return the Findings. If ``log`` is given, append one entry per service
        (and per lookup) so the console can show every call, even clean ones."""
        findings: list[Finding] = []
        log = log if log is not None else []

        # VirusTotal: attachment hashes
        if not vt_key:
            log.append({"service": "vt", "skip": "no_key"})
        elif not iocs.hashes:
            log.append({"service": "vt", "skip": "no_ioc"})
        for h in iocs.hashes if vt_key else []:
            res = virustotal.lookup_hash(h, vt_key, cache)
            log.append({"service": "vt", "ioc": h, "res": res})
            if res and res.get("found") and res.get("malicious", 0) >= 3:
                findings.append(
                    Finding(
                        "VT", f"VirusTotal : {res['malicious']} moteurs signalent la pièce jointe",
                        Severity.CRITICAL, detail=f"sha256={h}",
                        recommendation="Fichier malveillant connu ; bloquer le hash dans toute l'organisation.",
                    )
                )

        # AbuseIPDB: sending IP
        if not abuse_key:
            log.append({"service": "abuseipdb", "skip": "no_key"})
        elif not iocs.ips:
            log.append({"service": "abuseipdb", "skip": "no_ioc"})
        for ip in iocs.ips if abuse_key else []:
            res = abuseipdb.lookup_ip(ip, abuse_key, cache)
            log.append({"service": "abuseipdb", "ioc": ip, "res": res})
            if res and res.get("score", 0) > 50:
                findings.append(
                    Finding(
                        "ABUSEIPDB", f"Score AbuseIPDB de {res['score']} pour l'IP expéditrice",
                        Severity.HIGH,
                        detail=f"{ip} ({res.get('country')}, {res.get('isp')})",
                        recommendation="L'IP d'envoi a une mauvaise réputation ; la bloquer sur la passerelle.",
                    )
                )

        # URLhaus: URLs (first 10)
        if not urlhaus_key:  # abuse.ch now requires an Auth-Key for URLhaus lookups
            log.append({"service": "urlhaus", "skip": "no_key"})
        elif not iocs.urls:
            log.append({"service": "urlhaus", "skip": "no_ioc"})
        for url in iocs.urls[:10] if urlhaus_key else []:
            res = urlhaus.lookup_url(url, urlhaus_key, cache)
            log.append({"service": "urlhaus", "ioc": url, "res": res})
            if res and res.get("listed"):
                findings.append(
                    Finding(
                        "URLHAUS", f"URLhaus référence l'URL comme {res.get('threat') or 'malveillante'}",
                        Severity.CRITICAL, detail=url,
                        recommendation="URL de malware connue ; bloquer le domaine.",
                    )
                )
        if urlhaus_key and len(iocs.urls) > 10:
            log.append({"service": "urlhaus", "skip": "limit", "count": len(iocs.urls) - 10})

        return findings

    return enrich
