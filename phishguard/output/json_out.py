"""JSON serialisation (-o file and --json log). IOCs are defanged in the output."""

from __future__ import annotations

import copy
import json
from pathlib import Path

from ..utils import defang, defang_ip, defang_text


def defang_report(d: dict) -> dict:
    """Return a copy of a report dict (from ``to_dict()``) with every
    URL, domain and IP neutralised: IOC lists, sender fields, subject, findings."""
    d = copy.deepcopy(d)
    iocs = d.get("iocs")
    if isinstance(iocs, dict):
        iocs["urls"] = [defang(u) for u in iocs.get("urls", [])]
        iocs["ips"] = [defang_ip(i) for i in iocs.get("ips", [])]
        iocs["domains"] = [defang(x) for x in iocs.get("domains", [])]
    if d.get("sender_ip"):
        d["sender_ip"] = defang_ip(d["sender_ip"])
    if d.get("sender_domain"):
        d["sender_domain"] = defang(d["sender_domain"])
    for k in ("sender", "subject"):
        if d.get(k):
            d[k] = defang_text(d[k])
    for f in d.get("findings", []):
        for k in ("title", "detail", "recommendation"):
            f[k] = defang_text(f.get(k, ""))
    return d


def full_report(report) -> dict:
    """The most complete defanged view of a report: ``to_dict()`` plus the
    threat-intel call log (every lookup, its HTTP status and answer)."""
    d = defang_report(report.to_dict())
    intel = []
    for e in report.intel:
        e = copy.deepcopy(e)
        if "ioc" in e and e.get("service") != "vt":  # vt = sha256, nothing to defang
            e["ioc"] = defang_ip(e["ioc"]) if e["service"] == "abuseipdb" else defang(e["ioc"])
        intel.append(e)
    d["intel"] = intel
    return d


def append_log(report, path: str | Path) -> Path:
    """Append the full report as one JSON line (NDJSON) to ``path``."""
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    with target.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(full_report(report), ensure_ascii=False) + "\n")
    return target
