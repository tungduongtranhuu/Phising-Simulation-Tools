"""AbuseIPDB reputation lookup for the sending IP."""

from __future__ import annotations

import requests

_URL = "https://api.abuseipdb.com/api/v2/check"


def lookup_ip(ip: str, api_key: str, cache) -> dict:
    """Return the reputation dict. Display-only keys (never cached): ``cached``,
    ``http``, ``quota`` (remaining/limit) and ``error`` (call failed)."""
    key = f"abuse:{ip}"
    cached = cache.get(key)
    if cached is not None:
        return {**cached, "cached": True}
    try:
        r = requests.get(
            _URL,
            headers={"Key": api_key, "Accept": "application/json"},
            params={"ipAddress": ip, "maxAgeInDays": 90},
            timeout=10,
        )
        if not r.ok:
            return {"http": r.status_code, "error": True}
        data = r.json().get("data", {})
        result = {
            "score": int(data.get("abuseConfidenceScore", 0)),
            "country": data.get("countryCode", ""),
            "isp": data.get("isp", ""),
        }
    except Exception as exc:
        return {"error": True, "exc": type(exc).__name__}
    cache.set(key, result)
    quota = f"{r.headers.get('X-RateLimit-Remaining', '?')}/{r.headers.get('X-RateLimit-Limit', '?')}"
    return {**result, "http": r.status_code, "quota": quota}
