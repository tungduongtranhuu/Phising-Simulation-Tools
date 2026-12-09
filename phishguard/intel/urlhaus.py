"""URLhaus (abuse.ch) lookups for malware-distribution URLs."""

from __future__ import annotations

import requests

_URL = "https://urlhaus-api.abuse.ch/v1/url/"


def lookup_url(url: str, api_key: str, cache) -> dict:
    """Return the listing dict. Display-only keys (never cached): ``cached``,
    ``http`` and ``error`` (call failed, no verdict)."""
    key = f"urlhaus:{url}"
    cached = cache.get(key)
    if cached is not None:
        return {**cached, "cached": True}
    headers = {"Auth-Key": api_key} if api_key else {}
    try:
        r = requests.post(_URL, data={"url": url}, headers=headers, timeout=10)
        if not r.ok:
            return {"http": r.status_code, "error": True}
        data = r.json()
        result = {
            "listed": data.get("query_status") == "ok",
            "threat": data.get("threat", ""),
            "status": data.get("url_status", ""),
        }
    except Exception as exc:
        return {"error": True, "exc": type(exc).__name__}
    cache.set(key, result)
    return {**result, "http": r.status_code}
